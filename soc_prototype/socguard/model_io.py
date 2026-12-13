"""Saving, loading and explaining the deployed model ("model bundle").

The bundle is three files in outputs/models/:

* scaler.joblib          - the StandardScaler fitted on the training data
* model.joblib           - the winning classifier (scikit-learn models), or
  model_xgboost.json     - for XGBoost, saved with XGBoost's own save_model()
                           in JSON format. A pickled XGBoost model can fail to
                           load under a different Python/XGBoost version, while
                           the JSON format is designed to be portable.
* feature_schema.joblib  - (and a readable feature_schema.json copy) the
                           ordered feature names, feature scope, decision
                           threshold, label meaning, baseline values used for
                           explanations, and library versions.

The app loads only this bundle; it never retrains.

outputs/models/compare/<model>/ holds one bundle of the same shape for each
of the five benchmarked models, so the app can show all five verdicts side by
side (load_compare_bundles). The deployed bundle above is the one used by the
operational pages.
"""

from __future__ import annotations

import json
import platform
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .features import extract_features, extract_features_df

SCHEMA_VERSION = 1


@dataclass
class ModelBundle:
    model: object
    scaler: object
    schema: dict

    @property
    def features(self) -> list[str]:
        return self.schema["features"]

    @property
    def scope(self) -> str:
        return self.schema["scope"]

    @property
    def threshold(self) -> float:
        return float(self.schema.get("threshold", 0.5))

    # ------------------------------------------------------------ scoring
    def _proba_from_frame(self, X: pd.DataFrame) -> np.ndarray:
        Xs = self.scaler.transform(X[self.features].astype(float))
        return self.model.predict_proba(Xs)[:, 1]

    def features_for(self, urls) -> pd.DataFrame:
        return extract_features_df(urls, scope=self.scope)[self.features]

    def predict_proba(self, urls) -> np.ndarray:
        """Probability of phishing for each URL (the URL string is never fetched)."""
        return self._proba_from_frame(self.features_for(urls))

    # ------------------------------------------------------- explanation
    def explain(self, url: str, top_k: int = 6) -> list[dict]:
        """Local, model-agnostic explanation by feature substitution.

        For each feature, its value is replaced by the median value of
        *legitimate* training URLs and the phishing probability is
        recomputed. The drop in probability is that feature's contribution:
        "how much less risky would this URL look if this one property were
        typical of a legitimate URL?". Works for every model type, but it
        looks at one feature at a time and ignores interactions, so treat it
        as a guide, not proof.
        """
        row = pd.DataFrame([extract_features(url, scope=self.scope)])[self.features]
        base_p = float(self._proba_from_frame(row)[0])
        baseline = self.schema["legit_medians"]
        variants = []
        for f in self.features:
            v = row.copy()
            v.loc[:, f] = baseline[f]
            variants.append(v)
        probs = self._proba_from_frame(pd.concat(variants, ignore_index=True))
        out = []
        for f, p in zip(self.features, probs):
            delta = base_p - float(p)
            if abs(delta) >= 0.005:
                out.append({"feature": f, "value": row.iloc[0][f],
                            "typical_legit_value": baseline[f],
                            "contribution": round(delta, 4)})
        out.sort(key=lambda d: d["contribution"], reverse=True)
        return out[:top_k]


    # ---------------------------------------------- exact score breakdown
    def breakdown(self, url: str) -> dict:
        """Decompose the phishing score of one URL into per-feature contributions.

        XGBoost: TreeSHAP values from XGBoost itself (pred_contribs=True).
          They are exact and additive in log-odds:
              margin = base_value + sum(contributions)
              probability = 1 / (1 + exp(-margin))
        Logistic Regression: contribution_i = coefficient_i x scaled_value_i,
          base_value = intercept (also exact and additive).
        Other models: falls back to explain() (feature substitution), which is
          an approximation and is labelled as such.
        """
        row = pd.DataFrame([extract_features(url, scope=self.scope)])[self.features].astype(float)
        Xs = self.scaler.transform(row)
        prob = float(self.model.predict_proba(Xs)[0, 1])
        medians = self.schema["legit_medians"]
        name = type(self.model).__name__
        base, contribs, method, exact = None, None, "", False
        if name == "XGBClassifier":
            import xgboost as xgb

            vals = self.model.get_booster().predict(xgb.DMatrix(Xs), pred_contribs=True)[0]
            contribs, base = vals[:-1], float(vals[-1])
            method, exact = "TreeSHAP (XGBoost pred_contribs), log-odds", True
        elif name == "LogisticRegression":
            contribs = self.model.coef_[0] * Xs[0]
            base = float(self.model.intercept_[0])
            method, exact = "coefficient x scaled value, log-odds", True
        rows = []
        if contribs is not None:
            for f, raw, sc, c in zip(self.features, row.iloc[0], Xs[0], contribs):
                rows.append({"feature": f, "value": float(raw), "scaled_value": float(sc),
                             "typical_legit_value": medians.get(f), "contribution": float(c)})
            margin = base + float(np.sum(contribs))
        else:
            approx = {d["feature"]: d["contribution"] for d in self.explain(url, top_k=len(self.features))}
            for f, raw, sc in zip(self.features, row.iloc[0], Xs[0]):
                rows.append({"feature": f, "value": float(raw), "scaled_value": float(sc),
                             "typical_legit_value": medians.get(f), "contribution": approx.get(f, 0.0)})
            margin = None
            method = "feature substitution (approximate, probability points)"
        rows.sort(key=lambda d: abs(d["contribution"]), reverse=True)
        return {"model": self.schema["model_name"], "scope": self.scope, "method": method,
                "exact": exact, "base_value": base, "margin": margin, "probability": prob,
                "contributions": rows}


def _versions() -> dict:
    import sklearn
    vers = {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
            "numpy": np.__version__, "pandas": pd.__version__}
    try:
        import xgboost
        vers["xgboost"] = xgboost.__version__
    except ImportError:
        pass
    return vers


def model_slug(name: str) -> str:
    """'SVM (RBF)' -> 'svm_rbf', 'Logistic Regression' -> 'logistic_regression'."""
    return "_".join("".join(c if c.isalnum() else " " for c in name.lower()).split())


def save_bundle(out_dir: str | Path, model, scaler, *, model_name: str, features: list[str],
                scope: str, threshold: float, legit_medians: dict, extra: dict | None = None) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for old in ("model.joblib", "model_xgboost.json"):
        (out / old).unlink(missing_ok=True)
    is_xgb = type(model).__name__ == "XGBClassifier"
    if is_xgb:
        model.save_model(str(out / "model_xgboost.json"))
        model_file = "model_xgboost.json"
    else:
        joblib.dump(model, out / "model.joblib", compress=3)
        model_file = "model.joblib"
    joblib.dump(scaler, out / "scaler.joblib")
    schema = {
        "schema_version": SCHEMA_VERSION, "model_name": model_name, "model_file": model_file,
        "features": list(features), "scope": scope, "threshold": float(threshold),
        "label_meaning": {"1": "phishing", "0": "legitimate"},
        "legit_medians": {k: float(v) for k, v in legit_medians.items()},
        "versions": _versions(), **(extra or {}),
    }
    joblib.dump(schema, out / "feature_schema.joblib")
    (out / "feature_schema.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")
    return out


def load_bundle(model_dir: str | Path) -> ModelBundle:
    d = Path(model_dir)
    schema = joblib.load(d / "feature_schema.joblib")
    if schema.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Model bundle was made by a different version; re-run train_eval.py.")
    scaler = joblib.load(d / "scaler.joblib")
    if schema["model_file"].endswith(".json"):
        from xgboost import XGBClassifier
        model = XGBClassifier()
        model.load_model(str(d / schema["model_file"]))
    else:
        model = joblib.load(d / schema["model_file"])
        # Random Forest was trained with n_jobs=-1. For the one-URL predictions the
        # app makes, starting worker threads costs more than it saves (about
        # 60-95 ms per URL), so the loaded model predicts on one thread.
        if getattr(model, "n_jobs", None) not in (None, 1):
            model.n_jobs = 1
    return ModelBundle(model=model, scaler=scaler, schema=schema)


def load_compare_bundles(model_dir: str | Path) -> dict[str, ModelBundle]:
    """All bundles in <model_dir>/compare/, keyed by model name, in benchmark order."""
    d = Path(model_dir) / "compare"
    order = ["Logistic Regression", "Decision Tree", "Random Forest", "SVM (RBF)", "XGBoost"]
    found = {}
    if d.is_dir():
        for sub in sorted(d.iterdir()):
            if (sub / "feature_schema.joblib").exists():
                b = load_bundle(sub)
                found[b.schema["model_name"]] = b
    return dict(sorted(found.items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else 99))
