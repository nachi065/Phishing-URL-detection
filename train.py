"""Train, tune and compare the five classifiers named in the synopsis.

Usage:  python train.py            (full run)
        python train.py --quick    (smaller tuning budget, for a fast re-run)

Outputs
  models/   - saved models used by the web app (host-feature experiment)
  results/  - metrics tables, figures and a summary for the project report
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import time
import zipfile
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import xgboost
from scipy.stats import loguniform, randint, uniform
from sklearn.calibration import CalibratedClassifierCV
from sklearn.inspection import permutation_importance
from sklearn.kernel_approximation import Nystroem
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import RandomizedSearchCV, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from phishguard.features import (HOST_FEATURES, URL_FEATURES, InvalidURL, brand_hits,  # noqa: E402
                                 host_features, keyword_hits, is_hosting_platform, is_shortener, parse_url, url_features)
from phishguard.detector import feature_label  # noqa: E402
from phishguard.trusted import TrustedDomains  # noqa: E402

DATA = ROOT / "data"
MODELS = ROOT / "models"
RESULTS = ROOT / "results"
FIG = RESULTS / "figures"
SEED = 42
UMBRELLA_SAMPLE = 25_000

MODEL_LABELS = {
    "logistic_regression": "Logistic Regression",
    "decision_tree": "Decision Tree",
    "random_forest": "Random Forest",
    "svm": "SVM (RBF kernel, Nystroem approx.)",
    "xgboost": "XGBoost",
}
COLORS = {
    "logistic_regression": "#2a78d6", "decision_tree": "#e0912f", "random_forest": "#3a9e5c",
    "svm": "#8a5cc9", "xgboost": "#d64545",
}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ------------------------------------------------------------------ data
def load_phiusiil() -> pd.DataFrame:
    df = pd.read_csv(DATA / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"],
                     encoding="utf-8-sig")
    # PhiUSIIL uses 1 = legitimate, 0 = phishing. We use phishing = 1 (the positive class).
    df["y"] = (df["label"] == 0).astype(int)
    df = df.rename(columns={"URL": "url"})[["url", "y"]]
    df["source"] = "PhiUSIIL"
    return df


def parse_all(urls):
    parsed, ok = [], []
    for u in urls:
        try:
            parsed.append(parse_url(u))
            ok.append(True)
        except (InvalidURL, ValueError):
            parsed.append(None)
            ok.append(False)
    return parsed, np.array(ok)


def build_trusted_list(phish_hosts: set[str]) -> TrustedDomains:
    """Popular-sites allow-list from the top-10k list (see README)."""
    out = set()
    for line in (DATA / "top-10000-domains-zer0h.txt").read_text().splitlines():
        line = line.strip().lower()
        if not line:
            continue
        try:
            p = parse_url(line)
        except InvalidURL:
            continue
        if p.registered and not p.is_ip:
            out.add(p.registered)
    log(f"trusted list: {len(out)} registered domains")
    return TrustedDomains(out)


def umbrella_augmentation(trusted: TrustedDomains, phish_hosts: set[str], legit_hosts: set[str]) -> pd.DataFrame:
    """Legitimate host names WITH sub-domains (e.g. mail.google.com).

    PhiUSIIL has no legitimate URL with a sub-domain, so without these a model
    learns 'any sub-domain = phishing'. We take real host names from the Cisco
    Umbrella popularity list whose registered domain is on the trusted list and
    is not a shared-hosting platform.
    """
    with zipfile.ZipFile(DATA / "umbrella-top-1m.csv.zip") as z:
        name = z.namelist()[0]
        um = pd.read_csv(z.open(name), header=None, names=["rank", "host"])
    rows = []
    for h in um["host"].astype(str):
        try:
            p = parse_url(h)
        except InvalidURL:
            continue
        if (not p.subdomain or p.is_ip or p.registered not in trusted.domains
                or is_hosting_platform(p) or is_shortener(p)
                or p.host_nowww in phish_hosts or p.host_nowww in legit_hosts):
            continue
        rows.append(p.host_nowww)
    rows = sorted(set(rows))
    log(f"umbrella candidates: {len(rows)}")
    rng = random.Random(SEED)
    rows = rng.sample(rows, min(UMBRELLA_SAMPLE, len(rows)))
    return pd.DataFrame({"url": ["https://" + h for h in rows], "y": 0, "source": "Umbrella (aug.)"})


def make_matrix(parsed, which: str) -> pd.DataFrame:
    fn, cols = (host_features, HOST_FEATURES) if which == "host" else (url_features, URL_FEATURES)
    return pd.DataFrame([fn(p) for p in parsed], columns=cols)


def dedupe(df: pd.DataFrame, key: str) -> tuple[pd.DataFrame, dict]:
    stats = {"before": len(df)}
    conflicts = df.groupby(key)["y"].nunique()
    bad = set(conflicts[conflicts > 1].index)
    df = df[~df[key].isin(bad)]
    stats["conflicting_keys_dropped"] = len(bad)
    df = df.drop_duplicates(subset=[key]).reset_index(drop=True)
    stats["after"] = len(df)
    return df, stats


# --------------------------------------------------------------- models
def model_space(quick: bool):
    return {
        "logistic_regression": (
            Pipeline([("scale", StandardScaler()),
                      ("clf", LogisticRegression(max_iter=3000, class_weight="balanced"))]),
            {"clf__C": loguniform(1e-3, 1e2)},
        ),
        "decision_tree": (
            DecisionTreeClassifier(class_weight="balanced", random_state=SEED),
            {"max_depth": randint(4, 40), "min_samples_leaf": randint(1, 50),
             "criterion": ["gini", "entropy"]},
        ),
        "random_forest": (
            RandomForestClassifier(class_weight="balanced", random_state=SEED, n_jobs=-1),
            {"n_estimators": randint(100, 400), "max_depth": [None, 20, 30, 40],
             "min_samples_leaf": randint(1, 10), "max_features": ["sqrt", "log2", 0.5]},
        ),
        "svm": (
            Pipeline([("scale", StandardScaler()),
                      ("rbf", Nystroem(n_components=300 if quick else 500, random_state=SEED)),
                      ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", dual=False), cv=3))]),
            {"rbf__gamma": loguniform(2e-3, 2e-1), "clf__estimator__C": loguniform(1e-2, 1e1)},
        ),
        "xgboost": (
            XGBClassifier(eval_metric="logloss", random_state=SEED, n_jobs=-1, tree_method="hist"),
            {"n_estimators": randint(150, 600), "max_depth": randint(3, 10),
             "learning_rate": loguniform(0.02, 0.3), "subsample": uniform(0.6, 0.4),
             "colsample_bytree": uniform(0.5, 0.5), "min_child_weight": randint(1, 10)},
        ),
    }


def evaluate(model, X, y):
    t0 = time.perf_counter()
    prob = model.predict_proba(X)[:, 1]
    elapsed = time.perf_counter() - t0
    pred = (prob >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "accuracy": accuracy_score(y, pred),
        "precision": precision_score(y, pred, zero_division=0),
        "recall": recall_score(y, pred),
        "f1": f1_score(y, pred),
        "roc_auc": roc_auc_score(y, prob),
        "pr_auc": average_precision_score(y, prob),
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "batch_predict_us_per_url": elapsed / len(X) * 1e6,
    }, prob


def single_url_latency(model, parsed_sample, which: str) -> float:
    """Median ms to classify ONE URL, including parsing and feature extraction."""
    fn, cols = (host_features, HOST_FEATURES) if which == "host" else (url_features, URL_FEATURES)
    times = []
    for p in parsed_sample:
        t0 = time.perf_counter()
        q = parse_url(p.original)
        model.predict_proba(pd.DataFrame([fn(q)], columns=cols))
        times.append((time.perf_counter() - t0) * 1000)
    return float(np.median(times))


def run_experiment(name, df, parsed, which, quick, save_models):
    log(f"=== experiment {name}: {len(df)} rows, {which} features")
    X = make_matrix(parsed, which)
    y = df["y"].to_numpy()
    groups = df["group"].to_numpy()

    # Stratified split that keeps every registered domain on one side only.
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    tr_idx, te_idx = next(sgkf.split(X, y, groups))
    Xtr, Xte, ytr, yte = X.iloc[tr_idx], X.iloc[te_idx], y[tr_idx], y[te_idx]
    gtr = groups[tr_idx]
    assert not set(gtr) & set(groups[te_idx]), "domain leakage between train and test"
    log(f"train {len(tr_idx)} (phishing {ytr.mean():.1%}), test {len(te_idx)} (phishing {yte.mean():.1%})")

    # Hyper-parameter search on a sample of the training set (5-fold, grouped, stratified).
    rng = np.random.RandomState(SEED)
    n_tune = min(len(tr_idx), 20_000 if quick else 40_000)
    tune_idx = rng.choice(len(tr_idx), n_tune, replace=False)
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    n_iter = 6 if quick else 15

    rows, probs, fitted = [], {}, {}
    test_parsed = [parsed[i] for i in te_idx]
    lat_sample = [test_parsed[i] for i in rng.choice(len(test_parsed), 300, replace=False)]
    for key, (est, space) in model_space(quick).items():
        log(f"[{name}] tuning {key}")
        t0 = time.perf_counter()
        n_iter_k = 4 if key == "logistic_regression" else n_iter
        search = RandomizedSearchCV(est, space, n_iter=n_iter_k, scoring="f1", cv=cv,
                                    random_state=SEED, n_jobs=1 if key in ("random_forest", "xgboost") else -1,
                                    refit=False)
        search.fit(Xtr.iloc[tune_idx], ytr[tune_idx], groups=gtr[tune_idx])
        tune_s = time.perf_counter() - t0
        best = est.set_params(**search.best_params_)
        t0 = time.perf_counter()
        best.fit(Xtr, ytr)
        fit_s = time.perf_counter() - t0
        if "n_jobs" in best.get_params():
            # one URL at a time in the app: thread start-up would only add latency
            best.set_params(n_jobs=1)
        m, prob = evaluate(best, Xte, yte)
        m.update({
            "experiment": name, "model": key, "label": MODEL_LABELS[key],
            "cv_f1_mean": search.best_score_,
            "cv_f1_std": float(search.cv_results_["std_test_score"][search.best_index_]),
            "tune_seconds": tune_s, "train_seconds": fit_s,
            "single_url_ms": single_url_latency(best, lat_sample, which),
            "best_params": json.dumps({k: (float(v) if isinstance(v, (np.floating, float)) else v)
                                       for k, v in search.best_params_.items()}, default=str),
        })
        rows.append(m)
        probs[key] = prob
        fitted[key] = best
        log(f"[{name}] {key}: F1 {m['f1']:.4f} recall {m['recall']:.4f} AUC {m['roc_auc']:.4f} "
            f"(cv F1 {m['cv_f1_mean']:.4f}) fit {fit_s:.1f}s")

    metrics = pd.DataFrame(rows)

    # Metrics on PhiUSIIL rows only (the augmentation rows are easy negatives).
    src = df.iloc[te_idx]["source"].to_numpy()
    only = src == "PhiUSIIL"
    if (~only).any():
        for key, prob in probs.items():
            pred = (prob[only] >= 0.5).astype(int)
            i = metrics.index[metrics["model"] == key][0]
            metrics.loc[i, "phiusiil_only_precision"] = precision_score(yte[only], pred, zero_division=0)
            metrics.loc[i, "phiusiil_only_recall"] = recall_score(yte[only], pred)
            metrics.loc[i, "phiusiil_only_f1"] = f1_score(yte[only], pred)
            metrics.loc[i, "phiusiil_only_roc_auc"] = roc_auc_score(yte[only], prob[only])

    # Recall broken down by the kind of phishing URL.
    kinds = np.array([phish_kind(p) for p in test_parsed])
    by_kind = []
    for kind in PHISH_KINDS:
        mask = (yte == 1) & (kinds == kind)
        if not mask.any():
            continue
        row = {"experiment": name, "kind": kind, "test_phishing_urls": int(mask.sum())}
        for key, prob in probs.items():
            row[key] = float((prob[mask] >= 0.5).mean())
        by_kind.append(row)

    split_info = {
        "rows": len(df), "train": int(len(tr_idx)), "test": int(len(te_idx)),
        "train_phishing_share": float(ytr.mean()), "test_phishing_share": float(yte.mean()),
        "tuning_rows": int(n_tune), "tuning_iterations": n_iter,
        "test_sources": df.iloc[te_idx]["source"].value_counts().to_dict(),
    }
    return {"metrics": metrics, "by_kind": pd.DataFrame(by_kind), "probs": probs, "yte": yte, "Xte": Xte, "models": fitted,
            "split": split_info, "te_idx": te_idx, "feature_names": list(X.columns)}


PHISH_KINDS = ["IP-address host", "Free hosting or link shortener", "Brand or lure word in host",
               "Sub-domain of another domain", "Plain domain, no obvious sign"]


def phish_kind(p) -> str:
    """Rough category of a URL, used to break recall down (first match wins)."""
    if p.is_ip:
        return PHISH_KINDS[0]
    if is_hosting_platform(p) or is_shortener(p):
        return PHISH_KINDS[1]
    if brand_hits(p.host_nowww) or keyword_hits(p.host_nowww):
        return PHISH_KINDS[2]
    if p.subdomain:
        return PHISH_KINDS[3]
    return PHISH_KINDS[4]


# --------------------------------------------------------------- figures
def fig_roc(res, title, path):
    fig, ax = plt.subplots(figsize=(6, 5))
    for key, prob in res["probs"].items():
        fpr, tpr, _ = roc_curve(res["yte"], prob)
        auc = roc_auc_score(res["yte"], prob)
        ax.plot(fpr, tpr, color=COLORS[key], lw=1.8, label=f"{MODEL_LABELS[key]} (AUC {auc:.4f})")
    ax.plot([0, 1], [0, 1], color="#999", lw=1, ls="--")
    ax.set(xlabel="False positive rate", ylabel="True positive rate (recall)", title=title)
    ax.legend(loc="lower right", fontsize=8, frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def fig_confusion(res, title, path):
    keys = list(res["probs"].keys())
    fig, axes = plt.subplots(1, len(keys), figsize=(3.1 * len(keys), 3.2))
    for ax, key in zip(axes, keys):
        pred = (res["probs"][key] >= 0.5).astype(int)
        cm = confusion_matrix(res["yte"], pred, labels=[0, 1])
        ax.imshow(cm, cmap="Blues")
        for (i, j), v in np.ndenumerate(cm):
            ax.text(j, i, f"{v:,}", ha="center", va="center",
                    color="white" if v > cm.max() / 2 else "black", fontsize=10)
        ax.set_xticks([0, 1], ["Legit", "Phish"])
        ax.set_yticks([0, 1], ["Legit", "Phish"])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.set_title(MODEL_LABELS[key].split(" (")[0], fontsize=10)
    fig.suptitle(title)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def fig_metric_bars(metrics, title, path):
    cols = ["accuracy", "precision", "recall", "f1", "roc_auc"]
    fig, ax = plt.subplots(figsize=(8, 4.2))
    w = 0.16
    x = np.arange(len(cols))
    for i, (_, r) in enumerate(metrics.iterrows()):
        ax.bar(x + (i - 2) * w, [r[c] for c in cols], w, color=COLORS[r["model"]],
               label=r["label"].split(" (")[0])
    lo = max(0.0, metrics[cols].to_numpy().min() - 0.03)
    ax.set_ylim(lo, 1.0)
    ax.set_xticks(x, ["Accuracy", "Precision", "Recall", "F1", "ROC-AUC"])
    ax.set_title(title)
    ax.legend(fontsize=8, ncol=5, loc="lower center", bbox_to_anchor=(0.5, -0.32), frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def fig_timing(metrics, path):
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    labels = [l.split(" (")[0] for l in metrics["label"]]
    c = [COLORS[k] for k in metrics["model"]]
    axes[0].barh(labels, metrics["train_seconds"], color=c)
    axes[0].set_title("Training time on full training set (s)")
    axes[1].barh(labels, metrics["single_url_ms"], color=c)
    axes[1].set_title("Time to check one URL (ms, median)")
    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
        ax.invert_yaxis()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def fig_importance(series, title, path, color):
    s = series.sort_values(ascending=True).tail(15)
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([feature_label(i) for i in s.index], s.values, color=color)
    ax.set_title(title)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def fig_class_balance(df, path):
    counts = df.groupby(["source", "y"]).size().unstack(fill_value=0)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    bottom = np.zeros(2)
    palette = {"PhiUSIIL": "#2a78d6", "Umbrella (aug.)": "#9cc3ee"}
    for src in counts.index:
        vals = [counts.loc[src].get(0, 0), counts.loc[src].get(1, 0)]
        ax.bar(["Legitimate", "Phishing"], vals, bottom=bottom, color=palette.get(src, "#888"), label=src)
        bottom += vals
    for i, v in enumerate(bottom):
        ax.text(i, v, f"{int(v):,}", ha="center", va="bottom")
    ax.set_title("Hosts per class after de-duplication")
    ax.legend(frameon=False, fontsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


# -------------------------------------------------------------- sanity
def sanity_check(models_by_exp, trusted):
    s = pd.read_csv(ROOT / "tests" / "sanity_urls.csv", comment="#")
    rows = []
    for _, r in s.iterrows():
        p = parse_url(r["url"])
        row = {"url": r["url"], "expected": r["expected"], "kind": r["kind"],
               "on_trusted_list": trusted.check(p)[0]}
        for exp, (which, models) in models_by_exp.items():
            fn, cols = (host_features, HOST_FEATURES) if which == "host" else (url_features, URL_FEATURES)
            X = pd.DataFrame([fn(p)], columns=cols)
            for key, m in models.items():
                row[f"{exp}:{key}"] = round(float(m.predict_proba(X)[0, 1]), 3)
        rows.append(row)
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="smaller search budget")
    args = ap.parse_args()
    MODELS.mkdir(exist_ok=True)
    FIG.mkdir(parents=True, exist_ok=True)
    t_start = time.time()

    raw = load_phiusiil()
    log(f"PhiUSIIL rows: {len(raw)}")
    parsed, ok = parse_all(raw["url"])
    raw["parsed"] = parsed
    raw = raw[ok].reset_index(drop=True)
    log(f"parsed OK: {len(raw)} (malformed dropped: {int((~ok).sum())})")
    raw["host"] = [p.host_nowww for p in raw["parsed"]]
    raw["group"] = [p.registered for p in raw["parsed"]]

    phish_hosts = set(raw.loc[raw.y == 1, "host"])
    legit_hosts = set(raw.loc[raw.y == 0, "host"])
    trusted = build_trusted_list(phish_hosts)
    (MODELS / "trusted_domains.txt").write_text(
        "# Registered domains of popular websites (source: README)\n" + "\n".join(sorted(trusted.domains)) + "\n",
        encoding="utf-8")

    # ---- Experiment A: full-URL lexical features on PhiUSIIL only
    url_df, url_stats = dedupe(raw.copy(), "url")
    res_url = run_experiment("A_full_url", url_df, list(url_df["parsed"]), "url", args.quick, False)

    # ---- Experiment B: host features, PhiUSIIL + Umbrella sub-domain augmentation (deployed)
    aug = umbrella_augmentation(trusted, phish_hosts, legit_hosts)
    aug_parsed, aug_ok = parse_all(aug["url"])
    aug["parsed"] = aug_parsed
    aug = aug[aug_ok]
    aug["host"] = [p.host_nowww for p in aug["parsed"]]
    aug["group"] = [p.registered for p in aug["parsed"]]
    host_df, host_stats = dedupe(pd.concat([raw, aug], ignore_index=True), "host")
    res_host = run_experiment("B_host", host_df, list(host_df["parsed"]), "host", args.quick, True)

    # ---- pick the deployed model: best test F1, ties broken by recall
    mb = res_host["metrics"].sort_values(["f1", "recall"], ascending=False)
    best = mb.iloc[0]["model"]
    log(f"best host model: {best}")

    # ---- save models + metadata
    meta = {
        "created": time.strftime("%Y-%m-%d %H:%M"),
        "features": HOST_FEATURES,
        "best_model": best,
        "python": platform.python_version(), "sklearn": sklearn.__version__, "xgboost": xgboost.__version__,
        "models": {},
        "split": res_host["split"],
        "trusted_domains": len(trusted),
    }
    for key, m in res_host["models"].items():
        if key == "xgboost":
            # XGBoost's own JSON format loads on any OS / Python version
            # (a pickled booster failed to load on Windows + Python 3.14).
            f = "xgboost.json"
            m.save_model(MODELS / f)
            (MODELS / "xgboost.joblib").unlink(missing_ok=True)
        else:
            f = f"{key}.joblib"
            joblib.dump(m, MODELS / f, compress=3)
        r = res_host["metrics"].set_index("model").loc[key]
        meta["models"][key] = {"file": f, "label": MODEL_LABELS[key],
                               **{k: float(r[k]) for k in ["accuracy", "precision", "recall", "f1",
                                                            "roc_auc", "single_url_ms"]}}
    (MODELS / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    # ---- tables
    metrics = pd.concat([res_url["metrics"], res_host["metrics"]], ignore_index=True)
    col_order = ["experiment", "label", "accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc",
                 "false_positive_rate", "tp", "fp", "tn", "fn", "cv_f1_mean", "cv_f1_std",
                 "train_seconds", "tune_seconds", "single_url_ms", "batch_predict_us_per_url",
                 "best_params", "model"]
    extra = [c for c in metrics.columns if c.startswith("phiusiil_only_")]
    metrics[col_order + extra].to_csv(RESULTS / "metrics.csv", index=False, float_format="%.5f")
    pd.concat([res_url["by_kind"], res_host["by_kind"]], ignore_index=True).to_csv(
        RESULTS / "recall_by_phishing_type.csv", index=False, float_format="%.4f")

    # ---- figures
    fig_class_balance(host_df, FIG / "class_balance.png")
    for res, tag, ttl in [(res_url, "A_full_url", "Experiment A: full-URL features"),
                          (res_host, "B_host", "Experiment B: host features (deployed)")]:
        fig_roc(res, f"ROC curves, {ttl}", FIG / f"roc_{tag}.png")
        fig_confusion(res, f"Confusion matrices (test set), {ttl}", FIG / f"confusion_{tag}.png")
        fig_metric_bars(res["metrics"], f"Test-set metrics, {ttl}", FIG / f"metrics_{tag}.png")
    fig_timing(res_host["metrics"], FIG / "timing_B_host.png")

    # feature importance: RF impurity, XGB gain, permutation on the best model
    imp = {}
    rf = res_host["models"]["random_forest"]
    imp["random_forest_impurity"] = pd.Series(rf.feature_importances_, index=HOST_FEATURES)
    xg = res_host["models"]["xgboost"]
    gain = xg.get_booster().get_score(importance_type="gain")
    imp["xgboost_gain"] = pd.Series({f: gain.get(f, 0.0) for f in HOST_FEATURES})
    rng = np.random.RandomState(SEED)
    sub = rng.choice(len(res_host["yte"]), min(10_000, len(res_host["yte"])), replace=False)
    pi = permutation_importance(res_host["models"][best], res_host["Xte"].iloc[sub], res_host["yte"][sub],
                                scoring="f1", n_repeats=5, random_state=SEED, n_jobs=-1)
    imp["permutation_best"] = pd.Series(pi.importances_mean, index=HOST_FEATURES)
    pd.DataFrame(imp).sort_values("permutation_best", ascending=False).to_csv(
        RESULTS / "feature_importance.csv", float_format="%.5f")
    fig_importance(imp["random_forest_impurity"], "Random Forest feature importance (impurity)",
                   FIG / "importance_random_forest.png", COLORS["random_forest"])
    fig_importance(imp["xgboost_gain"], "XGBoost feature importance (gain)",
                   FIG / "importance_xgboost.png", COLORS["xgboost"])
    fig_importance(imp["permutation_best"], f"Permutation importance on test set ({MODEL_LABELS[best]})",
                   FIG / "importance_permutation.png", COLORS[best])

    # url-experiment importance too (to show the shortcut features)
    xga = res_url["models"]["xgboost"]
    gain_a = xga.get_booster().get_score(importance_type="gain")
    fig_importance(pd.Series({f: gain_a.get(f, 0.0) for f in URL_FEATURES}),
                   "Experiment A: XGBoost gain (full-URL features)", FIG / "importance_A_full_url.png", "#d64545")

    # ---- sanity check on hand-written URLs
    sanity = sanity_check({"A": ("url", res_url["models"]), "B": ("host", res_host["models"])}, trusted)
    sanity.to_csv(RESULTS / "sanity_check.csv", index=False)

    run_info = {
        "seconds": round(time.time() - t_start), "quick": args.quick,
        "phiusiil_rows": int(len(load_phiusiil())), "malformed_dropped": int((~ok).sum()),
        "dedupe_A": url_stats, "dedupe_B": host_stats, "umbrella_added": int(len(aug)),
        "split_A": res_url["split"], "split_B": res_host["split"], "best_model": best,
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                     "xgboost": xgboost.__version__, "pandas": pd.__version__, "numpy": np.__version__},
    }
    (RESULTS / "run_info.json").write_text(json.dumps(run_info, indent=2, default=str), encoding="utf-8")
    log(f"done in {run_info['seconds']}s")


if __name__ == "__main__":
    main()
