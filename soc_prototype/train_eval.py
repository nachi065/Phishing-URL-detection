"""Comparative ML benchmark and hypothesis testing (DCA3202 "Data Analysis and Interpretation").

Pipeline
--------
1. Read data/processed/train.csv and test.csv made by socguard.data_pipeline
   (or build the synthetic sample first with --sample).
2. Extract identical features for every model (features.py), for each feature
   scope requested ("host" and/or "full").
3. For each of the five classifiers:
     a. optional light hyper-parameter tuning (small grid searched with the
        same stratified, domain-grouped k-fold CV as step b, default k = 5,
        on a grouped subsample of the training set, optimising F1),
     b. 5-fold *stratified, domain-grouped* cross-validation on the training
        set (scaling and SMOTE/class weighting happen inside each fold),
     c. refit on the whole training set and evaluate once on the untouched
        hold-out test set (and on the external validation set, if present),
     d. measure inference latency.
4. Write benchmark tables (CSV + Markdown), hypothesis tests, 300-DPI charts,
   and the deployable model bundle.
5. Save all five fitted models (outputs/models/compare/) so the app can compare
   them side by side on any URL, and run the adversarial-evasion test
   (socguard/evasion.py, objective O8) on known phishing URLs from the test set.

Model selection rule (state it in the report): the deployed model is the one
with the highest mean cross-validated F2-score. F2 weights recall twice as much
as precision, which matches the project's priority (missing a phishing URL is
worse than a false alarm) without rewarding a model that flags everything.
The test set is NOT used to choose the model, so test scores stay unbiased.
--deploy-model overrides the rule for the deployed bundle only (the hypothesis
tests and the reported rule winner are unchanged). The committed run uses
--deploy-model XGBoost: its CV F2 was within 0.01 of the rule winner (Random
Forest), it had the best test F1 and ROC-AUC, fewer false alarms on real company
sub-domains, exact TreeSHAP explanations and faster single-URL scoring.

Run:  python train_eval.py                 (after building data/processed)
      python train_eval.py --sample        (synthetic smoke test, offline)
"""

from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402
from sklearn.base import clone  # noqa: E402
from sklearn.calibration import CalibratedClassifierCV  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.inspection import permutation_importance  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, fbeta_score,  # noqa: E402
                             make_scorer, precision_score, recall_score, roc_auc_score,
                             roc_curve)
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold, cross_validate  # noqa: E402
from sklearn.svm import SVC  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

from socguard import data_pipeline as dp  # noqa: E402
from socguard.features import extract_features, extract_features_df, feature_names  # noqa: E402
from socguard import evasion  # noqa: E402
from socguard.model_io import model_slug, save_bundle  # noqa: E402

SEED = dp.SEED
ROOT = Path(__file__).resolve().parent
ALPHA = 0.05
BASELINE = "Logistic Regression"
ENSEMBLES = ["Random Forest", "XGBoost"]

# Fixed colour per model across every chart (colour follows the entity).
# Line styles are a second encoding so the charts also work in greyscale print
# and for colour-blind readers.
MODEL_STYLE = {
    "Logistic Regression": ("#2a78d6", "-"),
    "Decision Tree": ("#eb6834", "--"),
    "Random Forest": ("#1baf7a", "-."),
    "SVM (RBF)": ("#b07800", ":"),
    "XGBoost": ("#6250d6", (0, (5, 1, 1, 1))),
}
METRIC_COLORS = {"Recall": "#2a78d6", "F1": "#eb6834", "ROC-AUC": "#1baf7a"}
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"


def model_zoo() -> dict:
    """The five classifiers and their (deliberately small) tuning grids."""
    return {
        "Logistic Regression": (LogisticRegression(max_iter=3000),
                                {"clf__C": [0.1, 1.0, 10.0]}),
        "Decision Tree": (DecisionTreeClassifier(random_state=SEED),
                          {"clf__max_depth": [8, 16, None], "clf__min_samples_leaf": [1, 5]}),
        "Random Forest": (RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=SEED),
                          {"clf__max_depth": [None, 20], "clf__min_samples_leaf": [1, 3]}),
        # SVC(probability=True) is deprecated from scikit-learn 1.9 (its own
        # warning recommends CalibratedClassifierCV(SVC(), ensemble=False)).
        # Both give probabilities through Platt (sigmoid) scaling fitted with
        # internal cross-validation, so the method is the same.
        "SVM (RBF)": (CalibratedClassifierCV(SVC(kernel="rbf", random_state=SEED, cache_size=1000),
                                             method="sigmoid", ensemble=False),
                      {"clf__estimator__C": [1.0, 10.0], "clf__estimator__gamma": ["scale", 0.1]}),
        "XGBoost": (XGBClassifier(n_estimators=300, learning_rate=0.1, max_depth=6,
                                  subsample=0.9, colsample_bytree=0.9, eval_metric="logloss",
                                  tree_method="hist", n_jobs=-1, random_state=SEED),
                    {"clf__max_depth": [4, 6, 8], "clf__learning_rate": [0.05, 0.2]}),
    }


SCORING = {
    "accuracy": "accuracy", "precision": "precision", "recall": "recall", "f1": "f1",
    "f2": make_scorer(fbeta_score, beta=2), "roc_auc": "roc_auc",
}


# ================================================================ helpers
def grouped_subsample(df: pd.DataFrame, max_rows: int, seed: int = SEED) -> pd.DataFrame:
    """Keep about max_rows rows, keeping whole domain groups and the class ratio."""
    if max_rows <= 0 or len(df) <= max_rows:
        return df.reset_index(drop=True)
    k = math.ceil(len(df) / max_rows)
    sgkf = StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed)
    _, idx = next(sgkf.split(df, df["label"], groups=df["group"]))
    return df.iloc[idx].reset_index(drop=True)


def test_metrics(y, proba, threshold=0.5) -> dict:
    pred = (proba >= threshold).astype(int)
    return {
        "accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred, zero_division=0),
        "recall": recall_score(y, pred), "f1": f1_score(y, pred),
        "f2": fbeta_score(y, pred, beta=2), "roc_auc": roc_auc_score(y, proba),
    }


def corrected_resampled_ttest(a, b, n_train: float, n_test: float) -> dict:
    """Paired t-test on per-fold scores with the Nadeau & Bengio (2003) variance
    correction. The plain paired t-test over CV folds is too optimistic because
    the training sets of different folds overlap; the correction inflates the
    variance by (1/k + n_test/n_train). df = k - 1.
    H1 is one-sided: a > b.
    """
    d = np.asarray(a) - np.asarray(b)
    k = len(d)
    var = d.var(ddof=1)
    if var == 0:
        t = math.inf if d.mean() > 0 else (-math.inf if d.mean() < 0 else 0.0)
    else:
        t = d.mean() / math.sqrt((1 / k + n_test / n_train) * var)
    p_one = float(stats.t.sf(t, df=k - 1)) if math.isfinite(t) else (0.0 if t > 0 else 1.0)
    return {"mean_diff": float(d.mean()), "t": float(t), "df": k - 1, "p_one_sided": p_one}


def mcnemar_exact(y, pred_a, pred_b) -> dict:
    """Exact McNemar test on the hold-out set (Dietterich, 1998, recommends it for
    comparing two classifiers on one test set). b = A right & B wrong,
    c = A wrong & B right. Two-sided exact binomial p-value."""
    a_ok, b_ok = pred_a == y, pred_b == y
    b = int(np.sum(a_ok & ~b_ok))
    c = int(np.sum(~a_ok & b_ok))
    p = 1.0 if b + c == 0 else float(stats.binomtest(b, b + c, 0.5).pvalue)
    return {"a_right_b_wrong": b, "a_wrong_b_right": c, "p_two_sided": p}


def bootstrap_diff_ci(y, pred_a, pred_b, metric=recall_score, n=1000, seed=SEED) -> tuple:
    """95 % percentile bootstrap CI of metric(A) - metric(B) on the test set.
    Rows are resampled independently (domain grouping is not preserved here),
    so the interval may be slightly narrow."""
    rng = np.random.default_rng(seed)
    y, pred_a, pred_b = map(np.asarray, (y, pred_a, pred_b))
    diffs = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        if y[i].min() == y[i].max():
            continue
        diffs.append(metric(y[i], pred_a[i]) - metric(y[i], pred_b[i]))
    return float(np.percentile(diffs, 2.5)), float(np.percentile(diffs, 97.5))


def md_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
    return "\n".join(lines)


# ================================================================ charts
def _style_axes(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _save(fig, path: Path):
    fig.savefig(path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def chart_roc(results, y_test, path, title):
    fig, ax = plt.subplots(figsize=(6.4, 5.6))
    for name, r in results.items():
        fpr, tpr, _ = roc_curve(y_test, r["proba"])
        color, ls = MODEL_STYLE[name]
        ax.plot(fpr, tpr, color=color, linestyle=ls, linewidth=2,
                label=f"{name} (AUC = {r['test']['roc_auc']:.3f})")
    ax.plot([0, 1], [0, 1], color=INK2, linewidth=1, linestyle=(0, (2, 3)), label="Chance (AUC = 0.500)")
    ax.set_xlabel("False positive rate (legitimate URLs flagged)", color=INK)
    ax.set_ylabel("True positive rate (recall on phishing)", color=INK)
    ax.set_title(title, color=INK, fontsize=11, loc="left")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.01)
    _style_axes(ax)
    ax.legend(loc="lower right", fontsize=8, frameon=False)
    _save(fig, path)


def chart_confusion(results, y_test, path, title):
    names = list(results)
    fig, axes = plt.subplots(1, len(names), figsize=(3.0 * len(names), 3.3))
    cmap = matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#f4f8fd", "#2a78d6", "#0d3a73"])
    for ax, name in zip(np.atleast_1d(axes), names):
        cm = confusion_matrix(y_test, results[name]["pred"], labels=[0, 1])
        share = cm / cm.sum(axis=1, keepdims=True)
        ax.imshow(share, cmap=cmap, vmin=0, vmax=1)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{cm[i, j]:,}\n({share[i, j]:.1%})", ha="center", va="center",
                        fontsize=8, color="white" if share[i, j] > 0.55 else INK)
        ax.set_xticks([0, 1], ["Legit", "Phish"], fontsize=8)
        ax.set_yticks([0, 1], ["Legit", "Phish"], fontsize=8)
        ax.set_xlabel("Predicted", fontsize=8, color=INK2)
        ax.set_title(name, fontsize=9, color=INK)
    np.atleast_1d(axes)[0].set_ylabel("Actual", fontsize=8, color=INK2)
    fig.suptitle(title, x=0.01, ha="left", fontsize=11, color=INK)
    fig.tight_layout()
    _save(fig, path)


def chart_metrics(bench: pd.DataFrame, path, title):
    names = list(bench["Model"])
    metrics = [("Recall", "Test Recall"), ("F1", "Test F1"), ("ROC-AUC", "Test ROC-AUC")]
    x = np.arange(len(names))
    w = 0.26
    fig, ax = plt.subplots(figsize=(8.4, 4.6))
    for i, (label, col) in enumerate(metrics):
        vals = bench[col].astype(float).to_numpy()
        bars = ax.bar(x + (i - 1) * w, vals, width=w - 0.02, color=METRIC_COLORS[label],
                      label=label, edgecolor="white", linewidth=1)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.01, f"{v:.3f}", ha="center",
                    va="bottom", fontsize=6.5, color=INK2, rotation=90)
    ax.set_xticks(x, names, fontsize=9)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Score on hold-out test set", color=INK)
    ax.set_title(title, color=INK, fontsize=11, loc="left")
    _style_axes(ax)
    ax.grid(axis="x", visible=False)
    ax.legend(ncol=3, loc="upper left", fontsize=8, frameon=False, bbox_to_anchor=(0, 1.0))
    _save(fig, path)


def chart_importance(imp: pd.DataFrame, path, title):
    top = imp.head(15).iloc[::-1]
    fig, ax = plt.subplots(figsize=(7.0, 5.2))
    ax.barh(top["feature"], top["importance_mean"], xerr=top["importance_std"],
            color="#2a78d6", height=0.65, error_kw={"ecolor": INK2, "elinewidth": 1})
    ax.set_xlabel("Mean drop in ROC-AUC when the feature is shuffled", color=INK)
    ax.set_title(title, color=INK, fontsize=11, loc="left")
    ax.tick_params(axis="y", labelsize=8)
    _style_axes(ax)
    ax.grid(axis="y", visible=False)
    _save(fig, path)


def chart_cv_folds(cv_scores: dict, path, title, metric="recall"):
    fig, ax = plt.subplots(figsize=(7.4, 3.8))
    names = list(cv_scores)
    for i, name in enumerate(names):
        vals = cv_scores[name][metric]
        color, _ = MODEL_STYLE[name]
        ax.scatter([i] * len(vals), vals, s=36, color=color, edgecolor="white", linewidth=1, zorder=3)
        ax.plot([i - 0.22, i + 0.22], [np.mean(vals)] * 2, color=INK, linewidth=2, zorder=4)
    ax.set_xticks(range(len(names)), names, fontsize=9)
    ax.set_ylabel(f"Cross-validated {metric} (per fold)", color=INK)
    ax.set_title(title, color=INK, fontsize=11, loc="left")
    _style_axes(ax)
    _save(fig, path)


def chart_scope_comparison(benches: dict, path):
    scopes = list(benches)
    names = list(benches[scopes[0]]["Model"])
    x = np.arange(len(names))
    w = 0.38
    colors = {"host": "#2a78d6", "full": "#eb6834"}
    labels = {"host": "Host-name features", "full": "Full-URL features"}
    fig, ax = plt.subplots(figsize=(8.0, 4.2))
    for i, s in enumerate(scopes):
        vals = benches[s]["Test F1"].astype(float).to_numpy()
        ax.bar(x + (i - 0.5) * w, vals, width=w - 0.03, color=colors.get(s, "#6250d6"),
               label=labels.get(s, s), edgecolor="white", linewidth=1)
    ax.set_xticks(x, names, fontsize=9)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("F1 on hold-out test set", color=INK)
    ax.set_title("Feature scope comparison (a large gap suggests a dataset shortcut)",
                 color=INK, fontsize=11, loc="left")
    _style_axes(ax)
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper left", ncol=2, fontsize=8, frameon=False)
    _save(fig, path)


# ============================================================ benchmark
def chart_evasion(ev: pd.DataFrame, path, title):
    """Grouped horizontal bars: share of phishing URLs still detected after each rewrite."""
    perts = list(dict.fromkeys(ev["perturbation"]))
    models = list(dict.fromkeys(ev["model"]))
    fig, ax = plt.subplots(figsize=(10, 0.75 * len(perts) + 1.6))
    h = 0.8 / len(models)
    for i, m in enumerate(models):
        g = ev[ev["model"] == m].set_index("perturbation").reindex(perts)
        color, _ = MODEL_STYLE.get(m, ("#52514e", "-"))
        ax.barh(np.arange(len(perts)) + i * h, g["recall_rewritten"], height=h * 0.92, color=color, label=m)
    base = ev.groupby("perturbation", sort=False)["recall_original"].mean().reindex(perts)
    ax.scatter(base, np.arange(len(perts)) + 0.4 - h / 2, marker="|", s=300, color=INK, zorder=3,
               label="before rewrite (mean of models)")
    ax.set_yticks(np.arange(len(perts)) + 0.4 - h / 2)
    ax.set_yticklabels([evasion.DESCRIPTIONS[p] for p in perts], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.set_xlabel("share of phishing URLs still detected (recall)")
    ax.set_title(title, loc="left", fontsize=11, color=INK)
    ax.legend(fontsize=8, frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    _style_axes(ax)
    _save(fig, path)


def run_scope(scope, train, test, external, args, charts_dir, reports_dir):
    print(f"\n=== Scope: {scope} ===")
    feats = feature_names(scope)
    t0 = time.perf_counter()
    Xtr = extract_features_df(train["url"], scope=scope)
    Xte = extract_features_df(test["url"], scope=scope)
    Xex = extract_features_df(external["url"], scope=scope) if external is not None else None
    print(f"features extracted in {time.perf_counter() - t0:.1f}s "
          f"(train {len(Xtr):,}, test {len(Xte):,})")
    ytr, yte, gtr = train["label"].to_numpy(), test["label"].to_numpy(), train["group"].to_numpy()
    tune_df = grouped_subsample(train, args.tune_rows, SEED)
    Xtu = extract_features_df(tune_df["url"], scope=scope)

    results, cv_scores, rows, ext_rows = {}, {}, [], []
    for name, (est, grid) in model_zoo().items():
        t_start = time.perf_counter()
        pipe = dp.make_model_pipeline(clone(est), balance=args.balance, seed=SEED)
        if name == "XGBoost" and args.balance == "class_weight":
            pipe.set_params(clf__scale_pos_weight=float((ytr == 0).sum() / max((ytr == 1).sum(), 1)))
        best_params = {}
        if args.tune:
            gs = GridSearchCV(pipe, grid, cv=dp.grouped_cv(args.folds, SEED), scoring="f1", n_jobs=1)
            gs.fit(Xtu, tune_df["label"].to_numpy(), groups=tune_df["group"].to_numpy())
            best_params = gs.best_params_
            pipe.set_params(**best_params)
        cv = cross_validate(pipe, Xtr, ytr, groups=gtr, cv=dp.grouped_cv(args.folds, SEED),
                            scoring=SCORING, n_jobs=1)
        cv_scores[name] = {m: cv[f"test_{m}"].tolist() for m in SCORING}
        t_fit = time.perf_counter()
        pipe.fit(Xtr, ytr)
        fit_s = time.perf_counter() - t_fit

        t_b = time.perf_counter()
        proba = pipe.predict_proba(Xte)[:, 1]
        batch_ms = (time.perf_counter() - t_b) * 1000 / len(Xte)
        sample_urls = test["url"].head(args.latency_urls).tolist()
        t_e = time.perf_counter()
        for u in sample_urls:   # one URL at a time, as in the live inspector
            pipe.predict_proba(pd.DataFrame([extract_features(u, scope=scope)])[feats])
        e2e_ms = (time.perf_counter() - t_e) * 1000 / len(sample_urls)

        m = test_metrics(yte, proba)
        results[name] = {"pipe": pipe, "proba": proba, "pred": (proba >= 0.5).astype(int),
                         "test": m, "best_params": best_params}
        rows.append({
            "Model": name,
            "CV Recall": f"{np.mean(cv_scores[name]['recall']):.4f} ± {np.std(cv_scores[name]['recall'], ddof=1):.4f}",
            "CV F1": f"{np.mean(cv_scores[name]['f1']):.4f} ± {np.std(cv_scores[name]['f1'], ddof=1):.4f}",
            "CV F2": round(float(np.mean(cv_scores[name]["f2"])), 4),
            "CV ROC-AUC": f"{np.mean(cv_scores[name]['roc_auc']):.4f}",
            "Test Accuracy": round(m["accuracy"], 4), "Test Precision": round(m["precision"], 4),
            "Test Recall": round(m["recall"], 4), "Test F1": round(m["f1"], 4),
            "Test ROC-AUC": round(m["roc_auc"], 4),
            "Latency ms/URL (single, end-to-end)": round(e2e_ms, 3),
            "Latency ms/URL (batch, model only)": round(batch_ms, 4),
            "Fit time s": round(fit_s, 2),
        })
        if Xex is not None and len(Xex):
            pe = pipe.predict_proba(Xex)[:, 1]
            me = test_metrics(external["label"].to_numpy(), pe)
            ext_rows.append({"Model": name, **{k.replace("_", " ").title(): round(v, 4) for k, v in me.items()}})
        print(f"  {name:20s} CV recall {np.mean(cv_scores[name]['recall']):.4f}  "
              f"test recall {m['recall']:.4f}  F1 {m['f1']:.4f}  AUC {m['roc_auc']:.4f}  "
              f"({time.perf_counter() - t_start:.1f}s)")

    bench = pd.DataFrame(rows)
    bench.to_csv(reports_dir / f"benchmark_{scope}.csv", index=False)
    md = [f"# Benchmark ({scope} features)", "",
          f"Training rows: {len(train):,} | Test rows: {len(test):,} | Features: {len(feats)} | "
          f"CV: {args.folds}-fold stratified, domain-grouped | Imbalance handling: {args.balance} | "
          f"Seed: {SEED}", "", md_table(bench), "",
          "CV values are mean ± standard deviation over folds. Test values come from the "
          "untouched hold-out set (threshold 0.5). Latency was measured on the build machine "
          "and will differ on other hardware."]
    if ext_rows:
        ext = pd.DataFrame(ext_rows)
        ext.to_csv(reports_dir / f"external_validation_{scope}.csv", index=False)
        md += ["", "## External validation (domains unseen in training)", "", md_table(ext)]
    (reports_dir / f"benchmark_{scope}.md").write_text("\n".join(md), encoding="utf-8")
    pd.DataFrame({f"{n}|{m}": v for n, d in cv_scores.items() for m, v in d.items()}).to_csv(
        reports_dir / f"cv_folds_{scope}.csv", index_label="fold")

    # ---- selection + hypothesis tests
    winner = max(cv_scores, key=lambda n: (np.mean(cv_scores[n]["f2"]), np.mean(cv_scores[n]["recall"])))
    deployed = args.deploy_model if args.deploy_model in cv_scores else winner
    best_ens = max(ENSEMBLES, key=lambda n: (np.mean(cv_scores[n]["f2"]), np.mean(cv_scores[n]["recall"])))
    n_tr = len(train) * (args.folds - 1) / args.folds
    n_te = len(train) / args.folds
    tests = {m: corrected_resampled_ttest(cv_scores[best_ens][m], cv_scores[BASELINE][m], n_tr, n_te)
             for m in ("recall", "f1", "roc_auc")}
    mcn = mcnemar_exact(yte, results[best_ens]["pred"], results[BASELINE]["pred"])
    ci = bootstrap_diff_ci(yte, results[best_ens]["pred"], results[BASELINE]["pred"])
    hyp = {"scope": scope, "winner_by_cv_f2": winner, "deployed": deployed, "best_ensemble": best_ens,
           "baseline": BASELINE, "alpha": ALPHA, "corrected_t_tests": tests, "mcnemar": mcn,
           "test_recall_diff": results[best_ens]["test"]["recall"] - results[BASELINE]["test"]["recall"],
           "test_recall_diff_95ci": ci}

    # ---- charts
    chart_roc(results, yte, charts_dir / f"roc_curves_{scope}.png",
              f"ROC curves, hold-out test set ({scope} features)")
    chart_confusion(results, yte, charts_dir / f"confusion_matrices_{scope}.png",
                    f"Confusion matrices, hold-out test set ({scope} features)")
    chart_metrics(bench, charts_dir / f"metric_comparison_{scope}.png",
                  f"Recall, F1 and ROC-AUC by model ({scope} features)")
    chart_cv_folds(cv_scores, charts_dir / f"cv_recall_folds_{scope}.png",
                   f"Recall in each cross-validation fold ({scope} features)")
    n_imp = min(len(Xte), args.importance_rows)
    sub = Xte.sample(n=n_imp, random_state=SEED) if n_imp < len(Xte) else Xte
    pi = permutation_importance(results[deployed]["pipe"], sub, yte[sub.index], scoring="roc_auc",
                                n_repeats=5, random_state=SEED, n_jobs=1)
    imp = pd.DataFrame({"feature": feats, "importance_mean": pi.importances_mean,
                        "importance_std": pi.importances_std}).sort_values("importance_mean", ascending=False)
    imp.to_csv(reports_dir / f"feature_importance_{scope}.csv", index=False)
    chart_importance(imp, charts_dir / f"feature_importance_{scope}.png",
                     f"Top 15 features, permutation importance ({deployed}, {scope})")
    return {"bench": bench, "results": results, "hyp": hyp, "winner": winner, "deployed": deployed,
            "Xtr": Xtr, "ytr": ytr, "feats": feats}


def hypothesis_markdown(hyps: list[dict]) -> str:
    out = ["# Hypothesis tests", "",
           "Significance level α = 0.05. Positive class = phishing.", ""]
    for h in hyps:
        e, b = h["best_ensemble"], h["baseline"]
        out += [f"## Feature scope: {h['scope']}", "",
                f"* **H0:** The mean recall of {e} is not higher than that of {b}.",
                f"* **H1:** The mean recall of {e} is higher than that of {b} (one-sided).", "",
                "### Test 1: corrected resampled t-test on cross-validation folds", "",
                "| Metric | Mean difference (ensemble − baseline) | t | df | p (one-sided) | Decision |",
                "|---|---|---|---|---|---|"]
        for m, t in h["corrected_t_tests"].items():
            dec = "Reject H0" if t["p_one_sided"] < h["alpha"] else "Fail to reject H0"
            out.append(f"| {m} | {t['mean_diff']:+.4f} | {t['t']:.3f} | {t['df']} | "
                       f"{t['p_one_sided']:.4g} | {dec} |")
        mc = h["mcnemar"]
        dec = ("Reject H0: the two models' error rates differ" if mc["p_two_sided"] < h["alpha"]
               else "Fail to reject H0: no evidence that the error rates differ")
        lo, hi = h["test_recall_diff_95ci"]
        out += ["", "### Test 2: exact McNemar test on the hold-out test set", "",
                "Separate hypothesis. H0: both models make errors on the test URLs at the same "
                "rate (two-sided). It covers all errors, not recall only.", "",
                f"* {e} right / {b} wrong: {mc['a_right_b_wrong']:,}",
                f"* {e} wrong / {b} right: {mc['a_wrong_b_right']:,}",
                f"* p (two-sided) = {mc['p_two_sided']:.4g} → {dec}", "",
                f"Test-set recall difference: {h['test_recall_diff']:+.4f} "
                f"(95 % bootstrap CI {lo:+.5f} to {hi:+.5f}; an interval that includes 0 means "
                "no clear recall difference on the test set).", "",
                f"Deployed-model rule (highest mean CV F2): **{h['winner_by_cv_f2']}**."
                + (f" Deployed instead by explicit choice (--deploy-model): **{h['deployed']}**."
                   if h.get("deployed", h["winner_by_cv_f2"]) != h["winner_by_cv_f2"] else ""), ""]
    out += ["### Notes for the report", "",
            "* With 5 folds the t-test has only 4 degrees of freedom, so it has low power: "
            "a real but small difference may not reach significance.",
            "* The Nadeau and Bengio correction is used because ordinary paired t-tests over "
            "cross-validation folds underestimate variance (training sets overlap).",
            "* McNemar compares the two models' errors on the same test URLs and needs no "
            "repeated training.",
            "* A statistically significant difference is not automatically a practically "
            "important one; report the size of the difference as well."]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default=str(ROOT / "data/processed"))
    ap.add_argument("--out", default=str(ROOT / "outputs"))
    ap.add_argument("--sample", action="store_true", help="build the synthetic dataset first")
    ap.add_argument("--scopes", nargs="+", default=["host", "full"], choices=["host", "full"])
    ap.add_argument("--deploy-scope", default="host", choices=["host", "full"])
    ap.add_argument("--deploy-model", default=None,
                    help="deploy this model instead of the CV-F2 winner (e.g. XGBoost); "
                         "hypothesis tests are unchanged")
    ap.add_argument("--balance", default="class_weight", choices=["class_weight", "smote", "none"])
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--max-train", type=int, default=20000,
                    help="grouped subsample of the training set (SVM training grows roughly "
                         "quadratically with rows); 0 = use all")
    ap.add_argument("--tune", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--tune-rows", type=int, default=5000)
    ap.add_argument("--latency-urls", type=int, default=200)
    ap.add_argument("--importance-rows", type=int, default=5000)
    ap.add_argument("--evasion-urls", type=int, default=2000,
                    help="phishing URLs from the test set used in the adversarial-evasion test")
    args = ap.parse_args(argv)

    np.random.seed(SEED)
    data_dir, out = Path(args.data), Path(args.out)
    if args.sample:
        dp.build_dataset(sample=True, out_dir=data_dir)
    if not (data_dir / "train.csv").exists():
        raise SystemExit(f"No {data_dir/'train.csv'}. Run: python -m socguard.data_pipeline --sample")
    charts, reports, models = out / "charts", out / "reports", out / "models"
    for d in (charts, reports, models):
        d.mkdir(parents=True, exist_ok=True)

    train_full = pd.read_csv(data_dir / "train.csv")
    test = pd.read_csv(data_dir / "test.csv")
    ext_path = data_dir / "external_validation.csv"
    external = pd.read_csv(ext_path) if ext_path.exists() else None
    train = grouped_subsample(train_full, args.max_train, SEED)
    print(f"train rows used: {len(train):,} of {len(train_full):,}; test rows: {len(test):,}")

    runs = {s: run_scope(s, train, test, external, args, charts, reports) for s in args.scopes}
    hyps = [r["hyp"] for r in runs.values()]
    (reports / "hypothesis_tests.md").write_text(hypothesis_markdown(hyps), encoding="utf-8")
    (reports / "hypothesis_tests.json").write_text(json.dumps(hyps, indent=2), encoding="utf-8")
    if len(runs) > 1:
        chart_scope_comparison({s: r["bench"] for s, r in runs.items()}, charts / "scope_comparison.png")

    dep = runs.get(args.deploy_scope) or next(iter(runs.values()))
    dscope = args.deploy_scope if args.deploy_scope in runs else next(iter(runs))
    pipe = dep["results"][dep["deployed"]]["pipe"]
    legit_medians = dep["Xtr"][dep["ytr"] == 0].median()
    save_bundle(models, pipe.named_steps["clf"], pipe.named_steps["scaler"],
                model_name=dep["deployed"], features=dep["feats"], scope=dscope, threshold=0.5,
                legit_medians=legit_medians.to_dict(),
                extra={"test_metrics": {k: round(v, 4) for k, v in dep["results"][dep["deployed"]]["test"].items()},
                       "best_params": {k: (v if isinstance(v, (int, float, str)) or v is None else str(v))
                                       for k, v in dep["results"][dep["deployed"]]["best_params"].items()},
                       "trained_on_rows": len(train), "balance": args.balance})
    run_info = {"seed": SEED, "args": vars(args), "train_rows_available": len(train_full),
                "train_rows_used": len(train), "test_rows": len(test),
                "external_rows": 0 if external is None else len(external),
                "sources": train_full["source"].value_counts().to_dict(),
                "deployed": {"scope": dscope, "model": dep["deployed"], "rule_winner": dep["winner"]},
                "winners": {s: r["winner"] for s, r in runs.items()}}
    (reports / "run_info.json").write_text(json.dumps(run_info, indent=2, default=str), encoding="utf-8")
    # ---- every model, for the side-by-side comparison page
    compare_dir = models / "compare"
    for name, r in dep["results"].items():
        p = r["pipe"]
        save_bundle(compare_dir / model_slug(name), p.named_steps["clf"], p.named_steps["scaler"],
                    model_name=name, features=dep["feats"], scope=dscope, threshold=0.5,
                    legit_medians=legit_medians.to_dict(),
                    extra={"test_metrics": {k: round(v, 4) for k, v in r["test"].items()},
                           "deployed": name == dep["deployed"], "trained_on_rows": len(train),
                           "balance": args.balance})
    # ---- adversarial-evasion test (O8) on phishing URLs the models have never seen
    phish = test.loc[test["label"] == 1, "url"]
    phish = phish.sample(n=min(len(phish), args.evasion_urls), random_state=SEED).tolist()
    feats_d = dep["feats"]

    def scorer(pipe):
        return lambda urls: pipe.predict_proba(extract_features_df(urls, scope=dscope)[feats_d])[:, 1]

    ev = evasion.evaluate({n: scorer(r["pipe"]) for n, r in dep["results"].items()}, phish,
                          threshold=0.5, seed=SEED)
    ev.to_csv(reports / f"evasion_{dscope}.csv", index=False)
    (reports / f"evasion_{dscope}.md").write_text(evasion.summary_markdown(ev), encoding="utf-8")
    chart_evasion(ev, charts / f"evasion_{dscope}.png",
                  f"Detection rate after attacker rewrites ({dscope} features)")
    print(f"evasion test: {len(phish):,} phishing URLs, {ev['perturbation'].nunique()} rewrites")
    print(f"\nDeployed model: {dep['deployed']} ({dscope} features) -> {models}")
    print(f"Reports -> {reports}\nCharts  -> {charts}")


if __name__ == "__main__":
    main()
