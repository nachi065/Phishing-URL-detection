"""SOC-Lite Phishing URL Analyst: Streamlit prototype.

Run:  streamlit run app.py

Tabs
  1. Live URL Inspector  - privacy-stripped URL, verdict with confidence gauge,
                           top contributing factors, safe analyst pivots.
  2. Batch CSV Scanner   - batch inference, SQLite audit log, JSON IOC export.
  3. Model Benchmark     - saved comparison tables, hypothesis tests and the
                           300-DPI charts from train_eval.py.

Safety: the app never fetches, renders or follows a submitted URL. It analyses
the text of the URL only. The optional host lookups (off by default) send only
the root domain to RDAP/DNS, never the full URL.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from socguard.audit import (all_scans, build_ioc_report, ioc_json, log_scans, new_batch_id, now_utc,
                            recent_scans)
from socguard.features import FEATURE_SPECS, HostLookup, brand_impersonation_hits, parse_url, risk_factors
from socguard.model_io import load_bundle
from socguard.sanitizer import UnsafeInputError, defang, pivot_links, sanitize_url
from socguard.threat_intel import FeedConfig, ThreatIntel, combine, live_test

ROOT = Path(__file__).resolve().parent
# Environment overrides exist so the tests can point the app at temporary folders.
OUTPUTS = Path(os.environ.get("SOCGUARD_OUTPUTS", ROOT / "outputs"))
MODEL_DIR = OUTPUTS / "models"
REPORTS = OUTPUTS / "reports"
CHARTS = OUTPUTS / "charts"
DB_PATH = Path(os.environ.get("SOCGUARD_DB", ROOT / "audit_logs.db"))
INTEL_DB = Path(os.environ.get("SOCGUARD_INTEL_DB", ROOT / "intel" / "intel.db"))
FEEDS_CONFIG = Path(os.environ.get("SOCGUARD_FEEDS_CONFIG", ROOT / "config" / "feeds.json"))
MAX_BATCH_ROWS = 5000
FEATURE_DESC = {f.name: f.description for f in FEATURE_SPECS}
SEVERITY_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}

st.set_page_config(page_title="SOC-Lite Phishing URL Analyst", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_bundle():
    return load_bundle(MODEL_DIR)


@st.cache_resource
def get_intel():
    return ThreatIntel(db_path=INTEL_DB, config_path=FEEDS_CONFIG)


@st.cache_resource
def get_lookup():
    return HostLookup(cache_path=ROOT / "cache" / "host_lookup.json", timeout=2.0)


def analyse(urls: list[str], bundle, threshold: float, intel: ThreatIntel | None = None) -> list[dict]:
    """Sanitise and score many URLs, then combine the ML score with local
    threat-feed matches (if intel is given). Invalid inputs get verdict 'error'."""
    rows, ok_idx, ok_urls = [], [], []
    for i, u in enumerate(urls):
        u = str(u).strip()
        try:
            s = sanitize_url(u)
            rows.append({"input_index": i, **s.to_log_dict(), "verdict": None,
                         "phishing_probability": None})
            ok_idx.append(i)
            ok_urls.append(u)
        except (UnsafeInputError, ValueError) as exc:
            rows.append({"input_index": i, "safe_url": "(invalid input)", "defanged_url": "(invalid input)",
                         "root_domain": "", "verdict": "error", "phishing_probability": None,
                         "error": str(exc)})
    if ok_urls:
        valid, valid_urls = [], []
        for i, u in zip(ok_idx, ok_urls):
            try:
                bundle.features_for([u])
                valid.append(i)
                valid_urls.append(u)
            except ValueError as exc:
                rows[i].update(verdict="error", error=str(exc))
        if valid_urls:
            probs = bundle.predict_proba(valid_urls)
            for i, u, p in zip(valid, valid_urls, probs):
                rows[i]["phishing_probability"] = round(float(p), 4)
                rows[i]["ml_verdict"] = "phishing" if p >= threshold else "benign"
                rows[i]["risk_factors"] = [r["message"] for r in risk_factors(u)]
                matches = intel.lookup(u) if intel is not None else []
                fused = combine(float(p), threshold, matches, u)
                rows[i].update(verdict=fused["verdict"], verdict_source=fused["source"],
                               intel_reason=fused["reason"], intel_matches=matches)
    return rows


def gauge(prob: float, threshold: float) -> go.Figure:
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=prob * 100,
        number={"suffix": "%", "valueformat": ".1f"},
        title={"text": "Phishing probability"},
        gauge={
            "axis": {"range": [0, 100]},
            "bar": {"color": "#c62828" if prob >= threshold else "#2e7d32", "thickness": 0.3},
            "steps": [{"range": [0, threshold * 100], "color": "#e8f5e9"},
                      {"range": [threshold * 100, 100], "color": "#ffebee"}],
            "threshold": {"line": {"color": "#0b0b0b", "width": 3}, "value": threshold * 100},
        }))
    fig.update_layout(height=260, margin=dict(l=40, r=40, t=50, b=10))
    return fig


FORMULAS = {
    "hostname_entropy": "H = -sum(p_c * log2 p_c) over the characters c of the host name",
    "path_entropy": "H = -sum(p_c * log2 p_c) over the characters c of the path",
    "digit_letter_ratio": "number of digits / number of letters",
    "subdomain_count": "labels left of the registered domain (leading 'www' ignored)",
    "suspicious_keyword_count": "distinct lure words found (login, verify, secure, ...)",
    "brand_impersonation": "1 if a known brand name appears but the registered domain is not the brand's",
    "longest_token_length": "longest run of letters/digits between delimiters",
}


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def waterfall(bd: dict, top: int = 10) -> go.Figure:
    rows = bd["contributions"]
    head, rest = rows[:top], rows[top:]
    names = ["base value (average URL)"] + [r["feature"] for r in head]
    vals = [bd["base_value"]] + [r["contribution"] for r in head]
    if rest:
        names.append(f"{len(rest)} other features")
        vals.append(sum(r["contribution"] for r in rest))
    names.append("final score (log-odds)")
    vals.append(0)
    fig = go.Figure(go.Waterfall(
        orientation="h", y=names, x=vals, measure=["absolute"] + ["relative"] * (len(names) - 2) + ["total"],
        text=[f"{v:+.3f}" for v in vals[:-1]] + [f"{bd['margin']:+.3f}"], textposition="outside",
        increasing={"marker": {"color": "#c62828"}}, decreasing={"marker": {"color": "#2e7d32"}},
        totals={"marker": {"color": "#2a78d6"}}, connector={"line": {"color": "#b0b0b0", "width": 1}}))
    fig.update_layout(height=60 + 30 * len(names), margin=dict(l=10, r=40, t=10, b=30),
                      yaxis={"autorange": "reversed"}, xaxis_title="log-odds of phishing (+ = more phishing)",
                      showlegend=False)
    return fig


def url_structure(safe_url: str) -> list[dict]:
    p = parse_url(safe_url)
    return [
        {"part": "scheme", "value": p.scheme or "(none)"},
        {"part": "host", "value": p.host},
        {"part": "sub-domain", "value": p.subdomain or "(none)"},
        {"part": "registered domain (eTLD+1)", "value": p.root_domain},
        {"part": "public suffix (TLD)", "value": p.suffix or "(IP address)"},
        {"part": "port", "value": str(p.port) if p.port else "(default)"},
        {"part": "path", "value": p.path or "/"},
        {"part": "query", "value": p.query or "(none)"},
        {"part": "IP address host", "value": f"IPv{p.ip_version}" if p.ip_version else "no"},
    ]


def analysis_report_md(res: dict, bd: dict, threshold: float, rules: list[dict]) -> str:
    """Per-URL analysis report (Markdown). Contains only the privacy-stripped URL."""
    lines = ["# URL Analysis Report", "",
             f"* Generated (UTC): {now_utc()}",
             f"* Model: {bd['model']} ({bd['scope']} features, {len(bd['contributions'])} features)",
             f"* Decision threshold: {threshold:.2f}", "",
             "## 1. Input (privacy-stripped, defanged)", "", f"`{res['defanged_url']}`", ""]
    pg = [f"removed tracking: {', '.join(res['removed_tracking'])}" if res["removed_tracking"] else "",
          f"redacted values of: {', '.join(res['redacted_params'])}" if res["redacted_params"] else "",
          f"redacted path segments: {res['redacted_path_segments']}" if res["redacted_path_segments"] else "",
          "removed user-info" if res["removed_userinfo"] else "",
          "removed fragment" if res["removed_fragment"] else ""]
    lines += ["Privacy Guard: " + ("; ".join(x for x in pg if x) or "nothing sensitive found"), "",
              "## 2. URL structure", "", "| Part | Value |", "|---|---|"]
    lines += [f"| {r['part']} | `{r['value']}` |" for r in url_structure(res["safe_url"])]
    unit = "log-odds" if bd["exact"] else "probability points (approx.)"
    lines += ["", "## 3. Feature vector and contributions", "",
              f"Method: {bd['method']}.", "",
              f"| Feature | Value | Typical legitimate value | Contribution ({unit}) | Definition |",
              "|---|---|---|---|---|"]
    for r in bd["contributions"]:
        c = r["contribution"] if bd["exact"] else r["contribution"] * 100
        lines.append(f"| `{r['feature']}` | {r['value']:g} | {r['typical_legit_value']:g} | {c:+.4f} | "
                     f"{FORMULAS.get(r['feature'], FEATURE_DESC.get(r['feature'], ''))} |")
    lines += ["", "## 4. Score calculation", ""]
    if bd["exact"]:
        s_sum = sum(r["contribution"] for r in bd["contributions"])
        lines += [f"1. Base value (model's average log-odds): {bd['base_value']:+.4f}",
                  f"2. Sum of feature contributions: {s_sum:+.4f}",
                  f"3. Final log-odds: {bd['base_value']:+.4f} {s_sum:+.4f} = {bd['margin']:+.4f}",
                  f"4. Probability = 1 / (1 + e^-({bd['margin']:.4f})) = **{sigmoid(bd['margin']):.4f}**"]
    else:
        lines += [f"Phishing probability: **{bd['probability']:.4f}** (contributions are approximate)."]
    ml = "phishing" if res["phishing_probability"] >= threshold else "benign"
    lines += ["", "## 5. Decision", "",
              f"* ML: probability {res['phishing_probability']:.4f} "
              f"{'>=' if ml == 'phishing' else '<'} threshold {threshold:.2f} -> **{ml}**",
              f"* Threat intel: {res.get('intel_reason') or 'no match (or feeds off)'}",
              f"* Final verdict: **{res['verdict'].upper()}** (decided by: {res.get('verdict_source', 'ml')})",
              "", "## 6. Rule-based indicators", ""]
    lines += [f"* [{r['severity'].upper()}] {r['message']}" for r in rules] or ["* none"]
    lines += ["", "## 7. Analyst pivots (root domain only)", ""]
    lines += [f"* {k}: {v}" for k, v in pivot_links(res["root_domain"]).items()]
    lines += ["", "_Static analysis only: the URL was never opened._"]
    return "\n".join(lines)


def render_calculation(res: dict, bd: dict, threshold: float, intel_on: bool) -> None:
    st.markdown("### How this score was calculated")
    s1, s2 = st.columns([1, 1.4])
    with s1:
        st.markdown("**Step 1. URL structure**")
        st.dataframe(pd.DataFrame(url_structure(res["safe_url"])), hide_index=True, width="stretch")
    with s2:
        st.markdown(f"**Step 2. Feature vector** ({len(bd['contributions'])} features, {bd['scope']} scope)")
        fv = pd.DataFrame(bd["contributions"])[["feature", "value", "typical_legit_value"]]
        fv["definition"] = fv["feature"].map(lambda f: FORMULAS.get(f, FEATURE_DESC.get(f, "")))
        st.dataframe(fv, hide_index=True, width="stretch", height=320)
    st.markdown("**Step 3. Model computation**")
    if bd["exact"]:
        s_sum = sum(r["contribution"] for r in bd["contributions"])
        st.plotly_chart(waterfall(bd), width="stretch")
        st.markdown(
            f"The model starts from its average log-odds **{bd['base_value']:+.3f}**, every feature adds "
            f"or subtracts its contribution (red = towards phishing, green = towards benign), giving "
            f"**{bd['base_value']:+.3f} {s_sum:+.3f} = {bd['margin']:+.3f}** log-odds.")
        st.latex(r"p = \frac{1}{1 + e^{-(%.3f)}} = %.4f" % (bd["margin"], sigmoid(bd["margin"])))
        st.caption(f"Method: {bd['method']}. These contributions are exact: they add up to the score.")
    else:
        st.caption(f"Method: {bd['method']}. Exact decomposition is available for XGBoost and "
                   "Logistic Regression only.")
    st.markdown("**Step 4. Decision**")
    ml = "PHISHING" if res["phishing_probability"] >= threshold else "BENIGN"
    st.markdown(
        f"* ML: {res['phishing_probability']:.4f} {'≥' if ml == 'PHISHING' else '<'} threshold "
        f"{threshold:.2f} → **{ml}**\n"
        f"* Threat intel: {res.get('intel_reason') or ('no match in the enabled feeds' if intel_on else 'feeds switched off')}\n"
        f"* Final verdict: **{res['verdict'].upper()}** (decided by {res.get('verdict_source', 'ml')})")
    rules = risk_factors(res["safe_url"])
    md = analysis_report_md(res, bd, threshold, rules)
    d1, d2 = st.columns(2)
    d1.download_button("Download analysis report (Markdown)", md,
                       file_name=f"url_analysis_{res['root_domain'] or 'url'}.md", mime="text/markdown")
    d2.download_button("Download analysis data (JSON)",
                       json.dumps({"input": {k: res[k] for k in ("safe_url", "defanged_url", "root_domain")},
                                   "breakdown": bd, "verdict": res["verdict"],
                                   "verdict_source": res.get("verdict_source"),
                                   "intel_reason": res.get("intel_reason")}, indent=2, default=float),
                       file_name=f"url_analysis_{res['root_domain'] or 'url'}.json", mime="application/json")


LABEL_COLUMNS = {"label", "is_phishing", "class", "y", "target"}
POSITIVE = {"1", "phishing", "phish", "malicious", "bad", "true", "yes"}
NEGATIVE = {"0", "legitimate", "legit", "benign", "good", "false", "no"}
VERDICT_COLORS = {"phishing": "#c62828", "review": "#b07800", "benign": "#2e7d32"}


def parse_label(v) -> int | None:
    t = str(v).strip().lower()
    return 1 if t in POSITIVE else (0 if t in NEGATIVE else None)


def grade_batch(res_df: pd.DataFrame, labels: list) -> None:
    """Metrics for a labelled batch: ML alone vs final verdict (ML + feeds)."""
    from sklearn.metrics import confusion_matrix

    df = res_df.assign(y=labels)
    df = df[(df["verdict"] != "error") & df["y"].notna()]
    if df.empty or df["y"].nunique() < 1:
        st.info("No usable labels found (use 1/0 or phishing/legitimate).")
        return
    st.markdown("#### Grading against your labels")
    y = df["y"].astype(int).to_numpy()
    rows = []
    for name, pred in [("ML model only", (df["ml_verdict"] == "phishing").astype(int).to_numpy()),
                       ("Final verdict (ML + feeds; review counts as flagged)",
                        df["verdict"].isin(["phishing", "review"]).astype(int).to_numpy())]:
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        rows.append({"decision": name, "URLs": len(y), "accuracy": (tp + tn) / len(y),
                     "precision": tp / (tp + fp) if tp + fp else float("nan"),
                     "recall": tp / (tp + fn) if tp + fn else float("nan"),
                     "F1": 2 * tp / (2 * tp + fp + fn) if tp else 0.0,
                     "false-alarm rate": fp / (fp + tn) if fp + tn else float("nan"),
                     "TP": tp, "FP": fp, "TN": tn, "FN": fn})
    st.dataframe(pd.DataFrame(rows).round(4), hide_index=True, width="stretch")
    st.caption("Recall = phishing caught / all phishing. False-alarm rate = legitimate flagged / "
               "all legitimate. Rows with errors or unreadable labels are left out.")


# ================================================================ sidebar
st.sidebar.title("🛡️ SOC-Lite")
st.sidebar.caption("Static analysis only: submitted URLs are never opened.")
try:
    bundle = get_bundle()
except FileNotFoundError:
    st.title("SOC-Lite Phishing URL Analyst")
    st.error("No trained model found in outputs/models. Run this first:\n\n"
             "`python -m socguard.data_pipeline --sample`  then  `python train_eval.py`")
    st.stop()

sch = bundle.schema
st.sidebar.markdown(f"**Model:** {sch['model_name']}  \n**Features:** {sch['scope']} scope "
                    f"({len(bundle.features)})  \n**Trained rows:** {sch.get('trained_on_rows', 'n/a'):,}")
if "test_metrics" in sch:
    tm = sch["test_metrics"]
    st.sidebar.markdown(f"Test recall **{tm['recall']:.3f}**, F1 **{tm['f1']:.3f}**, "
                        f"ROC-AUC **{tm['roc_auc']:.3f}**")
threshold = st.sidebar.slider("Decision threshold", 0.05, 0.95, float(bundle.threshold), 0.05,
                              help="Lower = catch more phishing (higher recall) but more false alarms.")
use_lookup = st.sidebar.toggle(
    "Host lookups (RDAP age, DNS A/MX)", value=False,
    help="Sends only the root domain to RDAP and your DNS resolver, 2 s timeout, cached. "
         "Shown as context; the model does not use them.")
if use_lookup:
    st.sidebar.warning("The owner of a malicious domain may see that its name was looked up "
                       "through DNS. Keep this off for sensitive investigations.")
intel_store = get_intel()
loaded_feeds = [f for f in intel_store.status() if f["enabled"] and f["entries"]]
use_intel = st.sidebar.toggle(
    "Use threat-intel feeds", value=bool(loaded_feeds),
    help="Checks URLs against the local copies of the enabled feeds (offline lookup).")
st.sidebar.caption(f"Feeds loaded: {len(loaded_feeds)} "
                   f"({sum(f['entries'] for f in loaded_feeds):,} entries). Manage them on the "
                   "Threat Feeds page.")
intel = intel_store if use_intel else None

def page_inspect():
    st.title("🔎 Test a URL")
    st.caption("Paste one URL. It is analysed as text only and never opened.")
    with st.form("inspect"):
        raw = st.text_input("URL to inspect", placeholder="e.g. hxxp://paypal.com.secure-login[.]xyz/verify",
                            help="Defanged input (hxxp, [.]) is accepted.")
        submitted = st.form_submit_button("Inspect", type="primary")
    if submitted and raw.strip():
        res = analyse([raw], bundle, threshold, intel)[0]
        if res["verdict"] == "error":
            st.error(f"Could not analyse this input: {res.get('error', 'invalid URL')}")
        else:
            log_scans(DB_PATH, [res], batch_id=new_batch_id(), mode="single",
                      model_name=sch["model_name"], model_scope=sch["scope"])
            st.markdown("**Privacy-stripped URL (defanged)**")
            st.code(res["defanged_url"], language=None)
            notes = []
            if res["removed_tracking"]:
                notes.append("removed tracking: " + ", ".join(res["removed_tracking"]))
            if res["redacted_params"]:
                notes.append("redacted values of: " + ", ".join(res["redacted_params"]))
            if res["redacted_path_segments"]:
                notes.append(f"redacted {res['redacted_path_segments']} path segment(s)")
            if res["removed_userinfo"]:
                notes.append("removed user-info (user:pass@)")
            if res["removed_fragment"]:
                notes.append("removed #fragment")
            st.caption("Privacy Guard: " + ("; ".join(notes) if notes else "nothing sensitive found"))

            c1, c2 = st.columns([1, 1.3])
            with c1:
                p = res["phishing_probability"]
                ml_txt = f"ML score {p:.1%}, threshold {threshold:.0%}"
                if res["verdict"] == "phishing":
                    src = "threat feed" if res["verdict_source"] == "feed" else "ML model"
                    st.error(f"Verdict: PHISHING (by {src}; {ml_txt})")
                elif res["verdict"] == "review":
                    st.warning(f"Verdict: NEEDS REVIEW ({ml_txt})")
                else:
                    st.success(f"Verdict: BENIGN ({ml_txt})")
                if res.get("intel_reason"):
                    st.caption("Threat intel: " + res["intel_reason"])
                elif intel is not None:
                    st.caption("Threat intel: no match in the enabled feeds.")
                st.plotly_chart(gauge(p, threshold), width="stretch")
                st.markdown(f"**Root domain:** `{res['root_domain']}`")
                st.markdown("**Analyst pivots** (root domain only)")
                for label, link in pivot_links(res["root_domain"]).items():
                    st.link_button(label, link)
            bd = bundle.breakdown(raw.strip())
            with c2:
                st.markdown("**Top contributing factors (model)**")
                top = [r for r in bd["contributions"] if abs(r["contribution"]) >= 0.01][:6]
                if top:
                    df = pd.DataFrame(top)
                    df["effect"] = df["contribution"].map(
                        lambda v: "towards phishing" if v > 0 else "towards benign")
                    unit = "log-odds" if bd["exact"] else "pts"
                    df["contribution"] = df["contribution"].map(
                        lambda v: f"{v:+.3f}" if bd["exact"] else f"{v * 100:+.1f}")
                    df["what it measures"] = df["feature"].map(FEATURE_DESC)
                    st.dataframe(df[["feature", "value", "typical_legit_value", "contribution", "effect",
                                     "what it measures"]].rename(columns={"contribution": f"contribution ({unit})"}),
                                 hide_index=True, width="stretch")
                    st.caption(f"Method: {bd['method']}. The full calculation is below.")
                else:
                    st.caption("No feature moves the score noticeably.")
                st.markdown("**Rule-based indicators**")
                rf = risk_factors(raw.strip())
                if rf:
                    for r in rf:
                        st.markdown(f"- **[{SEVERITY_LABEL[r['severity']]}]** {r['message']}")
                else:
                    st.caption("No rule-based indicator fired.")
                if use_lookup:
                    st.markdown("**Host lookup (context only)**")
                    info = get_lookup().lookup(res["root_domain"])
                    fmt = {-1: "unknown", 0: "no", 1: "yes"}
                    age = info["domain_age_days"]
                    st.markdown(f"- Domain age: {'unknown' if age < 0 else f'{age:,} days'}\n"
                                f"- Resolves (A/AAAA): {fmt[info['dns_a_record']]}\n"
                                f"- Mail server (MX): {fmt[info['dns_mx_record']]}")

            render_calculation(res, bd, threshold, intel is not None)

# ================================================================ page: batch
def page_batch():
    st.title("📄 Batch Scanner & SOC Export")
    st.caption(f"Upload a CSV with a column named `url` (otherwise the first column is used). "
               f"Up to {MAX_BATCH_ROWS:,} rows. Only privacy-stripped URLs are logged. Add a `label` "
               f"column (1/phishing or 0/legitimate) to grade the model on your own test list.")
    up = st.file_uploader("CSV file", type=["csv"])
    if up is not None:
        try:
            df_in = pd.read_csv(up, dtype=str, keep_default_na=False)
        except Exception as exc:  # malformed file
            st.error(f"Could not read the CSV: {exc}")
            df_in = None
        if df_in is not None and len(df_in.columns):
            col = next((c for c in df_in.columns if c.strip().lower() == "url"), df_in.columns[0])
            lab_col = next((c for c in df_in.columns
                            if c.strip().lower() in LABEL_COLUMNS and c != col), None)
            pairs = [(u, (df_in[lab_col].iloc[i] if lab_col else None))
                     for i, u in enumerate(df_in[col].tolist()) if str(u).strip()]
            if len(pairs) > MAX_BATCH_ROWS:
                st.warning(f"{len(pairs):,} rows found; only the first {MAX_BATCH_ROWS:,} are scanned.")
                pairs = pairs[:MAX_BATCH_ROWS]
            urls = [u for u, _ in pairs]
            labels = [parse_label(lbl) for _, lbl in pairs] if lab_col else None
            st.write(f"Column **{col}**: {len(urls):,} URLs" +
                     (f"; labels from **{lab_col}**" if lab_col else ""))
            if st.button("Run batch scan", type="primary"):
                with st.spinner("Scoring URLs..."):
                    results = analyse(urls, bundle, threshold, intel)
                batch_id = new_batch_id()
                log_scans(DB_PATH, results, batch_id=batch_id, mode="batch",
                          model_name=sch["model_name"], model_scope=sch["scope"])
                st.session_state["batch"] = {"id": batch_id, "results": results, "labels": labels}
    if "batch" in st.session_state:
        b = st.session_state["batch"]
        res_df = pd.DataFrame(b["results"])
        n_ph = int((res_df["verdict"] == "phishing").sum())
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Scanned", f"{len(res_df):,}")
        m2.metric("Phishing", f"{n_ph:,}")
        m3.metric("Needs review", f"{int((res_df['verdict'] == 'review').sum()):,}")
        m4.metric("Benign", f"{int((res_df['verdict'] == 'benign').sum()):,}")
        m5.metric("Errors", f"{int((res_df['verdict'] == 'error').sum()):,}")
        for col in ("verdict_source", "intel_reason"):
            if col not in res_df:
                res_df[col] = ""
        show = res_df[["defanged_url", "root_domain", "verdict", "verdict_source",
                       "phishing_probability", "intel_reason"]]
        st.dataframe(show.sort_values("phishing_probability", ascending=False, na_position="last"),
                     hide_index=True, width="stretch")
        if b.get("labels"):
            grade_batch(res_df, b["labels"])
        report = build_ioc_report(b["results"], batch_id=b["id"], model_name=sch["model_name"],
                                  model_scope=sch["scope"], threshold=threshold)
        d1, d2 = st.columns(2)
        d1.download_button("Download IOC report (JSON)", ioc_json(report),
                           file_name=f"ioc_report_{b['id']}.json", mime="application/json")
        d2.download_button("Download results (CSV)", show.to_csv(index=False),
                           file_name=f"scan_results_{b['id']}.csv", mime="text/csv")
    with st.expander("Audit log (latest 200 scans, audit_logs.db)"):
        st.dataframe(recent_scans(DB_PATH), hide_index=True, width="stretch")

# ================================================================ page: evaluation
def page_evaluation():
    st.title("📈 Model Evaluation")
    scopes = [s for s in ("host", "full") if (REPORTS / f"benchmark_{s}.csv").exists()]
    if not scopes:
        st.info("No benchmark found. Run `python train_eval.py`.")
    else:
        scope = st.radio("Feature scope", scopes, horizontal=True,
                         format_func=lambda s: {"host": "Host-name features (deployed)",
                                                "full": "Full-URL features"}[s])
        st.markdown("#### Benchmark table")
        st.dataframe(pd.read_csv(REPORTS / f"benchmark_{scope}.csv"), hide_index=True, width="stretch")
        ext = REPORTS / f"external_validation_{scope}.csv"
        if ext.exists():
            st.markdown("#### External validation (domains unseen in training)")
            st.dataframe(pd.read_csv(ext), hide_index=True, width="stretch")
        layout = [[("roc_curves", "Combined ROC curves"),
                   ("metric_comparison", "Recall vs F1 vs ROC-AUC")],
                  [("confusion_matrices", "Confusion matrices")],      # wide figure: full row
                  [("feature_importance", "Top 15 features (permutation importance)"),
                   ("cv_recall_folds", "Recall per cross-validation fold")]]
        for row in layout:
            cols = st.columns(len(row))
            for c, (stem, cap) in zip(cols, row):
                f = CHARTS / f"{stem}_{scope}.png"
                if f.exists():
                    c.image(str(f), caption=f"{cap} ({f.name}, 300 DPI)")
        sc = CHARTS / "scope_comparison.png"
        if sc.exists():
            st.image(str(sc), caption="Host vs full-URL features (scope_comparison.png)")
        hyp = REPORTS / "hypothesis_tests.md"
        if hyp.exists():
            with st.expander("Hypothesis tests", expanded=True):
                st.markdown(hyp.read_text(encoding="utf-8"))
        dr = ROOT / "data" / "processed" / "data_report.json"
        if not dr.exists():                       # copy kept with the committed outputs
            dr = REPORTS / "data_report.json"
        if dr.exists():
            with st.expander("Data cleaning, leakage and shortcut audit"):
                st.json(json.loads(dr.read_text(encoding="utf-8")))
    st.divider()
    live_test_section()

# ================================================================ page: feeds
def page_feeds():
    st.title("⚙️ Threat Feeds")
    st.caption("Feeds are downloaded as list files and stored locally (intel/intel.db). "
               "The URLs inside them are never opened. Check each provider's terms of use.")
    st.markdown("#### Feeds")
    st.caption("Switch a feed on or off here; the change is saved immediately. A switched-off "
               "feed keeps its downloaded copy but is not used for matching or updates.")

    def _set_enabled(feed_name: str, key: str) -> None:
        feeds = intel_store.feeds()
        for f in feeds:
            if f.name == feed_name:
                f.enabled = bool(st.session_state[key])
        intel_store.save_feeds(feeds)

    hdr = st.columns([1.1, 2.6, 1.1, 1.2, 2.2, 3.2])
    for h, t in zip(hdr, ["Use", "Feed", "Kind", "Entries", "Last update (UTC)", "Status"]):
        h.markdown(f"**{t}**")
    for i, row in enumerate(intel_store.status()):
        c = st.columns([1.1, 2.6, 1.1, 1.2, 2.2, 3.2])
        key = f"feed_on_{i}_{row['feed']}_{int(bool(row['enabled']))}"
        c[0].toggle("on", value=bool(row["enabled"]), key=key, label_visibility="collapsed",
                    on_change=_set_enabled, args=(row["feed"], key))
        c[1].write(row["feed"])
        c[2].write(row["kind"])
        c[3].write(f"{row['entries']:,}")
        c[4].write(row["last_update_utc"] or "never")
        if row["ok"] is None:
            c[5].write("not downloaded yet")
        elif row["ok"]:
            c[5].write(f"OK ({row['source']})")
        else:
            c[5].write("Failed: " + (row["error"] or "")[:160])

    st.markdown("#### Settings (URLs, formats, adding your own feeds)")
    cfg_df = pd.DataFrame([vars(f) for f in intel_store.feeds()])
    edited = st.data_editor(
        cfg_df, num_rows="dynamic", hide_index=True, width="stretch", key="feed_editor",
        column_config={
            "kind": st.column_config.SelectboxColumn("kind", options=["phishing", "popular"], required=True),
            "fmt": st.column_config.SelectboxColumn("format", options=["lines", "rank_csv", "csv"], required=True,
                                                    help="lines = one URL per line; rank_csv = rank,domain; "
                                                         "csv = CSV with a header, read the column named in 'column'"),
            "column": st.column_config.TextColumn("column", help="Only for format csv, e.g. url or Domain"),
            "enabled": st.column_config.CheckboxColumn("enabled"),
            "refresh_hours": st.column_config.NumberColumn("refresh (h)", min_value=1, step=1),
            "top_n": st.column_config.NumberColumn("top N", min_value=1, step=1000),
        })
    if st.button("Save feed settings"):
        try:
            feeds = []
            for r in edited.to_dict("records"):
                if not str(r.get("name") or "").strip():
                    continue
                top_n = r.get("top_n")
                feeds.append(FeedConfig(
                    name=str(r["name"]).strip(), url=str(r["url"]).strip(), kind=r["kind"],
                    fmt=r["fmt"], enabled=bool(r["enabled"]),
                    refresh_hours=int(r.get("refresh_hours") or 24),
                    top_n=None if pd.isna(top_n) else int(top_n), notes=str(r.get("notes") or ""),
                    column=(str(r.get("column")).strip() or None) if r.get("column") and not pd.isna(r.get("column")) else None))
            intel_store.save_feeds(feeds)
            st.success(f"Saved {len(feeds)} feeds to {FEEDS_CONFIG.name}.")
        except (ValueError, KeyError) as exc:
            st.error(f"Not saved: {exc}")

    st.markdown("#### Update feeds")
    names = [f.name for f in intel_store.feeds()]
    c1, c2 = st.columns(2)
    with c1:
        pick = st.selectbox("Feed", names)
        if st.button("Download now"):
            with st.spinner(f"Downloading {pick} (large lists can take a minute)..."):
                r = intel_store.refresh(pick)
            (st.success if r["ok"] else st.error)(
                f"{pick}: {r['entries']:,} entries" + (f" | {r['error']}" if r["error"] else ""))
        if st.button("Update all enabled feeds that are due"):
            with st.spinner("Downloading..."):
                for r in intel_store.refresh_due():
                    (st.success if r["ok"] else st.error)(
                        f"{r['feed']}: {r['entries']:,} entries" + (f" | {r['error']}" if r["error"] else ""))
    with c2:
        up_feed = st.selectbox("Load a downloaded file into", names, key="up_feed")
        up_file = st.file_uploader("Feed file (txt, csv or zip)", type=["txt", "csv", "zip"], key="feed_file")
        if up_file is not None and st.button("Load file"):
            r = intel_store.ingest_bytes(up_feed, up_file.getvalue())
            st.success(f"{up_feed}: {r['entries']:,} entries loaded from upload.")


def live_test_section():
    st.markdown("#### Live test of the ML model")
    st.caption("Scores fresh phishing-feed URLs and popular-site home pages with the ML model only "
               "(feed matching off, to avoid testing the feed against itself). Domains used in "
               "training are excluded when data/processed/train.csv is present.")
    n_live = st.number_input("URLs per class", 100, 10000, 1000, 100)
    if st.button("Run live test"):
        tr = ROOT / "data" / "processed" / "train.csv"
        excl = set(pd.read_csv(tr, usecols=["group"])["group"]) if tr.exists() else set()
        try:
            rep = live_test(bundle, intel_store, int(n_live), int(n_live), excl)
            k1, k2, k3 = st.columns(3)
            k1.metric("Recall on feed phishing", f"{rep['recall_on_feed_phishing']:.1%}")
            k2.metric("False alarms on popular sites", f"{rep['false_positive_rate_on_popular']:.1%}")
            k3.metric("Precision (1:1 mix)", f"{rep['precision']:.1%}")
            for c in rep["caveats"]:
                st.caption("• " + c)
            (REPORTS / "live_test.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")
        except SystemExit as exc:
            st.error(str(exc))


# ================================================================ page: dashboard
def page_dashboard():
    st.title("🛡️ SOC-Lite Phishing URL Analyst")
    st.caption("Summary of all scans, the deployed model and threat-feed health. "
               "Static analysis only: submitted URLs are never opened.")
    scans = all_scans(DB_PATH)
    ok = scans[scans["verdict"] != "error"]
    n = len(ok)
    counts = ok["verdict"].value_counts()
    k = st.columns(5)
    k[0].metric("URLs scanned", f"{n:,}")
    k[1].metric("Phishing", f"{int(counts.get('phishing', 0)):,}")
    k[2].metric("Needs review", f"{int(counts.get('review', 0)):,}")
    k[3].metric("Benign", f"{int(counts.get('benign', 0)):,}")
    k[4].metric("Flagged rate", f"{(counts.get('phishing', 0) + counts.get('review', 0)) / n:.1%}" if n else "n/a")

    if n == 0:
        st.info("No scans yet. Use **Test a URL** or **Batch Scanner** and the charts will appear here.")
    else:
        ok = ok.assign(date=pd.to_datetime(ok["ts_utc"]).dt.date)
        c1, c2 = st.columns([1.6, 1])
        with c1:
            st.markdown("**Verdicts per day**")
            daily = ok.groupby(["date", "verdict"]).size().reset_index(name="n")
            fig = go.Figure()
            for v, color in VERDICT_COLORS.items():
                d = daily[daily["verdict"] == v]
                fig.add_bar(x=d["date"].astype(str), y=d["n"], name=v.title(), marker_color=color)
            fig.update_layout(barmode="stack", height=300, margin=dict(l=10, r=10, t=10, b=10),
                              legend=dict(orientation="h", y=1.12), yaxis_title="URLs",
                              xaxis_type="category")
            st.plotly_chart(fig, width="stretch")
        with c2:
            st.markdown("**Who flagged it?** (phishing + review)")
            flagged = ok[ok["verdict"].isin(["phishing", "review"])]
            names = {"ml": "ML model", "feed": "Threat feed", "ml+feed": "ML, popular domain (review)"}
            src = flagged["verdict_source"].fillna("ml").map(lambda v: names.get(v, v)).value_counts()
            fig = go.Figure(go.Bar(x=src.values, y=src.index, orientation="h", marker_color="#2a78d6",
                                   text=src.values, textposition="outside"))
            fig.update_layout(height=300, margin=dict(l=10, r=30, t=10, b=10), xaxis_title="URLs")
            st.plotly_chart(fig, width="stretch")

        c3, c4 = st.columns([1.6, 1])
        with c3:
            st.markdown("**Distribution of ML phishing scores**")
            fig = go.Figure(go.Histogram(x=ok["phishing_probability"].dropna(), nbinsx=20,
                                         marker_color="#2a78d6"))
            fig.add_vline(x=threshold, line_dash="dash", line_color="#0b0b0b",
                          annotation_text=f"threshold {threshold:.2f}")
            fig.update_layout(height=280, margin=dict(l=10, r=10, t=10, b=10),
                              xaxis_title="phishing probability", yaxis_title="URLs")
            st.plotly_chart(fig, width="stretch")
        with c4:
            st.markdown("**Most-flagged domains**")
            top = (flagged.groupby("root_domain")
                   .agg(detections=("verdict", "size"), max_score=("phishing_probability", "max"))
                   .sort_values("detections", ascending=False).head(8).reset_index())
            st.dataframe(top, hide_index=True, width="stretch")
            brands = {}
            for u in flagged["safe_url"]:
                try:
                    for b in brand_impersonation_hits(parse_url(u)):
                        brands[b] = brands.get(b, 0) + 1
                except ValueError:
                    pass
            if brands:
                st.markdown("**Impersonated brands**")
                st.dataframe(pd.DataFrame(sorted(brands.items(), key=lambda x: -x[1])[:8],
                                          columns=["brand", "URLs"]), hide_index=True, width="stretch")

        st.markdown("**Latest detections**")
        latest = flagged.tail(10).iloc[::-1]
        st.dataframe(pd.DataFrame({
            "time (UTC)": latest["ts_utc"], "URL (defanged)": latest["safe_url"].map(defang),
            "verdict": latest["verdict"], "by": latest["verdict_source"].fillna("ml"),
            "score": latest["phishing_probability"].round(3)}), hide_index=True, width="stretch")

    st.divider()
    m1, m2 = st.columns(2)
    with m1:
        st.markdown("**Deployed model**")
        tm = sch.get("test_metrics", {})
        st.dataframe(pd.DataFrame([
            {"item": "Model", "value": sch["model_name"]},
            {"item": "Features", "value": f"{len(bundle.features)} ({sch['scope']} scope)"},
            {"item": "Training rows", "value": f"{sch.get('trained_on_rows', 0):,}"},
            {"item": "Decision threshold", "value": f"{threshold:.2f}"},
            *[{"item": f"Test {k.replace('_', '-')}", "value": f"{v:.3f}"} for k, v in tm.items()],
        ]), hide_index=True, width="stretch")
    with m2:
        st.markdown("**Threat-feed health**")
        cfg = {f.name: f for f in intel_store.feeds()}
        rows = []
        for f in intel_store.status():
            last = f["last_update_utc"]
            if not f["enabled"]:
                state = "switched off"
            elif f["ok"] is None:
                state = "not downloaded"
            elif not f["ok"]:
                state = "last update failed"
            else:
                age = (pd.Timestamp.now(tz="UTC") - pd.Timestamp(last)).total_seconds() / 3600
                state = "OK" if age <= cfg[f["feed"]].refresh_hours else f"stale ({age:.0f} h old)"
            rows.append({"feed": f["feed"], "kind": f["kind"], "entries": f"{f['entries']:,}",
                         "status": state})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


_PAGES = [  # (key, function, title, icon)
    ("dashboard", page_dashboard, "Dashboard", "🛡️"),
    ("test-url", page_inspect, "Test a URL", "🔎"),
    ("batch", page_batch, "Batch Scanner", "📄"),
    ("evaluation", page_evaluation, "Model Evaluation", "📈"),
    ("feeds", page_feeds, "Threat Feeds", "⚙️"),
]
# SOCGUARD_DEFAULT_PAGE lets the automated tests open a page other than the dashboard.
_default = os.environ.get("SOCGUARD_DEFAULT_PAGE", "dashboard")
pg = st.navigation([st.Page(fn, title=title, icon=icon, url_path=key, default=(key == _default))
                    for key, fn, title, icon in _PAGES])
pg.run()
