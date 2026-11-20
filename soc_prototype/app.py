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
import os
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from socguard.audit import build_ioc_report, ioc_json, log_scans, new_batch_id, recent_scans
from socguard.features import FEATURE_SPECS, HostLookup, risk_factors
from socguard.model_io import load_bundle
from socguard.sanitizer import UnsafeInputError, pivot_links, sanitize_url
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
                   f"({sum(f['entries'] for f in loaded_feeds):,} entries). Manage them in the "
                   "Threat Intel Feeds tab.")
intel = intel_store if use_intel else None

tab1, tab2, tab3, tab4 = st.tabs(["🔎 Live URL Inspector", "📄 Batch CSV Scanner & SOC Export",
                                  "📊 Model Benchmark & Thesis Analytics", "⚙️ Threat Intel Feeds"])

# ================================================================ tab 1
with tab1:
    st.subheader("Live URL Inspector")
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
            with c2:
                st.markdown("**Top contributing factors (model)**")
                contrib = bundle.explain(raw.strip())
                if contrib:
                    df = pd.DataFrame(contrib)
                    df["what it measures"] = df["feature"].map(FEATURE_DESC)
                    df["contribution"] = (df["contribution"] * 100).map(lambda v: f"{v:+.1f} pts")
                    st.dataframe(df[["feature", "value", "typical_legit_value", "contribution",
                                     "what it measures"]], hide_index=True, width="stretch")
                    st.caption("Contribution = how many percentage points the phishing score would "
                               "fall if this one feature had the median value of legitimate "
                               "training URLs. Negative values pull the score towards benign.")
                else:
                    st.caption("No single feature changes the score noticeably.")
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

# ================================================================ tab 2
with tab2:
    st.subheader("Batch CSV Scanner & SOC Export")
    st.caption(f"Upload a CSV with a column named `url` (otherwise the first column is used). "
               f"Up to {MAX_BATCH_ROWS:,} rows. Only privacy-stripped URLs are logged.")
    up = st.file_uploader("CSV file", type=["csv"])
    if up is not None:
        try:
            df_in = pd.read_csv(up, dtype=str, keep_default_na=False)
        except Exception as exc:  # malformed file
            st.error(f"Could not read the CSV: {exc}")
            df_in = None
        if df_in is not None and len(df_in.columns):
            col = next((c for c in df_in.columns if c.strip().lower() == "url"), df_in.columns[0])
            urls = [u for u in df_in[col].tolist() if str(u).strip()]
            if len(urls) > MAX_BATCH_ROWS:
                st.warning(f"{len(urls):,} rows found; only the first {MAX_BATCH_ROWS:,} are scanned.")
                urls = urls[:MAX_BATCH_ROWS]
            st.write(f"Column **{col}**: {len(urls):,} URLs")
            if st.button("Run batch scan", type="primary"):
                with st.spinner("Scoring URLs..."):
                    results = analyse(urls, bundle, threshold, intel)
                batch_id = new_batch_id()
                log_scans(DB_PATH, results, batch_id=batch_id, mode="batch",
                          model_name=sch["model_name"], model_scope=sch["scope"])
                st.session_state["batch"] = {"id": batch_id, "results": results}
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
        report = build_ioc_report(b["results"], batch_id=b["id"], model_name=sch["model_name"],
                                  model_scope=sch["scope"], threshold=threshold)
        d1, d2 = st.columns(2)
        d1.download_button("Download IOC report (JSON)", ioc_json(report),
                           file_name=f"ioc_report_{b['id']}.json", mime="application/json")
        d2.download_button("Download results (CSV)", show.to_csv(index=False),
                           file_name=f"scan_results_{b['id']}.csv", mime="text/csv")
    with st.expander("Audit log (latest 200 scans, audit_logs.db)"):
        st.dataframe(recent_scans(DB_PATH), hide_index=True, width="stretch")

# ================================================================ tab 3
with tab3:
    st.subheader("Model Benchmark & Thesis Analytics")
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

# ================================================================ tab 4
with tab4:
    st.subheader("Threat Intel Feeds")
    st.caption("Feeds are downloaded as list files and stored locally (intel/intel.db). "
               "The URLs inside them are never opened. Check each provider's terms of use.")
    status = pd.DataFrame(intel_store.status())
    st.markdown("#### Status")
    st.dataframe(status[["feed", "kind", "enabled", "entries", "last_update_utc", "ok", "source", "error"]],
                 hide_index=True, width="stretch")

    st.markdown("#### Settings")
    cfg_df = pd.DataFrame([vars(f) for f in intel_store.feeds()])
    edited = st.data_editor(
        cfg_df, num_rows="dynamic", hide_index=True, width="stretch", key="feed_editor",
        column_config={
            "kind": st.column_config.SelectboxColumn("kind", options=["phishing", "popular"], required=True),
            "fmt": st.column_config.SelectboxColumn("format", options=["lines", "rank_csv"], required=True),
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
                    top_n=None if pd.isna(top_n) else int(top_n), notes=str(r.get("notes") or "")))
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
