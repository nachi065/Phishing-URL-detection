"""SOC-Lite Phishing URL Analyst: Streamlit prototype.

Run:  streamlit run app.py

Pages
  Operations     Dashboard, Test a URL, Compare Models, Batch Scanner, Scan History
  Model & intel  Model Evaluation, Threat Intelligence (free feeds and API integrations)

Public demo mode (for a hosted, public copy such as Streamlit Community Cloud):
set SOCLITE_PUBLIC_DEMO=1 as an environment variable or as a secret. Visitors can
then test, compare and batch-scan URLs, but cannot change the API keys, feed
settings or browser-extension connection, and free feeds are downloaded once at
start-up.

Safety: the app never fetches, renders or follows a submitted URL. It analyses
the text of the URL only. URLs are shown as plain, non-clickable text or, if the
analyst chooses, defanged (hxxp, [.]); never as clickable links. Shared exports
(IOC JSON, Markdown report) are always defanged. The optional host lookups (off by default) send only the root
domain to RDAP/DNS, never the full URL. The optional external reputation services
(off until switched on and configured) receive the root domain by default, and
only for single-URL inspections.

UI code lives in ui/: tokens.css (design tokens), components.py (escaped HTML
components) and charts.py (chart styling). Model, feature, feed and audit logic
stays in socguard/ and is unchanged by the UI layer.
"""

from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dataclasses import asdict

from socguard.audit import all_scans, build_ioc_report, ioc_json, log_scans, new_batch_id, now_utc
from socguard.features import (FEATURE_SPECS, HostLookup, brand_impersonation_hits, extract_features, parse_url,
                               risk_factors)
from socguard import browser_api
from socguard.external_intel import SETUP, ExternalIntel, summarise
from socguard.model_io import load_bundle, load_compare_bundles
from socguard.sanitizer import UnsafeInputError, defang, pivot_links, refang, sanitize_url
from socguard.threat_intel import FeedConfig, ThreatIntel, combine, live_test
from ui import charts as ch
from ui import components as ui

ROOT = Path(__file__).resolve().parent
# Environment overrides exist so the tests can point the app at temporary folders.
OUTPUTS = Path(os.environ.get("SOCGUARD_OUTPUTS", ROOT / "outputs"))
MODEL_DIR = OUTPUTS / "models"
REPORTS = OUTPUTS / "reports"
CHARTS = OUTPUTS / "charts"
DB_PATH = Path(os.environ.get("SOCGUARD_DB", ROOT / "audit_logs.db"))
INTEL_DB = Path(os.environ.get("SOCGUARD_INTEL_DB", ROOT / "intel" / "intel.db"))
FEEDS_CONFIG = Path(os.environ.get("SOCGUARD_FEEDS_CONFIG", ROOT / "config" / "feeds.json"))
EXT_CONFIG = Path(os.environ.get("SOCGUARD_EXT_CONFIG", ROOT / "config" / "external_intel.json"))
BROWSER_CONFIG = Path(os.environ.get("SOCGUARD_BROWSER_CONFIG", ROOT / "config" / "browser_api.json"))
EXT_CACHE = Path(os.environ.get("SOCGUARD_EXT_CACHE", ROOT / "cache" / "external_intel.json"))
MAX_BATCH_ROWS = 5000
FEATURE_DESC = {f.name: f.description for f in FEATURE_SPECS}

# Sample inputs for demos. They are written defanged and only ever analysed as text.
PRESETS = {
    "Benign site": "https://www.wikipedia.org/wiki/Phishing",
    "Brand lookalike": "hxxp://paypal.com.secure-login[.]xyz/verify?email=analyst@example.com&utm_source=mail",
    "Raw IP host": "hxxp://192.168.4[.]20/bank/login",
    "Punycode host": "hxxps://xn--pple-43d[.]com/account",
    "URL shortener": "hxxps://bit[.]ly/3AbCdEf",
    "Free hosting": "hxxps://secure-update-account.web[.]app/signin",
}

def _public_demo() -> bool:
    val = os.environ.get("SOCLITE_PUBLIC_DEMO", "")
    if not val:
        try:
            val = str(st.secrets.get("SOCLITE_PUBLIC_DEMO", ""))
        except Exception:  # no secrets file: a normal local run
            val = ""
    return val.strip().lower() in ("1", "true", "yes", "on")


PUBLIC_DEMO = _public_demo()

st.set_page_config(page_title="SOC-Lite Phishing URL Analyst", page_icon=":material/shield:", layout="wide")
ui.inject_css()


@st.cache_resource
def get_bundle():
    return load_bundle(MODEL_DIR)


@st.cache_resource
def get_compare_bundles():
    return load_compare_bundles(MODEL_DIR)


@st.cache_resource(show_spinner="Downloading the free threat feeds for this demo (first start only)...")
def _demo_feeds_loaded(db_path: str, config_path: str) -> int:
    """Public demo: fetch the enabled free feeds once per server start, so Hybrid mode has data."""
    store = get_intel(db_path, config_path)
    try:
        store.refresh_due()
    except Exception:  # a blocked or slow feed must not stop the demo; ML-only scoring still works
        pass
    return 1


@st.cache_resource
def get_intel(db_path: str, config_path: str):
    return ThreatIntel(db_path=db_path, config_path=config_path)


@st.cache_resource
def get_external(config_path: str, cache_path: str):
    return ExternalIntel(config_path, cache_path)


def fuse_external(res: dict, results: list) -> None:
    """Add external reputation results to a scored row. External evidence can
    raise a verdict (malicious -> phishing, suspicious -> review) but never lowers it."""
    res["external"] = [asdict(r) for r in results]
    sm = summarise(results)
    res["external_summary"] = sm
    if sm["hit"] and res["verdict"] != "phishing":
        res.update(verdict="phishing", verdict_source="external",
                   intel_reason=f"Reported as malicious by {', '.join(sm['hits'])}. "
                                + (res.get("intel_reason") or ""))
    elif sm["suspicious"] and res["verdict"] == "benign":
        names = ", ".join(r.provider for r in results if r.status == "suspicious")
        res.update(verdict="review", verdict_source="ml+external",
                   intel_reason=f"ML score is low but {names} reports it as suspicious. "
                                + (res.get("intel_reason") or ""))


@st.cache_resource
def get_lookup():
    return HostLookup(cache_path=ROOT / "cache" / "host_lookup.json", timeout=2.0)


# ================================================================ analysis (backend wiring)
def analyse(urls: list[str], bundle, threshold: float, intel: ThreatIntel | None = None,
            age_lookup: HostLookup | None = None) -> list[dict]:
    """Sanitise and score many URLs, then combine the ML score with local
    threat-feed matches (if intel is given) and the registered domain's age (if
    age_lookup is given; only domains the model flags are looked up, once
    each). Invalid inputs get verdict 'error'.

    Defanged input (hxxp, [.]) is refanged before scoring, because the model and
    the URL parser need the real characters. Nothing is fetched either way."""
    rows, ok_idx, ok_urls = [], [], []
    for i, u in enumerate(urls):
        u = str(u).strip()
        try:
            s = sanitize_url(u)
            rows.append({"input_index": i, **s.to_log_dict(), "verdict": None,
                         "phishing_probability": None})
            ok_idx.append(i)
            ok_urls.append(refang(u))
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
            ages: dict[str, int] = {}
            if age_lookup is not None:
                ages = age_lookup.domain_ages(
                    rows[i]["root_domain"] for i, p in zip(valid, probs) if p >= threshold)
            for i, u, p in zip(valid, valid_urls, probs):
                rows[i]["phishing_probability"] = round(float(p), 4)
                rows[i]["ml_verdict"] = "phishing" if p >= threshold else "benign"
                rows[i]["risk_factors"] = [r["message"] for r in risk_factors(u)]
                matches = intel.lookup(u) if intel is not None else []
                age = ages.get(str(rows[i]["root_domain"]).lower().strip("."))
                if age is not None:
                    rows[i]["domain_age_days"] = age
                fused = combine(float(p), threshold, matches, u, domain_age_days=age)
                rows[i].update(verdict=fused["verdict"], verdict_source=fused["source"],
                               intel_reason=fused["reason"], intel_matches=matches)
    return rows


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


def url_structure(safe_url: str) -> list[dict]:
    p = parse_url(safe_url)
    return [
        {"part": "scheme", "value": p.scheme or "(none)"},
        {"part": "host", "value": show_url(p.host)},
        {"part": "sub-domain", "value": p.subdomain or "(none)"},
        {"part": "registered domain (eTLD+1)", "value": show_url(p.root_domain)},
        {"part": "public suffix (TLD)", "value": p.suffix or "(IP address)"},
        {"part": "port", "value": str(p.port) if p.port else "(default)"},
        {"part": "path", "value": p.path or "/"},
        {"part": "query", "value": p.query or "(none)"},
        {"part": "IP address host", "value": f"IPv{p.ip_version}" if p.ip_version else "no"},
    ]


def privacy_actions(res: dict) -> list[str]:
    notes = []
    if res.get("removed_tracking"):
        notes.append("Removed tracking parameters: " + ", ".join(res["removed_tracking"]))
    if res.get("redacted_params"):
        notes.append("Redacted values of: " + ", ".join(res["redacted_params"]))
    if res.get("redacted_path_segments"):
        notes.append(f"Redacted {res['redacted_path_segments']} secret-looking path segment(s)")
    if res.get("removed_userinfo"):
        notes.append("Removed user-info (user:pass@)")
    if res.get("removed_fragment"):
        notes.append("Removed #fragment")
    return notes


def analysis_report_md(res: dict, bd: dict, threshold: float, rules: list[dict]) -> str:
    """Per-URL analysis report (Markdown). Contains only the privacy-stripped URL."""
    lines = ["# URL Analysis Report", "",
             f"* Generated (UTC): {now_utc()}",
             f"* Model: {bd['model']} ({bd['scope']} features, {len(bd['contributions'])} features)",
             f"* Decision threshold: {threshold:.2f}", "",
             "## 1. Input (privacy-stripped, defanged)", "", f"`{res['defanged_url']}`", ""]
    lines += ["Privacy Guard: " + ("; ".join(privacy_actions(res)) or "nothing sensitive found"), "",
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
              *[f"* External, {r['provider']}: {r['status']} ({r['summary']})" for r in res.get("external") or []],
              f"* Final verdict: **{res['verdict'].upper()}** (decided by: {res.get('verdict_source', 'ml')})",
              "", "## 6. Rule-based indicators", ""]
    lines += [f"* [{r['severity'].upper()}] {r['message']}" for r in rules] or ["* none"]
    lines += ["", "## 7. Analyst pivots (root domain only)", ""]
    lines += [f"* {k}: {v}" for k, v in pivot_links(res["root_domain"]).items()]
    lines += ["", "_Static analysis only: the URL was never opened._"]
    return "\n".join(lines)


LABEL_COLUMNS = {"label", "is_phishing", "class", "y", "target"}
POSITIVE = {"1", "phishing", "phish", "malicious", "bad", "true", "yes"}
NEGATIVE = {"0", "legitimate", "legit", "benign", "good", "false", "no"}


def parse_label(v) -> int | None:
    t = str(v).strip().lower()
    return 1 if t in POSITIVE else (0 if t in NEGATIVE else None)


def grade_rows(res_df: pd.DataFrame, labels: list) -> list[dict]:
    """Metrics for a labelled batch: ML alone vs final verdict (ML + feeds)."""
    from sklearn.metrics import confusion_matrix

    df = res_df.assign(y=labels)
    df = df[(df["verdict"] != "error") & df["y"].notna()]
    if df.empty:
        return []
    y = df["y"].astype(int).to_numpy()
    rows = []
    for name, pred in [("ML model only", (df["ml_verdict"] == "phishing").astype(int).to_numpy()),
                       ("Final verdict (ML + feeds, review counts as flagged)",
                        df["verdict"].isin(["phishing", "review"]).astype(int).to_numpy())]:
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        rows.append({"decision": name, "URLs": len(y), "accuracy": (tp + tn) / len(y),
                     "precision": tp / (tp + fp) if tp + fp else float("nan"),
                     "recall": tp / (tp + fn) if tp + fn else float("nan"),
                     "F1": 2 * tp / (2 * tp + fp + fn) if tp else 0.0,
                     "false-alarm rate": fp / (fp + tn) if fp + tn else float("nan"),
                     "TP": tp, "FP": fp, "TN": tn, "FN": fn})
    return rows


def verdict_text(v) -> str:
    return ui.VERDICT.get(v, ui.VERDICT["error"])["long"]


def source_text(v) -> str:
    return ui.SOURCE.get(v or "ml", str(v))


# ================================================================ sidebar
try:
    bundle = get_bundle()
except FileNotFoundError:
    ui.page_header("SOC-Lite Phishing URL Analyst", eyebrow="Setup needed")
    st.error("No trained model found in outputs/models. Run `python -m socguard.data_pipeline --sample` "
             "and then `python train_eval.py`.")
    st.stop()

sch = bundle.schema
intel_store = get_intel(str(INTEL_DB), str(FEEDS_CONFIG))
if PUBLIC_DEMO:
    _demo_feeds_loaded(str(INTEL_DB), str(FEEDS_CONFIG))
ext_store = get_external(str(EXT_CONFIG), str(EXT_CACHE))
loaded_feeds = [f for f in intel_store.status() if f["enabled"] and f["entries"]]

st.logo(str(ROOT / "ui" / "logo.svg"), size="large", icon_image=str(ROOT / "ui" / "logo_icon.svg"))
with st.sidebar:
    st.caption("Phishing URL Analyst. Static analysis only: submitted URLs are never opened or fetched.")
    if PUBLIC_DEMO:
        st.info("Public demo. Scans you run here can be seen by other visitors on the Scan History page, "
                "so do not paste private or internal URLs.", icon=":material/public:")
    st.markdown("**Scoring**")
    mode = st.segmented_control(
        "Scoring mode", ["Hybrid", "ML only"], default="Hybrid" if loaded_feeds else "ML only",
        key="scoring_mode", label_visibility="collapsed",
        help="Hybrid checks the enabled threat feeds first, then the ML model. ML only ignores the feeds.")
    mode = mode or "ML only"
    threshold = st.slider("Decision threshold", 0.05, 0.95, float(bundle.threshold), 0.05,
                          help="URLs with an ML probability at or above this value are flagged. Lower catches "
                               "more phishing (higher recall) but raises more false alarms.")
    url_display = st.segmented_control(
        "Show URLs as", ["Plain text", "Defanged"], default="Plain text", key="url_display",
        help="Plain text shows the real URL (https://, dots) but never as a clickable link. Defanged shows "
             "hxxp:// and [.] so a copied URL cannot be opened by accident. Either way the URL is the "
             "privacy-stripped version.") or "Plain text"
    use_age = st.toggle(
        "Domain-age check (RDAP)", value=True, key="use_age",
        help="When the model flags a URL, asks the public RDAP registry service when its registered "
             "domain was created (only the domain name is sent, 2 s timeout, cached). A domain older than "
             "one year gets Needs review instead of Phishing, because most phishing domains are days or "
             "weeks old. Free-hosting and shortener domains are excluded. Off = ML score alone.")
    use_lookup = st.toggle(
        "Host lookups (RDAP age, DNS A/MX)", value=False,
        help="Sends only the root domain to RDAP and your DNS resolver, 2 s timeout, cached. "
             "Shown as context; the model does not use them.")
    if use_lookup:
        st.warning("The owner of a malicious domain may see that its name was looked up through DNS. "
                   "Keep this off for sensitive investigations.", icon=":material/visibility:")
    st.caption(f"Feeds loaded: {len(loaded_feeds)} ({sum(f['entries'] for f in loaded_feeds):,} entries)")
    _ready = [p.name for p in ext_store.ready()]
    st.caption(f"External services ready: {len(_ready)}" + (f" ({', '.join(_ready)}). Used for single-URL "
               "checks in Hybrid mode." if _ready else ". Set them up on the Threat Intelligence page."))
    st.markdown("**Deployed model**")
    tm = sch.get("test_metrics", {})
    ui.key_values([("Model", sch["model_name"]),
                   ("Features", f"{len(bundle.features)}, {sch['scope']}"),
                   ("Training rows", f"{sch.get('trained_on_rows', 0):,}")]
                  + [(f"Test {k.replace('_', '-')}", f"{v:.3f}") for k, v in tm.items()
                     if k in ("recall", "f1", "roc_auc")], target=st.sidebar)
intel = intel_store if mode == "Hybrid" else None


def show_url(u) -> str:
    """Display form of a stored (privacy-stripped) URL or domain, per the sidebar setting.
    Plain text is never turned into a link: tables, code blocks and escaped HTML do not linkify."""
    if not isinstance(u, str) or not u or u == "(invalid input)":
        return u if isinstance(u, str) else ""
    return defang(u) if url_display == "Defanged" else u


URL_COL = "URL"


# ================================================================ page: Test a URL
def _use_preset() -> None:
    choice = st.session_state.get("preset")
    if choice:
        st.session_state["url_input"] = PRESETS[choice]
        st.session_state["run_url"] = PRESETS[choice]


def _run_inspection(raw: str) -> None:
    res = analyse([raw], bundle, threshold, intel, get_lookup() if use_age else None)[0]
    entry = {"res": res, "raw": raw, "threshold": threshold, "intel_on": intel is not None,
             "external_on": intel is not None and bool(ext_store.ready())}
    if res["verdict"] != "error":
        u = refang(raw.strip())
        if entry["external_on"]:
            host = parse_url(u)
            with st.spinner("Checking external reputation services (root domain only)..."):
                fuse_external(res, ext_store.check(res["safe_url"], res["root_domain"],
                                                   ip=host.host if host.ip_version else None))
        entry["bd"] = bundle.breakdown(u)
        entry["rules"] = risk_factors(u)
        entry["features"] = extract_features(u, "full")
        log_scans(DB_PATH, [res], batch_id=new_batch_id(), mode="single",
                  model_name=sch["model_name"], model_scope=sch["scope"], threshold=threshold)
    st.session_state["inspect_entry"] = entry


def _take_extension_handoff() -> None:
    """?scan=<id> from the browser extension's "Analyze in SOC-Lite": fill in the URL and run it."""
    hid = st.query_params.get("scan")
    if not hid:
        return
    del st.query_params["scan"]
    url = browser_api.take_handoff(hid)
    if url is None:
        st.warning("This analysis link has expired or was already used. Click Analyze in SOC-Lite again.",
                   icon=":material/link_off:")
        return
    st.session_state["url_input"] = url
    st.session_state["run_url"] = url
    st.session_state["from_extension"] = True


def page_inspect():
    _take_extension_handoff()
    ui.page_header("Test a URL", "Paste one URL, or pick a sample. It is analysed as text only and is never "
                   "opened, fetched or rendered. Defanged input (hxxp, [.]) is accepted.", "URL inspector")
    st.pills("Samples (text only, never opened)", list(PRESETS), key="preset", on_change=_use_preset,
             help="Demo inputs. They are scored like any other URL string.")
    with st.form("inspect", border=True):
        st.text_input("URL to inspect", key="url_input",
                      placeholder="hxxp://paypal.com.secure-login[.]xyz/verify",
                      help="The URL is privacy-stripped before it is shown, logged or exported.")
        submitted = st.form_submit_button("Analyze URL", type="primary", icon=":material/search:")
    if submitted and st.session_state.get("url_input", "").strip():
        st.session_state["run_url"] = st.session_state["url_input"].strip()
    if st.session_state.get("run_url"):
        _run_inspection(st.session_state.pop("run_url"))
    if st.session_state.pop("from_extension", False):
        st.info("Sent from the browser extension. The page was not opened; only its address is analysed.",
                icon=":material/extension:")
    entry = st.session_state.get("inspect_entry")
    if not entry:
        st.caption("Results appear here: final verdict, ML score, threat-feed evidence and the full score "
                   "calculation.")
        return
    res = entry["res"]
    if res["verdict"] == "error":
        st.error(f"Could not analyse this input: {res.get('error', 'invalid URL')}", icon=":material/error:")
        return
    render_result(entry)


def render_result(entry: dict) -> None:
    res, bd, rules, feats = entry["res"], entry["bd"], entry["rules"], entry["features"]
    thr, intel_on = entry["threshold"], entry["intel_on"]
    p = res["phishing_probability"]
    ml_v = res["ml_verdict"]
    ui.verdict_banner(res["verdict"], res.get("verdict_source"), show_url(res["safe_url"]),
                      f"ML probability {p:.1%} against a threshold of {thr:.0%}. "
                      + (res.get("intel_reason") or ("No threat-feed match." if intel_on
                                                     else "Threat feeds not used (ML only mode).")))
    # Kept as plain text so screen readers and automated tests get the verdict too.
    st.caption(f"Verdict: {verdict_text(res['verdict'])}. Decided by {source_text(res.get('verdict_source'))}.")

    ui.section("Score separation")
    matches = res.get("intel_matches") or []
    if not intel_on:
        feed_value, feed_tone = ui.badge("Not used", "stale", "minus"), "stale"
        feed_body = "<p class='sg-card-note'>Scoring mode is ML only. Switch to Hybrid in the sidebar.</p>"
    elif matches:
        feed_tone = "feed"
        feed_value = ui.badge(f"{len(matches)} match{'es' if len(matches) > 1 else ''}", "feed", "feed")
        feed_body = "<ul class='sg-list' style='margin-top:8px'>" + "".join(
            f"<li><span style='color:var(--sg-status-feed)'>{ui.icon('feed', 14)}</span><span>"
            f"{ui.esc(m['feed'])}: {ui.esc(m['match'].replace('_', ' '))} match ({ui.esc(m['kind'])} list)"
            f"</span></li>" for m in matches) + "</ul>"
    else:
        feed_value, feed_tone = ui.badge("No match", "benign", "check"), "accent"
        feed_body = f"<p class='sg-card-note'>Checked {len(loaded_feeds)} enabled feed(s) offline.</p>"
    ext = res.get("external") or []
    if not intel_on:
        ext_value, ext_tone = ui.badge("Not used", "stale", "minus"), "stale"
        ext_body = "<p class='sg-card-note'>Scoring mode is ML only.</p>"
    elif not entry.get("external_on"):
        ext_value, ext_tone = ui.badge("Not set up", "stale", "minus"), "stale"
        ext_body = ("<p class='sg-card-note'>No external service is switched on and configured. Add one on the "
                    "Threat Intelligence page (API integrations).</p>")
    else:
        sm = res.get("external_summary") or summarise([])
        if sm["malicious"]:
            ext_value, ext_tone = ui.badge(f"{sm['malicious']} of {sm['checked']} malicious", "phishing",
                                           "x-octagon"), "phishing"
        elif sm["suspicious"]:
            ext_value, ext_tone = ui.badge(f"{sm['suspicious']} of {sm['checked']} suspicious", "review",
                                           "alert"), "review"
        elif sm["checked"] and sm["error"] == sm["checked"]:
            ext_value, ext_tone = ui.badge("No answer", "stale", "alert"), "stale"
        else:
            ext_value, ext_tone = ui.badge(f"{sm['clean'] + sm['unknown']} of {sm['checked']} clean or unseen",
                                           "benign", "check"), "accent"
        lis = []
        for r in ext:
            lab, tone, ic = ui.EXTERNAL_STATUS.get(r["status"], ("?", "stale", "minus"))
            sent = {"domain": "sent: domain", "ip": "sent: IP", "url": "sent: stripped URL"}.get(r["sent"],
                                                                                                "nothing sent")
            lis.append(f"<li data-tone='{tone}'><span style='color:var(--sg-tone)'>{ui.icon(ic, 14)}</span>"
                       f"<span><strong>{ui.esc(r['provider'])}</strong> {ui.esc(lab)}. {ui.esc(r['summary'])} "
                       f"<span class='sg-card-note'>({ui.esc(sent)}{', cached' if r.get('cached') else ''})"
                       f"</span></span></li>")
        ext_body = "<ul class='sg-list' style='margin-top:8px'>" + "".join(lis) + "</ul>"
    v = ui.VERDICT[res["verdict"]]
    ui.score_cards([
        {"step": "1", "label": "ML model score (P_ML)", "tone": "phishing" if ml_v == "phishing" else "benign",
         "value_html": f"<span style='font-variant-numeric:tabular-nums'>{p:.1%}</span>",
         "body_html": ui.meter(p, thr, "phishing" if ml_v == "phishing" else "benign")
         + f"<p class='sg-card-note'>{ui.esc(sch['model_name'])} on {ui.esc(sch['scope'])} features says "
           f"<strong>{ui.esc(ui.VERDICT[ml_v]['label'])}</strong>.</p>"},
        {"step": "2", "label": "Threat-feed intelligence", "tone": feed_tone, "value_html": feed_value,
         "body_html": feed_body},
        {"step": "3", "label": "External reputation (online)", "tone": ext_tone, "value_html": ext_value,
         "body_html": ext_body},
        {"step": "4", "label": "Final decision (hybrid policy)", "tone": v["tone"],
         "value_html": ui.verdict_badge(res["verdict"]),
         "body_html": f"<p class='sg-card-note'>{ui.esc(res.get('intel_reason') or 'No feed or external evidence, so the ML verdict stands.')}"
                      f" The policy is rule-based (feed and external evidence first, then the ML score); it "
                      f"does not average them into one number, and evidence can raise a verdict but never "
                      f"lower it.</p>"},
    ])

    c1, c2 = st.columns([1.35, 1], gap="large")
    with c1:
        ui.section("Lexical and host signals")
        fired = {r["feature"] for r in rules}
        f = feats
        ui.signal_tiles([
            {"name": "URL length", "value": f"{f['url_length']} chars", "hit": "url_length" in fired},
            {"name": "Host length", "value": f"{f['hostname_length']} chars", "hit": "hostname_length" in fired},
            {"name": "Subdomains", "value": f["subdomain_count"], "hit": "subdomain_count" in fired},
            {"name": "Host entropy", "value": f"{f['hostname_entropy']:.2f} bits", "hit": "hostname_entropy" in fired},
            {"name": "'@' or user-info", "value": "yes" if f["count_at"] or f["has_userinfo"] else "no",
             "hit": bool(f["count_at"] or f["has_userinfo"])},
            {"name": "IP address host", "value": "yes" if f["has_ipv4"] or f["has_ipv6"] else "no",
             "hit": bool(f["has_ipv4"] or f["has_ipv6"])},
            {"name": "Punycode (xn--)", "value": "yes" if f["has_punycode"] else "no", "hit": bool(f["has_punycode"])},
            {"name": "URL shortener", "value": "yes" if f["is_shortener"] else "no", "hit": bool(f["is_shortener"])},
            {"name": "Redirect '//' in path", "value": "yes" if f["double_slash_in_path"] else "no",
             "hit": bool(f["double_slash_in_path"])},
            {"name": "Risky TLD", "value": "yes" if f["risky_tld"] else "no", "hit": bool(f["risky_tld"])},
            {"name": "Lure words", "value": f["suspicious_keyword_count"], "hit": "suspicious_keyword_count" in fired},
            {"name": "Brand in wrong domain", "value": "yes" if f["brand_impersonation"] else "no",
             "hit": bool(f["brand_impersonation"])},
        ])
        st.caption("Computed from the full URL for context. Highlighted tiles are signals that a rule fired on. "
                   f"The deployed model itself uses {len(bundle.features)} {sch['scope']}-scope features.")
    with c2:
        ui.section("Rule-based indicators")
        sev = {"high": ("phishing", "x-octagon"), "medium": ("review", "alert"), "low": ("stale", "dot")}
        if rules:
            ui.item_list([(sev[r["severity"]][0], sev[r["severity"]][1], f"{r['severity'].upper()}: {r['message']}")
                          for r in rules])
        else:
            st.caption("No rule-based indicator fired.")
        ui.section("Privacy Guard")
        acts = privacy_actions(res)
        ui.item_list([("accent", "lock", a) for a in acts] or [("benign", "check", "Nothing sensitive found.")])
        st.caption("Only the privacy-stripped URL is shown, logged and exported.")
        if use_lookup:
            ui.section("Host lookup (context only)")
            info = get_lookup().lookup(res["root_domain"])
            fmt = {-1: "unknown", 0: "no", 1: "yes"}
            age = info["domain_age_days"]
            ui.key_values([("Domain age", "unknown" if age < 0 else f"{age:,} days"),
                           ("Resolves (A/AAAA)", fmt[info["dns_a_record"]]),
                           ("Mail server (MX)", fmt[info["dns_mx_record"]])])

    render_calculation(res, bd, thr, intel_on, rules)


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
    ink = ch.INK[ch.mode()]
    fig = go.Figure(go.Waterfall(
        orientation="h", y=names, x=vals, measure=["absolute"] + ["relative"] * (len(names) - 2) + ["total"],
        text=[f"{v:+.3f}" for v in vals[:-1]] + [f"{bd['margin']:+.3f}"], textposition="outside",
        textfont=dict(color=ink["text"]),
        increasing={"marker": {"color": ch.CATEGORICAL[ch.mode()][7]}},     # red: towards phishing
        decreasing={"marker": {"color": ch.CATEGORICAL[ch.mode()][0]}},     # blue: towards benign
        totals={"marker": {"color": ink["muted"]}}, connector={"line": {"color": ink["axis"], "width": 1}},
        cliponaxis=False, hovertemplate="%{y}: %{x:+.3f}<extra></extra>"))
    ch.style(fig, height=70 + 30 * len(names), x_title="log-odds of phishing (red = towards phishing, "
             "blue = towards benign)", legend=False)
    fig.update_yaxes(autorange="reversed")
    return fig


def render_calculation(res: dict, bd: dict, threshold: float, intel_on: bool, rules: list[dict]) -> None:
    st.markdown("### How this score was calculated")
    t1, t2, t3, t4 = st.tabs(["Score breakdown", "Feature vector", "URL structure", "Pivots and export"])
    with t1:
        if bd["exact"]:
            s_sum = sum(r["contribution"] for r in bd["contributions"])
            ch.show(waterfall(bd), key="waterfall")
            st.markdown(
                f"The model starts from its average log-odds **{bd['base_value']:+.3f}**. Each feature adds "
                f"or subtracts its contribution, giving **{bd['base_value']:+.3f} {s_sum:+.3f} = "
                f"{bd['margin']:+.3f}** log-odds. The sigmoid turns that into the probability:")
            st.latex(r"P_{\mathrm{ML}} = \frac{1}{1 + e^{-(%.3f)}} = %.4f" % (bd["margin"], sigmoid(bd["margin"])))
            st.caption(f"Method: {bd['method']}. These contributions are exact: they add up to the score.")
        else:
            top = pd.DataFrame(bd["contributions"])
            st.dataframe(top[["feature", "value", "contribution"]], hide_index=True)
            st.caption(f"Method: {bd['method']}. Exact decomposition is available for XGBoost and "
                       "Logistic Regression only, so these values are approximate.")
        ml = "Phishing" if res["phishing_probability"] >= threshold else "Benign"
        intel_line = res.get("intel_reason") or ("no match in the enabled feeds" if intel_on
                                                 else "feeds not used (ML only mode)")
        st.markdown(
            f"**Decision.** ML: {res['phishing_probability']:.4f} {'≥' if ml == 'Phishing' else '<'} threshold "
            f"{threshold:.2f}, so the ML verdict is {ml}. Threat intel: {intel_line}. Final verdict: "
            f"**{verdict_text(res['verdict'])}**, decided by {source_text(res.get('verdict_source'))}.")
    with t2:
        fv = pd.DataFrame(bd["contributions"])[["feature", "value", "typical_legit_value", "contribution"]]
        fv["definition"] = fv["feature"].map(lambda f: FORMULAS.get(f, FEATURE_DESC.get(f, "")))
        st.dataframe(fv, hide_index=True, height=420, column_config={
            "feature": st.column_config.TextColumn("Feature"),
            "value": st.column_config.NumberColumn("Value", format="%.3f"),
            "typical_legit_value": st.column_config.NumberColumn("Typical legitimate", format="%.3f",
                                                                 help="Median over legitimate training URLs"),
            "contribution": st.column_config.NumberColumn(
                "Contribution" + (" (log-odds)" if bd["exact"] else " (approx.)"), format="%+.4f"),
            "definition": st.column_config.TextColumn("Definition", width="large")})
        st.caption(f"{len(bd['contributions'])} model features ({bd['scope']} scope), sorted by absolute "
                   "contribution.")
    with t3:
        st.dataframe(pd.DataFrame(url_structure(res["safe_url"])), hide_index=True,
                     column_config={"part": "Part", "value": st.column_config.TextColumn("Value",
                                                                                         width="large")})
    with t4:
        st.markdown("**Indicator** (copy button on the right). Privacy-stripped; shown as text, not a link.")
        st.code(show_url(res["safe_url"]), language=None)
        if url_display != "Defanged":
            st.caption(f"Defanged form for sharing: {res['defanged_url']}")
        st.markdown("**Analyst pivots.** These open an external site and send only the root domain "
                    f"`{show_url(res['root_domain'])}`, never the full URL.")
        cols = st.columns(len(pivot_links(res["root_domain"])) or 1)
        for c, (label, link) in zip(cols, pivot_links(res["root_domain"]).items()):
            c.link_button(label, link, icon=":material/open_in_new:")
        md = analysis_report_md(res, bd, threshold, rules)
        d1, d2 = st.columns(2)
        d1.download_button("Analysis report (Markdown)", md, on_click="ignore", icon=":material/description:",
                           file_name=f"url_analysis_{res['root_domain'] or 'url'}.md", mime="text/markdown")
        d2.download_button("Analysis data (JSON)",
                           json.dumps({"input": {k: res[k] for k in ("safe_url", "defanged_url", "root_domain")},
                                       "breakdown": bd, "verdict": res["verdict"],
                                       "verdict_source": res.get("verdict_source"),
                                       "intel_reason": res.get("intel_reason")}, indent=2, default=float),
                           on_click="ignore", icon=":material/data_object:",
                           file_name=f"url_analysis_{res['root_domain'] or 'url'}.json", mime="application/json")


# ================================================================ page: batch
SAMPLE_CSV = pd.DataFrame({
    "url": [PRESETS[k] for k in PRESETS] + ["https://www.github.com/", "https://docs.python.org/3/"],
    "label": [0, 1, 1, 1, 1, 1, 0, 0],
}).to_csv(index=False)


def results_table(df: pd.DataFrame, key: str | None = None, selectable: bool = False):
    show = pd.DataFrame({
        URL_COL: df["safe_url"].map(show_url),
        "Root domain": df["root_domain"].map(show_url),
        "Verdict": df["verdict"].map(lambda v: ui.VERDICT.get(v, ui.VERDICT["error"])["label"]),
        "Decided by": df.get("verdict_source", pd.Series([""] * len(df))).map(
            lambda v: source_text(v) if isinstance(v, str) and v else ""),
        "ML probability": df["phishing_probability"],
        "Feed evidence": df.get("intel_reason", pd.Series([""] * len(df))).fillna(""),
    })
    cfg = {"ML probability": st.column_config.ProgressColumn("ML probability", min_value=0.0, max_value=1.0,
                                                            format="percent"),
           URL_COL: st.column_config.TextColumn(width="large")}
    if selectable:
        return st.dataframe(show, hide_index=True, column_config=cfg, key=key, on_select="rerun",
                            selection_mode="single-row")
    return st.dataframe(show, hide_index=True, column_config=cfg, key=key)


def page_batch():
    ui.page_header("Batch Scanner", f"Paste URLs (one per line) or upload a CSV, up to {MAX_BATCH_ROWS:,} URLs. "
                   "In a CSV, a column named url is used (otherwise the first column); add a label column "
                   "(1/phishing or 0/legitimate) to grade the model on your own list.", "Bulk triage and SOC export")
    urls, labels, run = [], None, False
    tab_paste, tab_csv = st.tabs([":material/content_paste: Paste URLs", ":material/upload_file: Upload CSV"])
    with tab_paste:
        with st.form("batch_paste", border=False):
            text = st.text_area("URLs, one per line", height=200, key="batch_text",
                                placeholder="hxxp://paypal.com.secure-login[.]xyz/verify\nhttps://www.wikipedia.org/",
                                help="Blank lines and lines starting with # are skipped. Defanged URLs are "
                                     "accepted. Nothing is opened or fetched.")
            pasted = st.form_submit_button("Scan pasted URLs", type="primary", icon=":material/play_arrow:")
        if pasted:
            urls = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if not urls:
                st.warning("Paste at least one URL.")
            run = bool(urls)
    with tab_csv:
        c1, c2 = st.columns([3, 1], vertical_alignment="bottom")
        up = c1.file_uploader("CSV file", type=["csv"])
        c2.download_button("Sample CSV", SAMPLE_CSV, file_name="sample_urls.csv", mime="text/csv",
                           on_click="ignore", icon=":material/download:", help="Defanged demo URLs with labels.")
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
                st.caption(f"Column {col}: {len(pairs):,} URLs" + (f". Labels from {lab_col}." if lab_col else "."))
                if st.button("Run batch scan", type="primary", icon=":material/play_arrow:"):
                    urls = [u for u, _ in pairs]
                    labels = [parse_label(lbl) for _, lbl in pairs] if lab_col else None
                    run = bool(urls)
    if run:
        if len(urls) > MAX_BATCH_ROWS:
            st.warning(f"{len(urls):,} URLs found. Only the first {MAX_BATCH_ROWS:,} are scanned.")
            urls, labels = urls[:MAX_BATCH_ROWS], (labels[:MAX_BATCH_ROWS] if labels else None)
        with st.spinner(f"Scoring {len(urls):,} URLs..."):
            results = analyse(urls, bundle, threshold, intel, get_lookup() if use_age else None)
        batch_id = new_batch_id()
        log_scans(DB_PATH, results, batch_id=batch_id, mode="batch",
                  model_name=sch["model_name"], model_scope=sch["scope"], threshold=threshold)
        st.session_state["batch"] = {"id": batch_id, "results": results, "labels": labels}
    if "batch" not in st.session_state:
        return
    b = st.session_state["batch"]
    res_df = pd.DataFrame(b["results"])
    for col in ("verdict_source", "intel_reason", "ml_verdict"):
        if col not in res_df:
            res_df[col] = None
    n = lambda v: int((res_df["verdict"] == v).sum())  # noqa: E731
    ui.section(f"Batch {b['id']}")
    ui.kpi_tiles([{"label": "Scanned", "value": f"{len(res_df):,}"},
                  {"label": "Phishing", "value": f"{n('phishing'):,}", "tone": "phishing"},
                  {"label": "Suspicious", "value": f"{n('review'):,}", "tone": "review"},
                  {"label": "Benign", "value": f"{n('benign'):,}", "tone": "benign"},
                  {"label": "Invalid", "value": f"{n('error'):,}", "tone": "stale"}])
    results_table(res_df.sort_values("phishing_probability", ascending=False, na_position="last"))
    if b.get("labels"):
        ui.section("Grading against your labels")
        rows = grade_rows(res_df, b["labels"])
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True, column_config={
                c: st.column_config.NumberColumn(format="%.3f")
                for c in ("accuracy", "precision", "recall", "F1", "false-alarm rate")})
            st.caption("Recall = phishing caught / all phishing. False-alarm rate = legitimate flagged / all "
                       "legitimate. Rows with errors or unreadable labels are left out.")
        else:
            st.info("No usable labels found (use 1/0 or phishing/legitimate).")
    report = build_ioc_report(b["results"], batch_id=b["id"], model_name=sch["model_name"],
                              model_scope=sch["scope"], threshold=threshold)
    d1, d2, _ = st.columns([1, 1, 2])
    d1.download_button("IOC report (JSON)", ioc_json(report), file_name=f"ioc_report_{b['id']}.json",
                       mime="application/json", on_click="ignore", icon=":material/data_object:")
    export = res_df[["safe_url", "defanged_url", "root_domain", "verdict", "verdict_source", "phishing_probability",
                     "intel_reason"]]
    d2.download_button("Results (CSV)", export.to_csv(index=False), file_name=f"scan_results_{b['id']}.csv",
                       mime="text/csv", on_click="ignore", icon=":material/table:")


# ================================================================ page: history
def page_history():
    ui.page_header("Scan History", "Every scan in the local audit log (audit_logs.db). Only privacy-stripped "
                   "URLs are stored. Filter, inspect a row, copy its indicator or export.", "Audit trail")
    scans = all_scans(DB_PATH)
    if scans.empty:
        st.info("No scans logged yet. Use Test a URL or Batch Scanner.")
        return
    scans["verdict_source"] = scans["verdict_source"].fillna("ml")
    scans["date"] = pd.to_datetime(scans["ts_utc"]).dt.date
    f1, f2, f3, f4 = st.columns([1.3, 1.3, 1, 1.4])
    verdicts = f1.multiselect("Verdict", ["phishing", "review", "benign", "error"],
                              format_func=lambda v: ui.VERDICT[v]["label"], placeholder="All verdicts")
    sources = f2.multiselect("Decided by", ["ml", "feed", "ml+feed", "ml+age", "external", "ml+external"], format_func=source_text,
                             placeholder="All sources")
    modes = f3.multiselect("Mode", ["single", "batch", "browser"], placeholder="All",
                           help="browser = pages checked by the browser extension")
    term = f4.text_input("Domain contains", placeholder="e.g. paypal")
    lo, hi = scans["date"].min(), scans["date"].max()
    dates = st.date_input("Date range (UTC)", (lo, hi), min_value=lo, max_value=hi)
    view = scans
    if verdicts:
        view = view[view["verdict"].isin(verdicts)]
    if sources:
        view = view[view["verdict_source"].isin(sources)]
    if modes:
        view = view[view["mode"].isin(modes)]
    if term.strip():
        view = view[view["root_domain"].fillna("").str.contains(term.strip().lower(), regex=False)]
    if isinstance(dates, tuple) and len(dates) == 2:
        view = view[(view["date"] >= dates[0]) & (view["date"] <= dates[1])]
    view = view.iloc[::-1].reset_index(drop=True)
    view = view.assign(defanged_url=view["safe_url"].map(lambda u: defang(u) if u != "(invalid input)" else u))
    st.caption(f"{len(view):,} of {len(scans):,} scans match. Select a row to inspect it.")
    table = pd.DataFrame({
        "Time (UTC)": view["ts_utc"].str.replace("T", " ").str.rstrip("Z"), URL_COL: view["safe_url"].map(show_url),
        "Verdict": view["verdict"].map(lambda v: ui.VERDICT.get(v, ui.VERDICT["error"])["label"]),
        "Decided by": view["verdict_source"].map(source_text), "ML probability": view["phishing_probability"],
        "Mode": view["mode"], "Batch": view["batch_id"]})
    event = st.dataframe(table, hide_index=True, key="history_table", on_select="rerun",
                         selection_mode="single-row", height=380, column_config={
                             "ML probability": st.column_config.ProgressColumn(min_value=0.0, max_value=1.0,
                                                                              format="percent"),
                             URL_COL: st.column_config.TextColumn(width="large")})
    rows = event.selection.rows if hasattr(event, "selection") else []
    if rows:
        r = view.iloc[rows[0]]
        ui.section("Selected scan")
        ui.render(f'<div style="margin-bottom:8px">{ui.verdict_badge(r["verdict"])} '
                  f'{ui.badge(source_text(r["verdict_source"]), "accent", "dot")}</div>')
        st.code(show_url(r["safe_url"]), language=None)
        ui.key_values([("Root domain", show_url(r["root_domain"] or "")), ("Time (UTC)", r["ts_utc"]),
                       ("ML probability", "n/a" if pd.isna(r["phishing_probability"])
                        else f"{r['phishing_probability']:.4f}"),
                       ("Model", f"{r['model_name']}"), ("Batch", r["batch_id"])])
    out = view[["ts_utc", "batch_id", "mode", "safe_url", "defanged_url", "root_domain", "verdict", "verdict_source",
                "phishing_probability", "model_name"]]
    d1, d2, _ = st.columns([1, 1, 2])
    d1.download_button("Export filtered (CSV)", out.to_csv(index=False), file_name="scan_history.csv",
                       mime="text/csv", on_click="ignore", icon=":material/table:")
    summary = {"report_type": "scan-history-export", "generated_utc": now_utc(),
               "filters": {"verdict": verdicts, "source": sources, "mode": modes, "domain_contains": term},
               "count": int(len(out)), "verdicts": out["verdict"].value_counts().to_dict(),
               "scans": json.loads(out.to_json(orient="records"))}
    d2.download_button("Export filtered (JSON)", json.dumps(summary, indent=2), file_name="scan_history.json",
                       mime="application/json", on_click="ignore", icon=":material/data_object:")


# ================================================================ page: evaluation
def _mean(v) -> float:
    try:
        return float(str(v).split("±")[0])
    except ValueError:
        return float("nan")


def page_evaluation():
    ui.page_header("Model Evaluation", "Five models compared on the same domain-grouped split. All numbers "
                   "are read from outputs/reports, produced by train_eval.py.", "Comparative analysis")
    scopes = [s for s in ("host", "full") if (REPORTS / f"benchmark_{s}.csv").exists()]
    if not scopes:
        st.info("No benchmark found. Run `python train_eval.py`.")
        live_test_section()
        return
    scope = st.segmented_control("Feature scope", scopes, default=scopes[0], key="eval_scope",
                                 format_func=lambda s: {"host": "Host-name features (deployed)",
                                                        "full": "Full-URL features (shortcut check)"}[s]) or scopes[0]
    if scope == "full":
        st.warning("Full-URL scores are inflated by a dataset shortcut (all legitimate PhiUSIIL URLs are "
                   "https://www.<domain>). The host-feature results are the headline.", icon=":material/info:")
    raw = pd.read_csv(REPORTS / f"benchmark_{scope}.csv")
    df = pd.DataFrame({"Model": raw["Model"]})
    for c in raw.columns[1:]:
        df[c] = raw[c].map(_mean)
    best = lambda c, low=False: df.loc[(df[c].idxmin() if low else df[c].idxmax()), "Model"]  # noqa: E731
    lat = "Latency ms/URL (single, end-to-end)"
    try:
        _rule_winner = json.loads((REPORTS / "run_info.json").read_text(encoding="utf-8"))["deployed"].get("rule_winner")
    except (OSError, ValueError, KeyError, AttributeError):
        _rule_winner = None
    ui.kpi_tiles([
        {"label": "Best test recall", "value": f"{df['Test Recall'].max():.3f}", "note": best("Test Recall"),
         "tone": "accent"},
        {"label": "Best test F1", "value": f"{df['Test F1'].max():.3f}", "note": best("Test F1"), "tone": "accent"},
        {"label": "Best test ROC-AUC", "value": f"{df['Test ROC-AUC'].max():.3f}", "note": best("Test ROC-AUC"),
         "tone": "accent"},
        {"label": "Fastest single URL", "value": f"{df[lat].min():.2f} ms", "note": best(lat, low=True),
         "tone": "accent"},
        {"label": "Deployed model", "value": sch["model_name"],
         "note": f"{sch['scope']} scope" + ("" if not _rule_winner or _rule_winner == sch["model_name"]
                                            else f"; F2 rule picked {_rule_winner}")}])

    ui.section("Side-by-side comparison")
    pct = lambda name: st.column_config.ProgressColumn(name, min_value=0.0, max_value=1.0, format="%.3f")  # noqa: E731
    cols = ["Model", "Test Accuracy", "Test Precision", "Test Recall", "Test F1", "Test ROC-AUC", "CV Recall",
            "CV F2", lat, "Latency ms/URL (batch, model only)"]
    st.dataframe(df[cols], hide_index=True, column_config={
        **{c: pct(c.replace("Test ", "")) for c in cols[1:6]}, "CV Recall": pct("CV recall (mean)"),
        "CV F2": pct("CV F2"), lat: st.column_config.NumberColumn("ms/URL single", format="%.2f"),
        "Latency ms/URL (batch, model only)": st.column_config.NumberColumn("ms/URL batch", format="%.4f")})
    st.caption("CV values are means over 5 domain-grouped folds (the CSV keeps the ± standard deviation). Test "
               "values come from the untouched hold-out set. Latency was measured on the training machine.")

    c1, c2 = st.columns(2, gap="large")
    with c1:
        st.markdown("**Test metrics by model**")
        fig = go.Figure()
        for i, m in enumerate(["Test Recall", "Test F1", "Test ROC-AUC"]):
            fig.add_scatter(x=df[m], y=df["Model"], mode="markers", name=m.replace("Test ", ""),
                            marker=dict(size=12, color=ch.series(i), line=dict(width=2, color=ch.INK[ch.mode()]["surface"])),
                            hovertemplate="%{y}: %{x:.3f}<extra>" + m + "</extra>")
        ch.style(fig, 300, x_title="score on hold-out test set")
        ch.show(fig, key="dot_metrics")
        st.caption("Dot plot, because the models differ by a few hundredths. The axis is zoomed to the data.")
    with c2:
        st.markdown("**Prediction time per URL (single, end-to-end)**")
        fig = go.Figure(go.Bar(x=df[lat], y=df["Model"], orientation="h",
                               marker_color=[ch.model_color(m) for m in df["Model"]],
                               text=[f"{v:.2f} ms" for v in df[lat]], textposition="outside", cliponaxis=False,
                               hovertemplate="%{y}: %{x:.2f} ms<extra></extra>"))
        ch.style(fig, 300, x_title="milliseconds", legend=False)
        fig.update_yaxes(autorange="reversed")
        ch.show(fig, key="latency")
        st.caption("Random Forest's single-URL time is inflated by its n_jobs=-1 setting.")

    fi = REPORTS / f"feature_importance_{scope}.csv"
    if fi.exists():
        st.markdown("**Top 15 features (permutation importance, deployed model)**")
        imp = pd.read_csv(fi).head(15).iloc[::-1]
        fig = go.Figure(go.Bar(x=imp["importance_mean"], y=imp["feature"], orientation="h",
                               marker_color=ch.series(0),
                               error_x=dict(type="data", array=imp["importance_std"], color=ch.INK[ch.mode()]["muted"]),
                               hovertemplate="%{y}: %{x:.4f}<extra></extra>"))
        ch.style(fig, 420, x_title="drop in score when the feature is shuffled", legend=False)
        ch.show(fig, key="importance")

    ui.section("Report figures (300 DPI, from train_eval.py)")
    tabs = st.tabs(["ROC curves", "Confusion matrices", "Recall per CV fold", "Metric bars", "Host vs full URL"])
    figs = [f"roc_curves_{scope}.png", f"confusion_matrices_{scope}.png", f"cv_recall_folds_{scope}.png",
            f"metric_comparison_{scope}.png", "scope_comparison.png"]
    for t, name in zip(tabs, figs):
        with t:
            f = CHARTS / name
            if f.exists():
                st.image(str(f), caption=name, width=820)
            else:
                st.caption(f"{name} not found.")
    hyp = REPORTS / "hypothesis_tests.md"
    if hyp.exists():
        with st.expander("Hypothesis tests", icon=":material/functions:"):
            st.markdown(hyp.read_text(encoding="utf-8"))
    dr = ROOT / "data" / "processed" / "data_report.json"
    if not dr.exists():                       # copy kept with the committed outputs
        dr = REPORTS / "data_report.json"
    if dr.exists():
        with st.expander("Data cleaning, leakage and shortcut audit", icon=":material/fact_check:"):
            st.json(json.loads(dr.read_text(encoding="utf-8")))
    evasion_section(key="eval")
    if not PUBLIC_DEMO:
        live_test_section()


SHORT_NAMES = {"Logistic Regression": "LR", "Decision Tree": "DT", "Random Forest": "RF", "SVM (RBF)": "SVM",
               "XGBoost": "XGB"}


def evasion_section(key: str) -> None:
    """Adversarial-evasion test results (objective O8), read from outputs/reports."""
    ui.section("Adversarial-evasion test (objective O8)")
    f = REPORTS / f"evasion_{sch['scope']}.csv"
    if not f.exists():
        st.caption("No evasion results yet. Run `python train_eval.py`.")
        return
    ev = pd.read_csv(f)
    st.caption("Known phishing URLs from the hold-out test set were rewritten the way an attacker could "
               "(offline text edits; nothing was opened or fetched). The chart shows the share each model still "
               "detects after the rewrite. A low bar means that trick fools the model.")
    perts = list(dict.fromkeys(ev["perturbation"]))
    labels = {p: ev.loc[ev["perturbation"] == p, "description"].iloc[0] for p in perts}
    fig = go.Figure()
    for m in dict.fromkeys(ev["model"]):
        g = ev[ev["model"] == m].set_index("perturbation").reindex(perts)
        fig.add_bar(y=[labels[p] for p in perts], x=g["recall_rewritten"], name=m, orientation="h",
                    marker_color=ch.model_color(m),
                    customdata=g[["recall_original", "n"]].to_numpy(),
                    hovertemplate=m + ": %{x:.1%} still detected (before: %{customdata[0]:.1%}, "
                                  "n=%{customdata[1]})<extra></extra>")
    ch.style(fig, 120 + 70 * len(perts), x_title="share of phishing URLs still detected after the rewrite")
    fig.update_xaxes(range=[0, 1], tickformat=".0%")
    fig.update_yaxes(autorange="reversed")
    ch.show(fig, key=f"evasion_{key}")
    wide = ev.pivot_table(index="description", columns="model", values="recall_rewritten", sort=False)
    before = ev.groupby("description", sort=False)["recall_original"].mean().rename("Before (mean)")
    n = ev.groupby("description", sort=False)["n"].first().rename("URLs")
    tbl = pd.concat([n, before, wide], axis=1).reset_index().rename(columns={"description": "Rewrite"})
    st.dataframe(tbl, hide_index=True, width="stretch", column_config={
        "Rewrite": st.column_config.TextColumn("Rewrite", width="large"),
        "URLs": st.column_config.NumberColumn("URLs", width="small"),
        "Before (mean)": st.column_config.NumberColumn("Before", format="percent", width="small",
                                                       help="Mean detection rate of the five models before the rewrite"),
        **{c: st.column_config.NumberColumn(SHORT_NAMES.get(c, c), format="percent", width="small",
                                            help=f"{c}: share still detected after the rewrite")
           for c in tbl.columns if c not in ("Rewrite", "URLs", "Before (mean)")}})
    st.caption("Lexical models only see the text of the URL, so an attacker who avoids the properties they "
               "rely on can slip past them. This is why the app combines the model with threat feeds, and why "
               "the report lists adversarial evasion as a limitation. The rewritten URLs are hypothetical.")


def live_test_section():
    ui.section("Live test against current feeds")
    st.caption("Scores fresh phishing-feed URLs and popular-site home pages with the ML model only (feed "
               "matching off, so the feed is not tested against itself). Domains used in training are "
               "excluded when data/processed/train.csv is present.")
    lt = REPORTS / "live_test.json"
    if lt.exists():
        rep = json.loads(lt.read_text(encoding="utf-8"))
        ui.kpi_tiles([
            {"label": "Recall on feed phishing", "value": f"{rep['recall_on_feed_phishing']:.1%}", "tone": "accent"},
            {"label": "False alarms on popular sites", "value": f"{rep['false_positive_rate_on_popular']:.1%}",
             "tone": "review"},
            {"label": "Precision (1:1 mix)", "value": f"{rep['precision']:.1%}", "tone": "accent"},
            {"label": "Last run (UTC)", "value": rep.get("generated_utc", "n/a")[:10],
             "note": f"{rep.get('phishing_urls', '?')} + {rep.get('legit_homepages', '?')} URLs"}])
    c1, c2 = st.columns([1, 3], vertical_alignment="bottom")
    n_live = c1.number_input("URLs per class", 100, 10000, 1000, 100)
    if c2.button("Run live test", icon=":material/play_arrow:"):
        tr = ROOT / "data" / "processed" / "train.csv"
        excl = set(pd.read_csv(tr, usecols=["group"])["group"]) if tr.exists() else set()
        try:
            with st.spinner("Scoring feed URLs..."):
                rep = live_test(bundle, intel_store, int(n_live), int(n_live), excl)
            lt.write_text(json.dumps(rep, indent=2), encoding="utf-8")
            for c in rep["caveats"]:
                st.caption("• " + c)
            st.rerun()
        except SystemExit as exc:
            st.error(str(exc))


# ================================================================ page: compare models
def _use_compare_preset() -> None:
    choice = st.session_state.get("cmp_preset")
    if choice:
        st.session_state["cmp_input"] = PRESETS[choice]
        st.session_state["cmp_run"] = PRESETS[choice]


def compare_models(raw: str, bundles: dict, threshold: float) -> tuple[dict, list[dict]]:
    """Score one URL with every model. Returns (sanitised info, one row per model)."""
    s = sanitize_url(raw.strip())
    u = refang(raw.strip())
    rows = []
    for name, b in bundles.items():
        t0 = time.perf_counter()
        p = float(b.predict_proba([u])[0])           # feature extraction + scaling + model, as in the app
        ms = (time.perf_counter() - t0) * 1000
        phishing = p >= threshold
        tm = b.schema.get("test_metrics", {})
        rows.append({"Model": name, "Verdict": "Phishing" if phishing else "Legitimate",
                     "P(phishing)": round(p, 4), "Confidence": round(p if phishing else 1 - p, 4),
                     "Prediction time (ms)": round(ms, 2), "Deployed": bool(b.schema.get("deployed")),
                     "Test recall": tm.get("recall"), "Test F1": tm.get("f1")})
    return {"safe_url": s.safe_url, "root_domain": s.root_domain}, rows


def page_compare():
    ui.page_header("Compare Models", "Score one URL with all five machine-learning models trained in the "
                   "comparative study, side by side: each model's verdict, its confidence and how long it took. "
                   "The URL is analysed as text only and is never opened.", "Comparative analysis")
    bundles = get_compare_bundles()
    if not bundles:
        st.info("No comparison models found in outputs/models/compare. Run `python train_eval.py`.")
        return
    st.pills("Samples (text only, never opened)", list(PRESETS), key="cmp_preset", on_change=_use_compare_preset)
    with st.form("compare", border=True):
        st.text_input("URL to compare", key="cmp_input", placeholder="hxxp://paypal.com.secure-login[.]xyz/verify")
        go_ = st.form_submit_button("Compare all models", type="primary", icon=":material/compare_arrows:")
    if go_ and st.session_state.get("cmp_input", "").strip():
        st.session_state["cmp_run"] = st.session_state["cmp_input"].strip()
    raw = st.session_state.pop("cmp_run", None)
    if raw:
        try:
            info, rows = compare_models(raw, bundles, threshold)
            st.session_state["cmp_result"] = (info, rows, threshold)
        except (UnsafeInputError, ValueError) as exc:
            st.session_state.pop("cmp_result", None)
            st.error(f"Could not analyse this input: {exc}", icon=":material/error:")
    res = st.session_state.get("cmp_result")
    if res:
        info, rows, thr = res
        df = pd.DataFrame(rows)
        n_phish = int((df["Verdict"] == "Phishing").sum())
        dep = df[df["Deployed"]]
        ui.render(f"<p class='sg-mono'>{ui.esc(show_url(info['safe_url']))}</p>")
        ui.kpi_tiles([
            {"label": "Models that flag phishing", "value": f"{n_phish} of {len(df)}",
             "tone": "phishing" if n_phish > len(df) / 2 else ("review" if n_phish else "benign")},
            {"label": "Deployed model says", "value": dep["Verdict"].iloc[0] if len(dep) else "n/a",
             "note": dep["Model"].iloc[0] if len(dep) else ""},
            {"label": "Highest P(phishing)", "value": f"{df['P(phishing)'].max():.2f}",
             "note": df.loc[df["P(phishing)"].idxmax(), "Model"]},
            {"label": "Fastest model", "value": f"{df['Prediction time (ms)'].min():.2f} ms",
             "note": df.loc[df["Prediction time (ms)"].idxmin(), "Model"]},
            {"label": "Decision threshold", "value": f"{thr:.2f}", "note": "set in the sidebar"}])
        c1, c2 = st.columns([5, 3], gap="large")
        with c1:
            show = df.drop(columns=["Test recall", "Test F1"]).assign(Model=[m + ("  (deployed)" if d else "") for m, d in zip(df["Model"], df["Deployed"])])
            st.dataframe(show.drop(columns=["Deployed"]), hide_index=True, width="stretch", column_config={
                "Model": st.column_config.TextColumn("Model", width="medium"),
                "Verdict": st.column_config.TextColumn("Verdict", width="small"),
                "P(phishing)": st.column_config.ProgressColumn("P(phishing)", min_value=0.0, max_value=1.0,
                                                               format="%.3f", width="small"),
                "Confidence": st.column_config.ProgressColumn("Confidence", min_value=0.0, max_value=1.0,
                                                              format="percent", width="small"),
                "Prediction time (ms)": st.column_config.NumberColumn("Time (ms)", format="%.2f", width="small")})
            st.caption("P(phishing) is the model's probability that the URL is phishing. Confidence is the "
                       "probability of the verdict it gave (P(phishing) for a phishing verdict, 1 - P(phishing) "
                       "for a legitimate one). Time covers feature extraction and prediction for this one URL "
                       "on this server; the first call after a restart is slower.")
        with c2:
            fig = go.Figure(go.Bar(x=df["P(phishing)"], y=df["Model"], orientation="h",
                                   marker_color=[ch.model_color(m) for m in df["Model"]],
                                   text=[f"{v:.2f}" for v in df["P(phishing)"]], textposition="outside",
                                   cliponaxis=False, hovertemplate="%{y}: %{x:.3f}<extra></extra>"))
            fig.add_vline(x=thr, line_dash="dash", line_color=ch.INK[ch.mode()]["muted"],
                          annotation_text="threshold", annotation_position="top")
            ch.style(fig, 300, x_title="P(phishing)", legend=False)
            fig.update_layout(margin=dict(t=36))
            fig.update_xaxes(range=[0, 1.12])
            fig.update_yaxes(autorange="reversed")
            ch.show(fig, key="cmp_bar")
        if 0 < n_phish < len(df):
            st.info("The models disagree on this URL. Disagreement usually means the URL sits near the decision "
                    "boundary, so an analyst should review it.", icon=":material/rule:")
    else:
        st.caption("Results appear here: one row per model with its verdict, confidence and prediction time.")

    ui.section("How the five models compare overall")
    bench = REPORTS / f"benchmark_{sch['scope']}.csv"
    if bench.exists():
        raw_b = pd.read_csv(bench)
        cols = ["Model", "Test Accuracy", "Test Precision", "Test Recall", "Test F1", "Test ROC-AUC",
                "Latency ms/URL (single, end-to-end)"]
        st.dataframe(raw_b[[c for c in cols if c in raw_b.columns]], hide_index=True, width="stretch")
        st.caption("Hold-out test set, same data, same features and same preprocessing for every model. "
                   "Full charts and statistical tests are on the Model Evaluation page.")
    evasion_section(key="cmp")


# ================================================================ page: feeds
def feed_state(f: dict, refresh_hours: int) -> tuple[str, str, str]:
    """(label, tone, icon) for one feed's health."""
    if not f["enabled"]:
        return "Off", "stale", "minus"
    if f["ok"] is None:
        return "Not downloaded", "stale", "clock"
    if not f["ok"]:
        return "Update failed", "phishing", "x-octagon"
    age = (pd.Timestamp.now(tz="UTC") - pd.Timestamp(f["last_update_utc"])).total_seconds() / 3600
    if age > refresh_hours:
        return f"Stale ({age:.0f} h old)", "review", "clock"
    return "Healthy", "benign", "check"


FEED_COVERS = {"popular": "Popular-sites list (lowers false alarms)", "phishing": "Known phishing / malicious list"}


def _fetch_on_enable(feed_name: str, key: str) -> None:
    """Toggle callback: save the switch; a feed switched on is downloaded straight away."""
    feeds = intel_store.feeds()
    for f in feeds:
        if f.name == feed_name:
            f.enabled = bool(st.session_state[key])
    intel_store.save_feeds(feeds)
    if st.session_state[key]:
        st.session_state["_fetch_feed"] = feed_name


def _set_provider(name: str, key: str) -> None:
    p = next(x for x in ext_store.providers() if x.name == name)
    p.enabled = bool(st.session_state[key])
    ext_store.save_one(p)


def provider_state(p) -> tuple[str, str, str]:
    if not p.enabled:
        return "Off", "stale", "minus"
    if not ext_store.is_ready(p):
        return "Needs " + SETUP[p.name]["key_label"].split(" (")[0], "review", "alert"
    return "Ready", "benign", "check"


def _service_health(token: str) -> dict | None:
    import urllib.request
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{st.get_option('server.port')}/api/soclite/health",
                                     headers={"X-SOCLite-Token": token})
        with urllib.request.urlopen(req, timeout=1.0) as r:
            return json.loads(r.read())
    except Exception:
        return None


def browser_extension_section() -> None:
    ui.section("Browser extension")
    st.caption("The SOC-Lite Phishing Guard extension (Chrome, Edge, Brave) asks this app about each page you "
               "open and shows a warning page before a flagged site loads. It uses the app's own port; addresses "
               "go only to 127.0.0.1, and online reputation services are not used for browsing checks.")
    cfg = browser_api.load_config(BROWSER_CONFIG)
    h = _service_health(cfg.token)
    c1, c2 = st.columns([1, 2], gap="large")
    with c1:
        if h is None:
            st.html(ui.badge("Extension endpoint off", "stale", "minus"))
            st.caption("The app was started without it. Start the app with run.bat, or "
                       "`streamlit run serve.py` instead of app.py.")
        elif h.get("token_ok"):
            st.html(ui.badge("Extension endpoint on", "benign", "check"))
            st.caption(f"127.0.0.1:{st.get_option('server.port')}/api/soclite, model {h.get('model', '')}.")
        else:
            st.html(ui.badge("Token mismatch", "review", "alert"))
            st.caption("Restart the app so it reads the current settings file.")
        st.markdown("**Access token** (paste it into the extension's settings)")
        st.code(cfg.token, language=None)
        st.caption("Install: open chrome://extensions (or edge://extensions), switch on Developer mode, click "
                   "Load unpacked and choose the browser_extension folder. Details in docs/BROWSER_EXTENSION.md.")
    with c2:
        with st.form("browser_cfg", border=True):
            thr = st.slider("Warn on ML-only detections at or above", 0.50, 0.99, float(cfg.warn_ml_threshold),
                            0.01, help="Threat-feed matches always warn. The model alone has a high false-alarm "
                                       "rate on popular sites (29.5% in the live test), so a high bar is the "
                                       "default.")
            review = st.toggle("Also warn on 'needs review' and lower-score detections", value=cfg.warn_on_review,
                               help="Shows a softer caution page.")
            log_all = st.toggle("Log every checked page, not only flagged ones", value=cfg.log_all,
                                help="Off keeps the audit log from becoming a browsing history.")
            trusted = st.text_area("Trusted domains (one per line, never checked)",
                                   "\n".join(cfg.trusted_domains), height=90)
            if st.form_submit_button("Save extension settings", type="primary", icon=":material/save:"):
                cfg.warn_ml_threshold, cfg.warn_on_review, cfg.log_all = float(thr), bool(review), bool(log_all)
                cfg.trusted_domains = sorted({d.strip().lower().lstrip(".") for d in trusted.splitlines()
                                              if d.strip()})
                browser_api.save_config(BROWSER_CONFIG, cfg)
                st.success("Saved. Applies from the next page you open.")


def page_feeds():
    ui.page_header("Threat Intelligence", "Two kinds of sources sit next to the ML score. Free feeds are list "
                   "files downloaded to this computer and matched offline. API integrations ask an online "
                   "service about the root domain, and need your own key. No URL is ever opened. Check each "
                   "provider's terms of use.", "Threat intelligence")
    if st.session_state.get("_fetch_feed"):
        name = st.session_state.pop("_fetch_feed")
        with st.spinner(f"Downloading the latest {name} list (large lists can take a minute)..."):
            r = intel_store.refresh(name)
        (st.success if r["ok"] else st.error)(
            f"{name}: {r['entries']:,} entries" + (f" | {r['error']}" if r["error"] else ""),
            icon=":material/download_done:" if r["ok"] else ":material/error:")
    status = intel_store.status()
    cfg = {f.name: f for f in intel_store.feeds()}
    states = [feed_state(f, cfg[f["feed"]].refresh_hours) for f in status]
    providers = ext_store.providers()
    ui.kpi_tiles([
        {"label": "Free feeds on", "value": f"{sum(f['enabled'] for f in status)} of {len(status)}"},
        {"label": "Indicators loaded", "value": f"{sum(f['entries'] for f in status if f['enabled']):,}"},
        {"label": "API services ready", "value": f"{len(ext_store.ready())} of {len(providers)}",
         "tone": "accent"},
        {"label": "Need attention", "value": str(sum(s[1] in ("review", "phishing") for s in states)
                                                 + sum(provider_state(p)[1] == "review" for p in providers)),
         "tone": "review"},
        {"label": "Scoring mode", "value": mode, "tone": "accent"}])

    ui.section("Checker catalogue")
    st.caption("Every source the app can use. Free feeds need no account. API integrations need a key from the "
               "provider; the key is stored only on this computer.")
    cat = [{"Source": f["feed"], "Access": "Free, no key", "Covers": FEED_COVERS[f["kind"]],
            "How it is used": "Offline list match", "Status": st_[0]}
           for f, st_ in zip(status, states)]
    cat += [{"Source": p.name, "Access": "API key" if SETUP[p.name]["key_required"] else "API, key optional",
             "Covers": SETUP[p.name]["covers"],
             "How it is used": "Online lookup: " + ("stripped URL" if p.send == "url" else
                                                     ("IP only" if p.name == "AbuseIPDB" else "root domain")),
             "Status": provider_state(p)[0]} for p in providers]
    st.dataframe(pd.DataFrame(cat), hide_index=True, width="stretch", height=38 + 35 * len(cat),
                 column_config={"Source": st.column_config.TextColumn(width="medium"),
                                "Access": st.column_config.TextColumn(width="small"),
                                "Covers": st.column_config.TextColumn(width="medium"),
                                "How it is used": st.column_config.TextColumn(width="medium"),
                                "Status": st.column_config.TextColumn(width="small")})

    if PUBLIC_DEMO:
        st.info("This is the public demo, so feed settings, API keys and the browser-extension connection "
                "cannot be changed here. Run the app on your own computer to configure them.",
                icon=":material/lock:")
        return

    ui.section("Free feeds (no key needed)")
    st.caption("Switching a feed on downloads its latest list straight away. A switched-off feed keeps its "
               "downloaded copy but is not used for matching or updates.")
    for i, (row, (label, tone, ic)) in enumerate(zip(status, states)):
        with st.container(border=True):
            c = st.columns([0.7, 3, 2, 1.4, 2], vertical_alignment="center")
            key = f"feed_on_{i}_{row['feed']}_{int(bool(row['enabled']))}"
            c[0].toggle(f"Use {row['feed']}", value=bool(row["enabled"]), key=key, label_visibility="collapsed",
                        on_change=_fetch_on_enable, args=(row["feed"], key))
            c[1].html(f"<div><strong>{ui.esc(row['feed'])}</strong><br>"
                      f"<span class='sg-card-note'>{ui.esc(FEED_COVERS[row['kind']])}</span></div>")
            c[2].html(ui.badge(label, tone, ic))
            c[3].html(f"<div class='sg-mono'>{row['entries']:,}<br><span class='sg-card-note'>entries</span></div>")
            c[4].html(f"<div class='sg-mono' style='font-size:0.85rem'>{ui.esc(row['last_update_utc'] or 'never')}"
                      f"<br><span class='sg-card-note'>last update (UTC)</span></div>")
            if cfg[row["feed"]].notes:
                st.caption(cfg[row["feed"]].notes)
            if row["ok"] is False and row["error"]:
                st.caption("Last error: " + row["error"][:200])

    ui.section("API integrations (key needed)")
    st.caption("Switch a service on to see what it needs. Checks run only for single-URL inspections in Hybrid "
               "mode, never for batch scans, and answers are cached for 24 hours. Keys are saved in plain text "
               f"in config/{EXT_CONFIG.name} on this computer, which git ignores. A key can also come from the "
               "environment variable shown, which keeps it out of the file.")
    for i, p in enumerate(providers):
        info = SETUP[p.name]
        label, tone, ic = provider_state(p)
        with st.container(border=True):
            c = st.columns([0.7, 5, 2], vertical_alignment="center")
            key = f"prov_on_{i}_{int(p.enabled)}"
            c[0].toggle(f"Use {p.name}", value=p.enabled, key=key, label_visibility="collapsed",
                        on_change=_set_provider, args=(p.name, key))
            c[1].html(f"<div><strong>{ui.esc(p.name)}</strong><br>"
                      f"<span class='sg-card-note'>{ui.esc(info['covers'])}</span></div>")
            c[2].html(ui.badge(label, tone, ic))
            if not p.enabled:
                continue
            st.markdown(f"**What you need:** {info['key_label']}. {info['where']}")
            st.caption(f"Limits: {info['limits']}  Sign-up page: {info['signup']}")
            with st.form(f"prov_form_{i}", border=False):
                f1, f2 = st.columns([2, 1])
                env_key = os.environ.get(info["env"], "")
                new_key = f1.text_input(
                    info["key_label"], type="password", key=f"prov_key_{i}",
                    placeholder="saved (leave empty to keep)" if p.api_key else
                    ("taken from " + info["env"] if env_key else "paste your key"),
                    help=f"Or set the environment variable {info['env']} before starting the app.")
                if info["url_option"]:
                    send = f2.radio("Send to the service", ["Root domain only", "Privacy-stripped URL"],
                                    index=1 if p.send == "url" else 0, key=f"prov_send_{i}",
                                    help="Root domain only is the private default. The URL gives more exact "
                                         "answers but tells the service which page you are looking at.")
                else:
                    send = "Privacy-stripped URL" if p.send == "url" else "Root domain only"
                    f2.caption("Sends: " + ("the privacy-stripped URL (the service needs it)" if p.send == "url"
                                            else "the IP address, only when the host is an IP"))
                b1, b2, b3 = st.columns(3)
                save = b1.form_submit_button("Save and test", type="primary", icon=":material/network_check:")
                clear = b2.form_submit_button("Remove saved key", icon=":material/key_off:",
                                              disabled=not p.api_key)
            if save or clear:
                p.api_key = "" if clear else (new_key.strip() or p.api_key)
                if info["url_option"]:
                    p.send = "url" if send == "Privacy-stripped URL" else "domain"
                ext_store.save_one(p)
                if clear:
                    st.info("Saved key removed.")
                elif not ext_store.is_ready(p):
                    st.warning(f"Saved, but {p.name} needs its {info['key_label']} before it can be used.")
                else:
                    with st.spinner(f"Testing {p.name} with a harmless example lookup..."):
                        r = ext_store.test(p.name)
                    if r.status in ("error", "skipped"):
                        st.error(f"{p.name} test failed: {r.summary}", icon=":material/error:")
                    else:
                        st.success(f"{p.name} answered: {r.summary} The service is ready.",
                                   icon=":material/check_circle:")

    browser_extension_section()

    ui.section("Update feeds")
    names = [f.name for f in intel_store.feeds()]
    c1, c2 = st.columns(2, gap="large")
    with c1:
        pick = st.selectbox("Feed", names)
        b1, b2 = st.columns(2)
        if b1.button("Download now", icon=":material/download:"):
            with st.spinner(f"Downloading {pick} (large lists can take a minute)..."):
                r = intel_store.refresh(pick)
            (st.success if r["ok"] else st.error)(
                f"{pick}: {r['entries']:,} entries" + (f" | {r['error']}" if r["error"] else ""))
        if b2.button("Update all that are due", icon=":material/sync:"):
            with st.spinner("Downloading..."):
                for r in intel_store.refresh_due():
                    (st.success if r["ok"] else st.error)(
                        f"{r['feed']}: {r['entries']:,} entries" + (f" | {r['error']}" if r["error"] else ""))
    with c2:
        up_feed = st.selectbox("Load a downloaded file into", names, key="up_feed")
        up_file = st.file_uploader("Feed file (txt, csv or zip)", type=["txt", "csv", "zip"], key="feed_file",
                                   help="Use this when your network blocks a feed: download it in a browser first.")
        if up_file is not None and st.button("Load file", icon=":material/upload:"):
            r = intel_store.ingest_bytes(up_feed, up_file.getvalue())
            st.success(f"{up_feed}: {r['entries']:,} entries loaded from upload.")

    with st.expander("Feed settings (URLs, formats, add your own feed)", icon=":material/tune:"):
        cfg_df = pd.DataFrame([vars(f) for f in intel_store.feeds()])
        edited = st.data_editor(
            cfg_df, num_rows="dynamic", hide_index=True, key="feed_editor",
            column_config={
                "kind": st.column_config.SelectboxColumn("kind", options=["phishing", "popular"], required=True),
                "fmt": st.column_config.SelectboxColumn(
                    "format", options=["lines", "rank_csv", "csv"], required=True,
                    help="lines = one URL per line; rank_csv = rank,domain; csv = CSV with a header, read the "
                         "column named in 'column'"),
                "column": st.column_config.TextColumn("column", help="Only for format csv, e.g. url or Domain"),
                "enabled": st.column_config.CheckboxColumn("enabled"),
                "refresh_hours": st.column_config.NumberColumn("refresh (h)", min_value=1, step=1),
                "top_n": st.column_config.NumberColumn("top N", min_value=1, step=1000),
            })
        if st.button("Save feed settings", type="primary", icon=":material/save:"):
            try:
                feeds = []
                for r in edited.to_dict("records"):
                    if not str(r.get("name") or "").strip():
                        continue
                    top_n = r.get("top_n")
                    col = r.get("column")
                    feeds.append(FeedConfig(
                        name=str(r["name"]).strip(), url=str(r["url"]).strip(), kind=r["kind"],
                        fmt=r["fmt"], enabled=bool(r["enabled"]),
                        refresh_hours=int(r.get("refresh_hours") or 24),
                        top_n=None if pd.isna(top_n) else int(top_n), notes=str(r.get("notes") or ""),
                        column=(str(col).strip() or None) if col and not pd.isna(col) else None))
                intel_store.save_feeds(feeds)
                st.success(f"Saved {len(feeds)} feeds to {FEEDS_CONFIG.name}.")
            except (ValueError, KeyError) as exc:
                st.error(f"Not saved: {exc}")


# ================================================================ page: dashboard
SIGNAL_LABELS = {
    "has_ipv4": "IP address host", "has_ipv6": "IP address host", "count_at": "'@' in URL",
    "brand_impersonation": "Brand in wrong domain", "has_punycode": "Punycode host",
    "suspicious_keyword_count": "Lure words", "is_shortener": "URL shortener", "is_hosting_platform": "Free hosting",
    "risky_tld": "Risky TLD", "subdomain_count": "Many subdomains", "nonstandard_port": "Unusual port",
    "hostname_entropy": "Random-looking domain", "url_length": "Long URL", "double_slash_in_path": "'//' redirect"}
RANGES = {"24 h": pd.Timedelta(hours=24), "7 days": pd.Timedelta(days=7), "30 days": pd.Timedelta(days=30),
          "All": None}


def _url_parts(u: str):
    try:
        return parse_url(u)
    except ValueError:
        return None


def page_dashboard():
    ui.page_header("Security Overview", "All scans from the local audit log, the deployed model and threat-feed "
                   "health. Static analysis only: submitted URLs are never opened.", "SOC-Lite Phishing URL Analyst")
    rng = st.segmented_control("Time range", list(RANGES), default="All", key="dash_range") or "All"
    scans = all_scans(DB_PATH)
    scans["ts"] = pd.to_datetime(scans["ts_utc"], utc=True)
    if RANGES[rng] is not None:
        scans = scans[scans["ts"] >= pd.Timestamp.now(tz="UTC") - RANGES[rng]]
    ok = scans[scans["verdict"] != "error"].copy()
    ok["verdict_source"] = ok["verdict_source"].fillna("ml")
    # Scans logged before the ML verdict was stored: derive it from the score and the current threshold.
    derived = ok["ml_verdict"].isna() & ok["phishing_probability"].notna()
    ok.loc[derived, "ml_verdict"] = (ok.loc[derived, "phishing_probability"] >= threshold).map(
        {True: "phishing", False: "benign"})
    n = len(ok)
    counts = ok["verdict"].value_counts()
    flagged_n = int(counts.get("phishing", 0) + counts.get("review", 0))
    changed = ok[ok["ml_verdict"].notna() & (ok["ml_verdict"] != ok["verdict"])]
    near = ok[(ok["phishing_probability"] - threshold).abs() <= 0.10]
    st.session_state["dashboard_total"] = n
    ui.kpi_tiles([
        {"label": "URLs scanned", "value": f"{n:,}", "note": f"{len(scans) - n} invalid inputs"},
        {"label": "Phishing", "value": f"{int(counts.get('phishing', 0)):,}", "tone": "phishing"},
        {"label": "Suspicious", "value": f"{int(counts.get('review', 0)):,}", "tone": "review"},
        {"label": "Benign", "value": f"{int(counts.get('benign', 0)):,}", "tone": "benign"},
        {"label": "Flagged rate", "value": f"{flagged_n / n:.1%}" if n else "n/a"},
        {"label": "Changed by hybrid", "value": f"{len(changed):,}", "tone": "feed",
         "note": "verdicts that feeds or services changed"},
        {"label": "Review queue", "value": f"{near['safe_url'].nunique():,}", "tone": "review",
         "note": "scores within 10 points of the threshold"}])

    if n == 0:
        st.info("No scans in this time range. Use Test a URL or Batch Scanner and the charts will appear here.",
                icon=":material/insights:")
    else:
        ink = ch.INK[ch.mode()]
        seq = [[0, ink["surface"]], [1, ch.series(0)]]
        ok["date"] = ok["ts"].dt.date.astype(str)
        flagged = ok[ok["verdict"].isin(["phishing", "review"])]
        c1, c2 = st.columns([1.6, 1], gap="large")
        with c1:
            st.markdown("**Verdicts per day**")
            daily = ok.groupby(["date", "verdict"]).size().reset_index(name="n")
            fig = go.Figure()
            for v in ("phishing", "review", "benign"):
                d = daily[daily["verdict"] == v]
                fig.add_bar(x=d["date"], y=d["n"], name=ui.VERDICT[v]["label"], marker_color=ch.STATUS[v],
                            hovertemplate="%{x}: %{y} URLs<extra>" + ui.VERDICT[v]["label"] + "</extra>")
            ch.style(fig, 300, y_title="URLs")
            fig.update_layout(barmode="stack", xaxis_type="category")
            ch.show(fig, key="daily")
        with c2:
            st.markdown("**Who flagged it** (phishing and suspicious)")
            src = flagged["verdict_source"].map(source_text).value_counts()
            fig = go.Figure(go.Bar(x=src.values, y=src.index, orientation="h", marker_color=ch.series(0),
                                   text=src.values, textposition="outside", cliponaxis=False,
                                   hovertemplate="%{y}: %{x}<extra></extra>"))
            ch.style(fig, 300, x_title="URLs", legend=False)
            ch.show(fig, key="sources")

        ui.section("What the hybrid added")
        h1, h2 = st.columns([1, 1.2], gap="large")
        with h1:
            st.markdown("**ML verdict vs final verdict**")
            ml_order, fin_order = ["phishing", "benign"], ["phishing", "review", "benign"]
            m = (ok.dropna(subset=["ml_verdict"]).groupby(["ml_verdict", "verdict"]).size()
                 .unstack(fill_value=0).reindex(index=ml_order, columns=fin_order, fill_value=0))
            fig = go.Figure(go.Heatmap(
                z=m.values, x=[ui.VERDICT[v]["label"] for v in fin_order],
                y=["ML: " + ui.VERDICT[v]["label"] for v in ml_order], colorscale=seq, showscale=False,
                text=m.values, texttemplate="%{text}", textfont=dict(size=15),
                hovertemplate="%{y}, final %{x}: %{z} URLs<extra></extra>", xgap=3, ygap=3))
            ch.style(fig, 230, x_title="Final verdict", legend=False)
            fig.update_yaxes(autorange="reversed")
            ch.show(fig, key="hybrid")
        with h2:
            raised = changed[changed["ml_verdict"] == "benign"]
            lowered = changed[changed["ml_verdict"] == "phishing"]
            st.markdown(f"**{len(raised):,}** URLs the ML model called benign were raised by threat feeds or "
                        f"external services, and **{len(lowered):,}** ML detections were sent to review because "
                        "the domain is on a popular-sites list. The diagonal is where the evidence agreed with "
                        "the ML model.")
            why = changed["verdict_source"].map(source_text).value_counts()
            if len(why):
                ui.key_values([(k, f"{v:,} URLs") for k, v in why.items()])
            if derived.any():
                st.caption(f"{int(derived.sum()):,} older scans had no stored ML verdict; it is derived from "
                           f"their score at the current threshold ({threshold:.2f}).")

        c3, c4 = st.columns([1.6, 1], gap="large")
        with c3:
            st.markdown("**Distribution of ML phishing scores**")
            fig = go.Figure(go.Histogram(x=ok["phishing_probability"].dropna(), xbins=dict(start=0, end=1, size=0.05),
                                         marker_color=ch.series(0), hovertemplate="%{x}: %{y} URLs<extra></extra>"))
            fig.add_vline(x=threshold, line_dash="dash", line_color=ink["text"],
                          annotation_text=f"threshold {threshold:.2f}", annotation_font_color=ink["muted"])
            ch.style(fig, 280, x_title="phishing probability", y_title="URLs", legend=False)
            fig.update_xaxes(range=[0, 1])
            ch.show(fig, key="hist")
        with c4:
            st.markdown("**Threshold what-if**")
            probs = ok["phishing_probability"].dropna()
            t = st.slider("Try a threshold", 0.05, 0.95, float(threshold), 0.05, key="whatif_t",
                          help="Only changes this chart. The threshold used for scoring is in the sidebar.")
            now_n, then_n = int((probs >= threshold).sum()), int((probs >= t).sum())
            ui.kpi_tiles([{"label": f"ML flags at {t:.2f}", "value": f"{then_n:,}",
                           "note": f"{then_n / len(probs):.0%} of scans" if len(probs) else ""},
                          {"label": "Change", "value": f"{then_n - now_n:+,}",
                           "note": f"against {now_n:,} at {threshold:.2f}"}])
            grid = [x / 100 for x in range(5, 100, 5)]
            fig = go.Figure(go.Scatter(x=grid, y=[int((probs >= g).sum()) for g in grid], mode="lines",
                                       line=dict(color=ch.series(0), width=2),
                                       hovertemplate="threshold %{x:.2f}: %{y} flagged<extra></extra>"))
            fig.add_vline(x=t, line_dash="dash", line_color=ink["text"])
            ch.style(fig, 170, x_title="threshold", y_title="flagged", legend=False)
            ch.show(fig, key="whatif")
            st.caption("ML score only; feed and external evidence are not re-run here.")

        ui.section("Threat patterns in flagged URLs")
        p1, p2 = st.columns(2, gap="large")
        with p1:
            st.markdown("**Top risk signals**")
            sig = {}
            for u in flagged["safe_url"]:
                try:
                    for f in {SIGNAL_LABELS.get(r["feature"], r["feature"]) for r in risk_factors(u)}:
                        sig[f] = sig.get(f, 0) + 1
                except ValueError:
                    pass
            if sig:
                ss = pd.Series(sig).sort_values().tail(10)
                fig = go.Figure(go.Bar(x=ss.values, y=ss.index, orientation="h", marker_color=ch.series(1),
                                       text=ss.values, textposition="outside", cliponaxis=False,
                                       hovertemplate="%{y}: %{x} flagged URLs<extra></extra>"))
                ch.style(fig, 300, x_title="flagged URLs", legend=False)
                ch.show(fig, key="signals")
            else:
                st.caption("No rule-based signal fired on the flagged URLs.")
        with p2:
            st.markdown("**Riskiest TLDs** (at least 2 scans)")
            parts = ok["safe_url"].map(_url_parts)
            ok["tld"] = parts.map(lambda p: ("." + p.suffix) if p is not None and p.suffix and not p.ip_version
                                  else None)
            tl = (ok.dropna(subset=["tld"]).assign(flag=lambda d: d["verdict"].isin(["phishing", "review"]))
                  .groupby("tld").agg(scans=("flag", "size"), flagged=("flag", "sum")))
            tl = tl[(tl["scans"] >= 2) & (tl["flagged"] > 0)]
            if len(tl):
                tl["rate"] = tl["flagged"] / tl["scans"]
                tl = tl.sort_values(["flagged", "rate"]).tail(10)
                fig = go.Figure(go.Bar(x=tl["flagged"], y=tl.index, orientation="h", marker_color=ch.series(2),
                                       text=[f"{f}/{s}" for f, s in zip(tl["flagged"], tl["scans"])],
                                       customdata=tl["rate"],
                                       textposition="outside", cliponaxis=False,
                                       hovertemplate="%{y}: %{text} flagged (%{customdata:.0%})<extra></extra>"))
                ch.style(fig, 300, x_title="flagged URLs (label: flagged/scanned)", legend=False)
                ch.show(fig, key="tlds")
            else:
                st.caption("Not enough scans per TLD yet.")

        a1, a2 = st.columns([1.2, 1], gap="large")
        with a1:
            st.markdown("**Activity by day and hour (UTC)**")
            days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            hm = (ok.assign(d=ok["ts"].dt.day_of_week, h=ok["ts"].dt.hour).groupby(["d", "h"]).size()
                  .unstack(fill_value=0).reindex(index=range(7), columns=range(24), fill_value=0))
            fig = go.Figure(go.Heatmap(z=hm.values, x=[f"{h:02d}" for h in range(24)], y=days, colorscale=seq,
                                       showscale=False, xgap=2, ygap=2,
                                       hovertemplate="%{y} %{x}:00: %{z} scans<extra></extra>"))
            ch.style(fig, 250, x_title="hour (UTC)", legend=False)
            fig.update_yaxes(autorange="reversed")
            ch.show(fig, key="activity")
        with a2:
            st.markdown("**External reputation services**")
            ext_rows = []
            for raw_ext in ok["external"].dropna():
                try:
                    ext_rows += json.loads(raw_ext)
                except ValueError:
                    pass
            if ext_rows:
                ed = pd.DataFrame(ext_rows)
                tab = (ed.groupby(["provider", "status"]).size().unstack(fill_value=0)
                       .reindex(columns=["malicious", "suspicious", "clean", "unknown", "error", "skipped"],
                                fill_value=0))
                tab.insert(0, "lookups", tab.sum(axis=1))
                tab.columns = ["Lookups", "Malicious", "Suspicious", "Clean", "Not seen", "Error", "Skipped"]
                tab = tab.loc[:, (tab != 0).any() | tab.columns.isin(["Lookups", "Malicious"])]
                st.dataframe(tab.reset_index().rename(columns={"provider": "Service"}), hide_index=True)
                st.caption("Single-URL inspections only. Cached answers count as lookups.")
            else:
                st.caption("No external lookups in this time range. Switch a service on under Threat "
                           "Intelligence, API integrations.")

        ui.section("Review queue")
        st.caption(f"URLs whose ML score is within 10 points of the threshold ({threshold:.2f}), closest first. "
                   "These are the calls most likely to be wrong, so an analyst should look at them first.")
        if len(near):
            q = (near.assign(gap=(near["phishing_probability"] - threshold).abs()).sort_values("gap")
                 .drop_duplicates("safe_url").head(15))
            st.dataframe(pd.DataFrame({
                "Time (UTC)": q["ts_utc"], URL_COL: q["safe_url"].map(show_url),
                "Verdict": q["verdict"].map(lambda v: ui.VERDICT[v]["label"]),
                "Decided by": q["verdict_source"].map(source_text),
                "ML probability": q["phishing_probability"]}), hide_index=True, column_config={
                    "ML probability": st.column_config.ProgressColumn(min_value=0.0, max_value=1.0,
                                                                      format="percent"),
                    URL_COL: st.column_config.TextColumn(width="large")})
        else:
            st.caption("Nothing close to the threshold.")

        d1, d2 = st.columns([1.6, 1], gap="large")
        with d2:
            st.markdown("**Most-flagged domains**")
            top = (flagged.groupby("root_domain")
                   .agg(detections=("verdict", "size"), max_score=("phishing_probability", "max"))
                   .sort_values("detections", ascending=False).head(8).reset_index())
            top["root_domain"] = top["root_domain"].map(show_url)
            st.dataframe(top, hide_index=True, column_config={
                "root_domain": "Domain", "detections": "Detections",
                "max_score": st.column_config.ProgressColumn("Max score", min_value=0.0, max_value=1.0,
                                                             format="percent")})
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
                                          columns=["Brand", "URLs"]), hide_index=True)
        with d1:
            st.markdown("**Latest detections**")
            latest = flagged.tail(10).iloc[::-1]
            st.dataframe(pd.DataFrame({
                "Time (UTC)": latest["ts_utc"], URL_COL: latest["safe_url"].map(show_url),
                "Verdict": latest["verdict"].map(lambda v: ui.VERDICT[v]["label"]),
                "Decided by": latest["verdict_source"].map(source_text),
                "ML probability": latest["phishing_probability"]}), hide_index=True, column_config={
                    "ML probability": st.column_config.ProgressColumn(min_value=0.0, max_value=1.0, format="percent"),
                    URL_COL: st.column_config.TextColumn(width="large")})
            st.page_link(PAGES["history"], label="Open full scan history", icon=":material/history:")

    m1, m2 = st.columns(2, gap="large")
    with m1:
        ui.section("Deployed model")
        tm = sch.get("test_metrics", {})
        ui.key_values([("Model", sch["model_name"]), ("Features", f"{len(bundle.features)} ({sch['scope']} scope)"),
                       ("Training rows", f"{sch.get('trained_on_rows', 0):,}"),
                       ("Decision threshold", f"{threshold:.2f}"), ("Scoring mode", mode)]
                      + [(f"Test {k.replace('_', '-')}", f"{v:.3f}") for k, v in tm.items()])
    with m2:
        ui.section("Threat-feed health")
        cfg = {f.name: f for f in intel_store.feeds()}
        rows = []
        for f in intel_store.status():
            label, tone, ic = feed_state(f, cfg[f["feed"]].refresh_hours)
            rows.append(f"<li><span>{ui.badge(label, tone, ic)}</span><span><strong>{ui.esc(f['feed'])}</strong>"
                        f" <span class='sg-card-note'>{f['entries']:,} entries, {ui.esc(f['kind'])} list</span>"
                        f"</span></li>")
        ui.render(f"<ul class='sg-list'>{''.join(rows)}</ul>")


# SOCGUARD_DEFAULT_PAGE lets the automated tests open a page other than the dashboard.
_default = os.environ.get("SOCGUARD_DEFAULT_PAGE", "dashboard")
_SPECS = [  # (key, function, title, material icon)
    ("dashboard", page_dashboard, "Dashboard", "space_dashboard"),
    ("test-url", page_inspect, "Test a URL", "search"),
    ("compare", page_compare, "Compare Models", "compare_arrows"),
    ("batch", page_batch, "Batch Scanner", "upload_file"),
    ("history", page_history, "Scan History", "history"),
    ("evaluation", page_evaluation, "Model Evaluation", "monitoring"),
    ("feeds", page_feeds, "Threat Intelligence", "rss_feed"),
]
PAGES = {k: st.Page(fn, title=t, icon=f":material/{ic}:", url_path=k, default=(k == _default))
         for k, fn, t, ic in _SPECS}
pg = st.navigation({"Operations": [PAGES[k] for k in ("dashboard", "test-url", "compare", "batch", "history")],
                    "Model and intel": [PAGES[k] for k in ("evaluation", "feeds")]})
pg.run()
