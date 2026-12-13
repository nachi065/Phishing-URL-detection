"""Offline tests for train_eval.py, model_io.py, audit.py and the Streamlit app.

The end-to-end test trains all five models on a small synthetic sample
(no tuning), so it takes about a minute.
"""

import json
import urllib.error
import urllib.request
import os

import numpy as np
import pytest

import train_eval as te
from socguard import data_pipeline as dp
from socguard.audit import build_ioc_report, log_scans, recent_scans
from socguard.model_io import load_bundle


def test_corrected_ttest_direction_and_correction():
    a, b = [0.95, 0.96, 0.94, 0.95, 0.97], [0.90, 0.91, 0.90, 0.92, 0.91]
    t = te.corrected_resampled_ttest(a, b, n_train=800, n_test=200)
    assert t["mean_diff"] > 0 and t["p_one_sided"] < 0.05 and t["df"] == 4
    # the correction makes the test more conservative than the plain paired t-test
    from scipy import stats
    plain = stats.ttest_rel(a, b, alternative="greater").pvalue
    assert t["p_one_sided"] > plain


def test_mcnemar_counts():
    y = np.array([1, 1, 0, 0, 1, 0])
    a = np.array([1, 1, 0, 0, 0, 0])
    b = np.array([1, 0, 0, 1, 0, 0])
    r = te.mcnemar_exact(y, a, b)
    assert r["a_right_b_wrong"] == 2 and r["a_wrong_b_right"] == 0


def test_grouped_subsample_keeps_groups():
    df, _ = dp.clean_dataset(dp.generate_synthetic(1200, seed=2))
    sub = te.grouped_subsample(df, 300)
    assert len(sub) < len(df)
    full_counts = df.groupby("group").size()
    sub_counts = sub.groupby("group").size()
    assert (sub_counts == full_counts[sub_counts.index]).all()


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    root = tmp_path_factory.mktemp("run")
    data, out = root / "data", root / "outputs"
    dp.build_dataset(sample=True, n_sample=900, out_dir=data)
    te.main(["--data", str(data), "--out", str(out), "--no-tune", "--max-train", "600",
             "--latency-urls", "20", "--importance-rows", "200"])
    return out


def test_train_eval_outputs(trained):
    for scope in ("host", "full"):
        for stem in ("roc_curves", "confusion_matrices", "metric_comparison",
                     "feature_importance", "cv_recall_folds"):
            assert (trained / "charts" / f"{stem}_{scope}.png").exists()
        assert (trained / "reports" / f"benchmark_{scope}.md").exists()
    hyp = json.loads((trained / "reports" / "hypothesis_tests.json").read_text())
    assert {h["scope"] for h in hyp} == {"host", "full"}
    assert (trained / "charts" / "scope_comparison.png").exists()


def test_bundle_roundtrip_and_explain(trained):
    b = load_bundle(trained / "models")
    p = b.predict_proba(["https://www.wikipedia.org/", "http://paypal.com.verify-acct.xyz/login"])
    assert p.shape == (2,) and ((0 <= p) & (p <= 1)).all()
    ex = b.explain("http://paypal.com.verify-acct.xyz/login")
    assert all({"feature", "contribution"} <= set(e) for e in ex)


def test_audit_log_and_ioc(tmp_path):
    rows = [{"safe_url": "http://evil.xyz/REDACTED", "defanged_url": "hxxp://evil[.]xyz/REDACTED",
             "root_domain": "evil.xyz", "verdict": "phishing", "phishing_probability": 0.97},
            {"safe_url": "https://ok.org/", "defanged_url": "hxxps://ok[.]org/",
             "root_domain": "ok.org", "verdict": "benign", "phishing_probability": 0.02}]
    db = tmp_path / "a.db"
    assert log_scans(db, rows, batch_id="b1", mode="batch", model_name="m", model_scope="host") == 2
    assert len(recent_scans(db)) == 2
    rep = build_ioc_report(rows, batch_id="b1", model_name="m", model_scope="host", threshold=0.5)
    assert rep["summary"]["phishing"] == 1 and len(rep["indicators"]) == 1
    assert "[.]" in rep["indicators"][0]["value_defanged"]


def test_streamlit_app_runs(trained, tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("SOCGUARD_OUTPUTS", str(trained))
    monkeypatch.setenv("SOCGUARD_DB", str(tmp_path / "audit.db"))
    monkeypatch.setenv("SOCGUARD_INTEL_DB", str(tmp_path / "intel.db"))
    monkeypatch.setenv("SOCGUARD_FEEDS_CONFIG", str(tmp_path / "feeds.json"))
    monkeypatch.setenv("SOCGUARD_EXT_CONFIG", str(tmp_path / "external_intel.json"))
    monkeypatch.setenv("SOCGUARD_EXT_CACHE", str(tmp_path / "external_cache.json"))
    monkeypatch.setenv("SOCGUARD_BROWSER_CONFIG", str(tmp_path / "browser_api.json"))
    app_path = os.path.join(os.path.dirname(te.__file__), "app.py")
    for page in ("dashboard", "batch", "history", "evaluation", "feeds"):
        monkeypatch.setenv("SOCGUARD_DEFAULT_PAGE", page)
        at = AppTest.from_file(app_path, default_timeout=60)
        at.run()
        assert not at.exception, page
    monkeypatch.setenv("SOCGUARD_DEFAULT_PAGE", "test-url")
    at = AppTest.from_file(app_path, default_timeout=60)
    at.run()
    # defanged input must work: it is refanged before scoring (regression test)
    at.text_input(key="url_input").set_value("hxxp://paypal.com.secure-login[.]xyz/verify?email=a@b.com")
    next(b for b in at.button if "Analyze" in b.label).click().run()
    assert not at.exception
    res = at.session_state["inspect_entry"]["res"]
    assert res["verdict"] in {"phishing", "review", "benign"}
    assert "[.]" in res["defanged_url"] and "a@b.com" not in res["defanged_url"]
    assert any(c.value.startswith("Verdict:") for c in at.caption)
    # default display is plain text (real URL, not a link); the defanged form stays available
    assert any(c.value == "http://paypal.com.secure-login.xyz/verify?email=REDACTED" for c in at.code)
    assert any("How this score was calculated" in m.value for m in at.markdown)
    # the scan is logged and shows on the dashboard and in the history
    monkeypatch.setenv("SOCGUARD_DEFAULT_PAGE", "dashboard")
    at = AppTest.from_file(app_path, default_timeout=60)
    at.run()
    assert not at.exception
    assert at.session_state["dashboard_total"] == 1


def test_live_test_uses_ml_only(trained, tmp_path):
    from socguard.threat_intel import FeedConfig, ThreatIntel, live_test

    ti = ThreatIntel(db_path=tmp_path / "i.db", config_path=tmp_path / "f.json")
    ti.save_feeds([FeedConfig("P", "https://x.invalid/p", "phishing", "lines"),
                   FeedConfig("T", "https://x.invalid/t", "popular", "rank_csv")])
    ti.ingest_bytes("P", b"http://paypal.com.verify.xyz/login\nhttp://192.168.1.5/apple/id\n")
    ti.ingest_bytes("T", b"1,wikipedia.org\n2,bbc.co.uk\n")
    rep = live_test(load_bundle(trained / "models"), ti, 10, 10)
    assert rep["phishing_urls"] == 2 and rep["legit_homepages"] == 2
    assert 0 <= rep["recall_on_feed_phishing"] <= 1


def test_breakdown_adds_up(trained):
    import math

    b = load_bundle(trained / "models")
    for u in ["https://www.wikipedia.org/", "http://paypal.com.verify-acct.xyz/login"]:
        bd = b.breakdown(u)
        if bd["exact"]:
            total = bd["base_value"] + sum(r["contribution"] for r in bd["contributions"])
            assert abs(1 / (1 + math.exp(-total)) - bd["probability"]) < 1e-4
        assert len(bd["contributions"]) == len(b.features)


def test_breakdown_exact_on_committed_xgboost_model():
    import math
    from pathlib import Path

    d = Path(te.__file__).parent / "outputs" / "models"
    if not (d / "model_xgboost.json").exists():
        pytest.skip("committed XGBoost bundle not present")
    bd = load_bundle(d).breakdown("https://secure-login-verify.example-auth.com/signin")
    assert bd["exact"]
    total = bd["base_value"] + sum(r["contribution"] for r in bd["contributions"])
    assert abs(1 / (1 + math.exp(-total)) - bd["probability"]) < 1e-4


def test_app_uses_external_service(trained, tmp_path, monkeypatch):
    """A configured service is called for a single inspection and can raise the verdict."""
    from streamlit.testing.v1 import AppTest

    from socguard import external_intel as ei

    calls = []

    def fake_http(method, url, **kw):
        calls.append(url)
        return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "harmless": 60}}}}

    monkeypatch.setattr(ei, "_http", fake_http)
    for k, v in {"SOCGUARD_OUTPUTS": trained, "SOCGUARD_DB": tmp_path / "a.db", "SOCGUARD_INTEL_DB": tmp_path / "i.db",
                 "SOCGUARD_FEEDS_CONFIG": tmp_path / "f.json", "SOCGUARD_EXT_CONFIG": tmp_path / "e.json",
                 "SOCGUARD_EXT_CACHE": tmp_path / "c.json", "SOCGUARD_BROWSER_CONFIG": tmp_path / "b.json", "SOCGUARD_DEFAULT_PAGE": "test-url"}.items():
        monkeypatch.setenv(k, str(v))
    store = ei.ExternalIntel(tmp_path / "e.json", tmp_path / "c.json")
    vt = next(p for p in store.providers() if p.name == "VirusTotal")
    vt.enabled, vt.api_key = True, "test-key"
    store.save_one(vt)
    at = AppTest.from_file(os.path.join(os.path.dirname(te.__file__), "app.py"), default_timeout=60)
    at.session_state["scoring_mode"] = "Hybrid"
    at.run()
    at.text_input(key="url_input").set_value("https://www.wikipedia.org/wiki/Phishing")
    next(b for b in at.button if "Analyze" in b.label).click().run()
    assert not at.exception
    res = at.session_state["inspect_entry"]["res"]
    assert calls and calls[0].endswith("/domains/wikipedia.org")      # root domain only
    assert res["verdict"] == "phishing" and res["verdict_source"] == "external"
    assert res["external"][0]["provider"] == "VirusTotal"


def test_batch_paste_box(trained, tmp_path, monkeypatch):
    """URLs pasted one per line are scanned; blank and # lines are skipped."""
    from streamlit.testing.v1 import AppTest

    for k, v in {"SOCGUARD_OUTPUTS": trained, "SOCGUARD_DB": tmp_path / "a.db", "SOCGUARD_INTEL_DB": tmp_path / "i.db",
                 "SOCGUARD_FEEDS_CONFIG": tmp_path / "f.json", "SOCGUARD_EXT_CONFIG": tmp_path / "e.json",
                 "SOCGUARD_EXT_CACHE": tmp_path / "c.json", "SOCGUARD_BROWSER_CONFIG": tmp_path / "b.json", "SOCGUARD_DEFAULT_PAGE": "batch"}.items():
        monkeypatch.setenv(k, str(v))
    at = AppTest.from_file(os.path.join(os.path.dirname(te.__file__), "app.py"), default_timeout=60)
    at.run()
    at.text_area(key="batch_text").set_value(
        "hxxp://paypal.com.secure-login[.]xyz/verify\n\n# comment\nhttps://www.wikipedia.org/\nnot a url\n")
    next(b for b in at.button if "Scan pasted" in b.label).click().run()
    assert not at.exception
    res = at.session_state["batch"]["results"]
    assert len(res) == 3 and res[2]["verdict"] == "error"


def test_audit_stores_ml_verdict_and_external(tmp_path):
    from socguard.audit import all_scans, connect, log_scans

    db = tmp_path / "a.db"
    row = {"safe_url": "http://x.example/", "root_domain": "x.example", "verdict": "phishing",
           "phishing_probability": 0.2, "verdict_source": "external", "ml_verdict": "benign",
           "external": [{"provider": "VirusTotal", "status": "malicious", "summary": "s", "sent": "domain"}]}
    log_scans(db, [row], batch_id="b", mode="single", model_name="m", model_scope="host", threshold=0.5)
    df = all_scans(db)
    assert df.loc[0, "ml_verdict"] == "benign" and df.loc[0, "threshold"] == 0.5
    assert json.loads(df.loc[0, "external"]) == [{"provider": "VirusTotal", "status": "malicious"}]
    # an old database without the new columns is upgraded in place
    import sqlite3
    old = tmp_path / "old.db"
    con = sqlite3.connect(old)
    con.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, batch_id TEXT NOT "
                "NULL, mode TEXT NOT NULL, safe_url TEXT NOT NULL, root_domain TEXT, verdict TEXT NOT NULL, "
                "phishing_probability REAL, model_name TEXT, model_scope TEXT)")
    con.commit()
    con.close()
    connect(old).close()
    assert "external" in all_scans(old).columns


@pytest.fixture
def server(trained, tmp_path):
    """The real app started with serve.py, on a free port."""
    import os
    import socket
    import subprocess
    import sys
    import time

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg = tmp_path / "browser_api.json"
    from socguard import browser_api as ba

    ba.save_config(cfg, ba.BrowserConfig(token="t" * 24, warn_ml_threshold=0.0))
    env = {**os.environ, "SOCGUARD_OUTPUTS": str(trained), "SOCGUARD_DB": str(tmp_path / "a.db"),
           "SOCGUARD_INTEL_DB": str(tmp_path / "i.db"), "SOCGUARD_FEEDS_CONFIG": str(tmp_path / "f.json"),
           "SOCGUARD_BROWSER_CONFIG": str(cfg)}
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "serve.py", "--server.port", str(port),
                             "--server.headless", "true", "--server.address", "127.0.0.1"],
                            cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}/api/soclite"
    for _ in range(120):
        try:
            urllib.request.urlopen(base + "/health", timeout=1).read()
            break
        except Exception:
            time.sleep(0.5)
    yield "t" * 24, base
    proc.terminate()
    proc.wait(timeout=20)


def _post(url, body, token):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-SOCLite-Token": token})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, json.loads(r.read()), dict(r.headers)


def test_app_port_serves_extension_routes(server):
    token, base = server
    with pytest.raises(urllib.error.HTTPError) as e:
        _post(base + "/check", {"url": "http://a.example/"}, "wrong")
    assert e.value.code == 401
    code, body, headers = _post(base + "/check", {"url": "http://paypal.com.secure-login.xyz/verify"}, token)
    assert code == 200 and body["checked"] and body["warn"] is True     # warn threshold 0 in this test
    assert not any(h.lower().startswith("access-control") for h in headers)
    with urllib.request.urlopen(base + "/health", timeout=5) as r:
        h = json.loads(r.read())
    assert h["ok"] and h["token_ok"] is False and h["model"] == ""
    with pytest.raises(urllib.error.HTTPError) as e:
        _post(base + "/handoff", {"url": "http://a.example/"}, "wrong")
    assert e.value.code == 401
    code, body, _ = _post(base + "/handoff", {"url": "http://a.example/x"}, token)
    assert code == 200 and body["path"].startswith("/test-url?scan=")


def test_inspect_page_runs_extension_handoff(trained, tmp_path, monkeypatch):
    """/test-url?scan=<id> fills in the handed-over URL and analyses it once."""
    from streamlit.testing.v1 import AppTest

    from socguard import browser_api as ba

    for k, v in {"SOCGUARD_OUTPUTS": trained, "SOCGUARD_DB": tmp_path / "a.db", "SOCGUARD_INTEL_DB": tmp_path / "i.db",
                 "SOCGUARD_FEEDS_CONFIG": tmp_path / "f.json", "SOCGUARD_EXT_CONFIG": tmp_path / "e.json",
                 "SOCGUARD_EXT_CACHE": tmp_path / "c.json", "SOCGUARD_BROWSER_CONFIG": tmp_path / "b.json",
                 "SOCGUARD_DEFAULT_PAGE": "test-url"}.items():
        monkeypatch.setenv(k, str(v))
    hid = ba.create_handoff("http://paypal.com.secure-login.xyz/verify?email=a@b.com")
    at = AppTest.from_file(os.path.join(os.path.dirname(te.__file__), "app.py"), default_timeout=60)
    at.query_params["scan"] = hid
    at.run()
    assert not at.exception
    res = at.session_state["inspect_entry"]["res"]
    assert res["safe_url"] == "http://paypal.com.secure-login.xyz/verify?email=REDACTED"
    assert ba.take_handoff(hid) is None


# ------------------------------------------------ comparative prototype and O8
def test_compare_bundles_saved_for_all_models(trained):
    from socguard.model_io import load_compare_bundles

    bundles = load_compare_bundles(trained / "models")
    assert list(bundles) == ["Logistic Regression", "Decision Tree", "Random Forest", "SVM (RBF)", "XGBoost"]
    assert sum(bool(b.schema.get("deployed")) for b in bundles.values()) == 1
    deployed = load_bundle(trained / "models").schema["model_name"]
    assert bundles[deployed].schema["deployed"]
    for b in bundles.values():
        p = b.predict_proba(["https://www.wikipedia.org/"])
        assert 0.0 <= float(p[0]) <= 1.0


def test_evasion_rewrites_are_offline_string_edits():
    from socguard import evasion as ev

    u = "http://secure-login.paypal-verify.xyz/a"
    assert ev.strip_keywords(u) == "https://paypal.xyz/"
    assert ev.strip_hyphens_digits("http://pay-pal123.xyz/") == "https://paypal.xyz/"
    assert ev.drop_subdomains(u) == "https://paypal-verify.xyz/"
    assert ev.drop_subdomains("http://evil.xyz/") is None          # nothing to drop
    assert ev.lookalike_chars("http://google.xyz/") == "https://g00g13.xyz/"
    assert ev.free_hosting(u) == "https://paypal-verify.netlify.app/"
    assert ev.url_shortener(u).startswith("https://bit.ly/")
    assert ev.clean_dot_com("http://pay-pal123.xyz/") == "https://paypal.com/"
    assert ev.strip_keywords("http://192.168.1.10/login") is None   # IP hosts are left alone


def test_evasion_report_written(trained):
    import pandas as pd

    df = pd.read_csv(trained / "reports" / "evasion_host.csv")
    assert set(df["model"]) == {"Logistic Regression", "Decision Tree", "Random Forest", "SVM (RBF)", "XGBoost"}
    assert {"recall_original", "recall_rewritten", "evasion_rate", "n"} <= set(df.columns)
    assert df["recall_rewritten"].between(0, 1).all()
    assert (trained / "charts" / "evasion_host.png").exists()
    assert (trained / "reports" / "evasion_host.md").read_text().startswith("# Adversarial-evasion test")


def _app_env(monkeypatch, trained, tmp_path, page):
    for k, v in {"SOCGUARD_OUTPUTS": trained, "SOCGUARD_DB": tmp_path / "audit.db",
                 "SOCGUARD_INTEL_DB": tmp_path / "intel.db", "SOCGUARD_FEEDS_CONFIG": tmp_path / "feeds.json",
                 "SOCGUARD_EXT_CONFIG": tmp_path / "e.json", "SOCGUARD_EXT_CACHE": tmp_path / "c.json",
                 "SOCGUARD_BROWSER_CONFIG": tmp_path / "b.json", "SOCGUARD_DEFAULT_PAGE": page}.items():
        monkeypatch.setenv(k, str(v))
    return os.path.join(os.path.dirname(te.__file__), "app.py")


def test_compare_page_scores_all_models(trained, tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(_app_env(monkeypatch, trained, tmp_path, "compare"), default_timeout=60)
    at.run()
    assert not at.exception
    at.text_input(key="cmp_input").set_value("hxxp://paypal.com.secure-login[.]xyz/verify")
    next(b for b in at.button if "Compare" in b.label).click().run()
    assert not at.exception
    info, rows, thr = at.session_state["cmp_result"]
    assert len(rows) == 5 and info["root_domain"] == "secure-login.xyz"
    for r in rows:
        assert r["Verdict"] in {"Phishing", "Legitimate"}
        assert 0.5 <= r["Confidence"] <= 1.0 and r["Prediction time (ms)"] >= 0


def test_public_demo_mode_locks_settings(trained, tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    from socguard.threat_intel import ThreatIntel

    calls = []
    monkeypatch.setattr(ThreatIntel, "refresh_due", lambda self: calls.append(1) or [])
    monkeypatch.setenv("SOCLITE_PUBLIC_DEMO", "1")
    at = AppTest.from_file(_app_env(monkeypatch, trained, tmp_path, "feeds"), default_timeout=60)
    at.run()
    assert not at.exception
    assert calls, "feeds are fetched once at start-up in demo mode"
    assert any("public demo" in i.value for i in at.info)
    assert not [t for t in at.text_input if t.key and t.key.startswith("prov_key_")]
    assert not [t for t in at.toggle if t.key and t.key.startswith("feed_on_")]
