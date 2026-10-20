"""PhishGuard web app: check a URL with the trained models.

Run:  python app.py     then open http://127.0.0.1:5000
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import pandas as pd
from flask import Flask, abort, g, jsonify, render_template, request, send_from_directory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from phishguard.detector import PHISHING_FROM, SAFE_BELOW, Detector  # noqa: E402
from phishguard.features import InvalidURL  # noqa: E402

MODEL_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"
DB_PATH = Path(os.environ.get("PHISHGUARD_DB", ROOT / "instance" / "history.db"))
MAX_BATCH = 100

if not (MODEL_DIR / "meta.json").exists():
    sys.exit("No trained models found in ./models. Run:  python train.py")

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
detector = Detector(MODEL_DIR)

EXAMPLES = [
    ("Brand hidden in a sub-domain", "http://paypal.com.account-verify-secure.xyz/login"),
    ("Bank KYC scam", "https://sbi-kyc-update.online/kyc"),
    ("Fake sign-in on free hosting", "https://microsoft-office365-signin.web.app/"),
    ("Raw IP address", "http://192.168.10.5/hdfc/netbanking/login.php"),
    ("Shortened link", "http://bit.ly/3xYzAbc"),
    ("GitHub repository", "https://github.com/pallets/flask"),
    ("University website", "https://www.onlinemanipal.com"),
    ("Google", "https://www.google.com"),
]


# ------------------------------------------------------------------ history
def get_db():
    if "db" not in g:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(DB_PATH, timeout=5)
        g.db.row_factory = sqlite3.Row
        g.db.execute("""CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, url TEXT, verdict TEXT,
            probability REAL, model TEXT, decided_by TEXT)""")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def log_check(r: dict):
    try:
        db = get_db()
        db.execute("INSERT INTO checks (ts, url, verdict, probability, model, decided_by) VALUES (?,?,?,?,?,?)",
                   (time.strftime("%Y-%m-%d %H:%M:%S"), r["input"][:2000], r["verdict"],
                    r["phishing_probability"], r["model_label"], r["decided_by"]))
        db.commit()
    except sqlite3.Error as e:  # logging must never break a prediction
        app.logger.warning("history logging failed: %s", e)


# ------------------------------------------------------------------- pages
@app.context_processor
def inject_globals():
    return {
        "model_names": detector.model_names,
        "model_labels": {k: v["label"] for k, v in detector.meta["models"].items()},
        "best_model": detector.default_model,
        "safe_below": SAFE_BELOW, "phishing_from": PHISHING_FROM,
        "meta_rows": detector.meta.get("split", {}).get("rows"),
    }


@app.route("/")
def index():
    return render_template("index.html", examples=EXAMPLES, max_batch=MAX_BATCH, active="check")


def _load_metrics():
    path = RESULTS_DIR / "metrics.csv"
    if not path.exists():
        return None
    return pd.read_csv(path)


@app.route("/models")
def models_page():
    metrics = _load_metrics()
    run_info = {}
    if (RESULTS_DIR / "run_info.json").exists():
        run_info = json.loads((RESULTS_DIR / "run_info.json").read_text(encoding="utf-8"))
    tables = {}
    if metrics is not None:
        for exp in ["B_host", "A_full_url"]:
            tables[exp] = metrics[metrics["experiment"] == exp].to_dict("records")
    sanity = None
    if (RESULTS_DIR / "sanity_check.csv").exists():
        sanity = pd.read_csv(RESULTS_DIR / "sanity_check.csv")
    importance = None
    if (RESULTS_DIR / "feature_importance.csv").exists():
        from phishguard.detector import feature_label
        imp = pd.read_csv(RESULTS_DIR / "feature_importance.csv", index_col=0).head(10)
        importance = [{"feature": feature_label(i), **r} for i, r in imp.to_dict("index").items()]
    by_kind = None
    if (RESULTS_DIR / "recall_by_phishing_type.csv").exists():
        bk = pd.read_csv(RESULTS_DIR / "recall_by_phishing_type.csv")
        by_kind = bk[bk["experiment"] == "B_host"].to_dict("records")
    sanity_rows = _sanity_summary(sanity)
    sanity_by = {}
    for r in sanity_rows or []:
        sanity_by.setdefault(r["key"], {})[r["exp"]] = r
    return render_template("models.html", tables=tables, run_info=run_info, meta=detector.meta, by_kind=by_kind,
                           sanity=sanity_rows, sanity_by=sanity_by, importance=importance,
                           labels={k: v["label"] for k, v in detector.meta["models"].items()}, active="models")


def _sanity_summary(s):
    if s is None:
        return None
    out = []
    for exp, label in [("A", "A: full-URL features"), ("B", "B: host features (deployed)")]:
        for key in detector.model_names:
            col = f"{exp}:{key}"
            if col not in s:
                continue
            pred = s[col] >= 0.5
            exp_ph = s["expected"] == "phishing"
            out.append({
                "experiment": label, "exp": exp, "key": key, "model": detector.meta["models"][key]["label"],
                "legit_ok": int((~pred & ~exp_ph).sum()), "legit_total": int((~exp_ph).sum()),
                "phish_ok": int((pred & exp_ph).sum()), "phish_total": int(exp_ph.sum()),
            })
    return out


@app.route("/history")
def history():
    rows = get_db().execute("SELECT * FROM checks ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("history.html", rows=rows, active="history")


@app.post("/history/clear")
def history_clear():
    db = get_db()
    db.execute("DELETE FROM checks")
    db.commit()
    return jsonify({"ok": True})


@app.route("/about")
def about():
    return render_template("about.html", meta=detector.meta, n_trusted=len(detector.trusted), active="about")


@app.route("/figures/<path:name>")
def figures(name):
    if not name.endswith(".png"):
        abort(404)
    return send_from_directory(RESULTS_DIR / "figures", name)


# --------------------------------------------------------------------- API
def _options(data):
    model = data.get("model") or detector.default_model
    if model not in detector.models:
        model = detector.default_model
    use_trusted = data.get("use_trusted", True)
    if isinstance(use_trusted, str):
        use_trusted = use_trusted.lower() not in ("0", "false", "off", "no")
    return model, bool(use_trusted)


@app.post("/api/check")
def api_check():
    data = request.get_json(silent=True) or request.form.to_dict()
    url = (data.get("url") or "").strip()
    model, use_trusted = _options(data)
    try:
        r = detector.predict(url, model=model, use_trusted=use_trusted, compare=True)
    except InvalidURL as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:  # pragma: no cover - last-resort guard for the demo
        app.logger.exception("prediction failed")
        return jsonify({"error": f"Unexpected error while checking this URL: {e}"}), 500
    log_check(r)
    return jsonify(r)


@app.post("/api/batch")
def api_batch():
    data = request.get_json(silent=True) or {}
    urls = data.get("urls")
    if isinstance(urls, str):
        urls = urls.splitlines()
    urls = [u.strip() for u in (urls or []) if u and u.strip()]
    if not urls:
        return jsonify({"error": "Paste at least one URL, one per line."}), 400
    if len(urls) > MAX_BATCH:
        return jsonify({"error": f"Please check at most {MAX_BATCH} URLs at a time."}), 400
    model, use_trusted = _options(data)
    out = []
    for u in urls:
        try:
            r = detector.predict(u, model=model, use_trusted=use_trusted)
            log_check(r)
            out.append({k: r[k] for k in ("input", "verdict", "phishing_probability", "decided_by",
                                          "registered_domain", "elapsed_ms")})
        except InvalidURL as e:
            out.append({"input": u, "error": str(e)})
    return jsonify({"results": out, "model_label": detector.meta["models"][model]["label"]})


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "models": detector.model_names, "default": detector.default_model})


def main():
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    url = f"http://{host}:{port}"
    print(f"\n  PhishGuard is running:  {url}\n  (press Ctrl+C to stop)\n", flush=True)
    if "--open" in sys.argv:
        import threading
        import webbrowser
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
