"""SQLite audit log and JSON Indicator-of-Compromise (IOC) export.

Only privacy-stripped data is stored: the sanitised URL, its root domain, the
verdict and the score. The raw URL never reaches the database or the export,
so the audit trail itself cannot leak victim e-mails, tokens or session IDs.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    mode TEXT NOT NULL,               -- 'single' or 'batch'
    safe_url TEXT NOT NULL,           -- sanitised (privacy-stripped) URL
    root_domain TEXT,
    verdict TEXT NOT NULL,            -- 'phishing', 'benign', 'review' or 'error'
    phishing_probability REAL,
    model_name TEXT,
    model_scope TEXT,
    verdict_source TEXT,              -- 'ml', 'feed', 'ml+feed', 'ml+age', 'external' or 'ml+external'
    ml_verdict TEXT,                  -- the ML model's own verdict before feeds/external evidence
    threshold REAL,                   -- decision threshold used for this scan
    external TEXT                     -- JSON list of {provider, status} from external services, or NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_batch ON scans(batch_id);
"""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_batch_id() -> str:
    return uuid.uuid4().hex[:12]


def connect(db_path: str | Path = "audit_logs.db") -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path))
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(scans)")}
    for name, kind in (("verdict_source", "TEXT"), ("ml_verdict", "TEXT"), ("threshold", "REAL"),
                       ("external", "TEXT")):
        if name not in cols:                  # databases created by an older version
            con.execute(f"ALTER TABLE scans ADD COLUMN {name} {kind}")
    return con


def _external_json(r: dict) -> str | None:
    ext = r.get("external")
    if not ext:
        return None
    return json.dumps([{"provider": e["provider"], "status": e["status"]} for e in ext])


def log_scans(db_path, rows: list[dict], *, batch_id: str, mode: str,
              model_name: str, model_scope: str, threshold: float | None = None) -> int:
    """rows: dicts with safe_url, root_domain, verdict, phishing_probability."""
    ts = now_utc()
    with closing(connect(db_path)) as con, con:   # close the file handle (Windows locks it)
        con.executemany(
            "INSERT INTO scans (ts_utc, batch_id, mode, safe_url, root_domain, verdict,"
            " phishing_probability, model_name, model_scope, verdict_source, ml_verdict, threshold, external)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(ts, batch_id, mode, r["safe_url"], r.get("root_domain"), r["verdict"],
              r.get("phishing_probability"), model_name, model_scope, r.get("verdict_source"),
              r.get("ml_verdict"), threshold, _external_json(r))
             for r in rows])
    return len(rows)


def recent_scans(db_path, limit: int = 200):
    import pandas as pd

    with closing(connect(db_path)) as con:
        return pd.read_sql_query(
            "SELECT ts_utc, batch_id, mode, safe_url, root_domain, verdict,"
            " ROUND(phishing_probability, 4) AS phishing_probability, model_name"
            " FROM scans ORDER BY id DESC LIMIT ?", con, params=(limit,))


def all_scans(db_path):
    """Every logged scan (for the dashboard)."""
    import pandas as pd

    with closing(connect(db_path)) as con:
        return pd.read_sql_query(
            "SELECT ts_utc, batch_id, mode, safe_url, root_domain, verdict, phishing_probability,"
            " model_name, verdict_source, ml_verdict, threshold, external FROM scans ORDER BY id", con)


def build_ioc_report(results: list[dict], *, batch_id: str, model_name: str,
                     model_scope: str, threshold: float, include_benign: bool = False) -> dict:
    """Structured JSON report of URLs judged phishing.

    This is a simple project-specific format, not STIX/MISP. Indicators are
    defanged so they cannot be clicked by accident when the file is opened.
    """
    indicators = []
    for r in results:
        if r["verdict"] != "phishing" and not include_benign:
            continue
        indicators.append({
            "type": "url",
            "value_defanged": r["defanged_url"],
            "root_domain": r["root_domain"],
            "verdict": r["verdict"],
            "phishing_probability": r["phishing_probability"],
            "detection_source": r.get("verdict_source", "ml"),
            "intel_matches": r.get("intel_matches", []),
            "risk_factors": r.get("risk_factors", []),
            "privacy": {"removed_tracking": r.get("removed_tracking", []),
                        "redacted_params": r.get("redacted_params", [])},
        })
    n_ph = sum(r["verdict"] == "phishing" for r in results)
    return {
        "report_type": "phishing-url-ioc-report",
        "generated_utc": now_utc(),
        "batch_id": batch_id,
        "generator": {"tool": "SOC-Lite Phishing URL Analyst", "model": model_name,
                      "feature_scope": model_scope, "decision_threshold": threshold,
                      "analysis": "static lexical analysis plus local threat-feed lookup; "
                                  "no URL was fetched"},
        "summary": {"urls_scanned": len(results), "phishing": n_ph,
                    "benign": sum(r["verdict"] == "benign" for r in results),
                    "review": sum(r["verdict"] == "review" for r in results),
                    "errors": sum(r["verdict"] == "error" for r in results),
                    "unique_phishing_domains": len({r["root_domain"] for r in results
                                                    if r["verdict"] == "phishing"})},
        "indicators": indicators,
    }


def ioc_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)
