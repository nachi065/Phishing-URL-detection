"""Start the SOC-Lite app together with the browser extension's check endpoint, on one port.

Run:  streamlit run serve.py        (the run.bat / run.sh launchers do this)

This wraps app.py in st.App (Streamlit 1.67+) and adds two routes on the same
port as the app (8501 by default):

    GET  /api/soclite/health   is the service up, does the token match
    POST /api/soclite/check    {"url": ...} -> verdict and whether to warn
    POST /api/soclite/handoff  {"url": ...} -> one-time id; /test-url?scan=<id> analyses it

Both need the access token from config/browser_api.json in the
X-SOCLite-Token header (the app's Threat Intelligence page shows it). No CORS
headers are sent, so ordinary web pages cannot read the answers. The checked
URL is analysed as text only and is never fetched. `streamlit run app.py` still
works; it just leaves out these two routes.
"""

from __future__ import annotations

import os
import secrets
import threading
from pathlib import Path

import streamlit as st
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from socguard import browser_api

ROOT = Path(__file__).resolve().parent
_lock = threading.Lock()
_checker: browser_api.Checker | None = None


def checker() -> browser_api.Checker:
    global _checker
    with _lock:
        if _checker is None:
            _checker = browser_api.build_checker(ROOT)
        return _checker


def _token_ok(request: Request, c: browser_api.Checker) -> bool:
    c.reload_if_changed()
    return secrets.compare_digest(request.headers.get("x-soclite-token", ""), c.cfg.token)


def _json(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


async def health(request: Request) -> JSONResponse:
    c = await run_in_threadpool(checker)
    ok = _token_ok(request, c)
    return _json({"ok": True, "service": "SOC-Lite", "version": browser_api.VERSION, "token_ok": ok,
                  "model": c.bundle.schema.get("model_name", "") if ok else ""})


async def check(request: Request) -> JSONResponse:
    c = await run_in_threadpool(checker)
    if not _token_ok(request, c):
        return _json({"error": "missing or wrong token"}, 401)
    raw = await request.body()
    if not raw or len(raw) > browser_api.MAX_BODY:
        return _json({"error": "bad request size"}, 400)
    try:
        import json
        url = str(json.loads(raw).get("url", ""))
    except (ValueError, AttributeError):
        return _json({"error": 'body must be JSON {"url": ...}'}, 400)
    return _json(await run_in_threadpool(c.check, url))


async def handoff(request: Request) -> JSONResponse:
    """One-time id for opening this URL in Test a URL (the extension's "Analyze in SOC-Lite")."""
    c = await run_in_threadpool(checker)
    if not _token_ok(request, c):
        return _json({"error": "missing or wrong token"}, 401)
    raw = await request.body()
    if not raw or len(raw) > browser_api.MAX_BODY:
        return _json({"error": "bad request size"}, 400)
    try:
        import json
        hid = browser_api.create_handoff(str(json.loads(raw).get("url", "")))
    except (ValueError, AttributeError) as exc:
        return _json({"error": str(exc)}, 400)
    return _json({"id": hid, "path": f"/test-url?scan={hid}"})


app = st.App(ROOT / "app.py", routes=[
    Route("/api/soclite/health", health, methods=["GET"]),
    Route("/api/soclite/check", check, methods=["POST"]),
    Route("/api/soclite/handoff", handoff, methods=["POST"]),
])
