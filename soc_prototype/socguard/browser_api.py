"""Page checks for the SOC-Lite browser extension.

The extension asks the running app (serve.py adds /api/soclite/check on the
app's own port) about each page you open. The check scores the URL with the
same model and threat feeds as the app and answers whether to show a warning:

* every request needs the access token from config/browser_api.json, which you
  paste into the extension's settings once;
* no CORS headers are sent, so ordinary web pages cannot read the answers;
* it never opens or fetches the URL it is asked about (text analysis only);
* it does not call the online reputation services (that would send your
  browsing to third parties); only the local model and the local feeds are used;
* by default only warnings and "needs review" results are written to the audit
  log, privacy-stripped, so the log does not become a browsing history.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .audit import log_scans, new_batch_id
from .features import HostLookup, parse_url
from .model_io import load_bundle
from .sanitizer import UnsafeInputError, sanitize_url
from .threat_intel import ThreatIntel, combine

ROOT = Path(__file__).resolve().parent.parent
APP_PORT = 8501
CACHE_TTL_S = 600
MAX_BODY = 16_384
VERSION = "1.0"


@dataclass
class BrowserConfig:
    token: str = ""
    warn_ml_threshold: float = 0.90   # ML-only detections warn at this score or above (feeds always warn)
    warn_on_review: bool = False      # also warn for "needs review" results
    log_all: bool = False             # log every checked page, not only warnings and reviews
    trusted_domains: list[str] = field(default_factory=list)
    domain_age_check: bool = True     # flagged domains older than a year become "needs review" (RDAP)


def load_config(path: str | Path) -> BrowserConfig:
    path = Path(path)
    cfg = BrowserConfig()
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            cfg = BrowserConfig(**{k: v for k, v in data.items() if k in asdict(cfg)})
        except (ValueError, TypeError):
            pass
    if not cfg.token:
        cfg.token = secrets.token_urlsafe(24)
        save_config(path, cfg)
    return cfg


def save_config(path: str | Path, cfg: BrowserConfig) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")


def _is_local_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith((".local", ".localhost", ".internal", ".lan", ".home.arpa")):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def decide(fused: dict, probability: float, cfg: BrowserConfig) -> tuple[bool, str]:
    """(warn, level). level: 'block' (known or very likely phishing), 'caution' or 'none'."""
    verdict, source = fused["verdict"], fused["source"]
    if verdict == "phishing" and source in ("feed", "external"):
        return True, "block"
    if verdict == "phishing" and probability >= cfg.warn_ml_threshold:
        return True, "block"
    if verdict == "phishing" or verdict == "review":
        return cfg.warn_on_review, "caution"
    return False, "none"


class Checker:
    """Scores URLs for the extension. Thread-safe; results cached for 10 minutes."""

    def __init__(self, bundle, intel: ThreatIntel | None, db_path: str | Path, config_path: str | Path,
                 age_lookup=None):
        self.bundle, self.intel, self.db_path = bundle, intel, Path(db_path)
        self.age_lookup = age_lookup   # features.HostLookup or None
        self.config_path = Path(config_path)
        self.cfg = load_config(self.config_path)
        self._mtime = self._stat()
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, dict]] = {}

    def _stat(self) -> float:
        try:
            return self.config_path.stat().st_mtime
        except OSError:
            return 0.0

    def reload_if_changed(self) -> None:
        """Pick up settings saved by the app (trusted domains, thresholds) without a restart."""
        m = self._stat()
        if m != self._mtime:
            self._mtime, self.cfg = m, load_config(self.config_path)
            self._cache.clear()

    def check(self, raw_url: str) -> dict:
        self.reload_if_changed()
        raw_url = (raw_url or "").strip()
        if not raw_url.lower().startswith(("http://", "https://")):
            return {"checked": False, "warn": False, "reason": "Only http and https pages are checked."}
        try:
            s = sanitize_url(raw_url)
            p = parse_url(raw_url)
        except (UnsafeInputError, ValueError) as exc:
            return {"checked": False, "warn": False, "reason": f"Not checked: {exc}"}
        if _is_local_host(p.host):
            return {"checked": False, "warn": False, "reason": "Local or private address, not checked."}
        if s.root_domain.lower() in {d.lower() for d in self.cfg.trusted_domains}:
            return {"checked": False, "warn": False, "trusted": True, "safe_url": s.safe_url,
                    "root_domain": s.root_domain, "reason": "You marked this domain as trusted in the app."}
        now = time.time()
        with self._lock:
            hit = self._cache.get(s.safe_url)
            if hit and now - hit[0] < CACHE_TTL_S:
                return {**hit[1], "cached": True}
            prob = float(self.bundle.predict_proba([raw_url])[0])
            matches = self.intel.lookup(raw_url) if self.intel is not None else []
            thr = float(self.bundle.threshold)
            age = None
            if prob >= thr and self.age_lookup is not None and self.cfg.domain_age_check:
                age = self.age_lookup.domain_age(s.root_domain)
            fused = combine(prob, thr, matches, raw_url, domain_age_days=age)
            warn, level = decide(fused, prob, self.cfg)
            out = {"checked": True, "warn": warn, "level": level, "verdict": fused["verdict"],
                   "source": fused["source"], "probability": round(prob, 4), "threshold": thr,
                   "reason": fused["reason"] or ("ML score %.1f%% (threshold %.0f%%)." % (prob * 100, thr * 100)),
                   "safe_url": s.safe_url, "root_domain": s.root_domain,
                   "model": self.bundle.schema.get("model_name", "")}
            self._cache[s.safe_url] = (now, out)
            if len(self._cache) > 5000:
                self._cache.clear()
        if self.cfg.log_all or fused["verdict"] != "benign":
            row = {**s.to_log_dict(), "verdict": fused["verdict"], "verdict_source": fused["source"],
                   "phishing_probability": round(prob, 4),
                   "ml_verdict": "phishing" if prob >= thr else "benign"}
            try:
                log_scans(self.db_path, [row], batch_id=new_batch_id(), mode="browser",
                          model_name=self.bundle.schema.get("model_name", ""),
                          model_scope=self.bundle.scope, threshold=thr)
            except Exception:  # a locked database must not break browsing
                pass
        return out


def build_checker(root: str | Path) -> Checker:
    """Checker with the app's model, feeds, audit log and settings (same environment overrides as app.py)."""
    root = Path(root)
    outputs = Path(os.environ.get("SOCGUARD_OUTPUTS", root / "outputs"))
    intel = ThreatIntel(db_path=os.environ.get("SOCGUARD_INTEL_DB", root / "intel" / "intel.db"),
                        config_path=os.environ.get("SOCGUARD_FEEDS_CONFIG", root / "config" / "feeds.json"))
    return Checker(load_bundle(outputs / "models"), intel, os.environ.get("SOCGUARD_DB", root / "audit_logs.db"),
                   os.environ.get("SOCGUARD_BROWSER_CONFIG", root / "config" / "browser_api.json"),
                   age_lookup=HostLookup(cache_path=root / "cache" / "host_lookup.json", timeout=2.0))


# ---------------------------------------------------------------- hand-off to the app
# "Analyze in SOC-Lite" in the extension posts the page URL (with the token) and gets a
# one-time id; it then opens the app's Test a URL page with ?scan=<id>. The URL itself
# never appears in the app's address bar, and a web page cannot start an analysis
# because it has no token. Ids expire after 10 minutes and work once.
HANDOFF_TTL_S = 600
_handoffs: dict[str, tuple[float, str]] = {}
_handoff_lock = threading.Lock()


def create_handoff(url: str) -> str:
    url = (url or "").strip()
    if not url.lower().startswith(("http://", "https://")) or len(url) > 4096:
        raise ValueError("only http(s) URLs up to 4096 characters")
    now = time.time()
    hid = secrets.token_urlsafe(16)
    with _handoff_lock:
        for k in [k for k, (t, _) in _handoffs.items() if now - t > HANDOFF_TTL_S]:
            del _handoffs[k]
        _handoffs[hid] = (now, url)
    return hid


def take_handoff(hid: str) -> str | None:
    """Return the URL for a hand-off id once; None if unknown or expired."""
    with _handoff_lock:
        item = _handoffs.pop(str(hid or ""), None)
    if item is None or time.time() - item[0] > HANDOFF_TTL_S:
        return None
    return item[1]
