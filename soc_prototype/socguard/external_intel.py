"""Optional external reputation checks (online threat intelligence).

The ML model and the local feeds work offline. This module adds opt-in checks
against online reputation services, shown next to the ML score:

    VirusTotal            about 70 security vendors' verdicts on a domain or URL
    Google Safe Browsing  Google's list of phishing / malware / unwanted URLs
    URLhaus (abuse.ch)    URLs and hosts used to spread malware
    AbuseIPDB             abuse reports for an IP address (IP hosts only)
    PhishTank             community-verified phishing URLs

Privacy rules (the reason this module is off by default):
* Every provider is switched off until the analyst enables it and adds a key.
* By default only the registered domain (or the IP address) is sent. Sending
  the privacy-stripped URL is a per-provider opt-in. The raw URL is never sent.
* Nothing is sent for batch scans; checks run for single-URL inspections only.
* Results are cached locally (24 h) so a URL is not looked up repeatedly.
* Every call has a short timeout and never raises: a failed provider reports
  status "error" and the rest of the analysis continues.

The endpoint formats below were written from the providers' public API
documentation as known at build time. They could not be called from the build
environment, so check each one with your own key (see README, "Things to verify").
Provider terms of use apply; free tiers have rate limits (VirusTotal: a few
requests per minute).
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

USER_AGENT = "SOC-Lite-Phishing-Analyst/1.0"
CACHE_TTL_S = 24 * 3600
VT_MALICIOUS_MIN = 3     # engines that must say malicious before VirusTotal counts as a hit (project choice)


@dataclass
class ProviderConfig:
    name: str
    enabled: bool = False
    api_key: str = ""
    send: str = "domain"          # "domain" (default) or "url" (privacy-stripped URL)
    timeout_s: float = 6.0
    notes: str = ""


DEFAULT_PROVIDERS = [
    ProviderConfig("VirusTotal", notes="Free key at virustotal.com (account, API key). Free tier: about 4 requests "
                                       "per minute."),
    ProviderConfig("Google Safe Browsing", send="domain",
                   notes="Key from Google Cloud console with the Safe Browsing API enabled. Lookup API, "
                         "non-commercial use."),
    ProviderConfig("URLhaus", notes="abuse.ch Auth-Key (free account at auth.abuse.ch)."),
    ProviderConfig("AbuseIPDB", notes="Free key at abuseipdb.com. Only used when the host is an IP address."),
    ProviderConfig("PhishTank", send="url", notes="Needs the URL. New PhishTank API keys may not be available; "
                                                 "works without a key at a lower rate limit."),
]

# What the analyst has to configure for each service. Shown on the settings page
# when the service is switched on. "required" keys must be set before checks run.
# Sign-up pages are the providers' public pages as known at build time (not
# reachable from the build environment, so not verified).
SETUP = {
    "VirusTotal": {
        "covers": "Domain, URL or IP reputation from about 70 security vendors",
        "key_label": "API key", "key_required": True, "env": "SOCLITE_VIRUSTOTAL_KEY",
        "where": "Create a free VirusTotal account, open your profile menu and choose 'API key'.",
        "signup": "https://www.virustotal.com/",
        "limits": "Free (public) API: about 4 lookups per minute and 500 per day; non-commercial use.",
        "url_option": True},
    "Google Safe Browsing": {
        "covers": "Google's lists of phishing, malware and unwanted-software URLs",
        "key_label": "API key", "key_required": True, "env": "SOCLITE_SAFEBROWSING_KEY",
        "where": "In Google Cloud console: create a project, enable 'Safe Browsing API', then Credentials, "
                 "Create credentials, API key.",
        "signup": "https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com",
        "limits": "Lookup API is for non-commercial use; Google sets the daily quota per project.",
        "url_option": True},
    "URLhaus": {
        "covers": "Hosts and URLs used to spread malware (abuse.ch)",
        "key_label": "Auth-Key", "key_required": True, "env": "SOCLITE_URLHAUS_KEY",
        "where": "Sign in at auth.abuse.ch (free) and copy your Auth-Key. abuse.ch announced that its APIs "
                 "need this key; verify on their site.",
        "signup": "https://auth.abuse.ch/",
        "limits": "Free for non-commercial use; fair-use limits apply.",
        "url_option": True},
    "AbuseIPDB": {
        "covers": "Abuse reports for an IP address (used only when the host is an IP)",
        "key_label": "API key", "key_required": True, "env": "SOCLITE_ABUSEIPDB_KEY",
        "where": "Create a free AbuseIPDB account, then Account, API, Create key.",
        "signup": "https://www.abuseipdb.com/",
        "limits": "Free plan: about 1,000 checks per day.",
        "url_option": False},
    "PhishTank": {
        "covers": "Community-verified phishing URLs (exact URL lookup)",
        "key_label": "Application key (optional)", "key_required": False, "env": "SOCLITE_PHISHTANK_KEY",
        "where": "PhishTank has not been giving out new application keys for some time; it answers without "
                 "a key at a lower rate limit. Needs the privacy-stripped URL, not only the domain.",
        "signup": "https://phishtank.org/",
        "limits": "Unregistered use is rate-limited by PhishTank.",
        "url_option": False},
}

# A harmless target for "Test connection": a reserved example domain / public resolver IP.
PROBE = {"url": "https://example.com/", "domain": "example.com", "ip": "8.8.8.8"}


@dataclass
class CheckResult:
    provider: str
    status: str                    # malicious | suspicious | clean | unknown | skipped | error
    summary: str
    sent: str = ""                 # what was sent: "domain", "ip", "url" or "" (nothing)
    details: dict = field(default_factory=dict)
    cached: bool = False


# ---------------------------------------------------------------- HTTP helper
def _http(method: str, url: str, *, headers: dict | None = None, data: bytes | None = None,
          timeout: float = 6.0) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https endpoints only)
            body = r.read(2_000_000)
            return r.status, json.loads(body or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read(200_000) or b"{}")
        except ValueError:
            return e.code, {}


# ---------------------------------------------------------------- response parsers (unit-tested)
def parse_virustotal(status: int, body: dict) -> tuple[str, str, dict]:
    if status == 404:
        return "unknown", "Not in VirusTotal's database.", {}
    if status != 200:
        return "error", f"HTTP {status}: {body.get('error', {}).get('message', '')}".strip(), {}
    attrs = body.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values()) or 0
    st = "malicious" if mal >= VT_MALICIOUS_MIN else ("suspicious" if mal or sus else "clean")
    return st, f"{mal} of {total} engines flag it as malicious, {sus} as suspicious.", {
        "stats": stats, "reputation": attrs.get("reputation")}


def parse_safebrowsing(status: int, body: dict) -> tuple[str, str, dict]:
    if status != 200:
        return "error", f"HTTP {status}: {body.get('error', {}).get('message', '')}".strip(), {}
    matches = body.get("matches", []) or []
    if not matches:
        return "clean", "Not on Google's Safe Browsing lists.", {}
    kinds = sorted({m.get("threatType", "?") for m in matches})
    return "malicious", "Listed by Google Safe Browsing: " + ", ".join(kinds) + ".", {"threat_types": kinds}


def parse_urlhaus(status: int, body: dict) -> tuple[str, str, dict]:
    if status != 200:
        return "error", f"HTTP {status}.", {}
    q = body.get("query_status")
    if q in ("no_results", "invalid_host", "invalid_url"):
        return "clean", "Not listed in URLhaus.", {}
    if q != "ok":
        return "error", f"URLhaus answered: {q}.", {}
    if "urls" in body:                      # host lookup
        urls = body.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        return "malicious", f"Host listed in URLhaus with {len(urls)} malware URL(s), {online} online.", {
            "url_count": len(urls), "online": online}
    return "malicious", f"URL listed in URLhaus (status {body.get('url_status', '?')}, threat "\
                        f"{body.get('threat', '?')}).", {"url_status": body.get("url_status")}


def parse_abuseipdb(status: int, body: dict) -> tuple[str, str, dict]:
    if status != 200:
        return "error", f"HTTP {status}.", {}
    d = body.get("data", {})
    score = int(d.get("abuseConfidenceScore", 0))
    st = "malicious" if score >= 75 else ("suspicious" if score >= 25 else "clean")
    return st, f"Abuse confidence {score}% from {d.get('totalReports', 0)} report(s).", {
        "abuse_confidence": score, "reports": d.get("totalReports", 0), "country": d.get("countryCode")}


def parse_phishtank(status: int, body: dict) -> tuple[str, str, dict]:
    if status != 200:
        return "error", f"HTTP {status}.", {}
    r = body.get("results", {})
    if not r.get("in_database"):
        return "clean", "Not in PhishTank.", {}
    if r.get("valid") in (True, "true", "y"):
        return "malicious", "Verified phish in PhishTank.", {"verified": r.get("verified")}
    return "suspicious", "Reported to PhishTank, not verified as phishing.", {}


# ---------------------------------------------------------------- the service
class ExternalIntel:
    def __init__(self, config_path: str | Path, cache_path: str | Path):
        self.config_path, self.cache_path = Path(config_path), Path(cache_path)

    # settings -------------------------------------------------------------
    def providers(self) -> list[ProviderConfig]:
        stored = {}
        if self.config_path.exists():
            try:
                stored = {p["name"]: p for p in json.loads(self.config_path.read_text(encoding="utf-8"))}
            except (ValueError, KeyError, TypeError):
                stored = {}
        out = []
        for d in DEFAULT_PROVIDERS:
            s = stored.get(d.name, {})
            out.append(ProviderConfig(**{**asdict(d), **{k: v for k, v in s.items() if k in asdict(d) and k != "notes"}}))
        return out

    def save(self, providers: list[ProviderConfig]) -> None:
        for p in providers:
            if p.send not in ("domain", "url"):
                raise ValueError(f"{p.name}: send must be 'domain' or 'url'")
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps([asdict(p) for p in providers], indent=2), encoding="utf-8")

    def enabled(self) -> list[ProviderConfig]:
        return [p for p in self.providers() if p.enabled]

    def save_one(self, provider: ProviderConfig) -> None:
        self.save([provider if p.name == provider.name else p for p in self.providers()])

    @staticmethod
    def effective_key(p: ProviderConfig) -> str:
        """Key from the settings file, or from the provider's environment variable."""
        return p.api_key or os.environ.get(SETUP.get(p.name, {}).get("env", ""), "")

    def is_ready(self, p: ProviderConfig) -> bool:
        return bool(self.effective_key(p)) or not SETUP.get(p.name, {}).get("key_required", True)

    def ready(self) -> list[ProviderConfig]:
        """Switched on and configured: these run during an inspection."""
        return [p for p in self.enabled() if self.is_ready(p)]

    def test(self, name: str, http=None) -> CheckResult:
        """Connection test against a harmless target. Not cached."""
        p = next(x for x in self.providers() if x.name == name)
        http = http or _http
        if name == "AbuseIPDB":
            kind, target, ip = "ip", PROBE["ip"], PROBE["ip"]
        elif p.send == "url":
            kind, target, ip = "url", PROBE["url"], None
        else:
            kind, target, ip = "domain", PROBE["domain"], None
        try:
            return self._run(p, kind, target, PROBE["url"], PROBE["domain"], ip, http)
        except Exception as exc:
            return CheckResult(name, "error", f"{type(exc).__name__}: {str(exc)[:160]}", kind)

    # cache ----------------------------------------------------------------
    def _cache(self) -> dict:
        try:
            return json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _cache_put(self, key: str, res: CheckResult) -> None:
        c = self._cache()
        c[key] = {"t": time.time(), "r": asdict(res)}
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(c), encoding="utf-8")

    # checks ---------------------------------------------------------------
    def check(self, safe_url: str, root_domain: str, ip: str | None = None,
              http=None) -> list[CheckResult]:
        """Run every enabled provider. safe_url must already be privacy-stripped."""
        http = http or _http
        results = []
        cache = self._cache()
        for p in self.ready():
            target_kind = "url" if p.send == "url" else ("ip" if ip else "domain")
            target = safe_url if target_kind == "url" else (ip or root_domain)
            key = f"{p.name}|{target_kind}|{target}"
            hit = cache.get(key)
            if hit and time.time() - hit["t"] < CACHE_TTL_S:
                results.append(CheckResult(**{**hit["r"], "cached": True}))
                continue
            try:
                res = self._run(p, target_kind, target, safe_url, root_domain, ip, http)
            except Exception as exc:  # network errors, timeouts, bad JSON: never break the analysis
                res = CheckResult(p.name, "error", f"{type(exc).__name__}: {str(exc)[:160]}", target_kind)
            if res.status not in ("error", "skipped"):
                self._cache_put(key, res)
            results.append(res)
        return results

    def _run(self, p, kind, target, safe_url, root_domain, ip, http) -> CheckResult:
        t = p.timeout_s
        p = ProviderConfig(**{**asdict(p), "api_key": self.effective_key(p)})
        if p.name == "VirusTotal":
            if not p.api_key:
                return CheckResult(p.name, "skipped", "No API key set.", "")
            if kind == "url":
                vid = base64.urlsafe_b64encode(safe_url.encode()).decode().rstrip("=")
                url = f"https://www.virustotal.com/api/v3/urls/{vid}"
            elif kind == "ip":
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(target)}"
            else:
                url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(target)}"
            st, s, d = parse_virustotal(*http("GET", url, headers={"x-apikey": p.api_key}, timeout=t))
        elif p.name == "Google Safe Browsing":
            if not p.api_key:
                return CheckResult(p.name, "skipped", "No API key set.", "")
            entry = safe_url if kind == "url" else f"http://{target}/"
            payload = {"client": {"clientId": "soc-lite", "clientVersion": "1.0"},
                       "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                                      "POTENTIALLY_HARMFUL_APPLICATION"],
                                      "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                                      "threatEntries": [{"url": entry}]}}
            url = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + urllib.parse.quote(p.api_key)
            st, s, d = parse_safebrowsing(*http("POST", url, data=json.dumps(payload).encode(),
                                                headers={"Content-Type": "application/json"}, timeout=t))
        elif p.name == "URLhaus":
            if kind == "url":
                ep, form = "https://urlhaus-api.abuse.ch/v1/url/", {"url": safe_url}
            else:
                ep, form = "https://urlhaus-api.abuse.ch/v1/host/", {"host": target}
            hdr = {"Content-Type": "application/x-www-form-urlencoded"}
            if not p.api_key:
                return CheckResult(p.name, "skipped", "No Auth-Key set.", "")
            hdr["Auth-Key"] = p.api_key
            st, s, d = parse_urlhaus(*http("POST", ep, data=urllib.parse.urlencode(form).encode(),
                                           headers=hdr, timeout=t))
        elif p.name == "AbuseIPDB":
            if not ip:
                return CheckResult(p.name, "skipped", "Host is not an IP address.", "")
            if not p.api_key:
                return CheckResult(p.name, "skipped", "No API key set.", "")
            url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode(
                {"ipAddress": ip, "maxAgeInDays": 90})
            st, s, d = parse_abuseipdb(*http("GET", url, headers={"Key": p.api_key}, timeout=t))
            kind = "ip"
        elif p.name == "PhishTank":
            if kind != "url":
                return CheckResult(p.name, "skipped", "PhishTank needs the URL: set 'send' to url to use it.", "")
            form = {"url": safe_url, "format": "json"}
            if p.api_key:
                form["app_key"] = p.api_key
            st, s, d = parse_phishtank(*http("POST", "https://checkurl.phishtank.com/checkurl/",
                                             data=urllib.parse.urlencode(form).encode(),
                                             headers={"Content-Type": "application/x-www-form-urlencoded"},
                                             timeout=t))
        else:
            return CheckResult(p.name, "skipped", "Unknown provider.", "")
        return CheckResult(p.name, st, s, kind, d)


def summarise(results: list[CheckResult]) -> dict:
    """Counts and the fusion signal used by the app."""
    active = [r for r in results if r.status not in ("skipped",)]
    n = {k: sum(r.status == k for r in active) for k in ("malicious", "suspicious", "clean", "unknown", "error")}
    return {"checked": len(active), **n, "hit": n["malicious"] > 0,
            "hits": [r.provider for r in active if r.status == "malicious"]}
