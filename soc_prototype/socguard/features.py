"""Feature Engineering Engine: static lexical, structural and information-theoretic URL features.

Cybersecurity rationale (for the "Research Methodology" chapter)
---------------------------------------------------------------
Every feature here is computed from the URL *string* using only the Python
standard library (`urllib.parse`, `math`, `ipaddress`) and `tldextract`.
No web page is downloaded, rendered or executed ("zero-touch" analysis, see
sanitizer.py). This follows the lexical-feature approach of Ma et al. (2009),
who showed that URL text alone carries useful signal, and it has three
practical advantages for a Security Operations Centre (SOC):

* speed: features take microseconds, so a URL can be scored before a user
  clicks it (e-mail gateway, proxy, chat filter);
* safety: the analyst's machine never contacts attacker infrastructure;
* privacy: nothing about the URL leaves the machine.

An *optional* host-based module (WHOIS-style domain age through RDAP and DNS
A/MX checks) can be switched on. It sends only the root domain, uses a strict
2-second timeout and a local JSON cache. It is off by default and off during
training, so the benchmark is reproducible offline.

Two feature scopes
------------------
* scope="full": all features computed on the complete URL.
* scope="host": the same features computed on the host name only (scheme,
  "www.", path, query and fragment removed), and columns that become constant
  are dropped.

Why both? In some public datasets the legitimate class is made only of bare
home pages (Tranco and Cisco Umbrella are domain lists; in UCI PhiUSIIL every
legitimate URL is "https://www.<domain>" with no path). A model trained on full
URLs can then learn "has a path => phishing" instead of real phishing patterns.
That is a *construct-validity* threat (the model measures dataset construction,
not phishing). Reporting both scopes lets the report quantify the shortcut.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import socket
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

import tldextract

from .lists import BRANDS, HOSTING_PLATFORMS, SHORTENERS, SUSPICIOUS_KEYWORDS

# Offline public-suffix extractor (bundled snapshot, never downloads).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

RISKY_TLDS = {
    "xyz", "top", "online", "site", "shop", "store", "club", "live", "icu",
    "buzz", "click", "link", "rest", "fit", "cyou", "cfd", "sbs", "gq", "ml",
    "cf", "tk", "ga", "zip", "mov", "support", "vip", "monster", "work",
}
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_WWW = re.compile(r"^www\d*\.")
_ENCODED_IPV4 = re.compile(r"^(0x[0-9a-f]{1,8}|\d{8,10})$")


# ------------------------------------------------------------------ docs
@dataclass(frozen=True)
class FeatureSpec:
    name: str
    group: str
    description: str
    rationale: str


FEATURE_SPECS: list[FeatureSpec] = [
    # --- Length metrics
    FeatureSpec("url_length", "Length", "Characters in the full URL.",
                "Long URLs can hide the real domain off-screen and carry encoded payloads."),
    FeatureSpec("hostname_length", "Length", "Characters in the host name.",
                "Phishing hosts often stack brand names and words into long sub-domains."),
    FeatureSpec("path_length", "Length", "Characters in the path.",
                "Phishing kits are often deployed in deep, long folder paths on compromised sites."),
    FeatureSpec("query_length", "Length", "Characters in the query string.",
                "Long queries can carry redirect targets, victim IDs or encoded data."),
    FeatureSpec("longest_token_length", "Length", "Longest alphanumeric run between delimiters.",
                "Random strings (kit IDs, hashes) produce unusually long tokens."),
    # --- Character and delimiter counts
    FeatureSpec("count_dots", "Counts", "Number of '.' characters.",
                "Many dots usually mean many sub-domain levels (brand.com.evil.xyz)."),
    FeatureSpec("count_hyphens", "Counts", "Number of '-' characters.",
                "Hyphenated look-alikes such as secure-paypal-login are common."),
    FeatureSpec("count_underscores", "Counts", "Number of '_' characters.",
                "Unusual in host names; common in generated file and folder names."),
    FeatureSpec("count_digits", "Counts", "Number of digits.",
                "Generated domains and IP-like strings contain many digits."),
    FeatureSpec("count_at", "Counts", "Number of '@' characters.",
                "Browsers ignore text before '@' in the authority, a classic way to hide the real host."),
    FeatureSpec("count_question", "Counts", "Number of '?' characters.",
                "More than one '?' suggests a nested or redirect URL."),
    FeatureSpec("count_equals", "Counts", "Number of '=' characters.",
                "Counts query parameters; redirect and tracking chains add many."),
    FeatureSpec("count_percent", "Counts", "Number of '%' characters.",
                "Percent-encoding is used to obfuscate keywords and hosts."),
    FeatureSpec("count_ampersand", "Counts", "Number of '&' characters.",
                "Counts chained query parameters."),
    FeatureSpec("slash_depth", "Counts", "Number of '/' in the path.",
                "Deep paths are typical of kits uploaded into compromised CMS folders."),
    # --- Structural and obfuscation flags
    FeatureSpec("has_ipv4", "Structure", "Host is an IPv4 address (dotted, decimal or hex form).",
                "Legitimate brands use domain names; raw IPs avoid domain registration and takedown."),
    FeatureSpec("has_ipv6", "Structure", "Host is an IPv6 literal.",
                "Same reasoning as IPv4; rare for legitimate public sites."),
    FeatureSpec("is_https", "Structure", "Scheme is https.",
                "Weak signal today: free certificates mean most phishing also uses https."),
    FeatureSpec("nonstandard_port", "Structure", "An explicit port other than 80/443.",
                "Odd ports point to ad-hoc servers and compromised hosts."),
    FeatureSpec("subdomain_count", "Structure", "Sub-domain labels before the registered domain (a leading 'www' is ignored).",
                "Deep sub-domains push the real registered domain out of view."),
    FeatureSpec("is_shortener", "Structure", "Registered domain is a known URL shortener.",
                "Shorteners hide the final destination from the user and from filters."),
    FeatureSpec("has_punycode", "Structure", "Host contains an 'xn--' label.",
                "Punycode enables homograph attacks with look-alike Unicode letters."),
    FeatureSpec("risky_tld", "Structure", "Top-level domain is on a curated list of cheap, abuse-prone TLDs.",
                "Cheap TLDs are registered in bulk for short-lived campaigns."),
    FeatureSpec("is_hosting_platform", "Structure", "Host is on a free hosting / site-builder platform.",
                "Anyone can publish a page there in minutes, so phishers abuse them."),
    FeatureSpec("has_userinfo", "Structure", "URL has a 'user[:pass]@' part before the host.",
                "Used to make the URL start with a trusted-looking name."),
    FeatureSpec("double_slash_in_path", "Structure", "Path contains '//'.",
                "Often a sign of an embedded redirect URL."),
    # --- Information-theoretic and brand signals
    FeatureSpec("hostname_entropy", "Information", "Shannon entropy (bits/char) of the host name.",
                "Algorithmically generated domains look random and score high."),
    FeatureSpec("path_entropy", "Information", "Shannon entropy (bits/char) of the path.",
                "Random kit folders and tokens raise path entropy."),
    FeatureSpec("digit_letter_ratio", "Information", "Digits divided by letters in the URL.",
                "Human-chosen names are mostly letters; generated strings are not."),
    FeatureSpec("suspicious_keyword_count", "Information", "Distinct lure words present (login, verify, secure, update, banking, account, confirm, ...).",
                "Credential-harvesting pages name the action they want the victim to take."),
    FeatureSpec("brand_impersonation", "Information", "A high-value brand name appears in the URL but the registered domain is not that brand.",
                "Core of phishing: borrowing a trusted name on a domain the brand does not own."),
    # --- Optional host-based lookups (off by default)
    FeatureSpec("domain_age_days", "Host lookup (optional)", "Days since domain registration via RDAP; -1 if unknown.",
                "Phishing domains are often days old; established brands are years old."),
    FeatureSpec("dns_a_record", "Host lookup (optional)", "1 if the domain resolves (A/AAAA), 0 if not, -1 if unknown.",
                "Taken-down or never-configured domains do not resolve."),
    FeatureSpec("dns_mx_record", "Host lookup (optional)", "1 if the domain has MX records, 0 if not, -1 if unknown.",
                "Real organisations receive mail; throwaway phishing domains often do not."),
]

LEXICAL_FEATURES = [f.name for f in FEATURE_SPECS if f.group != "Host lookup (optional)"]
HOST_LOOKUP_FEATURES = [f.name for f in FEATURE_SPECS if f.group == "Host lookup (optional)"]
# Features that are constant (always 0) when only the host name is analysed.
_NOT_IN_HOST_SCOPE = {
    "url_length", "path_length", "query_length", "count_at", "count_question",
    "count_equals", "count_percent", "count_ampersand", "slash_depth",
    "is_https", "nonstandard_port", "has_userinfo", "double_slash_in_path",
    "path_entropy",
}
HOST_SCOPE_FEATURES = [f for f in LEXICAL_FEATURES if f not in _NOT_IN_HOST_SCOPE]


def feature_names(scope: str = "full", host_lookup: bool = False) -> list[str]:
    """Ordered list of feature columns for a scope ('full' or 'host')."""
    if scope not in ("full", "host"):
        raise ValueError("scope must be 'full' or 'host'")
    names = list(LEXICAL_FEATURES if scope == "full" else HOST_SCOPE_FEATURES)
    return names + (HOST_LOOKUP_FEATURES if host_lookup else [])


def feature_table_markdown() -> str:
    """Markdown table of all features, ready to paste into the report."""
    rows = ["| # | Feature | Group | Description | Security rationale |",
            "|---|---|---|---|---|"]
    for i, f in enumerate(FEATURE_SPECS, 1):
        rows.append(f"| {i} | `{f.name}` | {f.group} | {f.description} | {f.rationale} |")
    return "\n".join(rows)


# --------------------------------------------------------------- parsing
@dataclass
class ParsedURL:
    url: str            # URL with a scheme
    scheme: str         # '' if the input had none
    host: str           # lower-case host without port / user-info / brackets
    subdomain: str      # sub-domain part (leading 'www' removed)
    sld: str            # second-level label, e.g. 'paypal'
    suffix: str         # public suffix, e.g. 'com' or 'co.uk'
    root_domain: str    # eTLD+1, e.g. 'paypal.com' (the IP itself for IPs)
    path: str
    query: str
    port: int | None
    has_userinfo: bool
    ip_version: int     # 0, 4 or 6


def _ip_version(host: str) -> int:
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h).version
    except ValueError:
        pass
    # Decimal (3232235777) or hex (0xc0a80001) encoded IPv4 that browsers accept.
    return 4 if _ENCODED_IPV4.match(h) else 0


def parse_url(raw: str) -> ParsedURL:
    """Parse a URL string offline. Raises ValueError for unusable input."""
    if raw is None or not str(raw).strip():
        raise ValueError("empty URL")
    raw = str(raw).strip()
    if any(c.isspace() for c in raw):
        raise ValueError("a URL cannot contain whitespace")
    m = _SCHEME.match(raw)
    scheme = m.group(1).lower() if m else ""
    url = raw if m else "http://" + raw
    parts = urlsplit(url)
    host = (parts.hostname or "").strip(".").lower()
    if not host:
        raise ValueError(f"no host in URL: {raw[:80]!r}")
    if any(ord(c) > 127 for c in host):          # IDN -> punycode
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    try:
        port = parts.port
    except ValueError:
        port = None
    ipv = _ip_version(host)
    if not ipv and ("." not in host or not re.fullmatch(r"[a-z0-9._-]+", host)):
        raise ValueError(f"not a valid domain name: {host[:80]!r}")
    if ipv:
        sub, sld, suffix, root = "", host, "", host
    else:
        ext = _EXTRACT(host)
        sub, sld, suffix = ext.subdomain, ext.domain, ext.suffix
        sub = _WWW.sub("", sub + ".").rstrip(".") if sub else ""
        root = f"{sld}.{suffix}" if sld and suffix else (sld or host)
    return ParsedURL(url=url, scheme=scheme, host=host, subdomain=sub, sld=sld,
                     suffix=suffix, root_domain=root, path=parts.path or "",
                     query=parts.query or "", port=port,
                     has_userinfo=parts.username is not None, ip_version=ipv)


def to_host_scope(raw: str) -> str:
    """'https://www.Login.example.com:8443/a?b#c' -> 'login.example.com'."""
    p = parse_url(raw)
    if p.ip_version:
        return p.host
    stripped = _WWW.sub("", p.host)
    # 'www.org' would become 'org', which is not a domain: keep the host as it is then.
    return stripped if "." in stripped else p.host


# ------------------------------------------------------------- helpers
def shannon_entropy(s: str) -> float:
    """H = -sum(p_i * log2 p_i) over the characters of s, in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _tokens(s: str) -> list[str]:
    return [t for t in _TOKEN_SPLIT.split(s.lower()) if t]


def keyword_hits(text: str) -> list[str]:
    """Distinct lure words in text (substring match for words of 5+ letters)."""
    low = text.lower()
    toks = set(_tokens(low))
    return [k for k in SUSPICIOUS_KEYWORDS if k in toks or (len(k) >= 5 and k in low)]


def brand_impersonation_hits(p: ParsedURL) -> list[str]:
    """Brands named in the URL whose registered domain is not the brand's own.

    'paypal.com/signin' -> []          (the brand's own domain)
    'paypal.com.verify-acct.xyz' -> ['paypal']
    'secure-paypal-login.com' -> ['paypal']
    Limitation: a brand's genuine secondary domains (e.g. paypalobjects.com)
    are only recognised if they are on the curated list in lists.py.
    """
    if p.sld in BRANDS:   # registered domain IS a known brand domain label
        owned = {p.sld}
    else:
        owned = set()
    text_tokens = _tokens(f"{p.host} {p.path} {p.query}")
    hits = []
    for b in BRANDS:
        if b in owned:
            continue
        if any(t == b or (len(b) >= 5 and b in t) for t in text_tokens):
            hits.append(b)
    return hits


def _matches_platform(p: ParsedURL, platforms: set[str]) -> bool:
    return p.root_domain in platforms or any(
        p.host == d or p.host.endswith("." + d) for d in platforms)


def _tld(p: ParsedURL) -> str:
    return p.suffix.rsplit(".", 1)[-1] if p.suffix else ""


# ---------------------------------------------------------- extraction
def _lexical(p: ParsedURL) -> dict:
    u = p.url
    letters = sum(c.isalpha() for c in u)
    digits = sum(c.isdigit() for c in u)
    toks = _tokens(u)
    return {
        "url_length": len(u),
        "hostname_length": len(p.host),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "longest_token_length": max((len(t) for t in toks), default=0),
        "count_dots": u.count("."),
        "count_hyphens": u.count("-"),
        "count_underscores": u.count("_"),
        "count_digits": digits,
        "count_at": u.count("@"),
        "count_question": u.count("?"),
        "count_equals": u.count("="),
        "count_percent": u.count("%"),
        "count_ampersand": u.count("&"),
        "slash_depth": p.path.count("/"),
        "has_ipv4": int(p.ip_version == 4),
        "has_ipv6": int(p.ip_version == 6),
        "is_https": int(p.scheme == "https"),
        "nonstandard_port": int(p.port is not None and p.port not in (80, 443)),
        "subdomain_count": len(p.subdomain.split(".")) if p.subdomain else 0,
        "is_shortener": int(_matches_platform(p, SHORTENERS)),
        "has_punycode": int("xn--" in p.host),
        "risky_tld": int(_tld(p) in RISKY_TLDS),
        "is_hosting_platform": int(_matches_platform(p, HOSTING_PLATFORMS)),
        "has_userinfo": int(p.has_userinfo),
        "double_slash_in_path": int("//" in p.path),
        "hostname_entropy": round(shannon_entropy(p.host), 4),
        "path_entropy": round(shannon_entropy(p.path), 4),
        "digit_letter_ratio": round(digits / max(letters, 1), 4),
        "suspicious_keyword_count": len(keyword_hits(u)),
        "brand_impersonation": int(bool(brand_impersonation_hits(p))),
    }


def extract_features(url: str, scope: str = "full",
                     host_lookup: "HostLookup | None" = None) -> dict:
    """Feature dictionary for one URL, in the column order of feature_names().

    scope="host" analyses only the host name (see module docstring).
    host_lookup, if given and enabled, adds the three optional host features.
    """
    target = url if scope == "full" else to_host_scope(url)
    p = parse_url(target)
    feats = _lexical(p)
    out = {k: feats[k] for k in feature_names(scope)}
    if host_lookup is not None:
        out.update(host_lookup.lookup(p.root_domain))
    return out


def extract_features_df(urls: Iterable[str], scope: str = "full",
                        host_lookup: "HostLookup | None" = None):
    """Vectorise many URLs into a pandas DataFrame (one row per URL).

    URLs that cannot be parsed raise ValueError; clean the data first with
    data_pipeline.clean_dataset(), which drops them and reports how many.
    """
    import pandas as pd

    rows = [extract_features(u, scope, host_lookup) for u in urls]
    cols = feature_names(scope, host_lookup is not None)
    return pd.DataFrame(rows, columns=cols)


# ------------------------------------------------- analyst explanations
def risk_factors(url: str) -> list[dict]:
    """Plain-language rule-based indicators for the analyst view.

    These do NOT change the ML score; they explain which URL properties a
    human should look at. Each item: {"severity", "feature", "message"}.
    """
    p = parse_url(url)
    f = _lexical(p)
    out: list[dict] = []

    def add(sev, feat, msg):
        out.append({"severity": sev, "feature": feat, "message": msg})

    if f["has_ipv4"] or f["has_ipv6"]:
        add("high", "has_ipv4" if f["has_ipv4"] else "has_ipv6", "Host is a raw IP address instead of a domain name.")
    if f["has_userinfo"] or f["count_at"]:
        add("high", "count_at", "URL contains '@'; text before it is ignored by browsers.")
    brands = brand_impersonation_hits(p)
    if brands:
        add("high", "brand_impersonation",
            f"Brand '{brands[0]}' appears, but the registered domain is {p.root_domain}.")
    if f["has_punycode"]:
        add("high", "has_punycode", "Punycode (xn--) host: possible look-alike characters.")
    kws = keyword_hits(p.url)
    if kws:
        add("medium", "suspicious_keyword_count", "Lure words: " + ", ".join(kws[:5]) + ".")
    if f["is_shortener"]:
        add("medium", "is_shortener", "Link shortener hides the real destination.")
    if f["is_hosting_platform"]:
        add("medium", "is_hosting_platform", f"Free hosting platform ({p.root_domain}).")
    if f["risky_tld"]:
        add("medium", "risky_tld", f"Abuse-prone top-level domain '.{_tld(p)}'.")
    if f["subdomain_count"] >= 3:
        add("medium", "subdomain_count", f"{f['subdomain_count']} sub-domain levels hide the real domain.")
    if f["nonstandard_port"]:
        add("medium", "nonstandard_port", f"Unusual port {p.port}.")
    # Entropy grows with length, so the rule looks at the registered name only,
    # needs 10+ characters, and also needs few vowels or several digits (joined
    # English words such as "accountverify" also reach 3.5 bits/char).
    # The thresholds are project heuristics, not published values.
    sld_letters = [c for c in p.sld if c.isalpha()]
    vowel_ratio = sum(c in "aeiou" for c in sld_letters) / max(len(sld_letters), 1)
    if (len(p.sld) >= 10 and shannon_entropy(p.sld) >= 3.5
            and (vowel_ratio < 0.3 or sum(c.isdigit() for c in p.sld) >= 2)):
        add("low", "hostname_entropy", f"Domain name '{p.sld}' looks randomly generated.")
    if f["url_length"] > 100:
        add("low", "url_length", f"Long URL ({f['url_length']} characters).")
    if f["double_slash_in_path"]:
        add("low", "double_slash_in_path", "'//' in the path may indicate a redirect.")
    return out


# ------------------------------------------- optional host-based lookups
class HostLookup:
    """Optional WHOIS-style domain age (RDAP) and DNS checks, cached and time-boxed.

    Safety and privacy design:
    * Only the registered root domain is queried, never the full URL.
    * RDAP asks the domain *registry* (not the phishing site) for the
      registration date; DNS asks your resolver whether records exist. Neither
      contacts the phishing web server. Note, however, that an attacker who
      runs the domain's authoritative DNS server can see that *some* resolver
      looked the name up, so lookups are off by default.
    * Every network call has a hard timeout (default 2 s); failures return -1
      ("unknown") instead of raising, so the inspector never hangs.
    * Results are cached in a local JSON file for `ttl_days` to avoid repeated
      queries (rate limits, speed, and less exposure).

    External dependencies to verify before relying on them:
    * RDAP bootstrap service https://rdap.org/domain/<name> (redirects to the
      registry's RDAP server). Coverage differs by TLD; some ccTLDs have no
      RDAP service and return unknown.
    * MX lookup needs the optional `dnspython` package. Without it,
      dns_mx_record is -1.
    """

    RDAP_URL = "https://rdap.org/domain/{domain}"
    # Control domain that must resolve. Some networks (proxies, sandboxes)
    # answer "does not exist" for every name; without this check every domain
    # would wrongly get dns_a_record = 0 instead of "unknown".
    CANARY_DOMAIN = "example.com"

    def __init__(self, cache_path: str | Path = "cache/host_lookup.json",
                 timeout: float = 2.0, enabled: bool = True, ttl_days: int = 7):
        self.cache_path = Path(cache_path)
        self.timeout = timeout
        self.enabled = enabled
        self.ttl = ttl_days * 86400
        self._cache: dict = {}
        self._dns_ok: bool | None = None
        self._lock = threading.Lock()   # domain_ages() runs lookups in threads
        if self.cache_path.exists():
            try:
                self._cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self._cache = {}

    UNKNOWN = {"domain_age_days": -1, "dns_a_record": -1, "dns_mx_record": -1}

    def lookup(self, root_domain: str) -> dict:
        d = root_domain.lower().strip(".")
        if not self.enabled or not d or _ip_version(d):
            return dict(self.UNKNOWN)
        hit = self._cache.get(d)
        if hit and time.time() - hit.get("_ts", 0) < self.ttl:
            return {k: hit[k] for k in self.UNKNOWN}
        res = {
            "domain_age_days": self._domain_age(d),
            "dns_a_record": self._dns_a(d),
            "dns_mx_record": self._dns_mx(d),
        }
        self._cache[d] = {**res, "_ts": time.time()}
        self._save()
        return res

    def domain_age(self, root_domain: str) -> int:
        """Domain age in days from RDAP only (no DNS query), cached; -1 if unknown.

        Used by the verdict rule (threat_intel.combine). Only the registered
        domain goes to the RDAP service; the site itself is never contacted.
        Unknown answers are cached for one hour only, so a network hiccup does
        not hide the age for a week."""
        d = root_domain.lower().strip(".")
        if not self.enabled or not d or _ip_version(d):
            return -1
        hit = self._cache.get(d)
        if hit and time.time() - hit.get("_ts", 0) < self.ttl and hit.get("domain_age_days", -1) >= 0:
            return int(hit["domain_age_days"])
        age_hit = self._cache.get("age:" + d)
        if age_hit:
            fresh = self.ttl if age_hit["days"] >= 0 else 3600
            if time.time() - age_hit.get("_ts", 0) < fresh:
                return int(age_hit["days"])
        days = self._domain_age(d)
        with self._lock:
            self._cache["age:" + d] = {"days": days, "_ts": time.time()}
            self._save()
        return days

    def domain_ages(self, root_domains, max_domains: int = 200, workers: int = 8) -> dict[str, int]:
        """Ages for many registered domains, each looked up once, in parallel.
        Domains beyond max_domains get -1 (unknown) so a large batch cannot hang."""
        uniq = list(dict.fromkeys(d.lower().strip(".") for d in root_domains if d))
        todo, rest = uniq[:max_domains], uniq[max_domains:]
        out = {d: -1 for d in rest}
        if todo:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                out.update(zip(todo, ex.map(self.domain_age, todo)))
        return out

    def _save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache, indent=1), encoding="utf-8")
        except OSError:
            pass

    def _domain_age(self, d: str) -> int:
        import urllib.request
        from datetime import datetime, timezone

        req = urllib.request.Request(self.RDAP_URL.format(domain=d),
                                     headers={"Accept": "application/rdap+json",
                                              "User-Agent": "socguard-research/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read(500_000).decode("utf-8", "replace"))
        except Exception:  # network error, 404, timeout, bad JSON -> unknown
            return -1
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                try:
                    created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    return max((datetime.now(timezone.utc) - created).days, 0)
                except ValueError:
                    return -1
        return -1

    def _dns_works(self) -> bool:
        if self._dns_ok is None:
            self._dns_ok = self._resolve(self.CANARY_DOMAIN) == 1
        return self._dns_ok

    def _dns_a(self, d: str) -> int:
        return self._resolve(d) if self._dns_works() else -1

    def _resolve(self, d: str) -> int:
        # socket.getaddrinfo has no timeout argument, so run it in a worker
        # thread and stop waiting after self.timeout seconds.
        # (No "with" block: its exit would wait for a hung lookup thread.)
        ex = ThreadPoolExecutor(max_workers=1)
        fut = ex.submit(socket.getaddrinfo, d, None)
        try:
            return int(bool(fut.result(timeout=self.timeout)))
        except socket.gaierror:
            return 0
        except (FutureTimeout, OSError):
            return -1
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def _dns_mx(self, d: str) -> int:
        if not self._dns_works():
            return -1
        try:
            import dns.exception
            import dns.resolver
        except ImportError:
            return -1
        try:
            ans = dns.resolver.resolve(d, "MX", lifetime=self.timeout)
            return int(len(ans) > 0)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return 0
        except dns.exception.DNSException:
            return -1


if __name__ == "__main__":  # python -m socguard.features  -> prints the feature table
    print(feature_table_markdown())
    print()
    demo = "http://paypal.com.account-verify.xyz/secure/login.php?session=1"
    for k, v in extract_features(demo).items():
        print(f"{k:26} {v}")
    for r in risk_factors(demo):
        print(r)
