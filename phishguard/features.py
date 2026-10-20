"""URL parsing and feature extraction.

Two feature sets are defined:

* HOST features  - computed from the host name only (after removing a leading
  "www."). This is the set the deployed app uses. See README "Why host
  features" for the reason: in the PhiUSIIL dataset every legitimate URL is a
  bare "https://www.<domain>" home page, so features from the scheme, the
  "www" prefix or the path would teach the model a shortcut instead of
  phishing patterns.
* URL features   - the full lexical feature list from the synopsis (length,
  dots, '@', HTTPS, path, query, ...). Trained and reported for comparison.

Only the URL string is analysed; no page is ever downloaded.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

from .lists import BRANDS, HOSTING_PLATFORMS, SHORTENERS, SUSPICIOUS_KEYWORDS

# Offline extractor: uses the public-suffix snapshot bundled with tldextract,
# so it never makes a network request (no lag, works without internet).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

TOP_TLDS = [
    "com", "org", "net", "edu", "gov", "de", "uk", "ru", "jp", "br", "in",
    "au", "fr", "it", "nl", "cn", "io", "co", "app", "dev", "xyz", "top",
    "info", "online", "site", "shop", "store", "me", "us", "ca",
]
RISKY_TLDS = {
    "xyz", "top", "online", "site", "shop", "store", "club", "live", "icu",
    "buzz", "click", "link", "rest", "fit", "cyou", "cfd", "sbs", "gq", "ml",
    "cf", "tk", "ga", "zip", "mov", "support", "vip", "monster", "work",
}
_WWW = re.compile(r"^www\d*\.")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_VOWELS = set("aeiou")


class InvalidURL(ValueError):
    pass


@dataclass
class ParsedURL:
    original: str
    url: str           # normalised URL with a scheme
    scheme: str        # '' if the user did not type one
    host: str          # lower-case host, port and user-info removed
    host_nowww: str
    subdomain: str     # sub-domain part of host_nowww
    sld: str           # second-level label, e.g. "paypal"
    suffix: str        # public suffix, e.g. "com" or "co.uk"
    registered: str    # sld + suffix, e.g. "paypal.com"
    path: str
    query: str
    port: int | None
    has_userinfo: bool
    is_ip: bool


def parse_url(raw: str) -> ParsedURL:
    if raw is None:
        raise InvalidURL("Please enter a URL.")
    original = raw
    raw = raw.strip()
    if not raw:
        raise InvalidURL("Please enter a URL.")
    if len(raw) > 4096:
        raise InvalidURL("That URL is too long (over 4096 characters).")
    if any(c.isspace() for c in raw):
        raise InvalidURL("A URL cannot contain spaces.")

    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", raw)
    scheme = m.group(1).lower() if m else ""
    to_parse = raw if m else "http://" + raw
    try:
        parts = urlsplit(to_parse)
        host = parts.hostname or ""
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError as e:
        raise InvalidURL(f"Could not read that URL ({e}).")

    host = host.strip(".").lower()
    if not host:
        raise InvalidURL("Could not find a domain name in that URL.")
    # Internationalised domain names -> punycode, so 'xn--' can be detected.
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            host = "".join(c if ord(c) < 128 else "x" for c in host)

    is_ip = _is_ip(host)
    if not is_ip and "." not in host:
        raise InvalidURL("That does not look like a web address (no dot in the domain).")
    if not is_ip and not re.fullmatch(r"[a-z0-9._-]+", host):
        raise InvalidURL("The domain name contains characters that are not allowed.")

    host_nowww = _WWW.sub("", host) if not is_ip else host
    if is_ip:
        sub, sld, suffix, registered = "", host, "", host
    else:
        ext = _EXTRACT(host_nowww)
        sub, sld, suffix = ext.subdomain, ext.domain, ext.suffix
        registered = f"{sld}.{suffix}" if sld and suffix else (sld or suffix)

    return ParsedURL(
        original=original, url=to_parse if not m else raw, scheme=scheme,
        host=host, host_nowww=host_nowww, subdomain=sub, sld=sld, suffix=suffix,
        registered=registered, path=parts.path or "", query=parts.query or "",
        port=port, has_userinfo=bool(parts.username), is_ip=is_ip,
    )


def _is_ip(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # Hex / decimal encoded IPv4 such as 0x7f000001 or 3232235777
    return bool(re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", h))


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _max_run(s: str, pred) -> int:
    best = cur = 0
    for ch in s:
        cur = cur + 1 if pred(ch) else 0
        best = max(best, cur)
    return best


def _tokens(s: str) -> list[str]:
    return [t for t in _TOKEN_SPLIT.split(s.lower()) if t]


def keyword_hits(text: str) -> list[str]:
    text = text.lower()
    toks = set(_tokens(text))
    hits = []
    for k in SUSPICIOUS_KEYWORDS:
        if (len(k) >= 5 and k in text) or k in toks:
            hits.append(k)
    return hits


def brand_hits(text: str) -> list[str]:
    toks = _tokens(text)
    hits = []
    for b in BRANDS:
        if any(t == b or (len(b) >= 5 and b in t) for t in toks):
            hits.append(b)
    return hits


def is_shortener(p: ParsedURL) -> bool:
    return p.registered in SHORTENERS or p.host_nowww in SHORTENERS


def is_hosting_platform(p: ParsedURL) -> bool:
    h = p.host_nowww
    if p.registered in HOSTING_PLATFORMS:
        return True
    return any(h == d or h.endswith("." + d) for d in HOSTING_PLATFORMS)


def _tld(p: ParsedURL) -> str:
    return p.suffix.rsplit(".", 1)[-1] if p.suffix else ""


def _tld_onehot(p: ParsedURL) -> dict:
    t = _tld(p)
    d = {f"tld_{x}": int(t == x) for x in TOP_TLDS}
    d["tld_other"] = int(t not in TOP_TLDS)
    return d


# ---------------------------------------------------------------- HOST set
def host_features(p: ParsedURL) -> dict:
    h, sub, sld = p.host_nowww, p.subdomain, p.sld
    letters = [c for c in sld if c.isalpha()]
    sub_brands = brand_hits(sub)
    sld_brands = [] if sld in BRANDS else [b for b in brand_hits(sld) if b != sld]
    f = {
        "host_length": len(h),
        "sld_length": len(sld),
        "subdomain_length": len(sub),
        "subdomain_levels": len(sub.split(".")) if sub else 0,
        "suffix_length": len(p.suffix),
        "suffix_levels": p.suffix.count(".") + 1 if p.suffix else 0,
        "dots_in_host": h.count("."),
        "hyphens_in_host": h.count("-"),
        "hyphens_in_sld": sld.count("-"),
        "digits_in_host": sum(c.isdigit() for c in h),
        "digit_ratio_host": sum(c.isdigit() for c in h) / max(len(h), 1),
        "is_ip": int(p.is_ip),
        "has_punycode": int("xn--" in h),
        "host_entropy": entropy(h),
        "sld_entropy": entropy(sld),
        "sld_vowel_ratio": (sum(c in _VOWELS for c in letters) / len(letters)) if letters else 0.0,
        "sld_max_consonant_run": _max_run(sld, lambda c: c.isalpha() and c not in _VOWELS),
        "host_max_digit_run": _max_run(h, str.isdigit),
        "keywords_in_host": len(keyword_hits(h)),
        "brand_in_subdomain": int(bool(sub_brands)),
        "brand_inside_sld": int(bool(sld_brands)),
        "is_shortener": int(is_shortener(p)),
        "is_hosting_platform": int(is_hosting_platform(p)),
        "risky_tld": int(_tld(p) in RISKY_TLDS),
    }
    f.update(_tld_onehot(p))
    return f


# ----------------------------------------------------------------- URL set
def url_features(p: ParsedURL) -> dict:
    u = p.url
    n = max(len(u), 1)
    f = {
        "url_length": len(u),
        "host_length": len(p.host),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "dots": u.count("."),
        "hyphens": u.count("-"),
        "underscores": u.count("_"),
        "slashes": u.count("/"),
        "digits": sum(c.isdigit() for c in u),
        "digit_ratio": sum(c.isdigit() for c in u) / n,
        "letter_ratio": sum(c.isalpha() for c in u) / n,
        "at_signs": u.count("@"),
        "question_marks": u.count("?"),
        "equals": u.count("="),
        "ampersands": u.count("&"),
        "percent": u.count("%"),
        "other_special": sum(c in "~!$*,;'()[]{}|^`" for c in u),
        "is_ip": int(p.is_ip),
        "subdomain_count_raw": len(p.host.split(".")) - (p.suffix.count(".") + 2) if not p.is_ip else 0,
        "has_www": int(p.host.startswith("www")),
        "is_https": int(p.scheme == "https"),
        "has_port": int(p.port is not None),
        "url_entropy": entropy(u),
        "keywords_in_url": len(keyword_hits(u)),
        "is_shortener": int(is_shortener(p)),
    }
    f.update(_tld_onehot(p))
    return f


HOST_FEATURES = list(host_features(parse_url("https://example.com")).keys())
URL_FEATURES = list(url_features(parse_url("https://example.com")).keys())


# ------------------------------------------------------- human indicators
def indicators(p: ParsedURL) -> list[dict]:
    """Plain-language checks shown next to the model verdict.

    These do not change the model's score; they explain what a person should
    look at in the URL.
    """
    out = []

    def add(level, text):
        out.append({"level": level, "text": text})

    full = p.url.lower()
    if p.is_ip:
        add("bad", "The address uses a raw IP number instead of a domain name.")
    if p.has_userinfo or "@" in p.host:
        add("bad", "The URL contains '@'. Browsers ignore everything before it, a classic trick to hide the real site.")
    if "xn--" in p.host:
        add("bad", "The domain uses punycode (xn--), which can disguise look-alike letters.")
    sub_brands = brand_hits(p.subdomain)
    path_brands = [b for b in brand_hits(p.path + " " + p.query) if b not in brand_hits(p.sld)]
    sld_brands = [] if p.sld in BRANDS else [b for b in brand_hits(p.sld) if b != p.sld]
    if sub_brands:
        add("bad", f"Brand name '{sub_brands[0]}' appears in the sub-domain, but the real domain is {p.registered}.")
    if sld_brands:
        add("warn", f"The domain {p.registered} contains the brand name '{sld_brands[0]}'. Check that this is the brand's official domain.")
    if path_brands and not sub_brands:
        add("warn", f"Brand name '{path_brands[0]}' appears in the path of a site on {p.registered}.")
    kws = keyword_hits(full)
    if kws:
        add("warn", "Contains words often used as lures: " + ", ".join(kws[:5]) + ".")
    if is_shortener(p):
        add("warn", "This is a link shortener, so the final destination is hidden.")
    if is_hosting_platform(p):
        add("warn", f"Hosted on {p.registered}, a free hosting platform where anyone can publish a page.")
    if _tld(p) in RISKY_TLDS:
        add("warn", f"The '.{_tld(p)}' ending is cheap to register and common in phishing.")
    levels = len(p.subdomain.split(".")) if p.subdomain else 0
    if levels >= 3:
        add("warn", f"The host has {levels} sub-domain levels, which can push the real domain out of view.")
    if p.sld.count("-") >= 2:
        add("warn", "The domain name contains several hyphens.")
    if p.port is not None and p.port not in (80, 443):
        add("warn", f"Uses an unusual port ({p.port}).")
    if len(p.url) > 100:
        add("info", f"The URL is long ({len(p.url)} characters).")
    if "//" in p.path:
        add("warn", "The path contains '//', which is sometimes used for redirects.")
    if p.scheme == "http":
        add("info", "The connection is not encrypted (http, not https).")
    elif p.scheme == "https":
        add("good", "Uses https. Note: most phishing sites also use https today, so this alone proves nothing.")
    return out
