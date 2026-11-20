"""Zero-Touch Safety and Privacy Guard.

Cybersecurity rationale (for the project report, "Research Methodology" and
"Validity and Reliability" chapters)
-------------------------------------------------------------------------
1. Zero-touch analysis. A phishing URL is live attacker infrastructure.
   Opening it (fetching HTML, running JavaScript, following redirects) can
   trigger drive-by downloads, reveal the analyst's IP address to the attacker
   and tell the attacker that the lure was "clicked". This module therefore
   never makes a network request. It only parses the URL *string*.

2. Privacy guard. Phishing URLs found in user reports and mail gateways often
   carry personal data: the victim's e-mail address (pre-filled into a fake
   login form), session IDs, password-reset tokens, OAuth codes and marketing
   trackers that identify the recipient. If such a URL is written to a log,
   pasted into a ticket or sent to an external reputation service, that data
   leaks to third parties ("telemetry leakage"). Before a URL is logged or
   used for an external pivot it is sanitised:

   * tracking parameters (utm_*, fbclid, gclid, ...) are removed;
   * sensitive parameters (token, session, password, email, code, ...) keep
     their *name* (useful evidence) but their *value* is replaced by
     "REDACTED";
   * any other value that looks like an e-mail address, a JWT or a long
     random token is redacted, whatever the parameter is called;
   * user-info ("user:password@") and the "#fragment" are removed;
   * path segments that contain an e-mail address or a long token are
     redacted.

3. Defanging. Indicators of compromise (IOCs) are shown and exported in
   "defanged" form (hxxps://evil[.]com) so that no viewer, mail client or
   chat tool turns them into a clickable link. This is standard SOC practice.

4. Minimal-disclosure pivots. Links to external analyst services (Netcraft,
   CheckPhish) are built from the registered root domain only (for example
   "paypal-secure.xyz"), never from the full URL, so no path, token or victim
   identifier is disclosed to the third party.

Important: the sanitised URL is for *logging and display*. The ML features in
features.py are computed from the original URL string, in memory only, because
the obfuscation patterns being removed here are themselves phishing signals.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import tldextract

# Offline public-suffix extractor: uses the snapshot bundled with tldextract
# and never downloads the suffix list, so the sanitizer stays zero-network.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

MAX_URL_LENGTH = 8192          # refuse absurd inputs (log-flooding / DoS guard)
REDACTED = "REDACTED"

# Parameters that only identify the recipient or campaign. They carry no
# security evidence, so they are dropped completely.
TRACKING_PARAMS = {
    "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "yclid",
    "igshid", "mc_cid", "mc_eid", "_ga", "_gl", "_hsenc", "_hsmi", "mkt_tok",
    "oly_anon_id", "oly_enc_id", "vero_id", "rb_clickid", "s_cid", "trk",
    "ref_src", "spm", "scid", "ttclid", "twclid", "li_fat_id", "epik",
}
TRACKING_PREFIXES = ("utm_", "pk_", "hsa_", "mtm_")

# Parameters whose *values* are secrets or personal data. The name is kept
# (an analyst needs to know a "token" was present), the value is not.
SENSITIVE_PARAM_PATTERN = re.compile(
    r"(^|[_\-.])("
    r"pass(word|wd)?|pwd|secret|token|access_token|id_token|refresh_token|"
    r"auth|authorization|bearer|jwt|session|sess|sid|phpsessid|jsessionid|"
    r"aspsessionid|cookie|key|apikey|api_key|signature|sig|hmac|otp|pin|"
    r"code|nonce|state|saml(request|response)?|ticket|"
    r"email|e-mail|mail|user|username|login|uid|userid|account|acct|"
    r"phone|mobile|ssn|dob|card|cc|cvv|iban"
    r")($|[_\-.])",
    re.IGNORECASE,
)

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$")
_HEX_TOKEN = re.compile(r"^[A-Fa-f0-9]{24,}$")
_B64_TOKEN = re.compile(r"^[A-Za-z0-9+/_\-]{24,}={0,2}$")
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://")


class UnsafeInputError(ValueError):
    """Raised for input that cannot be handled safely (empty, too long, ...)."""


@dataclass
class SanitizedURL:
    """Result of sanitising one URL.

    Only `safe_url`, `defanged_url`, `root_domain` and the *names* in the
    lists may be logged. The original URL is deliberately not stored here.
    """

    safe_url: str
    defanged_url: str
    host: str
    root_domain: str
    removed_tracking: list[str] = field(default_factory=list)
    redacted_params: list[str] = field(default_factory=list)
    redacted_path_segments: int = 0
    removed_userinfo: bool = False
    removed_fragment: bool = False

    @property
    def was_modified(self) -> bool:
        return bool(self.removed_tracking or self.redacted_params
                    or self.redacted_path_segments or self.removed_userinfo
                    or self.removed_fragment)

    def to_log_dict(self) -> dict:
        """Dictionary that is safe to write to the audit log or IOC report."""
        return {
            "safe_url": self.safe_url,
            "defanged_url": self.defanged_url,
            "root_domain": self.root_domain,
            "removed_tracking": self.removed_tracking,
            "redacted_params": self.redacted_params,
            "redacted_path_segments": self.redacted_path_segments,
            "removed_userinfo": self.removed_userinfo,
            "removed_fragment": self.removed_fragment,
        }


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_like_secret(value: str) -> bool:
    """Heuristic: does this value look like an e-mail, JWT or random token?

    A long string with high character entropy is very unlikely to be a
    human-readable word and very likely to be a session ID or one-time token.
    The 3.5 bits/char threshold is a heuristic chosen for this project, not a
    published standard; ordinary words score lower (about 2.5 to 3.3).
    """
    v = value.strip()
    if not v:
        return False
    if _EMAIL.search(v) or _JWT.match(v) or _HEX_TOKEN.match(v):
        return True
    return bool(_B64_TOKEN.match(v)) and _shannon_entropy(v) >= 3.5


def is_tracking_param(name: str) -> bool:
    n = name.lower()
    return n in TRACKING_PARAMS or n.startswith(TRACKING_PREFIXES)


def is_sensitive_param(name: str) -> bool:
    return bool(SENSITIVE_PARAM_PATTERN.search(name))


def root_domain_of(host: str) -> str:
    """Registered domain (eTLD+1), e.g. 'login.paypal.com.evil.co.uk' -> 'evil.co.uk'.

    Uses the Public Suffix List snapshot bundled with tldextract, so multi-part
    suffixes such as 'co.uk' or 'com.au' are handled correctly. For an IP
    address the IP itself is returned.
    """
    host = host.strip(".").lower()
    if not host:
        return ""
    ext = _EXTRACT(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return ext.domain or host


def defang(url_or_domain: str) -> str:
    """Make an IOC non-clickable: 'https://a.com' -> 'hxxps://a[.]com'."""
    s = re.sub(r"^http", "hxxp", url_or_domain, flags=re.IGNORECASE)
    s = s.replace("://", "[://]") if not s.lower().startswith("hxxp") else s
    return s.replace(".", "[.]")


def refang(s: str) -> str:
    """Reverse of defang (used when an analyst pastes a defanged IOC)."""
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[://]", "://")
    return re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)


def _split(raw: str):
    raw = raw.strip()
    if not raw:
        raise UnsafeInputError("Empty URL.")
    if len(raw) > MAX_URL_LENGTH:
        raise UnsafeInputError(f"URL longer than {MAX_URL_LENGTH} characters.")
    if any(c.isspace() for c in raw):
        raise UnsafeInputError("A URL cannot contain spaces.")
    raw = refang(raw)
    if not _SCHEME.match(raw):
        raw = "http://" + raw
    try:
        return urlsplit(raw)
    except ValueError as exc:
        raise UnsafeInputError(f"Unparseable URL: {exc}") from exc


def _redact_path(path: str) -> tuple[str, int]:
    count = 0
    segs = []
    for seg in path.split("/"):
        if seg and looks_like_secret(seg):
            segs.append(REDACTED)
            count += 1
        else:
            segs.append(seg)
    return "/".join(segs), count


def sanitize_url(raw: str) -> SanitizedURL:
    """Return a privacy-stripped copy of `raw` that is safe to log or share.

    No network access is performed. The function only parses the string.
    """
    parts = _split(raw)
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host if not port else f"{host}:{port}"
    if ":" in host and not host.startswith("["):  # IPv6 literal
        netloc = f"[{host}]" + (f":{port}" if port else "")

    removed_tracking, redacted_params, kept = [], [], []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if is_tracking_param(name):
            removed_tracking.append(name)
        elif is_sensitive_param(name) or looks_like_secret(value):
            redacted_params.append(name)
            kept.append((name, REDACTED))
        else:
            kept.append((name, value))

    path, n_redacted = _redact_path(parts.path)
    safe = urlunsplit((parts.scheme.lower(), netloc, path, urlencode(kept), ""))
    return SanitizedURL(
        safe_url=safe,
        defanged_url=defang(safe),
        host=host,
        root_domain=root_domain_of(host),
        removed_tracking=removed_tracking,
        redacted_params=redacted_params,
        redacted_path_segments=n_redacted,
        removed_userinfo=bool(parts.username or parts.password),
        removed_fragment=bool(parts.fragment),
    )


# --------------------------------------------------------------- pivots
# Only the root domain is ever placed in these links. The URL formats below
# were correct to the best of the author's knowledge at the time of writing;
# third-party sites change their URLs, so check them before the viva.
PIVOT_TEMPLATES = {
    "Netcraft Site Report": "https://sitereport.netcraft.com/?url={domain}",
    "CheckPhish (manual lookup)": "https://checkphish.bolster.ai/",
}


def pivot_links(root_domain: str) -> dict[str, str]:
    """Analyst pivot links built from the root domain only (minimal disclosure)."""
    d = root_domain.strip().lower()
    if not d or "/" in d or "?" in d or "@" in d:
        raise UnsafeInputError("Pivot links accept a bare root domain only.")
    enc = quote(d, safe=".-")
    return {name: tpl.format(domain=enc) for name, tpl in PIVOT_TEMPLATES.items()}


if __name__ == "__main__":  # quick manual demo: python -m socguard.sanitizer
    demo = ("https://alice:hunter2@login.paypal.com.secure-check.xyz/"
            "verify/alice@example.com/?utm_source=mail&session=abc123"
            "&next=home&t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig#alice@example.com")
    s = sanitize_url(demo)
    for k, v in s.to_log_dict().items():
        print(f"{k:24} {v}")
    print(pivot_links(s.root_domain))
