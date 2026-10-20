"""Trusted-domain (allow-list) layer.

The list holds registered domains of popular websites (see README for the
source). A URL whose registered domain is on the list is reported as
"trusted site" before the ML model is consulted, the same way browsers
combine reputation lists with heuristics.

Domains where anyone can publish content (free hosting, link shorteners,
file-sharing areas) are never trusted beyond their own home page, because
phishers abuse them.
"""

from __future__ import annotations

from pathlib import Path

from .features import ParsedURL, is_hosting_platform, is_shortener


class TrustedDomains:
    def __init__(self, domains: set[str]):
        self.domains = domains

    @classmethod
    def load(cls, path: str | Path) -> "TrustedDomains":
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        return cls({ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")})

    def __len__(self):
        return len(self.domains)

    def check(self, p: ParsedURL) -> tuple[bool, str]:
        """Return (trusted, reason)."""
        if p.is_ip or p.registered not in self.domains:
            return False, ""
        if is_shortener(p):
            return False, f"{p.registered} is a link shortener, so the destination is unknown."
        if is_hosting_platform(p):
            if p.host_nowww == p.registered:
                return True, f"{p.registered} home page is on the trusted popular-sites list."
            return False, (f"{p.registered} is on the popular-sites list, but this address is "
                           "user-published content on it, which phishers abuse.")
        return True, f"{p.registered} is on the trusted popular-sites list."
