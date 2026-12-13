"""Adversarial-evasion test (synopsis objective O8).

A lexical URL model only sees the text of the URL, so an attacker who knows
which properties the model dislikes can choose a URL that avoids them. This
module rewrites known phishing URLs the way an attacker could, then measures
how many of them each model still detects.

All rewrites are offline string operations: no URL is opened, resolved or
fetched. The rewritten URLs are hypothetical; they are not checked for
existence. The goal is to measure robustness of the models, not to produce
working phishing links.

Rewrites (each one changes only the host name, because the deployed models use
host-name features):

* strip_keywords   - remove lure words (login, secure, verify, ...) from the host
* strip_hyphens_digits - remove hyphens and digits from the host labels
* drop_subdomains  - keep only the registered domain (a.b.evil.xyz -> evil.xyz)
* lookalike_chars  - swap letters for look-alike digits (o->0, l->1, e->3)
* free_hosting     - move the page to a sub-domain of a free hosting platform
* url_shortener    - hide the URL behind a public URL shortener
* clean_dot_com    - re-register as a short, clean .com name (letters only)
"""

from __future__ import annotations

import random
import re
import time
from typing import Callable, Iterable

import pandas as pd

from .features import parse_url
from .lists import SUSPICIOUS_KEYWORDS

_LURES = sorted({k.replace("-", "") for k in SUSPICIOUS_KEYWORDS}, key=len, reverse=True)
_LOOKALIKE = str.maketrans({"o": "0", "l": "1", "e": "3", "a": "4", "s": "5"})

DESCRIPTIONS = {
    "strip_keywords": "Remove lure words (login, secure, verify, account, ...) from the host name",
    "strip_hyphens_digits": "Remove hyphens and digits from the host name",
    "drop_subdomains": "Keep only the registered domain (drop every sub-domain)",
    "lookalike_chars": "Swap letters for look-alike digits in the domain (o to 0, l to 1, e to 3)",
    "free_hosting": "Move the page to a sub-domain of a free hosting platform (netlify.app)",
    "url_shortener": "Hide the URL behind a public URL shortener (bit.ly)",
    "clean_dot_com": "Re-register as a short, letters-only .com name",
}


def _host_parts(url: str):
    p = parse_url(url)
    if p.ip_version:
        return None
    return p


def _rebuild(host: str) -> str:
    return f"https://{host}/"


def _clean_label(label: str) -> str:
    label = re.sub(r"-{2,}", "-", label).strip("-")
    return label


def strip_keywords(url: str, rng: random.Random | None = None) -> str | None:
    p = _host_parts(url)
    if p is None or not p.sld:
        return None
    labels = [lab for lab in (p.subdomain.split(".") if p.subdomain else [])] + [p.sld]
    out = []
    for lab in labels:
        new = lab
        for kw in _LURES:
            new = new.replace(kw, "")
        out.append(_clean_label(new))
    sld = out[-1] or p.sld                      # never leave the domain empty
    subs = [s for s in out[:-1] if s]
    new_host = ".".join(subs + [sld, p.suffix])
    return None if new_host == p.host.removeprefix("www.") else _rebuild(new_host)


def strip_hyphens_digits(url: str, rng: random.Random | None = None) -> str | None:
    p = _host_parts(url)
    if p is None or not p.sld:
        return None
    clean = lambda s: re.sub(r"[-0-9]", "", s)  # noqa: E731
    sld = clean(p.sld) or p.sld
    subs = [clean(s) for s in p.subdomain.split(".")] if p.subdomain else []
    new_host = ".".join([s for s in subs if s] + [sld, p.suffix])
    return None if new_host == p.host.removeprefix("www.") else _rebuild(new_host)


def drop_subdomains(url: str, rng: random.Random | None = None) -> str | None:
    p = _host_parts(url)
    if p is None or not p.subdomain:
        return None
    return _rebuild(p.root_domain)


def lookalike_chars(url: str, rng: random.Random | None = None) -> str | None:
    p = _host_parts(url)
    if p is None or not p.sld:
        return None
    sld = p.sld.translate(_LOOKALIKE)
    if sld == p.sld:
        return None
    subs = [p.subdomain] if p.subdomain else []
    return _rebuild(".".join(subs + [sld, p.suffix]))


def free_hosting(url: str, rng: random.Random | None = None) -> str | None:
    p = _host_parts(url)
    if p is None or not p.sld:
        return None
    return _rebuild(f"{p.sld}.netlify.app")


def url_shortener(url: str, rng: random.Random | None = None) -> str | None:
    rng = rng or random.Random(0)
    slug = "".join(rng.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(7))
    return f"https://bit.ly/{slug}"


def clean_dot_com(url: str, rng: random.Random | None = None) -> str | None:
    p = _host_parts(url)
    if p is None or not p.sld:
        return None
    letters = re.sub(r"[^a-z]", "", p.sld)[:10]
    if len(letters) < 3:
        return None
    return _rebuild(f"{letters}.com")


PERTURBATIONS: dict[str, Callable[..., str | None]] = {
    "strip_keywords": strip_keywords,
    "strip_hyphens_digits": strip_hyphens_digits,
    "drop_subdomains": drop_subdomains,
    "lookalike_chars": lookalike_chars,
    "free_hosting": free_hosting,
    "url_shortener": url_shortener,
    "clean_dot_com": clean_dot_com,
}


def perturb_all(urls: Iterable[str], seed: int = 42) -> dict[str, list[tuple[str, str]]]:
    """{perturbation: [(original, rewritten), ...]} for the URLs the rewrite applies to."""
    rng = random.Random(seed)
    out: dict[str, list[tuple[str, str]]] = {k: [] for k in PERTURBATIONS}
    for u in urls:
        for name, fn in PERTURBATIONS.items():
            try:
                new = fn(u, rng)
            except ValueError:
                new = None
            if new:
                out[name].append((u, new))
    return out


def evaluate(scorers: dict[str, Callable[[list[str]], "list[float]"]], phishing_urls: list[str],
             threshold: float = 0.5, seed: int = 42) -> pd.DataFrame:
    """Detection rate of each model before and after each rewrite.

    scorers: {model name: function(list of URLs) -> phishing probabilities}.
    Every input URL must be a known phishing URL. Returns one row per
    (perturbation, model) with:
      n                 URLs the rewrite applies to
      recall_original   share of those URLs detected before the rewrite
      recall_rewritten  share detected after the rewrite
      evasion_rate      share of the originally detected URLs that are missed
                        after the rewrite (the attacker's success rate)
    """
    pairs = perturb_all(phishing_urls, seed=seed)
    rows = []
    for name, pr in pairs.items():
        if not pr:
            continue
        orig = [a for a, _ in pr]
        new = [b for _, b in pr]
        for model, score in scorers.items():
            t0 = time.perf_counter()
            p0 = pd.Series(list(score(orig))) >= threshold
            p1 = pd.Series(list(score(new))) >= threshold
            detected = int(p0.sum())
            evaded = int((p0 & ~p1).sum())
            rows.append({"perturbation": name, "description": DESCRIPTIONS[name], "model": model,
                         "n": len(pr), "recall_original": round(float(p0.mean()), 4),
                         "recall_rewritten": round(float(p1.mean()), 4),
                         "evasion_rate": round(evaded / detected, 4) if detected else float("nan"),
                         "seconds": round(time.perf_counter() - t0, 3)})
    return pd.DataFrame(rows)


def summary_markdown(df: pd.DataFrame) -> str:
    """Wide table: rows = rewrite, columns = models, cells = recall before -> after."""
    if df.empty:
        return "No evasion results."
    models = list(dict.fromkeys(df["model"]))
    lines = ["# Adversarial-evasion test (objective O8)", "",
             "Known phishing URLs from the hold-out test set were rewritten the way an attacker could "
             "(offline string edits, nothing was fetched). Each cell shows the share still detected: "
             "before -> after the rewrite. Lower 'after' means the model is easier to evade.", "",
             "| Rewrite | n | " + " | ".join(models) + " |",
             "|---|---|" + "---|" * len(models)]
    for pert, g in df.groupby("perturbation", sort=False):
        cells = []
        for m in models:
            r = g[g["model"] == m].iloc[0]
            cells.append(f"{r['recall_original']:.2f} -> {r['recall_rewritten']:.2f}")
        lines.append(f"| {DESCRIPTIONS[pert]} | {int(g['n'].iloc[0]):,} | " + " | ".join(cells) + " |")
    lines += ["", "Caveat: the rewritten URLs are hypothetical and were never checked for existence. "
              "The test shows which URL properties each model relies on, not how often real attackers "
              "use each trick."]
    return "\n".join(lines)
