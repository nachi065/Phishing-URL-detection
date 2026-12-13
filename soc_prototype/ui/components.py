"""Reusable, escaped HTML components for the SOC-Lite app.

Security rule for this module: every dynamic value goes through ``esc()``
before it is placed in HTML. URLs are shown only in their defanged form and
never as ``<a href>``, so nothing an analyst pastes can become a live link or
inject markup. Streamlit's ``st.html`` additionally sanitises with DOMPurify,
so this is defence in depth, not the only control.
"""

from __future__ import annotations

import html
from pathlib import Path

import streamlit as st

CSS_PATH = Path(__file__).with_name("tokens.css")

# ---------------------------------------------------------------- vocabulary
# One place for the words, tones and icons used for each state.
VERDICT = {
    "phishing": {"label": "Phishing", "long": "Phishing / malicious", "tone": "phishing", "icon": "x-octagon"},
    "review":   {"label": "Suspicious", "long": "Suspicious / needs review", "tone": "review", "icon": "alert"},
    "benign":   {"label": "Benign", "long": "Safe / benign", "tone": "benign", "icon": "check"},
    "error":    {"label": "Invalid", "long": "Invalid input", "tone": "error", "icon": "minus"},
}
SOURCE = {"ml": "ML model", "feed": "Threat feed", "ml+feed": "ML + popular-site list",
          "external": "External reputation service", "ml+external": "ML + external reputation service",
          "ml+age": "ML + domain age"}
# Status of one external reputation check -> (badge text, tone, icon)
EXTERNAL_STATUS = {"malicious": ("Malicious", "phishing", "x-octagon"),
                   "suspicious": ("Suspicious", "review", "alert"),
                   "clean": ("Clean", "benign", "check"), "unknown": ("Not seen", "stale", "minus"),
                   "skipped": ("Skipped", "stale", "minus"), "error": ("Error", "stale", "alert")}

# Icons are plain Unicode glyphs inside a styled span: Streamlit's HTML sanitiser
# removes inline SVG, and glyphs need no external assets. They are decorative
# (aria-hidden) unless a label is given; the text next to them carries meaning.
_ICONS = {"check": "\u2713", "alert": "!", "x-octagon": "\u2715", "minus": "\u2013", "feed": "\u25c9",
          "clock": "\u25f7", "shield": "\u26e8", "dot": "\u25cf", "lock": "\u25a3"}


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def icon(name: str, size: int = 16, label: str | None = None) -> str:
    aria = f'role="img" aria-label="{esc(label)}"' if label else 'aria-hidden="true"'
    return (f'<span class="sg-ic" data-ic="{esc(name)}" {aria} '
            f'style="--sg-ic-size:{int(size)}px">{_ICONS[name]}</span>')


def inject_css() -> None:
    st.html(CSS_PATH)


def render(markup: str) -> None:
    st.html(markup)


# ---------------------------------------------------------------- building blocks
def badge(text: str, tone: str, icon_name: str = "dot") -> str:
    return f'<span class="sg-badge" data-tone="{esc(tone)}">{icon(icon_name, 14)}{esc(text)}</span>'


def verdict_badge(verdict: str) -> str:
    v = VERDICT.get(verdict, VERDICT["error"])
    return badge(v["label"], v["tone"], v["icon"])


def page_header(title: str, subtitle: str = "", eyebrow: str = "") -> None:
    render('<header class="sg-header">'
           + (f'<p class="sg-eyebrow">{esc(eyebrow)}</p>' if eyebrow else "")
           + f'<h1 class="sg-title">{esc(title)}</h1>'
           + (f'<p class="sg-subtitle">{esc(subtitle)}</p>' if subtitle else "")
           + "</header>")


def section(title: str) -> None:
    render(f'<h2 class="sg-section">{esc(title)}</h2>')


def kpi_tiles(items: list[dict]) -> None:
    """items: {label, value, note?, tone?}. Rendered as a responsive grid."""
    cells = []
    for it in items:
        tone = f' data-tone="{esc(it["tone"])}"' if it.get("tone") else ""
        cells.append(f'<div class="sg-card"{tone}><p class="sg-card-label">{esc(it["label"])}</p>'
                     f'<p class="sg-card-value">{esc(it["value"])}</p>'
                     + (f'<p class="sg-card-note">{esc(it["note"])}</p>' if it.get("note") else "")
                     + "</div>")
    render(f'<div class="sg-kpis" role="list">{"".join(cells)}</div>'.replace(
        '<div class="sg-card"', '<div role="listitem" class="sg-card"'))


def verdict_banner(verdict: str, source: str | None, defanged_url: str, detail: str) -> None:
    v = VERDICT.get(verdict, VERDICT["error"])
    by = SOURCE.get(source or "ml", source or "ML model")
    render(f'<section class="sg-verdict" data-tone="{v["tone"]}" role="status" aria-live="polite">'
           f'<div class="sg-verdict-icon">{icon(v["icon"], 40, v["long"])}</div><div>'
           f'<p class="sg-eyebrow">Final verdict, decided by {esc(by)}</p>'
           f'<p class="sg-verdict-title">{esc(v["long"])}</p>'
           f'<p class="sg-verdict-meta">{esc(detail)}</p>'
           f'<p class="sg-verdict-url">{esc(defanged_url)}</p></div></section>')


def meter(value: float, threshold: float, tone: str) -> str:
    """Horizontal 0..100 % bar with a threshold mark. Pure CSS, no chart library."""
    pct = max(0.0, min(1.0, float(value))) * 100
    thr = max(0.0, min(1.0, float(threshold))) * 100
    return (f'<div class="sg-meter" data-tone="{esc(tone)}" role="meter" aria-valuemin="0" aria-valuemax="100" '
            f'aria-valuenow="{pct:.1f}" aria-label="Phishing probability {pct:.1f} percent, threshold {thr:.0f} percent">'
            f'<div class="sg-meter-fill" style="width:{pct:.1f}%"></div>'
            f'<div class="sg-meter-mark" style="left:calc({thr:.1f}% - 1px)" title="threshold"></div></div>'
            f'<div class="sg-meter-scale"><span>0%</span><span>threshold {thr:.0f}%</span><span>100%</span></div>')


def score_cards(cards: list[dict]) -> None:
    """cards: {step, label, value_html, body_html, tone}. value_html/body_html must be pre-escaped."""
    out = []
    for c in cards:
        out.append(f'<article class="sg-card" data-tone="{esc(c["tone"])}">'
                   f'<p class="sg-card-label"><span class="sg-step">{esc(c["step"])}</span>{esc(c["label"])}</p>'
                   f'<div class="sg-card-value">{c["value_html"]}</div>{c["body_html"]}</article>')
    grid = "sg-grid-4" if len(cards) == 4 else "sg-grid-3"
    render(f'<div class="{grid}">{"".join(out)}</div>')


def signal_tiles(signals: list[dict]) -> None:
    """signals: {name, value, hit(bool), hint}."""
    out = []
    for s in signals:
        flag = icon("alert", 14, "risk signal") if s["hit"] else ""
        out.append(f'<div class="sg-signal" data-hit="{int(bool(s["hit"]))}" title="{esc(s.get("hint", ""))}">'
                   f'<p class="sg-signal-name">{esc(s["name"])}</p>'
                   f'<p class="sg-signal-value">{flag}{esc(s["value"])}</p></div>')
    render(f'<div class="sg-signals">{"".join(out)}</div>')


def item_list(items: list[tuple[str, str, str]]) -> None:
    """items: (tone, icon_name, text). Text is escaped."""
    if not items:
        return
    lis = "".join(f'<li data-tone="{esc(t)}"><span style="color:var(--sg-tone)">{icon(i, 16)}</span>'
                  f'<span>{esc(txt)}</span></li>' for t, i, txt in items)
    render(f'<ul class="sg-list">{lis}</ul>')


def chips(values: list[str]) -> str:
    return "".join(f'<span class="sg-chip">{esc(v)}</span>' for v in values)


def key_values(rows: list[tuple[str, str]], target=None) -> None:
    body = "".join(f"<dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in rows)
    (target or st).html(f'<dl class="sg-kv">{body}</dl>')
