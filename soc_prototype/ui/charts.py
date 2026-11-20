"""Plotly chart helpers that follow the design tokens.

Colour roles (validated reference palette, light and dark steps):
* categorical slots 1..8 in fixed order, never cycled, used for models and metrics;
* status colours (benign / review / phishing) are fixed in both themes and are
  only used for verdicts, always next to a text label or legend;
* text, axes and grid stay in neutral ink so colour never carries text.
"""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

CATEGORICAL = {
    "light": ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"],
    "dark":  ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9", "#e66767"],
}
STATUS = {"benign": "#0ca30c", "review": "#fab219", "phishing": "#d03b3b", "feed": "#6250d6", "stale": "#898781"}
INK = {"light": {"text": "#0b0b0b", "muted": "#52514e", "grid": "#e1e0d9", "axis": "#c3c2b7", "surface": "#fcfcfb"},
       "dark":  {"text": "#f0efec", "muted": "#c3c2b7", "grid": "#2c2c2a", "axis": "#383835", "surface": "#1a1a19"}}
MODEL_ORDER = ["Logistic Regression", "Decision Tree", "Random Forest", "SVM (RBF)", "XGBoost"]


def mode() -> str:
    try:
        t = st.context.theme.type
    except Exception:  # older Streamlit or no browser context (tests)
        t = None
    return "dark" if t == "dark" else "light"


def series(i: int) -> str:
    return CATEGORICAL[mode()][i % 8]


def model_color(name: str) -> str:
    """Colour follows the entity, never its rank."""
    return series(MODEL_ORDER.index(name)) if name in MODEL_ORDER else INK[mode()]["muted"]


def style(fig: go.Figure, height: int = 300, x_title: str = "", y_title: str = "",
          legend: bool = True) -> go.Figure:
    ink = INK[mode()]
    fig.update_layout(
        height=height, margin=dict(l=8, r=48, t=36 if legend else 12, b=8),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=ink["text"], size=13),
        legend=dict(orientation="h", y=1.02, yanchor="bottom", x=0, title_text="", font=dict(color=ink["muted"])),
        showlegend=legend, bargap=0.28, bargroupgap=0.08,
        hoverlabel=dict(bgcolor=ink["surface"], font_color=ink["text"], bordercolor=ink["axis"]),
    )
    fig.update_xaxes(title_text=x_title, gridcolor=ink["grid"], linecolor=ink["axis"], zerolinecolor=ink["axis"],
                     tickfont=dict(color=ink["muted"]), title_font=dict(color=ink["muted"], size=12))
    fig.update_yaxes(title_text=y_title, gridcolor=ink["grid"], linecolor=ink["axis"], zerolinecolor=ink["axis"],
                     tickfont=dict(color=ink["muted"]), title_font=dict(color=ink["muted"], size=12))
    fig.update_traces(selector=dict(type="bar"), marker_line_width=0)
    return fig


def show(fig: go.Figure, key: str | None = None) -> None:
    st.plotly_chart(fig, width="stretch", key=key, config={"displaylogo": False})
