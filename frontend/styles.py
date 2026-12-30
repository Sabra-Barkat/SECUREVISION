"""
Obsidian Cyber Design System CSS, typography, and reusable HTML UI components.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

import streamlit as st

from config.settings import COLORS
from utils.helpers import lucide_icon
from utils.validators import escape_html


def inject_obsidian_cyber_css() -> None:
    """Inject the Obsidian Cyber dark SOC theme, Google Fonts, and card styling."""
    st.markdown(
        f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Manrope:wght@600;700;800&display=swap');

        /* Base app canvas */
        .stApp {{
            background-color: {COLORS["primary_bg"]};
            color: {COLORS["primary_text"]};
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
        }}

        /* Sidebar surface */
        section[data-testid="stSidebar"] {{
            background-color: {COLORS["sidebar_bg"]};
            border-right: 1px solid {COLORS["border"]};
        }}

        section[data-testid="stSidebar"] * {{
            color: {COLORS["primary_text"]};
        }}

        /* Headings */
        h1, h2, h3, h4, .sv-heading {{
            font-family: 'Manrope', 'Inter', sans-serif !important;
            color: {COLORS["primary_text"]} !important;
            letter-spacing: -0.015em;
        }}

        /* Monospace utility */
        .sv-mono, code, pre {{
            font-family: 'JetBrains Mono', monospace !important;
        }}

        /* Main container padding */
        .block-container {{
            padding-top: 1.4rem;
            padding-bottom: 2.5rem;
            max-width: 1400px;
        }}

        /* Card styling */
        .sv-card {{
            background-color: {COLORS["card_bg"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 14px;
            padding: 1.1rem 1.25rem;
            margin-bottom: 0.9rem;
        }}

        .sv-kpi-card {{
            background-color: {COLORS["card_bg"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 14px;
            padding: 1rem 1.15rem;
            height: 100%;
        }}

        .sv-kpi-label {{
            font-size: 0.78rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: {COLORS["secondary_text"]};
            display: flex;
            align-items: center;
            gap: 0.45rem;
            margin-bottom: 0.45rem;
        }}

        .sv-kpi-value {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 1.65rem;
            font-weight: 700;
            color: {COLORS["primary_text"]};
            line-height: 1.2;
        }}

        .sv-kpi-sub {{
            font-size: 0.78rem;
            color: {COLORS["secondary_text"]};
            margin-top: 0.35rem;
        }}

        /* Top header banner */
        .sv-top-header {{
            background-color: {COLORS["secondary_bg"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 14px;
            padding: 1.05rem 1.35rem;
            margin-bottom: 1.2rem;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 1rem;
        }}

        .sv-header-title {{
            font-family: 'Manrope', sans-serif;
            font-size: 1.35rem;
            font-weight: 700;
            color: {COLORS["primary_text"]};
            display: flex;
            align-items: center;
            gap: 0.55rem;
            margin: 0;
        }}

        .sv-header-desc {{
            font-size: 0.88rem;
            color: {COLORS["secondary_text"]};
            margin-top: 0.2rem;
        }}

        .sv-meta-pills {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.55rem;
            align-items: center;
        }}

        .sv-pill {{
            background-color: {COLORS["primary_bg"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 999px;
            padding: 0.32rem 0.75rem;
            font-size: 0.78rem;
            color: {COLORS["secondary_text"]};
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
        }}

        .sv-pill strong {{
            color: {COLORS["primary_text"]};
            font-family: 'JetBrains Mono', monospace;
            font-weight: 500;
        }}

        /* Severity badges */
        .sv-badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 999px;
            font-size: 0.72rem;
            font-weight: 700;
            font-family: 'JetBrains Mono', monospace;
            letter-spacing: 0.04em;
        }}
        .sv-badge-critical {{ background: rgba(255, 100, 124, 0.16); color: {COLORS["critical"]}; border: 1px solid rgba(255, 100, 124, 0.45); }}
        .sv-badge-high {{ background: rgba(255, 180, 84, 0.16); color: {COLORS["warning"]}; border: 1px solid rgba(255, 180, 84, 0.45); }}
        .sv-badge-medium {{ background: rgba(155, 140, 255, 0.16); color: {COLORS["secondary_accent"]}; border: 1px solid rgba(155, 140, 255, 0.45); }}
        .sv-badge-low {{ background: rgba(32, 214, 199, 0.14); color: {COLORS["primary_accent"]}; border: 1px solid rgba(32, 214, 199, 0.4); }}
        .sv-badge-success {{ background: rgba(54, 214, 160, 0.15); color: {COLORS["success"]}; border: 1px solid rgba(54, 214, 160, 0.45); }}

        /* Buttons */
        .stButton > button, .stDownloadButton > button {{
            border-radius: 10px !important;
            border: 1px solid {COLORS["border"]} !important;
            background-color: {COLORS["secondary_bg"]} !important;
            color: {COLORS["primary_text"]} !important;
            font-weight: 600 !important;
            transition: border-color 0.15s ease, background-color 0.15s ease;
        }}

        .stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"] {{
            background-color: {COLORS["primary_accent"]} !important;
            color: #0B1218 !important;
            border-color: {COLORS["primary_accent"]} !important;
        }}

        .stButton > button:hover, .stDownloadButton > button:hover {{
            border-color: {COLORS["primary_accent"]} !important;
        }}

        /* Inputs and DataFrames */
        div[data-baseweb="select"] > div,
        div[data-baseweb="input"] > div,
        div[data-baseweb="base-input"] {{
            background-color: {COLORS["primary_bg"]} !important;
            border-color: {COLORS["border"]} !important;
            color: {COLORS["primary_text"]} !important;
            border-radius: 10px !important;
        }}

        div[data-testid="stDataFrame"] {{
            border: 1px solid {COLORS["border"]};
            border-radius: 12px;
            overflow: hidden;
        }}

        /* Empty state box */
        .sv-empty-state {{
            background-color: {COLORS["secondary_bg"]};
            border: 1px dashed {COLORS["border"]};
            border-radius: 16px;
            padding: 2rem 1.5rem;
            text-align: center;
            margin: 1rem 0;
        }}

        .sv-empty-title {{
            font-family: 'Manrope', sans-serif;
            font-size: 1.15rem;
            font-weight: 700;
            color: {COLORS["primary_text"]};
            margin-top: 0.65rem;
        }}

        .sv-empty-sub {{
            font-size: 0.9rem;
            color: {COLORS["secondary_text"]};
            max-width: 580px;
            margin: 0.45rem auto 0 auto;
        }}

        /* Hide noisy Streamlit deploy button */
        .stDeployButton {{ display: none; }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_section_header(title: str, icon_name: str, subtitle: str = "") -> None:
    """Render a consistent section heading with a Lucide icon."""
    icon_html = lucide_icon(icon_name, size=18, color=COLORS["primary_accent"])
    sub_html = (
        f'<div style="font-size:0.84rem; color:{COLORS["secondary_text"]}; margin-top:0.15rem;">'
        f"{escape_html(subtitle)}</div>"
        if subtitle
        else ""
    )
    st.markdown(
        f"""
        <div style="margin: 0.5rem 0 0.75rem 0;">
            <div style="display:flex; align-items:center; gap:0.5rem; font-family:'Manrope',sans-serif; font-size:1.05rem; font-weight:700; color:{COLORS['primary_text']};">
                {icon_html}
                <span>{escape_html(title)}</span>
            </div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str,
    value: str,
    icon_name: str,
    accent_color: str = COLORS["primary_accent"],
    subtext: str = "",
) -> None:
    """Render a single KPI card following the Obsidian Cyber visual language."""
    icon_html = lucide_icon(icon_name, size=16, color=accent_color)
    sub_html = f'<div class="sv-kpi-sub">{escape_html(subtext)}</div>' if subtext else ""
    st.markdown(
        f"""
        <div class="sv-kpi-card">
            <div class="sv-kpi-label">{icon_html}<span>{escape_html(label)}</span></div>
            <div class="sv-kpi-value" style="color:{accent_color};">{escape_html(value)}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_top_header(
    page_title: str,
    page_description: str,
    icon_name: str,
    dataset_status: str,
    last_analysis_ts: Optional[datetime],
) -> bool:
    """
    Render the persistent top header with dataset status, timestamp, and Refresh action.

    Returns True if the user clicked the Refresh button.
    """
    ts_label = last_analysis_ts.strftime("%Y-%m-%d %H:%M:%S") if last_analysis_ts else "Not run yet"
    col_header, col_refresh = st.columns([5.5, 1.1])

    with col_header:
        icon_html = lucide_icon(icon_name, size=22, color=COLORS["primary_accent"])
        db_icon = lucide_icon("database", size=14, color=COLORS["primary_accent"])
        time_icon = lucide_icon("clock", size=14, color=COLORS["secondary_accent"])
        st.markdown(
            f"""
            <div class="sv-top-header">
                <div>
                    <div class="sv-header-title">{icon_html}<span>{escape_html(page_title)}</span></div>
                    <div class="sv-header-desc">{escape_html(page_description)}</div>
                </div>
                <div class="sv-meta-pills">
                    <span class="sv-pill">{db_icon} Dataset: <strong>{escape_html(dataset_status)}</strong></span>
                    <span class="sv-pill">{time_icon} Last Analysis: <strong>{escape_html(ts_label)}</strong></span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_refresh:
        st.markdown("<div style='height: 0.4rem;'></div>", unsafe_allow_html=True)
        return st.button("Refresh", key=f"refresh_btn_{page_title}", width="stretch")


def render_empty_state(title: str, message: str, icon_name: str = "database") -> None:
    """Render a clean, informative empty state box when no log records exist."""
    icon_html = lucide_icon(icon_name, size=36, color=COLORS["primary_accent"])
    st.markdown(
        f"""
        <div class="sv-empty-state">
            <div>{icon_html}</div>
            <div class="sv-empty-title">{escape_html(title)}</div>
            <div class="sv-empty-sub">{escape_html(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def apply_plotly_obsidian_theme(fig, height: int = 340):
    """Apply consistent Obsidian Cyber colors and typography to a Plotly figure."""
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(16,24,32,0.45)",
        font=dict(family="Inter, sans-serif", color=COLORS["primary_text"], size=12),
        title_font=dict(family="Manrope, sans-serif", color=COLORS["primary_text"], size=14),
        margin=dict(l=28, r=20, t=36, b=28),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            borderwidth=0,
            font=dict(color=COLORS["secondary_text"], size=11),
        ),
        xaxis=dict(
            gridcolor="rgba(51,65,85,0.45)",
            zerolinecolor=COLORS["border"],
            tickfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["secondary_text"]),
        ),
        yaxis=dict(
            gridcolor="rgba(51,65,85,0.45)",
            zerolinecolor=COLORS["border"],
            tickfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["secondary_text"]),
        ),
    )
    return fig
