"""
Permanent left navigation sidebar for SECUREVISION.
"""

from __future__ import annotations

from typing import Tuple

import streamlit as st

from config.settings import APP_NAME, APP_SUBTITLE, APP_VERSION, COLORS
from utils.helpers import lucide_icon
from utils.validators import escape_html

# Ordered navigation pages matching Section 4 & Section 5 Lucide icon specs
NAV_ITEMS: list[tuple[str, str]] = [
    ("Overview", "shield-check"),
    ("Login Activity", "activity"),
    ("IP Analysis", "network"),
    ("Threat Detection", "shield-alert"),
    ("Data Explorer", "database"),
    ("Reports", "file-chart-column"),
    ("Settings", "settings"),
    ("About Project", "info"),
]


def render_sidebar(
    db_ok: bool,
    db_status_text: str,
    total_events: int,
    dataset_names: list[str],
) -> Tuple[str, str]:
    """
    Render the Obsidian Cyber sidebar with brand logo, page navigation,
    dataset scope selector, and live system status cards.

    Returns:
        (selected_page_name, selected_dataset_filter)
    """
    if "current_page" not in st.session_state:
        st.session_state["current_page"] = "Overview"

    with st.sidebar:
        shield_svg = lucide_icon("shield-check", size=26, color=COLORS["primary_accent"])
        st.markdown(
            f"""
            <div style="display:flex; align-items:center; gap:0.65rem; padding:0.4rem 0 0.9rem 0; border-bottom:1px solid {COLORS['border']}; margin-bottom:0.85rem;">
                <div style="background:rgba(32,214,199,0.12); border:1px solid rgba(32,214,199,0.35); border-radius:10px; padding:0.45rem; display:flex;">
                    {shield_svg}
                </div>
                <div>
                    <div style="font-family:'Manrope',sans-serif; font-weight:800; font-size:1.08rem; letter-spacing:0.04em; color:{COLORS['primary_text']};">
                        {APP_NAME}
                    </div>
                    <div style="font-size:0.73rem; color:{COLORS['secondary_text']};">
                        {APP_SUBTITLE}
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            f"<div style='font-size:0.72rem; font-weight:700; text-transform:uppercase; "
            f"letter-spacing:0.08em; color:{COLORS['secondary_text']}; margin-bottom:0.4rem;'>Navigation</div>",
            unsafe_allow_html=True,
        )

        for page_name, icon_name in NAV_ITEMS:
            is_active = st.session_state["current_page"] == page_name
            btn_type = "primary" if is_active else "secondary"
            if st.button(
                page_name,
                key=f"nav_{page_name}",
                width="stretch",
                type=btn_type,
            ):
                st.session_state["current_page"] = page_name
                st.rerun()

        st.markdown(
            f"<div style='border-top:1px solid {COLORS['border']}; margin:0.85rem 0;'></div>",
            unsafe_allow_html=True,
        )

        # Dataset scope filter
        scope_options = ["All Datasets"] + dataset_names
        current_scope = st.session_state.get("dataset_scope", "All Datasets")
        if current_scope not in scope_options:
            current_scope = "All Datasets"
        selected_scope = st.selectbox(
            "Active Dataset Scope",
            options=scope_options,
            index=scope_options.index(current_scope),
            key="sidebar_dataset_scope",
        )
        st.session_state["dataset_scope"] = selected_scope

        # System & Database Status Panel
        status_color = COLORS["success"] if db_ok else COLORS["critical"]
        db_icon = lucide_icon("server", size=14, color=status_color)
        data_icon = lucide_icon("database", size=14, color=COLORS["primary_accent"])
        dataset_summary = f"{total_events:,} event(s)" if total_events > 0 else "No records loaded"

        st.markdown(
            f"""
            <div style="background:{COLORS['primary_bg']}; border:1px solid {COLORS['border']}; border-radius:12px; padding:0.75rem 0.85rem; margin-top:0.8rem; font-size:0.78rem;">
                <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.4rem;">
                    <span style="color:{COLORS['secondary_text']}; display:flex; align-items:center; gap:0.35rem;">{db_icon} Database</span>
                    <span style="color:{status_color}; font-weight:600;">{escape_html(db_status_text)}</span>
                </div>
                <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.4rem;">
                    <span style="color:{COLORS['secondary_text']}; display:flex; align-items:center; gap:0.35rem;">{data_icon} Dataset</span>
                    <span class="sv-mono" style="color:{COLORS['primary_text']};">{escape_html(dataset_summary)}</span>
                </div>
                <div style="display:flex; align-items:center; justify-content:space-between;">
                    <span style="color:{COLORS['secondary_text']};">Version</span>
                    <span class="sv-mono" style="color:{COLORS['secondary_text']};">v{APP_VERSION}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    return st.session_state["current_page"], selected_scope
