"""
Module C: IP Analysis page for SECUREVISION.

Ranks IP addresses by failure counts and provides a single-IP drill-down view
with timeline, distribution chart, and associated usernames.
"""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from backend.ip_analyzer import get_ip_detail, rank_ips_by_failures
from config.settings import COLORS
from frontend.styles import (
    apply_plotly_obsidian_theme,
    render_empty_state,
    render_kpi_card,
    render_section_header,
)
from utils.helpers import format_timestamp


def render_ip_analysis(events_df: pd.DataFrame) -> None:
    """Render the IP-level aggregation ranking and detailed IP inspector."""
    if events_df.empty:
        render_empty_state(
            "No IP Activity Available",
            "Upload or load a login dataset first to analyze per-IP authentication metrics.",
            icon_name="network",
        )
        return

    ranked_df = rank_ips_by_failures(events_df)
    render_section_header(
        "IP Addresses Ranked by Failed Login Attempts",
        "network",
        "Failure counts help prioritize analyst review and do not automatically classify an IP as malicious.",
    )

    display_ranked = ranked_df.rename(
        columns={
            "ip_address": "IP Address",
            "total_attempts": "Total Attempts",
            "successful_attempts": "Successful",
            "failed_attempts": "Failed",
            "unique_usernames": "Unique Usernames",
            "first_observed": "First Observed",
            "last_observed": "Last Observed",
            "failure_percentage": "Failure %",
        }
    )
    st.dataframe(display_ranked, width="stretch", hide_index=True)

    st.markdown("---")
    render_section_header("Single-IP Detail Inspector", "search")

    ip_options = ranked_df["ip_address"].astype(str).tolist()
    selected_ip = st.selectbox("Select IP Address to Inspect", options=ip_options, key="ip_detail_selector")
    detail = get_ip_detail(events_df, selected_ip)

    st.info(detail["analyst_note"])

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        render_kpi_card("Total Attempts", f"{detail['total_attempts']:,}", "activity", COLORS["primary_accent"])
    with k2:
        render_kpi_card("Successful", f"{detail['successful_attempts']:,}", "check-circle", COLORS["success"])
    with k3:
        render_kpi_card("Failed", f"{detail['failed_attempts']:,}", "alert-circle", COLORS["critical"])
    with k4:
        render_kpi_card("Failure Rate", f"{detail['failure_percentage']:.1f}%", "alert-triangle", COLORS["warning"])
    with k5:
        render_kpi_card("Unique Users", f"{detail['unique_usernames']:,}", "user-round", COLORS["secondary_accent"])

    st.caption(
        f"First Observed: `{format_timestamp(detail['first_observed'])}`  |  "
        f"Last Observed: `{format_timestamp(detail['last_observed'])}`  |  "
        f"Associated Usernames: `{', '.join(detail['associated_usernames']) or '—'}`"
    )

    c1, c2 = st.columns([1.05, 1.95])
    with c1:
        render_section_header("Outcome Distribution", "chart-no-axes-combined")
        dist_df = detail["status_distribution"]
        if not dist_df.empty:
            fig_pie = px.pie(
                dist_df,
                names="status",
                values="count",
                hole=0.6,
                color="status",
                color_discrete_map={"success": COLORS["success"], "failed": COLORS["critical"]},
            )
            apply_plotly_obsidian_theme(fig_pie, height=290)
            st.plotly_chart(fig_pie, width="stretch")

    with c2:
        render_section_header("IP Activity Timeline", "clock")
        tl_df = detail["timeline_df"]
        if not tl_df.empty:
            fig_tl = go.Figure()
            fig_tl.add_trace(
                go.Bar(
                    x=tl_df["time_bucket"],
                    y=tl_df["successful_attempts"],
                    name="Success",
                    marker_color=COLORS["success"],
                )
            )
            fig_tl.add_trace(
                go.Bar(
                    x=tl_df["time_bucket"],
                    y=tl_df["failed_attempts"],
                    name="Failed",
                    marker_color=COLORS["critical"],
                )
            )
            fig_tl.update_layout(barmode="stack")
            apply_plotly_obsidian_theme(fig_tl, height=290)
            st.plotly_chart(fig_tl, width="stretch")

    render_section_header(f"Login History for {selected_ip}", "file-text")
    hist = detail["history_df"]
    if not hist.empty:
        st.dataframe(
            hist[["id", "timestamp", "username", "status", "source_file"]],
            width="stretch",
            hide_index=True,
        )
