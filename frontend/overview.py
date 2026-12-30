
"""
Module A: Dashboard Overview page for SECUREVISION.

Displays real-time KPI cards computed from SQLite records, interactive filters,
five Plotly analytical charts, and a recent security events feed.
"""

from __future__ import annotations

from datetime import datetime, time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from backend.analytics import (
    calculate_success_rate,
    filter_login_dataframe,
    get_failed_logins,
    get_login_activity_by_hour,
    get_login_activity_over_time,
    get_status_distribution,
    get_successful_logins,
    get_top_failed_ips,
    get_top_ips,
    get_total_attempts,
    get_unique_ip_addresses,
)
from backend.auth_log_parser import generate_demo_records, parse_csv_bytes
from config.settings import COLORS, SAMPLE_DATA_PATH
from frontend.data_explorer import ingest_dataframe_into_db
from frontend.styles import (
    apply_plotly_obsidian_theme,
    render_empty_state,
    render_kpi_card,
    render_section_header,
)


def render_overview(
    events_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    settings: dict[str, str],
) -> None:
    """Render the main Security Operations Center Overview dashboard."""

    # Clear project heading
    st.title("SECUREVISION")
    st.caption("Security Operations Center | Authentication Monitoring & Threat Detection")

    # ---------------------------------------------------------
    # EMPTY DATABASE STATE
    # ---------------------------------------------------------

    if events_df.empty:

        render_empty_state(
            "No Authentication Logs Loaded",
            "Your local SQLite database currently has zero login records. "
            "Load the built-in synthetic sample dataset, generate demo records, "
            "or upload your own CSV in Data Explorer.",
            icon_name="shield",
        )

        c1, c2, _ = st.columns([1.2, 1.2, 2.6])

        with c1:
            if st.button(
                "Load Sample Dataset",
                type="primary",
                width="stretch",
                icon=":material/database:",
            ):

                if SAMPLE_DATA_PATH.exists():

                    with st.spinner(
                        "Importing sample dataset and running security analysis..."
                    ):

                        raw_df, err = parse_csv_bytes(
                            SAMPLE_DATA_PATH.read_bytes(),
                            filename="sample_login_data.csv",
                            max_size_mb=float(
                                settings.get("max_csv_size_mb", "10")
                            ),
                        )

                        if err:
                            st.error(err)

                        else:
                            res = ingest_dataframe_into_db(
                                raw_df,
                                "sample_login_data.csv",
                            )

                            if res["success"]:
                                st.success(res["message"])
                                st.rerun()

        with c2:
            if st.button(
                "Generate Demo Records",
                width="stretch",
                icon=":material/auto_awesome:",
            ):

                with st.spinner(
                    "Generating synthetic demonstration records..."
                ):

                    demo_df = generate_demo_records(num_events=80)

                    res = ingest_dataframe_into_db(
                        demo_df,
                        "generated_demo_records.csv",
                    )

                    if res["success"]:
                        st.success(res["message"])
                        st.rerun()

        return

    # ---------------------------------------------------------
    # COMPACT REFRESH BUTTON
    # ---------------------------------------------------------

    refresh_col, _ = st.columns([1, 15])

    with refresh_col:
        if st.button(
            " ",
            icon=":material/refresh:",
            help="Refresh Dashboard",
            key="overview_refresh",
            type="secondary",
        ):
            st.rerun()

    # ---------------------------------------------------------
    # ENSURE TIMESTAMP COLUMN IS DATETIME
    # ---------------------------------------------------------

    working = events_df.copy()

    working["timestamp"] = pd.to_datetime(
        working["timestamp"],
        errors="coerce",
    )

    min_dt = working["timestamp"].min().date()
    max_dt = working["timestamp"].max().date()

    # ---------------------------------------------------------
    # INITIALIZE PERSISTENT FILTER STATE
    # ---------------------------------------------------------

    if "ov_applied" not in st.session_state:

        st.session_state["ov_applied"] = {
            "start_date": min_dt,
            "end_date": max_dt,
            "status": "All",
            "username": "",
            "ip_address": "",
        }

    # ---------------------------------------------------------
    # INTERACTIVE FILTER BAR
    # ---------------------------------------------------------

    render_section_header(
        "Interactive Dashboard Filters",
        "filter",
    )

    with st.form("overview_filters_form"):

        f1, f2, f3, f4 = st.columns(
            [1.35, 1.0, 1.1, 1.1]
        )

        with f1:

            date_range = st.date_input(
                "Date Range",
                value=(
                    st.session_state["ov_applied"].get(
                        "start_date",
                        min_dt,
                    ),
                    st.session_state["ov_applied"].get(
                        "end_date",
                        max_dt,
                    ),
                ),
                min_value=min_dt,
                max_value=max_dt,
            )

        with f2:

            current_status = st.session_state["ov_applied"].get(
                "status",
                "All",
            )

            if current_status not in ["All", "success", "failed"]:
                current_status = "All"

            status_val = st.selectbox(
                "Login Status",
                options=["All", "success", "failed"],
                index=["All", "success", "failed"].index(
                    current_status
                ),
            )

        with f3:

            username_val = st.text_input(
                "Username",
                value=st.session_state["ov_applied"].get(
                    "username",
                    "",
                ),
                placeholder="e.g. alice",
            )

        with f4:

            ip_val = st.text_input(
                "IP Address",
                value=st.session_state["ov_applied"].get(
                    "ip_address",
                    "",
                ),
                placeholder="e.g. 192.168.1.10",
            )

        # -----------------------------------------------------
        # COMPACT FILTER ACTION BUTTONS
        # -----------------------------------------------------

        btn_apply, btn_reset, _ = st.columns(
            [1.2, 1.2, 5.6]
        )

        with btn_apply:

            apply_clicked = st.form_submit_button(
                "Apply Filters",
                type="primary",
                icon=":material/filter_alt:",
                width="content",
            )

        with btn_reset:

            reset_clicked = st.form_submit_button(
                "Reset Filters",
                type="secondary",
                icon=":material/restart_alt:",
                width="content",
            )

    # ---------------------------------------------------------
    # RESET FILTERS
    # ---------------------------------------------------------

    if reset_clicked:

        st.session_state["ov_applied"] = {
            "start_date": min_dt,
            "end_date": max_dt,
            "status": "All",
            "username": "",
            "ip_address": "",
        }

        st.rerun()

    # ---------------------------------------------------------
    # APPLY FILTERS
    # ---------------------------------------------------------

    if apply_clicked:

        if isinstance(date_range, (tuple, list)) and len(date_range) == 2:

            s_dt, e_dt = date_range[0], date_range[1]

        elif isinstance(date_range, (tuple, list)) and len(date_range) == 1:

            s_dt = e_dt = date_range[0]

        else:

            s_dt = e_dt = date_range

        st.session_state["ov_applied"] = {
            "start_date": s_dt,
            "end_date": e_dt,
            "status": status_val,
            "username": username_val,
            "ip_address": ip_val,
        }

    # ---------------------------------------------------------
    # FILTER LOGIN DATA
    # ---------------------------------------------------------

    applied = st.session_state["ov_applied"]

    start_ts = datetime.combine(
        applied["start_date"],
        time.min,
    )

    end_ts = datetime.combine(
        applied["end_date"],
        time.max,
    )

    filtered_df = filter_login_dataframe(
        working,
        username=applied["username"],
        ip_address=applied["ip_address"],
        status=applied["status"],
        start_date=start_ts,
        end_date=end_ts,
    )

    # ---------------------------------------------------------
    # FILTER SECURITY ALERTS
    # ---------------------------------------------------------

    filtered_alerts = (
        alerts_df.copy()
        if alerts_df is not None
        else pd.DataFrame()
    )

    if not filtered_alerts.empty:

        if applied["ip_address"]:

            filtered_alerts = filtered_alerts[
                filtered_alerts["ip_address"]
                .astype(str)
                .str.contains(
                    applied["ip_address"],
                    case=False,
                    na=False,
                    regex=False,
                )
            ]

        if applied["username"]:

            filtered_alerts = filtered_alerts[
                filtered_alerts["username"]
                .astype(str)
                .str.contains(
                    applied["username"],
                    case=False,
                    na=False,
                    regex=False,
                )
            ]

    # ---------------------------------------------------------
    # CALCULATE KPI VALUES
    # ---------------------------------------------------------

    total_attempts = get_total_attempts(filtered_df)

    successful = get_successful_logins(filtered_df)

    failed = get_failed_logins(filtered_df)

    unique_ips = get_unique_ip_addresses(filtered_df)

    alert_count = (
        int(len(filtered_alerts))
        if not filtered_alerts.empty
        else 0
    )

    success_rate = calculate_success_rate(filtered_df)

    # ---------------------------------------------------------
    # SIX KPI CARDS
    # ---------------------------------------------------------

    k1, k2, k3, k4, k5, k6 = st.columns(6)

    with k1:
        render_kpi_card(
            "Total Attempts",
            f"{total_attempts:,}",
            "activity",
            COLORS["primary_accent"],
        )

    with k2:
        render_kpi_card(
            "Successful",
            f"{successful:,}",
            "check-circle",
            COLORS["success"],
        )

    with k3:
        render_kpi_card(
            "Failed Logins",
            f"{failed:,}",
            "alert-circle",
            COLORS["critical"],
        )

    with k4:
        render_kpi_card(
            "Unique IPs",
            f"{unique_ips:,}",
            "network",
            COLORS["secondary_accent"],
        )

    with k5:
        render_kpi_card(
            "Security Alerts",
            f"{alert_count:,}",
            "shield-alert",
            (
                COLORS["warning"]
                if alert_count > 0
                else COLORS["secondary_text"]
            ),
        )

    with k6:
        render_kpi_card(
            "Success Rate",
            f"{success_rate:.1f}%",
            "chart-no-axes-combined",
            COLORS["primary_accent"],
        )

    # ---------------------------------------------------------
    # NO MATCHING RECORDS
    # ---------------------------------------------------------

    if filtered_df.empty:

        render_empty_state(
            "No Matching Records",
            "No login records match the current filter combination. "
            "Click Reset Filters to view all records.",
            icon_name="filter",
        )

        return

    st.markdown(
        "<div style='height:0.65rem;'></div>",
        unsafe_allow_html=True,
    )

    # ---------------------------------------------------------
    # ROW 1: LOGIN STATUS + ACTIVITY OVER TIME
    # ---------------------------------------------------------

    c_left, c_right = st.columns([1.15, 2.0])

    with c_left:

        render_section_header(
            "Login Status Distribution",
            "chart-no-axes-combined",
        )

        dist_df = get_status_distribution(filtered_df)

        color_map = {
            "success": COLORS["success"],
            "failed": COLORS["critical"],
        }

        fig_donut = px.pie(
            dist_df,
            names="status",
            values="count",
            hole=0.62,
            color="status",
            color_discrete_map=color_map,
        )

        fig_donut.update_traces(
            textinfo="percent+label",
            textfont=dict(
                color=COLORS["primary_text"]
            ),
        )

        apply_plotly_obsidian_theme(
            fig_donut,
            height=320,
        )

        st.plotly_chart(
            fig_donut,
            width="stretch",
        )

    with c_right:

        render_section_header(
            "Login Activity Over Time",
            "clock",
        )

        time_df = get_login_activity_over_time(
            filtered_df,
            freq="1h",
        )

        fig_time = go.Figure()

        fig_time.add_trace(
            go.Scatter(
                x=time_df["time_bucket"],
                y=time_df["total_attempts"],
                mode="lines+markers",
                name="Total",
                line=dict(
                    color=COLORS["primary_accent"],
                    width=2.4,
                ),
            )
        )

        fig_time.add_trace(
            go.Scatter(
                x=time_df["time_bucket"],
                y=time_df["successful_attempts"],
                mode="lines",
                name="Success",
                line=dict(
                    color=COLORS["success"],
                    width=1.8,
                    dash="dot",
                ),
            )
        )

        fig_time.add_trace(
            go.Scatter(
                x=time_df["time_bucket"],
                y=time_df["failed_attempts"],
                mode="lines",
                name="Failed",
                line=dict(
                    color=COLORS["critical"],
                    width=2.0,
                ),
            )
        )

        apply_plotly_obsidian_theme(
            fig_time,
            height=320,
        )

        st.plotly_chart(
            fig_time,
            width="stretch",
        )

    # ---------------------------------------------------------
    # ROW 2: TOP IP ADDRESSES + FAILED LOGIN ANALYSIS
    # ---------------------------------------------------------

    c_ip1, c_ip2 = st.columns(2)

    with c_ip1:

        render_section_header(
            "Top IP Addresses",
            "network",
        )

        top_ips_df = get_top_ips(
            filtered_df,
            top_n=8,
        )

        fig_top = px.bar(
            top_ips_df,
            x="ip_address",
            y="total_attempts",
            color_discrete_sequence=[
                COLORS["secondary_accent"]
            ],
            labels={
                "ip_address": "IP Address",
                "total_attempts": "Attempts",
            },
        )

        apply_plotly_obsidian_theme(
            fig_top,
            height=310,
        )

        st.plotly_chart(
            fig_top,
            width="stretch",
        )

    with c_ip2:

        render_section_header(
            "Failed Login Analysis",
            "alert-triangle",
        )

        top_fail_df = get_top_failed_ips(
            filtered_df,
            top_n=8,
        )

        if top_fail_df.empty:

            st.info(
                "No failed login attempts in the current filter selection."
            )

        else:

            fig_fail = px.bar(
                top_fail_df,
                x="ip_address",
                y="failed_attempts",
                color_discrete_sequence=[
                    COLORS["critical"]
                ],
                labels={
                    "ip_address": "IP Address",
                    "failed_attempts": "Failed Attempts",
                },
            )

            apply_plotly_obsidian_theme(
                fig_fail,
                height=310,
            )

            st.plotly_chart(
                fig_fail,
                width="stretch",
            )

    # ---------------------------------------------------------
    # ROW 3: HOURLY DISTRIBUTION + RECENT SECURITY EVENTS
    # ---------------------------------------------------------

    c_hr, c_events = st.columns([1.3, 1.4])

    with c_hr:

        render_section_header(
            "Hourly Login Distribution (00–23h)",
            "calendar",
        )

        hourly_df = get_login_activity_by_hour(filtered_df)

        fig_hour = go.Figure()

        fig_hour.add_trace(
            go.Bar(
                x=hourly_df["hour"],
                y=hourly_df["successful_attempts"],
                name="Success",
                marker_color=COLORS["success"],
            )
        )

        fig_hour.add_trace(
            go.Bar(
                x=hourly_df["hour"],
                y=hourly_df["failed_attempts"],
                name="Failed",
                marker_color=COLORS["critical"],
            )
        )

        fig_hour.update_layout(
            barmode="stack"
        )

        fig_hour.update_xaxes(
            dtick=2,
            title_text="Hour of Day",
        )

        fig_hour.update_yaxes(
            title_text="Events"
        )

        apply_plotly_obsidian_theme(
            fig_hour,
            height=320,
        )

        st.plotly_chart(
            fig_hour,
            width="stretch",
        )

    with c_events:

        render_section_header(
            "Recent Security Events",
            "bell",
        )

        if filtered_alerts.empty:

            st.info(
                "No security alerts generated for the active filter scope."
            )

        else:

            display_alerts = filtered_alerts[
                [
                    "id",
                    "severity",
                    "rule_name",
                    "ip_address",
                    "event_count",
                    "review_status",
                    "detected_at",
                ]
            ].head(8)

            st.dataframe(
                display_alerts,
                width="stretch",
                hide_index=True,
            )
