
"""
Module B: Detailed Login Activity explorer for SECUREVISION.

Provides searchable, filterable, sortable, and paginated access to stored
authentication logs with CSV export. Never displays passwords or secrets.
"""

from __future__ import annotations

from datetime import datetime, time
import math

import pandas as pd
import streamlit as st

from backend.analytics import filter_login_dataframe
from frontend.styles import render_empty_state, render_section_header


def render_login_activity(
    events_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
) -> None:
    """Render the searchable, paginated Login Activity table."""

    # ---------------------------------------------------------
    # EMPTY DATABASE CHECK
    # ---------------------------------------------------------

    if events_df.empty:

        render_empty_state(
            "No Login Activity Recorded",
            "Import a CSV dataset in Data Explorer or load the sample "
            "dataset on Overview to inspect login records.",
            icon_name="activity",
        )
        return

    # ---------------------------------------------------------
    # PREPARE LOGIN DATA
    # ---------------------------------------------------------

    working = events_df.copy()

    working["timestamp"] = pd.to_datetime(
        working["timestamp"],
        errors="coerce",
    )

    working = working.dropna(subset=["timestamp"])

    if working.empty:

        render_empty_state(
            "No Valid Timestamps",
            "The available login records do not contain valid timestamps.",
            icon_name="clock",
        )
        return

    # ---------------------------------------------------------
    # DETECTION STATUS
    # ---------------------------------------------------------

    alert_ips: set[str] = set()

    if (
        alerts_df is not None
        and not alerts_df.empty
        and "ip_address" in alerts_df.columns
    ):

        alert_ips = set(
            alerts_df["ip_address"].astype(str).tolist()
        )

    working["detection_status"] = (
        working["ip_address"]
        .astype(str)
        .apply(
            lambda ip: (
                "Alert Flagged"
                if ip in alert_ips
                else "Normal"
            )
        )
    )

    # ---------------------------------------------------------
    # DATE LIMITS
    # ---------------------------------------------------------

    min_dt = working["timestamp"].min().date()
    max_dt = working["timestamp"].max().date()

    # ---------------------------------------------------------
    # SEARCH AND FILTER SECTION
    # ---------------------------------------------------------

    render_section_header(
        "Search & Filter Authentication Logs",
        "search",
    )

    # First row: username, IP address and status

    f1, f2, f3 = st.columns(
        [1.4, 1.4, 1.0],
        gap="medium",
    )

    with f1:

        search_user = st.text_input(
            "Username",
            key="la_user",
            placeholder="e.g. alice",
        )

    with f2:

        filter_ip = st.text_input(
            "IP Address",
            key="la_ip",
            placeholder="e.g. 192.168.",
        )

    with f3:

        filter_status = st.selectbox(
            "Status",
            ["All", "success", "failed"],
            key="la_status",
        )

    # Second row: date range and sorting

    f4, f5 = st.columns(
        [1.5, 1.0],
        gap="medium",
    )

    with f4:

        date_range = st.date_input(
            "Date Range",
            value=(min_dt, max_dt),
            min_value=min_dt,
            max_value=max_dt,
            key="la_dates",
        )

    with f5:

        sort_order = st.selectbox(
            "Sort By",
            ["Newest First", "Oldest First"],
            key="la_sort",
        )

    # ---------------------------------------------------------
    # PROCESS DATE RANGE
    # ---------------------------------------------------------

    if isinstance(date_range, (tuple, list)) and len(date_range) == 2:

        s_dt, e_dt = date_range[0], date_range[1]

    elif isinstance(date_range, (tuple, list)) and len(date_range) == 1:

        s_dt = e_dt = date_range[0]

    else:

        s_dt = e_dt = date_range

    # ---------------------------------------------------------
    # APPLY FILTERS
    # ---------------------------------------------------------

    filtered = filter_login_dataframe(
        working,
        username=search_user,
        ip_address=filter_ip,
        status=filter_status,
        start_date=datetime.combine(s_dt, time.min),
        end_date=datetime.combine(e_dt, time.max),
    )

    # ---------------------------------------------------------
    # SORT RECORDS
    # ---------------------------------------------------------

    ascending = sort_order == "Oldest First"

    if not filtered.empty:

        filtered = (
            filtered
            .sort_values(
                "timestamp",
                ascending=ascending,
            )
            .reset_index(drop=True)
        )

    # ---------------------------------------------------------
    # PREPARE EXPORT DATA
    # ---------------------------------------------------------

    export_columns = [
        column
        for column in [
            "id",
            "timestamp",
            "username",
            "ip_address",
            "status",
            "source_file",
            "detection_status",
        ]
        if column in filtered.columns
    ]

    export_df = filtered[export_columns].rename(
        columns={
            "id": "Record ID",
            "timestamp": "Timestamp",
            "username": "Username",
            "ip_address": "IP Address",
            "status": "Login Status",
            "source_file": "Source Dataset",
            "detection_status": "Detection Status",
        }
    )

    # ---------------------------------------------------------
    # PAGINATION INFORMATION
    # ---------------------------------------------------------

    total_rows = len(filtered)

    # ---------------------------------------------------------
    # PAGINATION AND EXPORT CONTROLS
    # ---------------------------------------------------------

    st.markdown("---")

    p1, p2, p3, p4 = st.columns(
        [1.0, 1.0, 1.5, 1.5],
        gap="medium",
    )

    with p1:

        page_size = st.selectbox(
            "Rows per Page",
            [15, 25, 50, 100],
            index=1,
            key="la_page_size",
        )

    total_pages = max(
        1,
        math.ceil(total_rows / page_size),
    )

    # Keep the page number valid after filtering.

    if "la_page_num" in st.session_state:

        st.session_state["la_page_num"] = min(
            max(1, int(st.session_state["la_page_num"])),
            total_pages,
        )

    with p2:

        current_page = st.number_input(
            "Page",
            min_value=1,
            max_value=total_pages,
            value=1,
            step=1,
            key="la_page_num",
        )

    with p3:

        st.markdown(
            "<div style='height: 29px;'></div>",
            unsafe_allow_html=True,
        )

        st.markdown(
            f"""
            <div style="
                min-height: 42px;
                display: flex;
                align-items: center;
                font-size: 0.86rem;
                color: #94A3B8;
            ">
                Showing
                <strong style="
                    color: #F1F5F9;
                    margin: 0 4px;
                ">{total_rows:,}</strong>
                matching records
                <span style="margin-left: 5px;">
                    ({current_page}/{total_pages})
                </span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with p4:

        st.markdown(
            "<div style='height: 29px;'></div>",
            unsafe_allow_html=True,
        )

        st.download_button(
            label="Export CSV",
            data=export_df.to_csv(index=False).encode("utf-8"),
            file_name=(
                "securevision_login_activity_"
                f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            ),
            mime="text/csv",
            width="stretch",
            icon=":material/download:",
        )

    # ---------------------------------------------------------
    # EMPTY FILTER RESULTS
    # ---------------------------------------------------------

    if filtered.empty:

        render_empty_state(
            "No Matching Login Records",
            "Adjust your username, IP, status, or date filters "
            "to view matching events.",
            icon_name="search",
        )

        return

    # ---------------------------------------------------------
    # DISPLAY PAGINATED TABLE
    # ---------------------------------------------------------

    start_idx = (
        (int(current_page) - 1)
        * int(page_size)
    )

    end_idx = start_idx + int(page_size)

    page_df = export_df.iloc[
        start_idx:end_idx
    ]

    st.dataframe(
        page_df,
        width="stretch",
        hide_index=True,
    )

    # ---------------------------------------------------------
    # TABLE FOOTER
    # ---------------------------------------------------------

    st.caption(
        f"Displaying {len(page_df):,} of {total_rows:,} "
        f"matching authentication records."
    )
