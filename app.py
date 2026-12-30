
"""
SECUREVISION — Python Security Log Analyzer
Main Streamlit application entry point.
"""

from __future__ import annotations

from typing import Tuple

import pandas as pd
import streamlit as st

from config.settings import APP_NAME, APP_SUBTITLE, ASSETS_DIR
from database.connection import get_session
from database.crud import (
    get_all_settings,
    get_login_events_df,
    get_security_alerts_df,
    get_uploaded_datasets,
)
from database.init_db import check_db_connection, init_database

from frontend.about import render_about
from frontend.data_explorer import render_data_explorer
from frontend.ip_analysis import render_ip_analysis
from frontend.login_activity import render_login_activity
from frontend.overview import render_overview
from frontend.reports import render_reports
from frontend.settings import render_settings
from frontend.sidebar import render_sidebar
from frontend.styles import inject_obsidian_cyber_css
from frontend.threat_detection import render_threat_detection

from utils.logger import get_logger


logger = get_logger(__name__)


# ---------------------------------------------------------
# LOAD DASHBOARD DATA
# ---------------------------------------------------------

@st.cache_data(ttl=120, show_spinner=False)
def load_cached_dashboard_data(
    dataset_scope: str,
) -> Tuple[pd.DataFrame, pd.DataFrame, dict[str, str], list[str], int]:
    """
    Load login events, security alerts, settings, and dataset names
    from the local SQLite database.

    Cached data expires after 120 seconds.
    """

    with get_session() as session:

        events_df = get_login_events_df(
            session,
            source_file=dataset_scope,
        )

        alerts_df = get_security_alerts_df(session)

        settings = get_all_settings(session)

        datasets = get_uploaded_datasets(session)

        dataset_names = sorted(
            {
                d.filename
                for d in datasets
                if d.valid_rows > 0
            }
        )

        total_db_events = len(
            get_login_events_df(session)
        )

    return (
        events_df,
        alerts_df,
        settings,
        dataset_names,
        total_db_events,
    )


# ---------------------------------------------------------
# MAIN APPLICATION
# ---------------------------------------------------------

def main() -> None:
    """
    Initialize SECUREVISION, apply the application theme,
    connect to SQLite, and display the selected dashboard page.
    """

    # -----------------------------------------------------
    # PAGE CONFIGURATION
    # -----------------------------------------------------

    logo_path = ASSETS_DIR / "logo.png"

    st.set_page_config(
        page_title=f"{APP_NAME} — {APP_SUBTITLE}",
        page_icon=(
            str(logo_path)
            if logo_path.exists()
            else "🛡️"
        ),
        layout="wide",
        initial_sidebar_state="expanded",
    )

    # -----------------------------------------------------
    # APPLY APPLICATION THEME
    # -----------------------------------------------------

    inject_obsidian_cyber_css()

    # -----------------------------------------------------
    # INITIALIZE DATABASE
    # -----------------------------------------------------

    try:

        init_database()

        db_ok, db_status_text = check_db_connection()

    except Exception as exc:

        logger.exception(
            "Failed during database startup: %s",
            exc,
        )

        st.error(
            "Unable to initialize the local SQLite database. "
            "Check logs/securevision.log for details."
        )

        return

    # -----------------------------------------------------
    # LOAD DATASET SCOPE
    # -----------------------------------------------------

    dataset_scope = st.session_state.get(
        "dataset_scope",
        "All Datasets",
    )

    # -----------------------------------------------------
    # LOAD DASHBOARD DATA
    # -----------------------------------------------------

    try:

        (
            events_df,
            alerts_df,
            settings,
            dataset_names,
            total_db_events,
        ) = load_cached_dashboard_data(dataset_scope)

    except Exception as exc:

        logger.exception(
            "Error loading dashboard data: %s",
            exc,
        )

        st.error(
            "An unexpected error occurred while reading "
            "records from SQLite."
        )

        return

    # -----------------------------------------------------
    # SIDEBAR NAVIGATION
    # -----------------------------------------------------

    selected_page, selected_scope = render_sidebar(
        db_ok=db_ok,
        db_status_text=db_status_text,
        total_events=total_db_events,
        dataset_names=dataset_names,
    )

    # -----------------------------------------------------
    # RELOAD DATA WHEN DATASET SCOPE CHANGES
    # -----------------------------------------------------

    if selected_scope != dataset_scope:

        (
            events_df,
            alerts_df,
            settings,
            dataset_names,
            total_db_events,
        ) = load_cached_dashboard_data(selected_scope)

        dataset_scope = selected_scope

    # -----------------------------------------------------
    # MAIN PROJECT HEADING
    # -----------------------------------------------------

    st.title("SECUREVISION")

    st.caption(
        "Python Security Log Analyzer | "
        "Authentication Monitoring & Threat Detection"
    )

    st.divider()

    # -----------------------------------------------------
    # PAGE ROUTING
    # -----------------------------------------------------

    try:

        if selected_page == "Overview":

            render_overview(
                events_df,
                alerts_df,
                settings,
            )

        elif selected_page == "Login Activity":

            render_login_activity(
                events_df,
                alerts_df,
            )

        elif selected_page == "IP Analysis":

            render_ip_analysis(
                events_df,
            )

        elif selected_page == "Threat Detection":

            render_threat_detection(
                events_df,
                alerts_df,
                settings,
            )

        elif selected_page == "Data Explorer":

            render_data_explorer(
                settings,
            )

        elif selected_page == "Reports":

            render_reports(
                events_df,
                alerts_df,
                settings,
                selected_scope,
            )

        elif selected_page == "Settings":

            render_settings(
                settings,
            )

        elif selected_page == "About Project":

            render_about()

    except Exception as exc:

        logger.exception(
            "Unhandled UI rendering error on page '%s': %s",
            selected_page,
            exc,
        )

        st.error(
            f"Something went wrong while rendering '{selected_page}'. "
            "Please check logs/securevision.log for diagnostic details."
        )


# ---------------------------------------------------------
# APPLICATION ENTRY POINT
# ---------------------------------------------------------

if __name__ == "__main__":
    main()
