"""
Module G: Application Settings page for SECUREVISION.

Allows authorized analysts to customize detection thresholds, upload limits,
refresh behavior, and reporting defaults, persisted in SQLite.
"""

from __future__ import annotations

import streamlit as st

from config.settings import DEFAULT_SETTINGS
from database.connection import get_session
from database.crud import restore_default_settings, update_settings
from frontend.styles import render_section_header


def render_settings(settings: dict[str, str]) -> None:
    """Render the persistent configuration form and Restore Defaults control."""
    flash_msg = st.session_state.pop("settings_flash_msg", None)
    if flash_msg:
        st.success(flash_msg)

    render_section_header(
        "Detection, Ingestion & Reporting Settings",
        "settings",
        "All changes are stored locally in SQLite (application_settings) and persist across restarts.",
    )

    with st.form("settings_form"):
        st.markdown("#### Threat Detection Thresholds")
        c1, c2, c3 = st.columns(3)
        with c1:
            failed_threshold = st.number_input(
                "Failed Login Threshold (Rule 1)",
                min_value=2,
                max_value=100,
                value=int(float(settings.get("failed_login_threshold", DEFAULT_SETTINGS["failed_login_threshold"]))),
                step=1,
            )
            multi_acct_threshold = st.number_input(
                "Multiple Account Threshold (Rule 2)",
                min_value=2,
                max_value=50,
                value=int(float(settings.get("multiple_accounts_threshold", DEFAULT_SETTINGS["multiple_accounts_threshold"]))),
                step=1,
            )
        with c2:
            window_minutes = st.number_input(
                "Detection Time Window (Minutes)",
                min_value=1,
                max_value=240,
                value=int(float(settings.get("detection_window_minutes", DEFAULT_SETTINGS["detection_window_minutes"]))),
                step=1,
            )
            volume_threshold = st.number_input(
                "Unusual Login Volume Threshold (Rule 3)",
                min_value=5,
                max_value=5000,
                value=int(float(settings.get("unusual_volume_threshold", DEFAULT_SETTINGS["unusual_volume_threshold"]))),
                step=1,
            )
        with c3:
            fail_then_success = st.number_input(
                "Failure-Before-Success Threshold (Rule 5)",
                min_value=2,
                max_value=50,
                value=int(float(settings.get("failure_then_success_threshold", DEFAULT_SETTINGS["failure_then_success_threshold"]))),
                step=1,
            )

        st.markdown("#### Unusual Login Hours Window (Rule 4 — Informational)")
        h1, h2 = st.columns(2)
        with h1:
            start_hour = st.number_input(
                "Unusual Hours Start (0–23h)",
                min_value=0,
                max_value=23,
                value=int(float(settings.get("unusual_login_start_hour", DEFAULT_SETTINGS["unusual_login_start_hour"]))),
                step=1,
            )
        with h2:
            end_hour = st.number_input(
                "Unusual Hours End (0–23h)",
                min_value=0,
                max_value=23,
                value=int(float(settings.get("unusual_login_end_hour", DEFAULT_SETTINGS["unusual_login_end_hour"]))),
                step=1,
            )

        st.markdown("#### Upload, Refresh & Report Preferences")
        u1, u2, u3 = st.columns(3)
        with u1:
            max_csv_mb = st.number_input(
                "Max Accepted CSV File Size (MB)",
                min_value=1,
                max_value=100,
                value=int(float(settings.get("max_csv_size_mb", DEFAULT_SETTINGS["max_csv_size_mb"]))),
                step=1,
            )
        with u2:
            auto_refresh = st.checkbox(
                "Enable Auto-Refresh Hint",
                value=str(settings.get("auto_refresh_enabled", "false")).lower() == "true",
            )
            refresh_secs = st.number_input(
                "Preferred Refresh Interval (Seconds)",
                min_value=15,
                max_value=600,
                value=int(float(settings.get("refresh_interval_seconds", DEFAULT_SETTINGS["refresh_interval_seconds"]))),
                step=5,
            )
        with u3:
            report_prefix = st.text_input(
                "Default Report Title",
                value=settings.get("report_title_prefix", DEFAULT_SETTINGS["report_title_prefix"]),
            )
            include_charts = st.checkbox(
                "Include Charts in PDF Reports by Default",
                value=str(settings.get("include_charts_in_pdf", "true")).lower() == "true",
            )

        save_clicked = st.form_submit_button("Save Settings", type="primary")

    if save_clicked:
        updates = {
            "failed_login_threshold": str(int(failed_threshold)),
            "detection_window_minutes": str(int(window_minutes)),
            "multiple_accounts_threshold": str(int(multi_acct_threshold)),
            "unusual_volume_threshold": str(int(volume_threshold)),
            "failure_then_success_threshold": str(int(fail_then_success)),
            "unusual_login_start_hour": str(int(start_hour)),
            "unusual_login_end_hour": str(int(end_hour)),
            "max_csv_size_mb": str(int(max_csv_mb)),
            "auto_refresh_enabled": "true" if auto_refresh else "false",
            "refresh_interval_seconds": str(int(refresh_secs)),
            "report_title_prefix": report_prefix.strip() or DEFAULT_SETTINGS["report_title_prefix"],
            "include_charts_in_pdf": "true" if include_charts else "false",
        }
        with get_session() as session:
            update_settings(session, updates)
        st.cache_data.clear()
        st.session_state["settings_flash_msg"] = "Settings saved to SQLite database."
        st.rerun()

    st.markdown("---")
    render_section_header("Restore Factory Defaults", "refresh-cw")
    confirm_restore = st.checkbox(
        "Confirm restoring all settings to their default values.",
        key="confirm_restore_defaults",
    )
    if st.button("Restore Default Settings", disabled=not confirm_restore):
        with get_session() as session:
            restore_default_settings(session)
        st.cache_data.clear()
        st.session_state["settings_flash_msg"] = "Default settings restored in SQLite."
        st.rerun()
