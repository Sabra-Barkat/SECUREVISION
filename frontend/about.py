"""
Module H: About Project & Developer Documentation page for SECUREVISION.
"""

from __future__ import annotations

import streamlit as st

from config.settings import APP_NAME, APP_VERSION, COLORS
from frontend.styles import render_section_header


def render_about() -> None:
    """Render project objectives, architecture overview, limitations, and docs."""
    st.markdown(
        f"""
        <div class="sv-card">
            <h2 style="margin-top:0; color:{COLORS['primary_accent']} !important;">{APP_NAME} v{APP_VERSION}</h2>
            <p style="font-size:0.96rem; color:{COLORS['primary_text']}; line-height:1.55;">
                A Python-based defensive security log analytics and monitoring platform designed
                to help analysts and learners inspect authentication logs, quantify IP-level activity,
                review rule-based behavioral alerts, and export structured CSV and PDF reports.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col1, col2 = st.columns(2)
    with col1:
        render_section_header("Project Objectives & Main Features", "shield-check")
        st.markdown(
            """
            - **Defensive Log Ingestion:** Validate CSV schema, normalize timestamps and IPs, and track duplicates without silently dropping rows.
            - **Real Analytics Pipeline:** Calculate KPIs, hourly distributions, time-series trends, and IP statistics directly from SQLite using Pandas and NumPy.
            - **Transparent Rule-Based Detection:** Surface repeated failed logins, multi-account failures, unusual volume, off-hours activity, failure-then-success patterns, and malformed logs with plain-English explanations.
            - **Human-in-the-Loop Review:** Alerts indicate patterns requiring human review—never confirmed compromise or automated blocking.
            - **Portable Reporting:** Export executive summaries and alert tables to CSV and ReportLab PDF files.
            """
        )

    with col2:
        render_section_header("Technology Stack & Architecture", "server")
        st.markdown(
            """
            - **Frontend:** Streamlit, Obsidian Cyber Custom CSS, Lucide SVG icons, Plotly interactive charts.
            - **Backend Processing:** Python 3, Pandas, NumPy, `ipaddress`, `datetime`, `logging`.
            - **Database:** SQLite (`securevision.db`) managed cleanly with SQLAlchemy ORM (`login_events`, `security_alerts`, `uploaded_datasets`, `application_settings`).
            - **Reporting:** Pandas CSV exporter and ReportLab vector-chart PDF generator.
            - **Optional ML Extension:** Scikit-learn Isolation Forest for exploratory anomaly scoring on numerical IP features.
            - **Testing:** Pytest test suite covering validation, analytics, detection, database CRUD, and reporting.
            """
        )

    st.markdown("---")
    c3, c4 = st.columns(2)
    with c3:
        render_section_header("Known Limitations & Defensive Boundaries", "alert-triangle")
        st.markdown(
            """
            - Intended strictly for local defensive analysis of authorized or synthetic CSV datasets.
            - Does not collect credentials, crack passwords, scan external networks, or automatically block IPs.
            - Rule-based thresholds rely on static/configurable values; legitimate shared NAT gateways or batch jobs can trigger alerts.
            - The experimental Isolation Forest module uses synthetic baseline training data for educational exploration only.
            """
        )

    with c4:
        render_section_header("Future Enhancements & Developer Docs", "file-text")
        st.markdown(
            """
            - Multi-format log parsers (JSON Lines, syslog / SSH auth.log excerpts).
            - Scheduled batch ingestion and configurable alert webhook notifications.
            - Role-based analyst workspaces for team review workflows.
            - Additional technical guides are available in `docs/architecture.md`, `docs/database_schema.md`, and `docs/user_guide.md`.
            """
        )
