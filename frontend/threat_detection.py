"""
Module D: Threat Detection Engine & Experimental ML Extension UI for SECUREVISION.
"""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

from backend.detection_engine import RULE_DOCUMENTATION, run_detection_engine
from backend.ml_anomaly import run_experimental_anomaly_detection
from config.settings import COLORS, SEVERITY_LEVELS
from database.connection import get_session
from database.crud import (
    get_login_events_df,
    insert_security_alerts,
    update_alert_review_status,
)
from frontend.styles import render_empty_state, render_kpi_card, render_section_header
from utils.validators import escape_html


def _severity_badge(severity: str) -> str:
    sev = severity.upper()
    css_cls = {
        "CRITICAL": "sv-badge-critical",
        "HIGH": "sv-badge-high",
        "MEDIUM": "sv-badge-medium",
        "LOW": "sv-badge-low",
    }.get(sev, "sv-badge-low")
    return f'<span class="sv-badge {css_cls}">{escape_html(sev)}</span>'


def render_threat_detection(
    events_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    settings: dict[str, str],
) -> None:
    """Render defensive rule-based alerts, review controls, and optional ML explorer."""
    flash_msg = st.session_state.pop("td_flash_msg", None)
    if flash_msg:
        st.success(flash_msg)

    st.info(
        "Defensive Monitoring Notice: Rule-based alerts indicate unusual authentication patterns "
        "that require human review. They are never automatic proof of compromise, and SECUREVISION "
        "never blocks IP addresses automatically."
    )

    top_col1, top_col2 = st.columns([2.8, 1.2])
    with top_col2:
        if st.button("Analyze Dataset Now", type="primary", width="stretch"):
            with st.spinner("Running defensive detection rules across stored login events..."):
                with get_session() as session:
                    all_df = get_login_events_df(session)
                    generated = run_detection_engine(all_df, settings=settings)
                    added, skipped = insert_security_alerts(session, generated)
                st.session_state["last_analysis_ts"] = datetime.now()
                st.cache_data.clear()
                st.session_state["td_flash_msg"] = f"Analysis finished: {added} new alert(s) added ({skipped} already recorded)."
                st.rerun()

    tab_alerts, tab_rules, tab_ml = st.tabs(
        ["Security Alerts", "Rule Reasoning & Thresholds", "Experimental ML Anomaly Detection"]
    )

    with tab_alerts:
        if alerts_df.empty:
            render_empty_state(
                "No Security Alerts Stored",
                "Load or upload authentication logs and click 'Analyze Dataset Now' to evaluate detection rules.",
                icon_name="shield-check",
            )
        else:
            # Summary KPIs
            sev_counts = alerts_df["severity"].astype(str).str.upper().value_counts().to_dict()
            pending_count = int((alerts_df["review_status"] == "Pending Review").sum())

            k1, k2, k3, k4, k5 = st.columns(5)
            with k1:
                render_kpi_card("Total Alerts", f"{len(alerts_df):,}", "shield-alert", COLORS["primary_accent"])
            with k2:
                render_kpi_card("Critical", f"{sev_counts.get('CRITICAL', 0):,}", "alert-circle", COLORS["critical"])
            with k3:
                render_kpi_card("High", f"{sev_counts.get('HIGH', 0):,}", "alert-triangle", COLORS["warning"])
            with k4:
                render_kpi_card("Medium / Low", f"{sev_counts.get('MEDIUM', 0) + sev_counts.get('LOW', 0):,}", "info", COLORS["secondary_accent"])
            with k5:
                render_kpi_card("Pending Review", f"{pending_count:,}", "bell", COLORS["warning"] if pending_count else COLORS["success"])

            # Alert Filters
            f1, f2, f3 = st.columns(3)
            with f1:
                sev_filter = st.selectbox("Filter by Severity", ["All"] + list(SEVERITY_LEVELS), key="td_sev")
            with f2:
                rules_avail = ["All"] + sorted(alerts_df["rule_name"].astype(str).unique().tolist())
                rule_filter = st.selectbox("Filter by Rule", rules_avail, key="td_rule")
            with f3:
                rev_filter = st.selectbox("Review Status", ["All", "Pending Review", "Reviewed"], key="td_rev")

            filtered = alerts_df.copy()
            if sev_filter != "All":
                filtered = filtered[filtered["severity"] == sev_filter]
            if rule_filter != "All":
                filtered = filtered[filtered["rule_name"] == rule_filter]
            if rev_filter != "All":
                filtered = filtered[filtered["review_status"] == rev_filter]

            st.caption(f"Displaying {len(filtered)} alert(s).")

            for _, alert in filtered.iterrows():
                alert_id = int(alert["id"])
                is_reviewed = alert["review_status"] == "Reviewed"
                status_badge = (
                    '<span class="sv-badge sv-badge-success">Reviewed</span>'
                    if is_reviewed
                    else '<span class="sv-badge sv-badge-high">Pending Review</span>'
                )

                c_card, c_action = st.columns([4.8, 1.2])
                with c_card:
                    st.markdown(
                        f"""
                        <div class="sv-card">
                            <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:0.5rem; margin-bottom:0.5rem;">
                                <div style="display:flex; align-items:center; gap:0.5rem;">
                                    <span class="sv-mono" style="color:{COLORS['secondary_text']}; font-size:0.8rem;">#{alert_id}</span>
                                    {_severity_badge(str(alert['severity']))}
                                    <strong style="color:{COLORS['primary_text']}; font-size:0.95rem;">{escape_html(alert['rule_name'])}</strong>
                                </div>
                                {status_badge}
                            </div>
                            <div style="font-size:0.84rem; color:{COLORS['secondary_text']}; margin-bottom:0.45rem;">
                                IP: <span class="sv-mono" style="color:{COLORS['primary_accent']};">{escape_html(alert['ip_address'])}</span>
                                &nbsp;|&nbsp; Related User(s): <span class="sv-mono" style="color:{COLORS['primary_text']};">{escape_html(alert['username'])}</span>
                                &nbsp;|&nbsp; Events: <span class="sv-mono">{int(alert['event_count'])}</span>
                                &nbsp;|&nbsp; Detected: <span class="sv-mono">{escape_html(str(alert['detected_at']))}</span>
                            </div>
                            <div style="font-size:0.88rem; color:{COLORS['primary_text']}; margin-bottom:0.35rem;">
                                <strong>Explanation:</strong> {escape_html(alert['description'])}
                            </div>
                            <div style="font-size:0.84rem; color:{COLORS['secondary_text']};">
                                <strong style="color:{COLORS['primary_accent']};">Recommended Defensive Action:</strong> {escape_html(alert['recommended_action'])}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                with c_action:
                    st.markdown("<div style='height:1.1rem;'></div>", unsafe_allow_html=True)
                    btn_label = "Reopen Review" if is_reviewed else "Mark as Reviewed"
                    new_status = "Pending Review" if is_reviewed else "Reviewed"
                    if st.button(btn_label, key=f"review_btn_{alert_id}", width="stretch"):
                        with get_session() as session:
                            update_alert_review_status(session, alert_id, new_status)
                        st.cache_data.clear()
                        st.rerun()

    with tab_rules:
        render_section_header("Defensive Detection Rules & Current Thresholds", "shield")
        st.markdown(
            f"- **Failed Login Threshold:** `{settings.get('failed_login_threshold', '5')}` failures within `{settings.get('detection_window_minutes', '15')}` minutes\n"
            f"- **Multiple Account Failures Threshold:** `{settings.get('multiple_accounts_threshold', '3')}` distinct usernames\n"
            f"- **Unusual Login Volume Threshold:** `{settings.get('unusual_volume_threshold', '20')}` total attempts per IP\n"
            f"- **Failure-Then-Success Threshold:** `{settings.get('failure_then_success_threshold', '3')}` prior failures\n"
            f"- **Unusual Hours Window:** `{int(settings.get('unusual_login_start_hour', '22')):02d}:00` to `{int(settings.get('unusual_login_end_hour', '5')):02d}:00`"
        )
        for rule_title, rule_desc in RULE_DOCUMENTATION.items():
            st.markdown(
                f"""
                <div class="sv-card">
                    <div style="font-weight:700; color:{COLORS['primary_accent']}; margin-bottom:0.25rem;">{escape_html(rule_title)}</div>
                    <div style="font-size:0.88rem; color:{COLORS['secondary_text']};">{escape_html(rule_desc)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_ml:
        render_section_header(
            "Experimental Isolation Forest Anomaly Scoring (Optional Extension)",
            "chart-no-axes-combined",
            "Exploratory statistical model trained on synthetic baseline traffic. Never treat experimental scores as confirmed attacks.",
        )
        st.warning(
            "Experimental Feature Disclaimer: Isolation Forest highlights statistical outliers "
            "across numerical IP features (attempts, failures, failure %, distinct usernames, off-hours ratio) "
            "for educational exploration only."
        )
        contamination = st.slider(
            "Expected Outlier Sensitivity (Contamination)",
            min_value=0.02,
            max_value=0.25,
            value=0.08,
            step=0.01,
            key="ml_contamination_slider",
        )
        if st.button("Run Experimental ML Scoring", key="run_ml_btn"):
            with st.spinner("Training Isolation Forest on synthetic baseline and scoring observed IPs..."):
                ml_res = run_experimental_anomaly_detection(
                    events_df,
                    rule_alerts_df=alerts_df,
                    contamination=contamination,
                )
            if ml_res["status"] == "empty":
                st.info(ml_res["model_summary"])
            else:
                st.success(ml_res["model_summary"])
                st.dataframe(ml_res["results_df"], width="stretch", hide_index=True)
