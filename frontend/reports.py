"""
Module F: Security Reports & Export page for SECUREVISION.
"""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

from backend.report_generator import (
    build_report_context,
    generate_csv_report,
    generate_pdf_report,
    save_report_to_disk,
)
from config.settings import COLORS
from frontend.styles import render_empty_state, render_kpi_card, render_section_header


def render_reports(
    events_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    settings: dict[str, str],
    dataset_scope: str,
) -> None:
    """Render report configuration, live preview, and CSV / PDF downloads."""
    render_section_header(
        "Security Report Configuration",
        "file-chart-column",
        "Generate defensive analytics summaries in CSV and PDF formats.",
    )

    default_title = settings.get("report_title_prefix", "SECUREVISION Security Analytics Report")
    default_charts = str(settings.get("include_charts_in_pdf", "true")).lower() == "true"

    col1, col2 = st.columns([2.2, 1.0])
    with col1:
        report_title = st.text_input("Report Title", value=default_title, key="rep_title_input")
    with col2:
        include_charts = st.checkbox("Include Visual Charts in PDF", value=default_charts, key="rep_charts_chk")

    ctx = build_report_context(
        events_df=events_df,
        alerts_df=alerts_df,
        dataset_label=dataset_scope,
        report_title=report_title,
    )

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        render_kpi_card("Total Logins", f"{ctx['total_attempts']:,}", "activity", COLORS["primary_accent"])
    with k2:
        render_kpi_card("Success Rate", f"{ctx['success_rate']:.1f}%", "check-circle", COLORS["success"])
    with k3:
        render_kpi_card("Failed Logins", f"{ctx['failed_logins']:,}", "alert-circle", COLORS["critical"])
    with k4:
        render_kpi_card("Unique IPs", f"{ctx['unique_ips']:,}", "network", COLORS["secondary_accent"])
    with k5:
        render_kpi_card("Alerts Included", f"{ctx['total_alerts']:,}", "shield-alert", COLORS["warning"])

    if events_df.empty and alerts_df.empty:
        render_empty_state(
            "Empty Dataset Report Mode",
            "No login events are loaded yet. You can still generate an empty baseline report or load data in Data Explorer first.",
            icon_name="file-text",
        )

    st.markdown("---")
    render_section_header("Generate & Download Reports", "download")

    b1, b2 = st.columns(2)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    with b1:
        if st.button("Generate CSV Report", type="primary", width="stretch"):
            with st.spinner("Generating CSV security report..."):
                csv_bytes = generate_csv_report(
                    events_df,
                    alerts_df,
                    dataset_label=dataset_scope,
                    report_title=report_title,
                )
                csv_name = f"securevision_report_{stamp}.csv"
                saved_path = save_report_to_disk(csv_bytes, csv_name)
                st.session_state["generated_csv_report"] = (csv_bytes, csv_name, str(saved_path))
                st.success(f"CSV report generated and saved to reports/{csv_name}.")

        if "generated_csv_report" in st.session_state:
            csv_bytes, csv_name, _ = st.session_state["generated_csv_report"]
            st.download_button(
                "Download CSV Report",
                data=csv_bytes,
                file_name=csv_name,
                mime="text/csv",
                width="stretch",
            )

    with b2:
        if st.button("Generate PDF Report", type="primary", width="stretch"):
            with st.spinner("Rendering PDF report with summary tables and charts..."):
                pdf_bytes = generate_pdf_report(
                    events_df,
                    alerts_df,
                    dataset_label=dataset_scope,
                    report_title=report_title,
                    include_charts=include_charts,
                )
                pdf_name = f"securevision_report_{stamp}.pdf"
                saved_path = save_report_to_disk(pdf_bytes, pdf_name)
                st.session_state["generated_pdf_report"] = (pdf_bytes, pdf_name, str(saved_path))
                st.success(f"PDF report generated and saved to reports/{pdf_name}.")

        if "generated_pdf_report" in st.session_state:
            pdf_bytes, pdf_name, _ = st.session_state["generated_pdf_report"]
            st.download_button(
                "Download PDF Report",
                data=pdf_bytes,
                file_name=pdf_name,
                mime="application/pdf",
                width="stretch",
            )

    # Preview Section
    st.markdown("---")
    render_section_header("Report Content Preview", "file-text")
    c_sev, c_ip = st.columns([1.0, 2.0])
    with c_sev:
        st.markdown("**Severity Distribution**")
        sev_df = pd.DataFrame(
            [{"Severity": k, "Count": v} for k, v in ctx["severity_counts"].items()]
        )
        st.dataframe(sev_df, width="stretch", hide_index=True)

    with c_ip:
        st.markdown("**Top IP Addresses**")
        if ctx["top_ips"].empty:
            st.info("No IP records available.")
        else:
            st.dataframe(ctx["top_ips"], width="stretch", hide_index=True)
