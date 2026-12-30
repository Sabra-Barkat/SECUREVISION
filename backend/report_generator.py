"""
CSV and PDF security report generator for SECUREVISION.

Uses Pandas for structured CSV report output and ReportLab for professional
multi-section PDF reports containing summary KPIs, vector charts, top IP
tables, detection explanations, and recommended defensive actions.
"""

from __future__ import annotations

import io
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import pandas as pd
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.analytics import (
    calculate_success_rate,
    get_failed_logins,
    get_ip_statistics,
    get_successful_logins,
    get_total_attempts,
    get_unique_ip_addresses,
)
from config.settings import APP_NAME, APP_VERSION, REPORTS_DIR, SEVERITY_LEVELS
from utils.logger import get_logger
from utils.validators import sanitize_filename

logger = get_logger(__name__)


def build_report_context(
    events_df: Optional[pd.DataFrame],
    alerts_df: Optional[pd.DataFrame],
    dataset_label: str = "All Stored Datasets",
    report_title: str = "SECUREVISION Security Analytics Report",
) -> dict[str, Any]:
    """Assemble all summary metrics, top IPs, and alert tables for reporting."""
    total_attempts = get_total_attempts(events_df)
    successful = get_successful_logins(events_df)
    failed = get_failed_logins(events_df)
    unique_ips = get_unique_ip_addresses(events_df)
    success_rate = calculate_success_rate(events_df)

    ip_stats = get_ip_statistics(events_df)
    top_ips = ip_stats.head(10) if not ip_stats.empty else ip_stats

    safe_alerts = alerts_df.copy() if alerts_df is not None else pd.DataFrame()
    severity_counts: dict[str, int] = {sev: 0 for sev in SEVERITY_LEVELS}
    if not safe_alerts.empty and "severity" in safe_alerts.columns:
        vc = safe_alerts["severity"].astype(str).str.upper().value_counts().to_dict()
        for sev in SEVERITY_LEVELS:
            severity_counts[sev] = int(vc.get(sev, 0))

    return {
        "report_title": report_title,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dataset_label": dataset_label,
        "total_attempts": total_attempts,
        "successful_logins": successful,
        "failed_logins": failed,
        "unique_ips": unique_ips,
        "success_rate": success_rate,
        "total_alerts": int(len(safe_alerts)),
        "severity_counts": severity_counts,
        "top_ips": top_ips,
        "alerts_df": safe_alerts,
    }


def generate_csv_report(
    events_df: Optional[pd.DataFrame],
    alerts_df: Optional[pd.DataFrame],
    dataset_label: str = "All Stored Datasets",
    report_title: str = "SECUREVISION Security Analytics Report",
) -> bytes:
    """
    Generate a structured CSV report summarizing dataset KPIs, top IPs, and alerts.
    """
    ctx = build_report_context(events_df, alerts_df, dataset_label, report_title)
    output = io.StringIO()

    # Header & Summary Section
    summary_df = pd.DataFrame(
        [
            {"Metric": "Report Title", "Value": ctx["report_title"]},
            {"Metric": "Generated At", "Value": ctx["generated_at"]},
            {"Metric": "Dataset Scope", "Value": ctx["dataset_label"]},
            {"Metric": "Total Login Attempts", "Value": ctx["total_attempts"]},
            {"Metric": "Successful Logins", "Value": ctx["successful_logins"]},
            {"Metric": "Failed Logins", "Value": ctx["failed_logins"]},
            {"Metric": "Unique IP Addresses", "Value": ctx["unique_ips"]},
            {"Metric": "Success Rate (%)", "Value": f"{ctx['success_rate']:.2f}%"},
            {"Metric": "Total Suspicious Activity Alerts", "Value": ctx["total_alerts"]},
            {
                "Metric": "Severity Breakdown",
                "Value": ", ".join(f"{k}: {v}" for k, v in ctx["severity_counts"].items()),
            },
        ]
    )
    summary_df.to_csv(output, index=False)
    output.write("\n# TOP IP ADDRESSES\n")

    if not ctx["top_ips"].empty:
        ctx["top_ips"].to_csv(output, index=False)
    else:
        output.write("ip_address,total_attempts,successful_attempts,failed_attempts,failure_percentage\n")

    output.write("\n# DETECTED SECURITY ALERTS\n")
    if not ctx["alerts_df"].empty:
        export_cols = [
            c
            for c in [
                "id",
                "rule_name",
                "severity",
                "ip_address",
                "username",
                "event_count",
                "detected_at",
                "review_status",
                "description",
                "recommended_action",
            ]
            if c in ctx["alerts_df"].columns
        ]
        ctx["alerts_df"][export_cols].to_csv(output, index=False)
    else:
        output.write("rule_name,severity,ip_address,username,event_count,detected_at,review_status,description,recommended_action\n")

    return output.getvalue().encode("utf-8")


def _build_status_pie_drawing(successful: int, failed: int) -> Drawing:
    """Create a ReportLab vector pie chart for login status distribution."""
    drawing = Drawing(240, 145)
    drawing.add(String(10, 130, "Login Outcome Distribution", fontName="Helvetica-Bold", fontSize=10, fillColor=colors.HexColor("#101820")))
    if successful == 0 and failed == 0:
        drawing.add(String(35, 70, "No login records available", fontName="Helvetica", fontSize=9, fillColor=colors.grey))
        return drawing

    pie = Pie()
    pie.x = 45
    pie.y = 18
    pie.width = 95
    pie.height = 95
    pie.data = [max(0, successful), max(0, failed)]
    pie.labels = [f"Success ({successful})", f"Failed ({failed})"]
    pie.slices[0].fillColor = colors.HexColor("#36D6A0")
    pie.slices[1].fillColor = colors.HexColor("#FF647C")
    pie.slices.strokeWidth = 0.5
    pie.slices.strokeColor = colors.white
    drawing.add(pie)
    return drawing


def _build_severity_bar_drawing(severity_counts: dict[str, int]) -> Drawing:
    """Create a ReportLab vector bar chart for alert severity breakdown."""
    drawing = Drawing(250, 145)
    drawing.add(String(10, 130, "Alert Severity Breakdown", fontName="Helvetica-Bold", fontSize=10, fillColor=colors.HexColor("#101820")))

    values = [severity_counts.get(s, 0) for s in SEVERITY_LEVELS]
    if sum(values) == 0:
        drawing.add(String(35, 70, "No alerts recorded", fontName="Helvetica", fontSize=9, fillColor=colors.grey))
        return drawing

    chart = VerticalBarChart()
    chart.x = 32
    chart.y = 24
    chart.height = 92
    chart.width = 195
    chart.data = [values]
    chart.categoryAxis.categoryNames = list(SEVERITY_LEVELS)
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values) + 1
    chart.valueAxis.valueStep = max(1, (max(values) + 1) // 4 or 1)
    chart.valueAxis.labels.fontSize = 8
    chart.bars[0].fillColor = colors.HexColor("#20D6C7")
    chart.bars[0].strokeColor = colors.HexColor("#1B2838")
    drawing.add(chart)
    return drawing


def generate_pdf_report(
    events_df: Optional[pd.DataFrame],
    alerts_df: Optional[pd.DataFrame],
    dataset_label: str = "All Stored Datasets",
    report_title: str = "SECUREVISION Security Analytics Report",
    include_charts: bool = True,
) -> bytes:
    """
    Generate a clean, multi-section defensive cybersecurity report in PDF format.
    """
    ctx = build_report_context(events_df, alerts_df, dataset_label, report_title)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.55 * inch,
        leftMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=ctx["report_title"],
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SecureTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#101820"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "SecureSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12,
    )
    section_style = ParagraphStyle(
        "SecureSection",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#1B2838"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "SecureBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1E293B"),
    )
    cell_style = ParagraphStyle(
        "SecureCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#0F172A"),
    )

    story: list[Any] = []

    # Title Banner
    story.append(Paragraph(ctx["report_title"], title_style))
    story.append(
        Paragraph(
            f"{APP_NAME} v{APP_VERSION} &nbsp;|&nbsp; Generated: {ctx['generated_at']} "
            f"&nbsp;|&nbsp; Dataset Scope: {ctx['dataset_label']}",
            subtitle_style,
        )
    )
    story.append(
        Paragraph(
            "<b>Analytical Disclaimer:</b> Rule-based alerts represent unusual authentication "
            "patterns requiring human review, not confirmed security compromises.",
            body_style,
        )
    )
    story.append(Spacer(1, 10))

    # 1. Dataset & Executive Summary Table
    story.append(Paragraph("1. Dataset Summary & Key Metrics", section_style))
    summary_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Total Login Attempts", str(ctx["total_attempts"]), "Unique IP Addresses", str(ctx["unique_ips"])],
        ["Successful Logins", str(ctx["successful_logins"]), "Success Rate", f"{ctx['success_rate']:.2f}%"],
        ["Failed Logins", str(ctx["failed_logins"]), "Suspicious Activity Alerts", str(ctx["total_alerts"])],
    ]
    summary_table = Table(summary_rows, colWidths=[1.8 * inch, 1.4 * inch, 1.9 * inch, 1.4 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B2838")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 10))

    # 2. Visual Overview Charts (optional, enabled by default)
    if include_charts:
        story.append(Paragraph("2. Visual Distribution Overview", section_style))
        pie_drawing = _build_status_pie_drawing(ctx["successful_logins"], ctx["failed_logins"])
        bar_drawing = _build_severity_bar_drawing(ctx["severity_counts"])
        charts_table = Table([[pie_drawing, bar_drawing]], colWidths=[3.3 * inch, 3.3 * inch])
        story.append(charts_table)
        story.append(Spacer(1, 8))

    # 3. Severity Distribution
    story.append(Paragraph("3. Alert Severity Distribution", section_style))
    sev_rows = [["Severity", "Alert Count"]] + [
        [sev, str(ctx["severity_counts"][sev])] for sev in SEVERITY_LEVELS
    ]
    sev_table = Table(sev_rows, colWidths=[3.0 * inch, 1.8 * inch])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B2838")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sev_table)

    # 4. Top IP Addresses
    story.append(Paragraph("4. Top IP Addresses by Activity & Failures", section_style))
    top_ips: pd.DataFrame = ctx["top_ips"]
    if top_ips.empty:
        story.append(Paragraph("No IP activity records are currently available.", body_style))
    else:
        ip_rows = [["IP Address", "Total", "Success", "Failed", "Failure %", "Users"]]
        for _, r in top_ips.iterrows():
            ip_rows.append(
                [
                    str(r["ip_address"]),
                    str(int(r["total_attempts"])),
                    str(int(r["successful_attempts"])),
                    str(int(r["failed_attempts"])),
                    f"{float(r['failure_percentage']):.1f}%",
                    str(int(r["unique_usernames"])),
                ]
            )
        ip_table = Table(ip_rows, colWidths=[1.6 * inch, 0.8 * inch, 0.9 * inch, 0.8 * inch, 1.0 * inch, 0.8 * inch])
        ip_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B2838")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ip_table)

    # 5. Detection Explanations & Recommended Defensive Actions
    story.append(Paragraph("5. Detection Findings & Recommended Defensive Actions", section_style))
    alerts_df_clean: pd.DataFrame = ctx["alerts_df"]
    if alerts_df_clean.empty:
        story.append(Paragraph("No suspicious activity alerts were detected for the selected dataset.", body_style))
    else:
        alert_rows = [["Severity", "Rule & IP", "Explanation", "Recommended Defensive Action"]]
        for _, a in alerts_df_clean.head(25).iterrows():
            rule_ip = f"<b>{a.get('rule_name', '')}</b><br/>IP: {a.get('ip_address', '')}<br/>Status: {a.get('review_status', 'Pending Review')}"
            alert_rows.append(
                [
                    Paragraph(f"<b>{a.get('severity', 'LOW')}</b>", cell_style),
                    Paragraph(rule_ip, cell_style),
                    Paragraph(str(a.get("description", "")), cell_style),
                    Paragraph(str(a.get("recommended_action", "")), cell_style),
                ]
            )
        alert_table = Table(
            alert_rows,
            colWidths=[0.85 * inch, 1.65 * inch, 2.25 * inch, 2.15 * inch],
            repeatRows=1,
        )
        alert_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B2838")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(alert_table)

    doc.build(story)
    return buffer.getvalue()


def save_report_to_disk(content: bytes, filename: str) -> Path:
    """Persist a generated CSV or PDF report under the project's `reports/` folder."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename)
    out_path = REPORTS_DIR / safe_name
    out_path.write_bytes(content)
    logger.info("Saved report file to %s (%d bytes).", out_path, len(content))
    return out_path
