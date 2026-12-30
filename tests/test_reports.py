"""Tests for CSV and PDF security report generation."""

from __future__ import annotations

import pandas as pd

from backend.report_generator import generate_csv_report, generate_pdf_report


def test_csv_and_pdf_report_generation_with_data() -> None:
    events_df = pd.DataFrame(
        [
            {"username": "alice", "ip_address": "192.168.1.10", "timestamp": "2026-12-16 09:30:00", "status": "success"},
            {"username": "bob", "ip_address": "192.168.1.11", "timestamp": "2026-12-16 09:32:00", "status": "failed"},
        ]
    )
    alerts_df = pd.DataFrame(
        [
            {
                "id": 1,
                "rule_name": "RULE 1 — Repeated Failed Logins",
                "severity": "HIGH",
                "ip_address": "192.168.1.11",
                "username": "bob",
                "event_count": 5,
                "detected_at": "2026-12-16 09:35:00",
                "review_status": "Pending Review",
                "description": "Repeated failed login attempts detected.",
                "recommended_action": "Verify source IP and review user account.",
            }
        ]
    )

    csv_bytes = generate_csv_report(events_df, alerts_df)
    csv_text = csv_bytes.decode("utf-8")
    assert "Total Login Attempts,2" in csv_text
    assert "192.168.1.11" in csv_text
    assert "RULE 1" in csv_text

    pdf_bytes = generate_pdf_report(events_df, alerts_df, include_charts=True)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1500


def test_empty_report_handling() -> None:
    empty_events = pd.DataFrame(columns=["username", "ip_address", "timestamp", "status"])
    empty_alerts = pd.DataFrame()

    csv_bytes = generate_csv_report(empty_events, empty_alerts)
    assert b"Total Login Attempts,0" in csv_bytes

    pdf_bytes = generate_pdf_report(empty_events, empty_alerts, include_charts=True)
    assert pdf_bytes.startswith(b"%PDF")
