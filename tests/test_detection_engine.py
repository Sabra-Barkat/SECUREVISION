"""Tests for the defensive rule-based threat detection engine."""

from __future__ import annotations

from datetime import datetime, timedelta

import pandas as pd

from backend.detection_engine import run_detection_engine


def test_rule1_repeated_failed_logins_and_severity() -> None:
    base = datetime(2026, 12, 16, 14, 0, 0)
    rows = [
        {
            "username": "alice",
            "ip_address": "192.168.10.50",
            "timestamp": base + timedelta(minutes=i),
            "status": "failed",
        }
        for i in range(6)
    ]
    df = pd.DataFrame(rows)
    alerts = run_detection_engine(df, settings={"failed_login_threshold": "5", "detection_window_minutes": "15"})
    r1 = [a for a in alerts if "RULE 1" in a["rule_name"]]
    assert len(r1) == 1
    assert r1[0]["severity"] == "HIGH"
    assert r1[0]["event_count"] == 6

    # 10 failures (2x threshold) escalates to CRITICAL
    rows_crit = [
        {
            "username": "alice",
            "ip_address": "192.168.10.51",
            "timestamp": base + timedelta(minutes=i),
            "status": "failed",
        }
        for i in range(10)
    ]
    alerts_crit = run_detection_engine(pd.DataFrame(rows_crit))
    r1_crit = [a for a in alerts_crit if "RULE 1" in a["rule_name"]]
    assert len(r1_crit) == 1
    assert r1_crit[0]["severity"] == "CRITICAL"


def test_rule2_multiple_account_failures() -> None:
    base = datetime(2026, 12, 16, 15, 0, 0)
    df = pd.DataFrame(
        [
            {"username": "u1", "ip_address": "10.0.0.5", "timestamp": base, "status": "failed"},
            {"username": "u2", "ip_address": "10.0.0.5", "timestamp": base + timedelta(minutes=2), "status": "failed"},
            {"username": "u3", "ip_address": "10.0.0.5", "timestamp": base + timedelta(minutes=4), "status": "failed"},
        ]
    )
    alerts = run_detection_engine(df, settings={"multiple_accounts_threshold": "3"})
    r2 = [a for a in alerts if "RULE 2" in a["rule_name"]]
    assert len(r2) == 1
    assert r2[0]["severity"] == "HIGH"


def test_rule4_unusual_login_hours_informational() -> None:
    df = pd.DataFrame(
        [
            {"username": "fatima", "ip_address": "192.168.1.20", "timestamp": datetime(2026, 12, 16, 2, 30, 0), "status": "success"}
        ]
    )
    alerts = run_detection_engine(df, settings={"unusual_login_start_hour": "22", "unusual_login_end_hour": "5"})
    r4 = [a for a in alerts if "RULE 4" in a["rule_name"]]
    assert len(r4) == 1
    assert r4[0]["severity"] == "LOW"


def test_rule5_repeated_failure_followed_by_success() -> None:
    base = datetime(2026, 12, 16, 16, 0, 0)
    df = pd.DataFrame(
        [
            {"username": "omar", "ip_address": "198.51.100.10", "timestamp": base, "status": "failed"},
            {"username": "omar", "ip_address": "198.51.100.10", "timestamp": base + timedelta(minutes=1), "status": "failed"},
            {"username": "omar", "ip_address": "198.51.100.10", "timestamp": base + timedelta(minutes=2), "status": "failed"},
            {"username": "omar", "ip_address": "198.51.100.10", "timestamp": base + timedelta(minutes=3), "status": "success"},
        ]
    )
    alerts = run_detection_engine(df, settings={"failure_then_success_threshold": "3"})
    r5 = [a for a in alerts if "RULE 5" in a["rule_name"]]
    assert len(r5) == 1
    assert r5[0]["severity"] == "CRITICAL"


def test_rule6_invalid_records_and_no_duplicate_window_alerts() -> None:
    invalid_df = pd.DataFrame(
        [{"row_number": 1, "username": "", "ip_address": "bad-ip", "timestamp": "bad-ts", "status": "x", "error_reason": "Invalid IP address"}]
    )
    alerts = run_detection_engine(pd.DataFrame(), invalid_rows_df=invalid_df)
    r6 = [a for a in alerts if "RULE 6" in a["rule_name"]]
    assert len(r6) == 1

    # Duplicate window prevention inside one engine run
    base = datetime(2026, 12, 16, 11, 0, 0)
    burst = pd.DataFrame(
        [
            {"username": "alice", "ip_address": "192.168.9.9", "timestamp": base + timedelta(seconds=i * 20), "status": "failed"}
            for i in range(8)
        ]
    )
    burst_alerts = run_detection_engine(burst, settings={"failed_login_threshold": "5", "detection_window_minutes": "15"})
    r1_burst = [a for a in burst_alerts if "RULE 1" in a["rule_name"]]
    assert len(r1_burst) == 1


def test_rule3_unusual_volume_and_experimental_ml() -> None:
    from backend.ml_anomaly import run_experimental_anomaly_detection

    base = datetime(2026, 12, 16, 12, 0, 0)
    rows = [
        {
            "username": "svc_job",
            "ip_address": "203.0.113.77",
            "timestamp": base + timedelta(minutes=i),
            "status": "success",
        }
        for i in range(25)
    ]
    df = pd.DataFrame(rows)
    alerts = run_detection_engine(df, settings={"unusual_volume_threshold": "20"})
    r3 = [a for a in alerts if "RULE 3" in a["rule_name"]]
    assert len(r3) == 1
    assert r3[0]["severity"] == "MEDIUM"

    ml_res = run_experimental_anomaly_detection(df)
    assert ml_res["status"] == "ready"
    assert len(ml_res["results_df"]) == 1
