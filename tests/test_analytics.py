"""Tests for Pandas & NumPy analytics calculations."""

from __future__ import annotations

import pandas as pd

from backend.analytics import (
    calculate_success_rate,
    filter_login_dataframe,
    get_failed_logins,
    get_ip_statistics,
    get_login_activity_by_hour,
    get_successful_logins,
    get_top_failed_ips,
    get_total_attempts,
    get_unique_ip_addresses,
)


def _sample_df() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {"username": "alice", "ip_address": "192.168.1.10", "timestamp": "2026-12-16 09:00:00", "status": "success"},
            {"username": "alice", "ip_address": "192.168.1.10", "timestamp": "2026-12-16 09:10:00", "status": "success"},
            {"username": "bob", "ip_address": "192.168.1.11", "timestamp": "2026-12-16 10:05:00", "status": "failed"},
            {"username": "sara", "ip_address": "192.168.1.11", "timestamp": "2026-12-16 10:15:00", "status": "failed"},
        ]
    )


def test_analytics_counts_and_success_rate() -> None:
    df = _sample_df()
    assert get_total_attempts(df) == 4
    assert get_successful_logins(df) == 2
    assert get_failed_logins(df) == 2
    assert get_unique_ip_addresses(df) == 2
    assert calculate_success_rate(df) == 50.0


def test_ip_grouping_and_top_failed_ips() -> None:
    df = _sample_df()
    ip_stats = get_ip_statistics(df)
    assert len(ip_stats) == 2

    top_ip_row = ip_stats.iloc[0]
    assert top_ip_row["ip_address"] == "192.168.1.11"
    assert int(top_ip_row["failed_attempts"]) == 2
    assert float(top_ip_row["failure_percentage"]) == 100.0
    assert int(top_ip_row["unique_usernames"]) == 2

    top_failed = get_top_failed_ips(df, top_n=5)
    assert len(top_failed) == 1
    assert top_failed.iloc[0]["ip_address"] == "192.168.1.11"


def test_hourly_distribution_and_filtering() -> None:
    df = _sample_df()
    hourly = get_login_activity_by_hour(df)
    assert len(hourly) == 24
    assert int(hourly.loc[hourly["hour"] == 9, "successful_attempts"].iloc[0]) == 2
    assert int(hourly.loc[hourly["hour"] == 10, "failed_attempts"].iloc[0]) == 2

    filtered = filter_login_dataframe(df, username="bob", status="failed")
    assert len(filtered) == 1
    assert filtered.iloc[0]["username"] == "bob"


def test_empty_dataset_behavior() -> None:
    empty_df = pd.DataFrame(columns=["username", "ip_address", "timestamp", "status"])
    assert get_total_attempts(empty_df) == 0
    assert get_successful_logins(empty_df) == 0
    assert get_failed_logins(empty_df) == 0
    assert get_unique_ip_addresses(empty_df) == 0
    assert calculate_success_rate(empty_df) == 0.0
    assert get_ip_statistics(empty_df).empty
    assert len(get_login_activity_by_hour(empty_df)) == 24
