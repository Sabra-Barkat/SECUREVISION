"""
IP-focused security analytics module for SECUREVISION.

Calculates per-IP failure rankings and detailed single-IP histories while
reminding analysts that failure counts alone do not confirm malicious intent.
"""

from __future__ import annotations

from typing import Any, Optional

import pandas as pd

from backend.analytics import get_ip_statistics, get_login_activity_over_time, get_status_distribution


def rank_ips_by_failures(df: Optional[pd.DataFrame]) -> pd.DataFrame:
    """Return all observed IP addresses ranked by failed login count."""
    stats = get_ip_statistics(df)
    if stats.empty:
        return stats
    return stats.sort_values(
        ["failed_attempts", "failure_percentage", "total_attempts"],
        ascending=[False, False, False],
    ).reset_index(drop=True)


def get_ip_detail(df: Optional[pd.DataFrame], ip_address: str) -> dict[str, Any]:
    """
    Build a complete analytical profile for a single selected IP address.
    """
    if df is None or df.empty or not ip_address:
        return {
            "ip_address": ip_address or "—",
            "total_attempts": 0,
            "successful_attempts": 0,
            "failed_attempts": 0,
            "failure_percentage": 0.0,
            "unique_usernames": 0,
            "associated_usernames": [],
            "first_observed": None,
            "last_observed": None,
            "history_df": pd.DataFrame(),
            "status_distribution": pd.DataFrame(),
            "timeline_df": pd.DataFrame(),
            "analyst_note": "No login records available for this IP address.",
        }

    ip_df = df[df["ip_address"].astype(str) == str(ip_address)].copy()
    if ip_df.empty:
        return {
            "ip_address": ip_address,
            "total_attempts": 0,
            "successful_attempts": 0,
            "failed_attempts": 0,
            "failure_percentage": 0.0,
            "unique_usernames": 0,
            "associated_usernames": [],
            "first_observed": None,
            "last_observed": None,
            "history_df": pd.DataFrame(),
            "status_distribution": pd.DataFrame(),
            "timeline_df": pd.DataFrame(),
            "analyst_note": "No login records matched the selected IP address.",
        }

    ip_df["timestamp"] = pd.to_datetime(ip_df["timestamp"], errors="coerce")
    ip_df = ip_df.sort_values("timestamp", ascending=False).reset_index(drop=True)

    stats = get_ip_statistics(ip_df).iloc[0]
    usernames = sorted(ip_df["username"].dropna().astype(str).unique().tolist())

    return {
        "ip_address": ip_address,
        "total_attempts": int(stats["total_attempts"]),
        "successful_attempts": int(stats["successful_attempts"]),
        "failed_attempts": int(stats["failed_attempts"]),
        "failure_percentage": float(stats["failure_percentage"]),
        "unique_usernames": int(stats["unique_usernames"]),
        "associated_usernames": usernames,
        "first_observed": stats["first_observed"],
        "last_observed": stats["last_observed"],
        "history_df": ip_df,
        "status_distribution": get_status_distribution(ip_df),
        "timeline_df": get_login_activity_over_time(ip_df, freq="1h"),
        "analyst_note": (
            "Advisory: High failed-login counts may reflect user typos, misconfigured "
            "scripts, or shared NAT gateways rather than malicious activity. Review context "
            "before taking administrative action."
        ),
    }
