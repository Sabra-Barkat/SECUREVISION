"""
Pandas & NumPy security log analytics engine for SECUREVISION.

Provides reusable, vectorized functions to compute login statistics, time
series, hourly activity distributions, and IP-level aggregations. Every
function handles empty DataFrames gracefully without raising errors.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

import numpy as np
import pandas as pd

from utils.logger import get_logger

logger = get_logger(__name__)


def _validate_df(df: Optional[pd.DataFrame]) -> pd.DataFrame:
    """Ensure input is a usable DataFrame; return empty DataFrame if None."""
    if df is None or not isinstance(df, pd.DataFrame):
        return pd.DataFrame(columns=["username", "ip_address", "timestamp", "status"])
    return df


def filter_login_dataframe(
    df: Optional[pd.DataFrame],
    username: Optional[str] = None,
    ip_address: Optional[str] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> pd.DataFrame:
    """Filter a login events DataFrame by username, IP, status, and date range."""
    data = _validate_df(df)
    if data.empty:
        return data.copy()

    filtered = data.copy()
    filtered["timestamp"] = pd.to_datetime(filtered["timestamp"], errors="coerce")

    if username and username.strip() and username.strip().lower() != "all":
        needle = username.strip()
        filtered = filtered[
            filtered["username"].astype(str).str.contains(needle, case=False, na=False, regex=False)
        ]

    if ip_address and ip_address.strip() and ip_address.strip().lower() != "all":
        needle_ip = ip_address.strip()
        filtered = filtered[
            filtered["ip_address"].astype(str).str.contains(needle_ip, case=False, na=False, regex=False)
        ]

    if status and status.strip().lower() != "all":
        filtered = filtered[filtered["status"].astype(str).str.lower() == status.strip().lower()]

    if start_date is not None:
        filtered = filtered[filtered["timestamp"] >= pd.Timestamp(start_date)]

    if end_date is not None:
        filtered = filtered[filtered["timestamp"] <= pd.Timestamp(end_date)]

    return filtered.reset_index(drop=True)


def get_total_attempts(df: Optional[pd.DataFrame]) -> int:
    """Return total number of login events in the dataset."""
    data = _validate_df(df)
    return int(len(data))


def get_successful_logins(df: Optional[pd.DataFrame]) -> int:
    """Return count of login events with status == 'success'."""
    data = _validate_df(df)
    if data.empty or "status" not in data.columns:
        return 0
    return int((data["status"].astype(str).str.lower() == "success").sum())


def get_failed_logins(df: Optional[pd.DataFrame]) -> int:
    """Return count of login events with status == 'failed'."""
    data = _validate_df(df)
    if data.empty or "status" not in data.columns:
        return 0
    return int((data["status"].astype(str).str.lower() == "failed").sum())


def get_unique_ip_addresses(df: Optional[pd.DataFrame]) -> int:
    """Return count of distinct IP addresses observed in the dataset."""
    data = _validate_df(df)
    if data.empty or "ip_address" not in data.columns:
        return 0
    return int(data["ip_address"].dropna().nunique())


def calculate_success_rate(df: Optional[pd.DataFrame]) -> float:
    """
    Calculate percentage of successful logins using NumPy safe division.

    Returns 0.0 when the dataset is empty.
    """
    total = get_total_attempts(df)
    if total == 0:
        return 0.0
    successes = get_successful_logins(df)
    rate = float(np.round((np.float64(successes) / np.float64(total)) * 100.0, 2))
    return rate


def get_status_distribution(df: Optional[pd.DataFrame]) -> pd.DataFrame:
    """Return counts and percentages for 'success' and 'failed' login statuses."""
    data = _validate_df(df)
    if data.empty or "status" not in data.columns:
        return pd.DataFrame(columns=["status", "count", "percentage"])

    total = len(data)
    counts = (
        data["status"]
        .astype(str)
        .str.lower()
        .value_counts()
        .rename_axis("status")
        .reset_index(name="count")
    )
    counts["percentage"] = np.round((counts["count"].to_numpy(dtype=float) / total) * 100.0, 2)
    return counts


def get_top_failed_ips(df: Optional[pd.DataFrame], top_n: int = 10) -> pd.DataFrame:
    """Return top N IP addresses ranked by failed login count."""
    data = _validate_df(df)
    if data.empty or "ip_address" not in data.columns or "status" not in data.columns:
        return pd.DataFrame(columns=["ip_address", "failed_attempts"])

    failed_df = data[data["status"].astype(str).str.lower() == "failed"]
    if failed_df.empty:
        return pd.DataFrame(columns=["ip_address", "failed_attempts"])

    grouped = (
        failed_df.groupby("ip_address", as_index=False)
        .size()
        .rename(columns={"size": "failed_attempts"})
        .sort_values(["failed_attempts", "ip_address"], ascending=[False, True])
        .head(max(1, int(top_n)))
        .reset_index(drop=True)
    )
    return grouped


def get_top_ips(df: Optional[pd.DataFrame], top_n: int = 10) -> pd.DataFrame:
    """Return top N IP addresses ranked by total login attempts."""
    stats = get_ip_statistics(df)
    if stats.empty:
        return pd.DataFrame(columns=["ip_address", "total_attempts", "successful_attempts", "failed_attempts"])
    return stats.sort_values(["total_attempts", "ip_address"], ascending=[False, True]).head(max(1, int(top_n))).reset_index(drop=True)


def get_login_activity_by_hour(df: Optional[pd.DataFrame]) -> pd.DataFrame:
    """
    Aggregate total, successful, and failed login counts across all 24 hours (0–23).
    """
    hours_template = pd.DataFrame({"hour": np.arange(24, dtype=int)})
    data = _validate_df(df)
    if data.empty or "timestamp" not in data.columns:
        hours_template["total_attempts"] = 0
        hours_template["successful_attempts"] = 0
        hours_template["failed_attempts"] = 0
        return hours_template

    working = data.copy()
    working["timestamp"] = pd.to_datetime(working["timestamp"], errors="coerce")
    working = working.dropna(subset=["timestamp"])
    if working.empty:
        hours_template["total_attempts"] = 0
        hours_template["successful_attempts"] = 0
        hours_template["failed_attempts"] = 0
        return hours_template

    working["hour"] = working["timestamp"].dt.hour
    working["is_success"] = (working["status"].astype(str).str.lower() == "success").astype(int)
    working["is_failed"] = (working["status"].astype(str).str.lower() == "failed").astype(int)

    grouped = working.groupby("hour", as_index=False).agg(
        total_attempts=("status", "count"),
        successful_attempts=("is_success", "sum"),
        failed_attempts=("is_failed", "sum"),
    )

    merged = hours_template.merge(grouped, on="hour", how="left").fillna(0)
    for col in ("total_attempts", "successful_attempts", "failed_attempts"):
        merged[col] = merged[col].astype(int)
    return merged


def get_login_activity_over_time(df: Optional[pd.DataFrame], freq: str = "1h") -> pd.DataFrame:
    """
    Aggregate login attempts over time buckets (`1h`, `1D`, etc.) using Pandas.
    """
    columns = ["time_bucket", "total_attempts", "successful_attempts", "failed_attempts"]
    data = _validate_df(df)
    if data.empty or "timestamp" not in data.columns:
        return pd.DataFrame(columns=columns)

    working = data.copy()
    working["timestamp"] = pd.to_datetime(working["timestamp"], errors="coerce")
    working = working.dropna(subset=["timestamp"])
    if working.empty:
        return pd.DataFrame(columns=columns)

    working["time_bucket"] = working["timestamp"].dt.floor(freq)
    working["is_success"] = (working["status"].astype(str).str.lower() == "success").astype(int)
    working["is_failed"] = (working["status"].astype(str).str.lower() == "failed").astype(int)

    grouped = (
        working.groupby("time_bucket", as_index=False)
        .agg(
            total_attempts=("status", "count"),
            successful_attempts=("is_success", "sum"),
            failed_attempts=("is_failed", "sum"),
        )
        .sort_values("time_bucket")
        .reset_index(drop=True)
    )
    return grouped


def get_ip_statistics(df: Optional[pd.DataFrame]) -> pd.DataFrame:
    """
    Group login records by IP address and compute per-IP summary metrics.

    Returns columns:
        ip_address, total_attempts, successful_attempts, failed_attempts,
        unique_usernames, first_observed, last_observed, failure_percentage
    """
    columns = [
        "ip_address",
        "total_attempts",
        "successful_attempts",
        "failed_attempts",
        "unique_usernames",
        "first_observed",
        "last_observed",
        "failure_percentage",
    ]
    data = _validate_df(df)
    if data.empty:
        return pd.DataFrame(columns=columns)

    working = data.copy()
    working["timestamp"] = pd.to_datetime(working["timestamp"], errors="coerce")
    working["is_success"] = (working["status"].astype(str).str.lower() == "success").astype(int)
    working["is_failed"] = (working["status"].astype(str).str.lower() == "failed").astype(int)

    grouped = working.groupby("ip_address", as_index=False).agg(
        total_attempts=("status", "count"),
        successful_attempts=("is_success", "sum"),
        failed_attempts=("is_failed", "sum"),
        unique_usernames=("username", "nunique"),
        first_observed=("timestamp", "min"),
        last_observed=("timestamp", "max"),
    )

    totals = grouped["total_attempts"].to_numpy(dtype=float)
    fails = grouped["failed_attempts"].to_numpy(dtype=float)
    grouped["failure_percentage"] = np.where(
        totals > 0,
        np.round((fails / np.where(totals > 0, totals, 1.0)) * 100.0, 2),
        0.0,
    )

    return grouped.sort_values(
        ["failed_attempts", "total_attempts", "ip_address"],
        ascending=[False, False, True],
    ).reset_index(drop=True)
