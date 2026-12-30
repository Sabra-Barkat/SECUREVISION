"""
Optional & Experimental Machine Learning Extension for SECUREVISION.

Uses Scikit-learn's Isolation Forest to explore numerical IP-level anomaly
scoring on authentication features. Clearly separated from the core
rule-based detection engine and labeled strictly as experimental.
"""

from __future__ import annotations

from typing import Any, Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from backend.analytics import get_ip_statistics


def generate_synthetic_training_data(n_normal: int = 120, n_outliers: int = 10, seed: int = 42) -> pd.DataFrame:
    """
    Generate synthetic per-IP numerical baseline training data for Isolation Forest.

    Features:
        - total_attempts
        - failed_attempts
        - failure_percentage
        - unique_usernames
        - off_hours_ratio
    """
    rng = np.random.default_rng(seed)

    normal_total = rng.integers(2, 18, size=n_normal)
    normal_fail_ratio = rng.uniform(0.0, 0.25, size=n_normal)
    normal_failed = np.round(normal_total * normal_fail_ratio).astype(int)
    normal_users = rng.integers(1, 3, size=n_normal)
    normal_off_hours = rng.uniform(0.0, 0.15, size=n_normal)

    outlier_total = rng.integers(15, 60, size=n_outliers)
    outlier_fail_ratio = rng.uniform(0.6, 1.0, size=n_outliers)
    outlier_failed = np.round(outlier_total * outlier_fail_ratio).astype(int)
    outlier_users = rng.integers(3, 12, size=n_outliers)
    outlier_off_hours = rng.uniform(0.4, 1.0, size=n_outliers)

    total = np.concatenate([normal_total, outlier_total])
    failed = np.concatenate([normal_failed, outlier_failed])
    failure_pct = np.round((failed / np.maximum(total, 1)) * 100.0, 2)
    users = np.concatenate([normal_users, outlier_users])
    off_hours = np.round(np.concatenate([normal_off_hours, outlier_off_hours]), 3)

    return pd.DataFrame(
        {
            "total_attempts": total,
            "failed_attempts": failed,
            "failure_percentage": failure_pct,
            "unique_usernames": users,
            "off_hours_ratio": off_hours,
        }
    )


def prepare_ip_features(df: Optional[pd.DataFrame], off_start: int = 22, off_end: int = 5) -> pd.DataFrame:
    """Extract numerical per-IP features from raw login events."""
    stats = get_ip_statistics(df)
    if stats.empty or df is None or df.empty:
        return pd.DataFrame()

    working = df.copy()
    working["timestamp"] = pd.to_datetime(working["timestamp"], errors="coerce")
    working["hour"] = working["timestamp"].dt.hour
    working["is_off_hour"] = working["hour"].apply(
        lambda h: 1 if (h >= off_start or h < off_end) else 0
    )

    off_ratios = (
        working.groupby("ip_address", as_index=False)["is_off_hour"]
        .mean()
        .rename(columns={"is_off_hour": "off_hours_ratio"})
    )
    features = stats.merge(off_ratios, on="ip_address", how="left")
    features["off_hours_ratio"] = features["off_hours_ratio"].fillna(0.0).round(3)
    return features


def _explain_feature_outlier(row: pd.Series) -> str:
    """Provide a plain-English explanation of why an IP received a low anomaly score."""
    reasons: list[str] = []
    if row["failure_percentage"] >= 50.0:
        reasons.append(f"high failure rate ({row['failure_percentage']:.1f}%)")
    if row["failed_attempts"] >= 5:
        reasons.append(f"elevated failed attempts ({int(row['failed_attempts'])})")
    if row["unique_usernames"] >= 3:
        reasons.append(f"multiple usernames ({int(row['unique_usernames'])})")
    if row["total_attempts"] >= 20:
        reasons.append(f"high login volume ({int(row['total_attempts'])})")
    if row["off_hours_ratio"] >= 0.4:
        reasons.append(f"off-hours concentration ({row['off_hours_ratio'] * 100:.0f}%)")
    return "; ".join(reasons) if reasons else "Combined multivariate deviation from synthetic baseline"


def run_experimental_anomaly_detection(
    df: Optional[pd.DataFrame],
    rule_alerts_df: Optional[pd.DataFrame] = None,
    contamination: float = 0.08,
) -> dict[str, Any]:
    """
    Train an Isolation Forest on synthetic baseline features and score observed IPs.

    Note: Experimental model output is exploratory only and does not prove
    malicious behavior.
    """
    feature_df = prepare_ip_features(df)
    if feature_df.empty:
        return {
            "status": "empty",
            "results_df": pd.DataFrame(),
            "flagged_count": 0,
            "model_summary": "Upload or load login events to run experimental Isolation Forest scoring.",
        }

    feature_cols = [
        "total_attempts",
        "failed_attempts",
        "failure_percentage",
        "unique_usernames",
        "off_hours_ratio",
    ]
    train_df = generate_synthetic_training_data()

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )
    model.fit(train_df[feature_cols])

    X_eval = feature_df[feature_cols]
    predictions = model.predict(X_eval)  # -1 = anomaly, 1 = normal
    decision_scores = model.decision_function(X_eval)

    rule_flagged_ips: set[str] = set()
    if rule_alerts_df is not None and not rule_alerts_df.empty and "ip_address" in rule_alerts_df.columns:
        rule_flagged_ips = set(rule_alerts_df["ip_address"].astype(str).tolist())

    result = feature_df[
        ["ip_address", "total_attempts", "failed_attempts", "failure_percentage", "unique_usernames", "off_hours_ratio"]
    ].copy()
    result["anomaly_score"] = np.round(decision_scores, 4)
    result["ml_flag"] = np.where(predictions == -1, "Experimental Outlier", "Baseline Normal")
    result["rule_engine_flagged"] = result["ip_address"].astype(str).isin(rule_flagged_ips)
    result["explanation"] = result.apply(_explain_feature_outlier, axis=1)
    result = result.sort_values("anomaly_score", ascending=True).reset_index(drop=True)

    flagged_count = int((result["ml_flag"] == "Experimental Outlier").sum())
    return {
        "status": "ready",
        "results_df": result,
        "flagged_count": flagged_count,
        "model_summary": (
            f"Experimental Isolation Forest trained on {len(train_df)} synthetic baseline records "
            f"scored {len(result)} observed IP(s) and highlighted {flagged_count} statistical outlier(s)."
        ),
    }
