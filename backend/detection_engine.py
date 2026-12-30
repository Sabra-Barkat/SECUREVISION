"""
Defensive, rule-based threat detection engine for SECUREVISION.

All rules generate human-reviewable alerts with clear explanations and
recommended defensive actions. Alerts represent unusual patterns worth
reviewing — never confirmed compromises or automated blocking actions.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Optional

import pandas as pd

from config.settings import DEFAULT_SETTINGS
from utils.logger import get_logger
from utils.validators import normalize_ip, normalize_status, parse_timestamp

logger = get_logger(__name__)

# Documented detection rule descriptions for transparency and UI display
RULE_DOCUMENTATION: dict[str, str] = {
    "RULE 1 — Repeated Failed Logins": (
        "Flags an IP address when it generates N or more failed login attempts within "
        "a rolling time window (default: 5 failures in 15 minutes)."
    ),
    "RULE 2 — Multiple Account Failures": (
        "Flags an IP address attempting failed logins against multiple distinct "
        "usernames within the configured time window."
    ),
    "RULE 3 — Unusual Login Volume": (
        "Flags an IP address whose total login event count exceeds the configured "
        "activity threshold."
    ),
    "RULE 4 — Unusual Login Hours": (
        "Informational rule highlighting login activity outside expected business "
        "hours. Does not imply an automatic security threat."
    ),
    "RULE 5 — Repeated Failure Followed by Success": (
        "Flags a pattern where multiple failed attempts from an IP are followed by a "
        "successful login from that same IP within the detection window."
    ),
    "RULE 6 — Invalid or Malformed Records": (
        "Identifies malformed IP addresses, invalid timestamps, unsupported login "
        "statuses, or missing required fields in authentication log records."
    ),
}


def _get_int_setting(settings: dict[str, Any], key: str) -> int:
    """Safely parse an integer setting with fallback to DEFAULT_SETTINGS."""
    raw = settings.get(key, DEFAULT_SETTINGS[key])
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return int(DEFAULT_SETTINGS[key])


def _is_off_hour(hour: int, start_hour: int, end_hour: int) -> bool:
    """
    Determine whether `hour` (0-23) falls inside the unusual-hours window.

    Handles both overnight ranges (e.g. 22 -> 05) and daytime ranges (e.g. 01 -> 04).
    """
    if start_hour == end_hour:
        return False
    if start_hour > end_hour:
        return hour >= start_hour or hour < end_hour
    return start_hour <= hour < end_hour


def run_detection_engine(
    df: Optional[pd.DataFrame],
    settings: Optional[dict[str, Any]] = None,
    invalid_rows_df: Optional[pd.DataFrame] = None,
) -> list[dict[str, Any]]:
    """
    Execute all six defensive detection rules against a login events DataFrame.

    Returns a list of alert dictionaries ready for display or database storage,
    deduplicated per rule, IP address, and detection window.
    """
    cfg = dict(DEFAULT_SETTINGS)
    if settings:
        cfg.update(settings)

    failed_threshold = max(2, _get_int_setting(cfg, "failed_login_threshold"))
    window_minutes = max(1, _get_int_setting(cfg, "detection_window_minutes"))
    multi_acct_threshold = max(2, _get_int_setting(cfg, "multiple_accounts_threshold"))
    volume_threshold = max(2, _get_int_setting(cfg, "unusual_volume_threshold"))
    unusual_start_hour = _get_int_setting(cfg, "unusual_login_start_hour") % 24
    unusual_end_hour = _get_int_setting(cfg, "unusual_login_end_hour") % 24
    fail_then_success_threshold = max(2, _get_int_setting(cfg, "failure_then_success_threshold"))

    alerts: list[dict[str, Any]] = []
    seen_windows: set[tuple[str, str, str]] = set()

    def _add_alert(alert: dict[str, Any]) -> None:
        key = (alert["rule_name"], alert["ip_address"], alert["window_key"])
        if key not in seen_windows:
            seen_windows.add(key)
            alerts.append(alert)

    # ------------------------------------------------------------------
    # RULE 6 — Invalid or Malformed Records (from ingestion or raw df)
    # ------------------------------------------------------------------
    if invalid_rows_df is not None and not invalid_rows_df.empty:
        now_bucket = datetime.now().strftime("%Y-%m-%d %H")
        sample_reasons = (
            invalid_rows_df["error_reason"].dropna().astype(str).unique().tolist()[:3]
            if "error_reason" in invalid_rows_df.columns
            else ["Validation errors detected"]
        )
        _add_alert(
            {
                "rule_name": "RULE 6 — Invalid or Malformed Records",
                "ip_address": "INGESTION-CHECK",
                "username": None,
                "severity": "MEDIUM" if len(invalid_rows_df) >= 5 else "LOW",
                "description": (
                    f"Detected {len(invalid_rows_df)} malformed or incomplete authentication "
                    f"log record(s) during validation ({'; '.join(sample_reasons)})."
                ),
                "recommended_action": (
                    "Inspect the rejected rows in Data Explorer and verify the upstream "
                    "log exporter schema and timestamp formatting."
                ),
                "event_count": int(len(invalid_rows_df)),
                "detected_at": datetime.now().replace(microsecond=0),
                "review_status": "Pending Review",
                "window_key": f"malformed_upload:{now_bucket}:{len(invalid_rows_df)}",
            }
        )

    if df is None or df.empty:
        return alerts

    working = df.copy()
    # Also verify Rule 6 against records passed directly into the engine
    malformed_count = 0
    for _, row in working.iterrows():
        if (
            normalize_ip(row.get("ip_address")) is None
            or parse_timestamp(row.get("timestamp")) is None
            or normalize_status(row.get("status")) is None
            or not str(row.get("username", "")).strip()
        ):
            malformed_count += 1

    if malformed_count > 0:
        _add_alert(
            {
                "rule_name": "RULE 6 — Invalid or Malformed Records",
                "ip_address": "DATA-QUALITY",
                "username": None,
                "severity": "LOW",
                "description": (
                    f"Found {malformed_count} record(s) with invalid IP syntax, unparseable "
                    f"timestamps, missing usernames, or unsupported statuses."
                ),
                "recommended_action": (
                    "Review raw source logs to ensure fields adhere to expected formats."
                ),
                "event_count": malformed_count,
                "detected_at": datetime.now().replace(microsecond=0),
                "review_status": "Pending Review",
                "window_key": f"malformed_df:{malformed_count}",
            }
        )

    working["timestamp"] = pd.to_datetime(working["timestamp"], errors="coerce")
    working["status_norm"] = working["status"].astype(str).str.strip().str.lower()
    working = working.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)

    if working.empty:
        return alerts

    window_delta = timedelta(minutes=window_minutes)

    # ------------------------------------------------------------------
    # Per-IP rules: Rules 1, 2, 3, and 5
    # ------------------------------------------------------------------
    for ip, ip_group in working.groupby("ip_address"):
        ip_str = str(ip)
        ip_sorted = ip_group.sort_values("timestamp").reset_index(drop=True)
        failed_rows = ip_sorted[ip_sorted["status_norm"] == "failed"].reset_index(drop=True)

        # RULE 1 — Repeated Failed Logins (rolling window)
        if len(failed_rows) >= failed_threshold:
            times = failed_rows["timestamp"].tolist()
            users = failed_rows["username"].astype(str).tolist()
            left = 0
            last_alert_end: Optional[pd.Timestamp] = None

            for right in range(len(times)):
                while times[right] - times[left] > window_delta:
                    left += 1
                count_in_window = right - left + 1
                if count_in_window >= failed_threshold:
                    # Avoid emitting overlapping alerts within the same rolling burst
                    if last_alert_end is not None and times[right] - last_alert_end <= window_delta:
                        continue
                    # Expand forward slightly to count full contiguous burst inside window
                    burst_end = right
                    while burst_end + 1 < len(times) and times[burst_end + 1] - times[left] <= window_delta:
                        burst_end += 1
                    total_burst = burst_end - left + 1
                    last_alert_end = times[burst_end]

                    severity = "CRITICAL" if total_burst >= failed_threshold * 2 else "HIGH"
                    unique_u = sorted(set(users[left : burst_end + 1]))
                    window_key = f"r1:{ip_str}:{times[left].strftime('%Y%m%d%H%M')}"
                    _add_alert(
                        {
                            "rule_name": "RULE 1 — Repeated Failed Logins",
                            "ip_address": ip_str,
                            "username": unique_u[0] if len(unique_u) == 1 else ", ".join(unique_u[:3]),
                            "severity": severity,
                            "description": (
                                f"IP {ip_str} recorded {total_burst} failed login attempts within "
                                f"{window_minutes} minutes (threshold: {failed_threshold}). This may "
                                f"indicate automated credential testing or a misconfigured client."
                            ),
                            "recommended_action": (
                                "Verify whether this IP belongs to an authorized user or service, "
                                "check account lockout logs, and monitor for follow-up logins."
                            ),
                            "event_count": int(total_burst),
                            "detected_at": times[burst_end].to_pydatetime(),
                            "review_status": "Pending Review",
                            "window_key": window_key,
                        }
                    )

        # RULE 2 — Multiple Account Failures (rolling window across distinct usernames)
        if len(failed_rows) >= multi_acct_threshold:
            times = failed_rows["timestamp"].tolist()
            users = failed_rows["username"].astype(str).tolist()
            left = 0
            last_multi_end: Optional[pd.Timestamp] = None

            for right in range(len(times)):
                while times[right] - times[left] > window_delta:
                    left += 1
                distinct_users = sorted(set(users[left : right + 1]))
                if len(distinct_users) >= multi_acct_threshold:
                    if last_multi_end is not None and times[right] - last_multi_end <= window_delta:
                        continue
                    last_multi_end = times[right]
                    window_key = f"r2:{ip_str}:{times[left].strftime('%Y%m%d%H%M')}"
                    _add_alert(
                        {
                            "rule_name": "RULE 2 — Multiple Account Failures",
                            "ip_address": ip_str,
                            "username": ", ".join(distinct_users[:4]),
                            "severity": "HIGH",
                            "description": (
                                f"IP {ip_str} generated failed login attempts across "
                                f"{len(distinct_users)} distinct accounts ({', '.join(distinct_users[:4])}) "
                                f"within {window_minutes} minutes. Requires analyst review for potential "
                                f"password-spraying pattern."
                            ),
                            "recommended_action": (
                                "Review the targeted accounts for unusual activity, confirm whether "
                                "this is a shared gateway/NAT IP, and advise affected users if needed."
                            ),
                            "event_count": int(right - left + 1),
                            "detected_at": times[right].to_pydatetime(),
                            "review_status": "Pending Review",
                            "window_key": window_key,
                        }
                    )

        # RULE 3 — Unusual Login Volume
        total_ip_events = len(ip_sorted)
        if total_ip_events > volume_threshold:
            last_ts = ip_sorted["timestamp"].iloc[-1].to_pydatetime()
            first_ts = ip_sorted["timestamp"].iloc[0].to_pydatetime()
            severity = "HIGH" if total_ip_events >= volume_threshold * 2 else "MEDIUM"
            window_key = f"r3:{ip_str}:{first_ts.strftime('%Y%m%d')}:{last_ts.strftime('%Y%m%d')}"
            _add_alert(
                {
                    "rule_name": "RULE 3 — Unusual Login Volume",
                    "ip_address": ip_str,
                    "username": ", ".join(ip_sorted["username"].astype(str).unique()[:3]),
                    "severity": severity,
                    "description": (
                        f"IP {ip_str} generated {total_ip_events} total login events, exceeding "
                        f"the configured volume threshold of {volume_threshold}."
                    ),
                    "recommended_action": (
                        "Confirm whether this IP corresponds to an automated service account, "
                        "CI/CD runner, or corporate proxy before treating the volume as anomalous."
                    ),
                    "event_count": int(total_ip_events),
                    "detected_at": last_ts,
                    "review_status": "Pending Review",
                    "window_key": window_key,
                }
            )

        # RULE 5 — Repeated Failure Followed by Success
        success_rows = ip_sorted[ip_sorted["status_norm"] == "success"]
        if not failed_rows.empty and not success_rows.empty:
            for _, succ in success_rows.iterrows():
                succ_ts = succ["timestamp"]
                prior_fails = failed_rows[
                    (failed_rows["timestamp"] < succ_ts)
                    & (failed_rows["timestamp"] >= succ_ts - window_delta)
                ]
                if len(prior_fails) >= fail_then_success_threshold:
                    succ_user = str(succ["username"])
                    window_key = f"r5:{ip_str}:{succ_ts.strftime('%Y%m%d%H%M')}"
                    _add_alert(
                        {
                            "rule_name": "RULE 5 — Repeated Failure Followed by Success",
                            "ip_address": ip_str,
                            "username": succ_user,
                            "severity": "CRITICAL",
                            "description": (
                                f"IP {ip_str} had {len(prior_fails)} failed login attempt(s) "
                                f"followed by a successful login for '{succ_user}' within "
                                f"{window_minutes} minutes. This pattern warrants priority human review "
                                f"to verify legitimate access."
                            ),
                            "recommended_action": (
                                "Contact the account owner out-of-band to confirm they initiated this "
                                "login and inspect subsequent session activity."
                            ),
                            "event_count": int(len(prior_fails) + 1),
                            "detected_at": succ_ts.to_pydatetime(),
                            "review_status": "Pending Review",
                            "window_key": window_key,
                        }
                    )

    # ------------------------------------------------------------------
    # RULE 4 — Unusual Login Hours (informational only)
    # ------------------------------------------------------------------
    working["hour"] = working["timestamp"].dt.hour
    off_hours_df = working[
        working["hour"].apply(lambda h: _is_off_hour(int(h), unusual_start_hour, unusual_end_hour))
    ]
    if not off_hours_df.empty:
        for (ip, day_str), grp in off_hours_df.assign(
            day_str=off_hours_df["timestamp"].dt.strftime("%Y-%m-%d")
        ).groupby(["ip_address", "day_str"]):
            ip_str = str(ip)
            users_list = sorted(grp["username"].astype(str).unique().tolist())
            latest_ts = grp["timestamp"].max().to_pydatetime()
            _add_alert(
                {
                    "rule_name": "RULE 4 — Unusual Login Hours",
                    "ip_address": ip_str,
                    "username": ", ".join(users_list[:3]),
                    "severity": "LOW",
                    "description": (
                        f"Informational notice: {len(grp)} login event(s) from IP {ip_str} "
                        f"occurred outside expected hours ({unusual_start_hour:02d}:00–"
                        f"{unusual_end_hour:02d}:00) on {day_str}. Off-hours activity alone is "
                        f"not an indicator of compromise."
                    ),
                    "recommended_action": (
                        "Verify against shift schedules, maintenance windows, or remote time zones."
                    ),
                    "event_count": int(len(grp)),
                    "detected_at": latest_ts,
                    "review_status": "Pending Review",
                    "window_key": f"r4:{ip_str}:{day_str}",
                }
            )

    alerts.sort(key=lambda item: item["detected_at"], reverse=True)
    logger.info("Detection engine completed: generated %d unique alert(s).", len(alerts))
    return alerts
