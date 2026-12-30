"""
Authentication log validation pipeline for SECUREVISION.

Validates column structure, usernames, IP addresses, timestamps, login
statuses, and duplicate records, never silently discarding rows.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import pandas as pd

from backend.auth_log_parser import has_required_columns
from backend.data_cleaner import clean_raw_dataframe
from config.settings import REQUIRED_CSV_COLUMNS
from utils.logger import get_logger
from utils.validators import (
    is_valid_username,
    normalize_ip,
    normalize_status,
    parse_timestamp,
)

logger = get_logger(__name__)


@dataclass
class ValidationResult:
    """Structured output returned by the CSV validation step."""

    is_structure_valid: bool
    missing_columns: list[str] = field(default_factory=list)
    total_rows: int = 0
    valid_rows: int = 0
    invalid_rows: int = 0
    duplicate_rows: int = 0
    valid_df: pd.DataFrame = field(default_factory=pd.DataFrame)
    invalid_df: pd.DataFrame = field(default_factory=pd.DataFrame)
    duplicate_df: pd.DataFrame = field(default_factory=pd.DataFrame)
    error_summary: list[str] = field(default_factory=list)
    can_import: bool = False


def validate_login_dataframe(
    raw_df: Optional[pd.DataFrame],
    strict_mode: bool = False,
) -> ValidationResult:
    """
    Validate an uploaded authentication log DataFrame row by row.

    Args:
        raw_df: Parsed DataFrame (typically from `parse_csv_bytes`).
        strict_mode:
            - False (Partial Import): Valid rows are kept while invalid rows are
              isolated and reported.
            - True (Strict Reject): If any row fails validation, `can_import` is
              set to False so the upload is rejected.
    """
    if raw_df is None or raw_df.empty:
        return ValidationResult(
            is_structure_valid=False,
            error_summary=["The uploaded dataset contains zero rows."],
            can_import=False,
        )

    cleaned_df = clean_raw_dataframe(raw_df)
    structure_ok, missing_cols = has_required_columns(cleaned_df)
    if not structure_ok:
        msg = f"Missing required column(s): {', '.join(missing_cols)}"
        logger.warning("CSV structure validation failed: %s", msg)
        return ValidationResult(
            is_structure_valid=False,
            missing_columns=missing_cols,
            total_rows=len(cleaned_df),
            error_summary=[msg],
            can_import=False,
        )

    valid_records: list[dict] = []
    invalid_records: list[dict] = []
    duplicate_records: list[dict] = []
    seen_keys: set[tuple] = set()

    for idx, row in cleaned_df.iterrows():
        row_num = int(idx) + 1  # 1-based data row index for clear user reporting
        reasons: list[str] = []

        raw_user = row.get("username", "")
        raw_ip = row.get("ip_address", "")
        raw_ts = row.get("timestamp", "")
        raw_status = row.get("status", "")

        if not is_valid_username(raw_user):
            reasons.append("Missing or invalid username")

        norm_ip = normalize_ip(raw_ip)
        if norm_ip is None:
            reasons.append("Invalid IP address")

        parsed_ts = parse_timestamp(raw_ts)
        if parsed_ts is None:
            reasons.append("Invalid timestamp")

        norm_status = normalize_status(raw_status)
        if norm_status is None:
            reasons.append("Unsupported status (expected 'success' or 'failed')")

        if reasons:
            invalid_records.append(
                {
                    "row_number": row_num,
                    "username": raw_user,
                    "ip_address": raw_ip,
                    "timestamp": raw_ts,
                    "status": raw_status,
                    "error_reason": "; ".join(reasons),
                }
            )
            continue

        identity_key = (str(raw_user).strip(), norm_ip, parsed_ts, norm_status)
        if identity_key in seen_keys:
            duplicate_records.append(
                {
                    "row_number": row_num,
                    "username": identity_key[0],
                    "ip_address": norm_ip,
                    "timestamp": parsed_ts,
                    "status": norm_status,
                    "error_reason": "Duplicate record in uploaded file",
                }
            )
            continue

        seen_keys.add(identity_key)
        valid_records.append(
            {
                "username": identity_key[0],
                "ip_address": norm_ip,
                "timestamp": parsed_ts,
                "status": norm_status,
            }
        )

    valid_df = (
        pd.DataFrame(valid_records, columns=list(REQUIRED_CSV_COLUMNS))
        if valid_records
        else pd.DataFrame(columns=list(REQUIRED_CSV_COLUMNS))
    )
    if not valid_df.empty:
        valid_df["timestamp"] = pd.to_datetime(valid_df["timestamp"])

    invalid_df = (
        pd.DataFrame(invalid_records)
        if invalid_records
        else pd.DataFrame(
            columns=["row_number", "username", "ip_address", "timestamp", "status", "error_reason"]
        )
    )
    duplicate_df = (
        pd.DataFrame(duplicate_records)
        if duplicate_records
        else pd.DataFrame(
            columns=["row_number", "username", "ip_address", "timestamp", "status", "error_reason"]
        )
    )

    errors: list[str] = []
    if len(invalid_records) > 0:
        errors.append(f"{len(invalid_records)} row(s) failed field validation.")
    if len(duplicate_records) > 0:
        errors.append(f"{len(duplicate_records)} duplicate row(s) detected inside the CSV.")

    can_import = (
        len(valid_records) > 0
        if not strict_mode
        else (len(valid_records) > 0 and len(invalid_records) == 0)
    )

    logger.info(
        "Validation complete: total=%d, valid=%d, invalid=%d, duplicates=%d, strict=%s",
        len(cleaned_df),
        len(valid_records),
        len(invalid_records),
        len(duplicate_records),
        strict_mode,
    )

    return ValidationResult(
        is_structure_valid=True,
        total_rows=len(cleaned_df),
        valid_rows=len(valid_records),
        invalid_rows=len(invalid_records),
        duplicate_rows=len(duplicate_records),
        valid_df=valid_df,
        invalid_df=invalid_df,
        duplicate_df=duplicate_df,
        error_summary=errors,
        can_import=can_import,
    )
