"""Tests for CSV parsing, data cleaning, and validation pipeline."""

from __future__ import annotations

import pandas as pd

from backend.auth_log_parser import parse_csv_bytes
from backend.data_validator import validate_login_dataframe


def test_valid_csv_passes_validation() -> None:
    csv_bytes = (
        b"username,ip_address,timestamp,status\n"
        b"alice,192.168.1.10,2026-12-16 09:30:00,success\n"
        b"sara,192.168.1.11,2026-12-16 09:32:00,failed\n"
    )
    df, err = parse_csv_bytes(csv_bytes, "valid.csv")
    assert err is None
    assert df is not None

    res = validate_login_dataframe(df, strict_mode=True)
    assert res.is_structure_valid is True
    assert res.total_rows == 2
    assert res.valid_rows == 2
    assert res.invalid_rows == 0
    assert res.duplicate_rows == 0
    assert res.can_import is True


def test_missing_columns_rejected() -> None:
    csv_bytes = b"username,ip_address,status\nalice,192.168.1.10,success\n"
    df, err = parse_csv_bytes(csv_bytes, "missing_col.csv")
    assert err is None

    res = validate_login_dataframe(df)
    assert res.is_structure_valid is False
    assert "timestamp" in res.missing_columns
    assert res.can_import is False


def test_invalid_ip_timestamp_and_unsupported_status() -> None:
    csv_bytes = (
        b"username,ip_address,timestamp,status\n"
        b"alice,999.999.1.1,2026-12-16 09:30:00,success\n"
        b"bob,192.168.1.11,not-a-timestamp,failed\n"
        b"sara,192.168.1.12,2026-12-16 09:35:00,unknown_status\n"
        b"ahmed,192.168.1.13,2026-12-16 09:40:00,success\n"
    )
    df, err = parse_csv_bytes(csv_bytes, "mixed.csv")
    assert err is None

    # Partial import keeps the 1 valid row and reports the 3 invalid rows
    partial = validate_login_dataframe(df, strict_mode=False)
    assert partial.valid_rows == 1
    assert partial.invalid_rows == 3
    assert partial.can_import is True
    reasons = " | ".join(partial.invalid_df["error_reason"].tolist())
    assert "Invalid IP address" in reasons
    assert "Invalid timestamp" in reasons
    assert "Unsupported status" in reasons

    # Strict mode rejects the file when any invalid row is present
    strict = validate_login_dataframe(df, strict_mode=True)
    assert strict.can_import is False


def test_empty_file_rejected_gracefully() -> None:
    df, err = parse_csv_bytes(b"", "empty.csv")
    assert df is None
    assert err is not None
    assert "empty" in err.lower()

    # Header-only CSV
    df_hdr, err_hdr = parse_csv_bytes(b"username,ip_address,timestamp,status\n", "headers_only.csv")
    assert err_hdr is None
    res = validate_login_dataframe(df_hdr)
    assert res.is_structure_valid is False
    assert res.can_import is False


def test_duplicate_records_detected_in_csv() -> None:
    raw_df = pd.DataFrame(
        [
            {"username": "alice", "ip_address": "192.168.1.10", "timestamp": "2026-12-16 09:30:00", "status": "success"},
            {"username": "alice", "ip_address": "192.168.1.10", "timestamp": "2026-12-16 09:30:00", "status": "success"},
        ]
    )
    res = validate_login_dataframe(raw_df)
    assert res.valid_rows == 1
    assert res.duplicate_rows == 1
    assert len(res.duplicate_df) == 1
