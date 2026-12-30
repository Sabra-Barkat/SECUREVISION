"""
CSV authentication log parser and synthetic demonstration generator.

Handles file size checks, encoding fallback, column-name normalization, and
graceful error reporting for empty or malformed CSV uploads.
"""

from __future__ import annotations

import io
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional, Tuple

import numpy as np
import pandas as pd

from config.settings import REQUIRED_CSV_COLUMNS
from utils.logger import get_logger
from utils.validators import sanitize_filename

logger = get_logger(__name__)

# Canonical aliases for common header variations in exported authentication logs
COLUMN_ALIASES: dict[str, str] = {
    "user": "username",
    "user_name": "username",
    "account": "username",
    "ip": "ip_address",
    "ip_addr": "ip_address",
    "source_ip": "ip_address",
    "client_ip": "ip_address",
    "time": "timestamp",
    "datetime": "timestamp",
    "event_time": "timestamp",
    "login_time": "timestamp",
    "result": "status",
    "login_status": "status",
    "outcome": "status",
}


def normalize_column_names(df: pd.DataFrame) -> pd.DataFrame:
    """
    Normalize DataFrame column names (lowercase, underscores, common aliases).
    """
    renamed: dict[Any, str] = {}
    for col in df.columns:
        clean = str(col).strip().lower().replace(" ", "_").replace("-", "_")
        renamed[col] = COLUMN_ALIASES.get(clean, clean)
    return df.rename(columns=renamed)


def parse_csv_bytes(
    raw_bytes: bytes,
    filename: str = "uploaded.csv",
    max_size_mb: float = 10.0,
) -> Tuple[Optional[pd.DataFrame], Optional[str]]:
    """
    Safely parse uploaded CSV bytes into a raw Pandas DataFrame.

    Returns:
        (DataFrame, None) on success, or (None, friendly_error_message) on failure.
    """
    safe_name = sanitize_filename(filename)

    if not raw_bytes:
        return None, f"The file '{safe_name}' is empty (0 bytes)."

    size_mb = len(raw_bytes) / (1024 * 1024)
    if size_mb > max_size_mb:
        return (
            None,
            f"The file '{safe_name}' ({size_mb:.2f} MB) exceeds the configured "
            f"maximum upload limit of {max_size_mb:.1f} MB.",
        )

    last_error: Optional[str] = None
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text_stream = io.StringIO(raw_bytes.decode(encoding))
            df = pd.read_csv(text_stream, dtype=str, keep_default_na=False)
            if df.empty and len(df.columns) == 0:
                return None, f"The CSV file '{safe_name}' contains no headers or rows."
            df = normalize_column_names(df)
            logger.info("Parsed CSV '%s' (%d rows, encoding=%s).", safe_name, len(df), encoding)
            return df, None
        except UnicodeDecodeError:
            last_error = f"Unable to decode '{safe_name}' as text."
            continue
        except pd.errors.EmptyDataError:
            return None, f"The CSV file '{safe_name}' has no readable columns or data."
        except pd.errors.ParserError as exc:
            return None, f"Malformed CSV syntax in '{safe_name}': {exc}"
        except Exception as exc:
            logger.exception("Unexpected error parsing CSV '%s': %s", safe_name, exc)
            return None, f"Could not read '{safe_name}': unexpected formatting error."

    return None, last_error or f"Could not decode '{safe_name}'."


def parse_csv_file(
    file_path: Path | str,
    max_size_mb: float = 10.0,
) -> Tuple[Optional[pd.DataFrame], Optional[str]]:
    """Read a local CSV file from disk using `parse_csv_bytes`."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return None, f"File not found: {path.name}"
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        logger.error("Failed reading file '%s': %s", path, exc)
        return None, f"Unable to read '{path.name}' from disk."
    return parse_csv_bytes(raw_bytes, filename=path.name, max_size_mb=max_size_mb)


def has_required_columns(df: pd.DataFrame) -> Tuple[bool, list[str]]:
    """Check whether all required authentication log columns exist."""
    missing = [col for col in REQUIRED_CSV_COLUMNS if col not in df.columns]
    return len(missing) == 0, missing


def generate_demo_records(num_events: int = 80, seed: int = 42) -> pd.DataFrame:
    """
    Generate realistic synthetic demonstration authentication logs locally.

    Uses only private RFC 1918 and RFC 5737 documentation IP addresses.
    """
    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 12, 16, 8, 0, 0)

    normal_users = ["alice", "bob", "sara", "ahmed", "david", "fatima", "omar", "layla"]
    normal_ips = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.1.25", "10.0.1.26"]

    rows: list[dict[str, str]] = []

    # Normal daytime authentication events
    daytime_count = max(20, num_events - 25)
    for _ in range(daytime_count):
        offset_minutes = int(rng.integers(0, 600))
        ts = base_time + timedelta(minutes=offset_minutes, seconds=int(rng.integers(0, 60)))
        user = str(rng.choice(normal_users))
        ip = str(rng.choice(normal_ips))
        status = "success" if rng.random() < 0.88 else "failed"
        rows.append(
            {
                "username": user,
                "ip_address": ip,
                "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
                "status": status,
            }
        )

    # Pattern A: Repeated failed attempts from a single synthetic IP (Rule 1)
    burst_start = base_time + timedelta(hours=3)
    for i in range(7):
        rows.append(
            {
                "username": "svc_admin",
                "ip_address": "192.168.50.99",
                "timestamp": (burst_start + timedelta(minutes=i * 1.5)).strftime("%Y-%m-%d %H:%M:%S"),
                "status": "failed",
            }
        )

    # Pattern B: Multiple account failures from one IP (Rule 2)
    spray_start = base_time + timedelta(hours=5)
    for idx, uname in enumerate(["alice", "bob", "charlie", "david"]):
        rows.append(
            {
                "username": uname,
                "ip_address": "10.0.8.44",
                "timestamp": (spray_start + timedelta(minutes=idx * 2)).strftime("%Y-%m-%d %H:%M:%S"),
                "status": "failed",
            }
        )

    # Pattern C: Repeated failures followed by success (Rule 5)
    retry_start = base_time + timedelta(hours=7)
    for idx in range(4):
        rows.append(
            {
                "username": "omar",
                "ip_address": "203.0.113.42",
                "timestamp": (retry_start + timedelta(minutes=idx)).strftime("%Y-%m-%d %H:%M:%S"),
                "status": "failed",
            }
        )
    rows.append(
        {
            "username": "omar",
            "ip_address": "203.0.113.42",
            "timestamp": (retry_start + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"),
            "status": "success",
        }
    )

    # Pattern D: Off-hours login events (Rule 4)
    for hour_offset in (1, 2):
        off_ts = datetime(2026, 12, 16, hour_offset, 18, 0)
        rows.append(
            {
                "username": "fatima",
                "ip_address": "192.168.1.18",
                "timestamp": off_ts.strftime("%Y-%m-%d %H:%M:%S"),
                "status": "success",
            }
        )

    df = pd.DataFrame(rows)
    return df.sort_values("timestamp").reset_index(drop=True)
