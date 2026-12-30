"""
Reusable input validation and sanitization helpers for SECUREVISION.

Every incoming log field (IP address, timestamp, username, login status, and
uploaded filename) is checked here before entering analytics or the database.
"""

from __future__ import annotations

import html
import ipaddress
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from config.settings import VALID_LOGIN_STATUSES

# Common timestamp formats observed in authentication log CSV exports
SUPPORTED_TIMESTAMP_FORMATS: tuple[str, ...] = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
)


def is_valid_ip(value: Any) -> bool:
    """Return True if the input represents a valid IPv4 or IPv6 address."""
    if value is None:
        return False
    text = str(value).strip()
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def normalize_ip(value: Any) -> Optional[str]:
    """Return canonical IP string if valid, otherwise None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def parse_timestamp(value: Any) -> Optional[datetime]:
    """
    Parse a timestamp string or datetime-like object into a naive datetime.

    Returns None when the input is empty or cannot be parsed cleanly.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)

    text = str(value).strip()
    if not text or text.lower() in {"nan", "nat", "none", "null"}:
        return None

    # First try ISO-8601 parsing (handles timezone suffixes like 'Z' or '+00:00')
    try:
        iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = datetime.fromisoformat(iso_candidate)
        return parsed.replace(tzinfo=None)
    except ValueError:
        pass

    for fmt in SUPPORTED_TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue

    return None


def normalize_status(value: Any) -> Optional[str]:
    """
    Normalize a login status string and verify it is a documented value.

    Only 'success' and 'failed' are accepted. Unrecognized values return None
    so invalid records are reported rather than silently guessed.
    """
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in VALID_LOGIN_STATUSES:
        return text
    return None


def is_valid_username(value: Any) -> bool:
    """Return True if username is non-empty and within reasonable length."""
    if value is None:
        return False
    text = str(value).strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return False
    return 1 <= len(text) <= 128


def sanitize_filename(filename: str) -> str:
    """Strip directory traversal components and unsafe characters from filenames."""
    base_name = Path(filename or "uploaded_logs.csv").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base_name)
    return cleaned or "uploaded_logs.csv"


def escape_html(text: Any) -> str:
    """Escape HTML special characters before rendering user-supplied strings."""
    if text is None:
        return ""
    return html.escape(str(text), quote=True)
