"""
Application configuration and Obsidian Cyber design tokens for SECUREVISION.

This module centralizes file paths, database configuration, default security
detection thresholds, and the UI color palette so every module uses the same
source of truth.
"""

from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    # python-dotenv is optional; environment variables still work without it.
    pass

# Project identity
APP_NAME: str = "SECUREVISION"
APP_SUBTITLE: str = "Python Security Log Analyzer"
APP_VERSION: str = "1.0.0"
THEME_NAME: str = "OBSIDIAN CYBER"

# Directory paths anchored to the project root
BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = BASE_DIR / "data"
REPORTS_DIR: Path = BASE_DIR / "reports"
ASSETS_DIR: Path = BASE_DIR / "assets"
DOCS_DIR: Path = BASE_DIR / "docs"
LOGS_DIR: Path = BASE_DIR / "logs"

# Ensure writable runtime directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
ASSETS_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

# Database configuration (SQLite stored locally by default)
DB_FILENAME: str = os.getenv("SECUREVISION_DB_NAME", "securevision.db")
DB_PATH: Path = BASE_DIR / DB_FILENAME
DATABASE_URL: str = os.getenv("SECUREVISION_DATABASE_URL", f"sqlite:///{DB_PATH.as_posix()}")

# Sample synthetic dataset path
SAMPLE_DATA_PATH: Path = DATA_DIR / "sample_login_data.csv"

# Logging configuration
LOG_LEVEL: str = os.getenv("SECUREVISION_LOG_LEVEL", "INFO")
LOG_FILE_PATH: Path = LOGS_DIR / "securevision.log"

# Accepted login statuses (strictly defensive, lowercase normalized)
VALID_LOGIN_STATUSES: tuple[str, ...] = ("success", "failed")
REQUIRED_CSV_COLUMNS: tuple[str, ...] = ("username", "ip_address", "timestamp", "status")

# Severity levels ordered from lowest to highest
SEVERITY_LEVELS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# Obsidian Cyber Design System color palette
COLORS: dict[str, str] = {
    "primary_bg": "#101820",
    "secondary_bg": "#1B2838",
    "sidebar_bg": "#131F2B",
    "card_bg": "#1B2838",
    "primary_accent": "#20D6C7",
    "secondary_accent": "#9B8CFF",
    "warning": "#FFB454",
    "critical": "#FF647C",
    "success": "#36D6A0",
    "primary_text": "#F1F5F9",
    "secondary_text": "#94A3B8",
    "border": "#334155",
}

# Default application settings persisted in SQLite (table: application_settings)
DEFAULT_SETTINGS: dict[str, str] = {
    "failed_login_threshold": "5",
    "detection_window_minutes": "15",
    "multiple_accounts_threshold": "3",
    "unusual_volume_threshold": "20",
    "unusual_login_start_hour": "22",
    "unusual_login_end_hour": "5",
    "failure_then_success_threshold": "3",
    "max_csv_size_mb": "10",
    "auto_refresh_enabled": "false",
    "refresh_interval_seconds": "60",
    "report_title_prefix": "SECUREVISION Security Analytics Report",
    "include_charts_in_pdf": "true",
}
