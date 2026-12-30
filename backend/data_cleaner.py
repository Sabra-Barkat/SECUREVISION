"""
Data cleaning and quality profiling utilities for SECUREVISION.

Trims accidental whitespace, normalizes values, detects missing fields, and
profiles uploaded DataFrames before strict validation runs.
"""

from __future__ import annotations

from typing import Any

import pandas as pd


def clean_raw_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """
    Strip accidental whitespace from all string columns in an authentication DataFrame.
    """
    if df is None or df.empty:
        return pd.DataFrame(columns=df.columns if df is not None else [])

    cleaned = df.copy()
    for col in cleaned.columns:
        cleaned[col] = cleaned[col].astype(str).str.strip()

    if "status" in cleaned.columns:
        cleaned["status"] = cleaned["status"].str.lower()

    return cleaned


def profile_dataframe(df: pd.DataFrame) -> dict[str, Any]:
    """
    Inspect column names, data types, missing values, and exact duplicate rows.

    Used by the Data Explorer page to give analysts clear visibility into raw
    uploaded CSV quality before importing into SQLite.
    """
    if df is None:
        return {
            "row_count": 0,
            "column_count": 0,
            "columns": [],
            "dtypes": {},
            "missing_counts": {},
            "duplicate_count": 0,
        }

    # Treat empty strings or literal 'nan'/'null' strings as missing for profiling
    missing_counts: dict[str, int] = {}
    for col in df.columns:
        series = df[col].astype(str).str.strip()
        is_missing = series.eq("") | series.str.lower().isin(["nan", "none", "null", "nat"])
        missing_counts[str(col)] = int(is_missing.sum())

    duplicate_count = int(df.duplicated().sum()) if not df.empty else 0

    return {
        "row_count": int(len(df)),
        "column_count": int(len(df.columns)),
        "columns": [str(c) for c in df.columns],
        "dtypes": {str(c): str(dtype) for c, dtype in df.dtypes.items()},
        "missing_counts": missing_counts,
        "duplicate_count": duplicate_count,
    }
