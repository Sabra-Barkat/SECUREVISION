"""
Parameterized CRUD (Create, Read, Update, Delete) operations for SECUREVISION.

All database interactions go through these functions using SQLAlchemy ORM so
business logic and UI modules stay decoupled from raw SQL queries.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Optional

import pandas as pd
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from config.settings import DEFAULT_SETTINGS
from database.models import ApplicationSetting, LoginEvent, SecurityAlert, UploadedDataset
from utils.logger import get_logger

logger = get_logger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# Uploaded Datasets
# ---------------------------------------------------------------------------

def create_uploaded_dataset(
    session: Session,
    filename: str,
    total_rows: int,
    valid_rows: int,
    invalid_rows: int,
    dataset_status: str = "Imported",
) -> UploadedDataset:
    """Record metadata about a processed CSV upload."""
    dataset = UploadedDataset(
        filename=filename,
        total_rows=int(total_rows),
        valid_rows=int(valid_rows),
        invalid_rows=int(invalid_rows),
        uploaded_at=_utc_now(),
        dataset_status=dataset_status,
    )
    session.add(dataset)
    session.flush()
    return dataset


def get_uploaded_datasets(session: Session) -> list[UploadedDataset]:
    """Return uploaded dataset records sorted newest first."""
    stmt = select(UploadedDataset).order_by(UploadedDataset.uploaded_at.desc(), UploadedDataset.id.desc())
    return list(session.scalars(stmt).all())


# ---------------------------------------------------------------------------
# Login Events
# ---------------------------------------------------------------------------

def insert_login_events(
    session: Session,
    records: Iterable[dict[str, Any]],
    source_file: str,
    dataset_id: Optional[int] = None,
) -> tuple[int, int]:
    """
    Insert validated login events into SQLite while skipping duplicates.

    A record is considered a duplicate if an identical `(username, ip_address,
    timestamp, status)` tuple already exists in the database or earlier in the
    same batch.

    Returns:
        (inserted_count, skipped_duplicates_count)
    """
    incoming = list(records)
    if not incoming:
        return 0, 0

    # Load existing event identities to prevent IntegrityErrors on re-uploads
    existing_keys = set(
        session.execute(
            select(
                LoginEvent.username,
                LoginEvent.ip_address,
                LoginEvent.timestamp,
                LoginEvent.status,
            )
        ).all()
    )

    to_insert: list[LoginEvent] = []
    skipped = 0
    seen_in_batch: set[tuple[str, str, datetime, str]] = set()

    for row in incoming:
        ts = row["timestamp"]
        if isinstance(ts, pd.Timestamp):
            ts = ts.to_pydatetime().replace(tzinfo=None)
        elif isinstance(ts, datetime):
            ts = ts.replace(tzinfo=None)

        key = (str(row["username"]), str(row["ip_address"]), ts, str(row["status"]))
        if key in existing_keys or key in seen_in_batch:
            skipped += 1
            continue

        seen_in_batch.add(key)
        to_insert.append(
            LoginEvent(
                username=key[0],
                ip_address=key[1],
                timestamp=key[2],
                status=key[3],
                source_file=str(row.get("source_file") or source_file),
                created_at=_utc_now(),
                dataset_id=dataset_id,
            )
        )

    if to_insert:
        session.add_all(to_insert)
        session.flush()

    logger.info("Inserted %d login events (%d duplicates skipped).", len(to_insert), skipped)
    return len(to_insert), skipped


def get_login_events(
    session: Session,
    username: Optional[str] = None,
    ip_address: Optional[str] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    source_file: Optional[str] = None,
    sort_desc: bool = True,
    limit: Optional[int] = None,
    offset: int = 0,
) -> list[LoginEvent]:
    """Query login events with optional filtering, sorting, and pagination."""
    stmt = select(LoginEvent)

    if username:
        stmt = stmt.where(LoginEvent.username.ilike(f"%{username.strip()}%"))
    if ip_address:
        stmt = stmt.where(LoginEvent.ip_address.ilike(f"%{ip_address.strip()}%"))
    if status and status.lower() != "all":
        stmt = stmt.where(LoginEvent.status == status.strip().lower())
    if start_date is not None:
        stmt = stmt.where(LoginEvent.timestamp >= start_date)
    if end_date is not None:
        stmt = stmt.where(LoginEvent.timestamp <= end_date)
    if source_file and source_file != "All Datasets":
        stmt = stmt.where(LoginEvent.source_file == source_file)

    order_col = LoginEvent.timestamp.desc() if sort_desc else LoginEvent.timestamp.asc()
    stmt = stmt.order_by(order_col, LoginEvent.id.desc())

    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)

    return list(session.scalars(stmt).all())


def get_login_events_df(
    session: Session,
    source_file: Optional[str] = None,
) -> pd.DataFrame:
    """Return login events from SQLite as a cleanly typed Pandas DataFrame."""
    events = get_login_events(session, source_file=source_file, sort_desc=False)
    columns = ["id", "username", "ip_address", "timestamp", "status", "source_file", "created_at"]
    if not events:
        return pd.DataFrame(columns=columns)

    rows = [
        {
            "id": ev.id,
            "username": ev.username,
            "ip_address": ev.ip_address,
            "timestamp": ev.timestamp,
            "status": ev.status,
            "source_file": ev.source_file,
            "created_at": ev.created_at,
        }
        for ev in events
    ]
    df = pd.DataFrame(rows, columns=columns)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def count_login_events(session: Session) -> int:
    """Return total stored login event count."""
    return int(session.scalar(select(func.count(LoginEvent.id))) or 0)


# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------

def insert_security_alerts(
    session: Session,
    alerts: Iterable[dict[str, Any]],
) -> tuple[int, int]:
    """
    Insert detected security alerts while preventing duplicate alerts for the
    same rule, IP address, and detection window key.
    """
    incoming = list(alerts)
    if not incoming:
        return 0, 0

    existing_keys = set(
        session.execute(
            select(
                SecurityAlert.rule_name,
                SecurityAlert.ip_address,
                SecurityAlert.window_key,
            )
        ).all()
    )

    to_insert: list[SecurityAlert] = []
    skipped = 0
    seen_batch: set[tuple[str, str, Optional[str]]] = set()

    for item in incoming:
        rule_name = str(item["rule_name"])
        ip_address = str(item["ip_address"])
        window_key = str(item.get("window_key") or item.get("detected_at"))
        dedup_key = (rule_name, ip_address, window_key)

        if dedup_key in existing_keys or dedup_key in seen_batch:
            skipped += 1
            continue

        seen_batch.add(dedup_key)
        detected_at = item.get("detected_at") or _utc_now()
        if isinstance(detected_at, pd.Timestamp):
            detected_at = detected_at.to_pydatetime().replace(tzinfo=None)

        to_insert.append(
            SecurityAlert(
                rule_name=rule_name,
                ip_address=ip_address,
                username=item.get("username"),
                severity=str(item["severity"]).upper(),
                description=str(item["description"]),
                recommended_action=str(item["recommended_action"]),
                event_count=int(item.get("event_count", 1)),
                detected_at=detected_at,
                review_status=str(item.get("review_status", "Pending Review")),
                reviewed_at=None,
                window_key=window_key,
            )
        )

    if to_insert:
        session.add_all(to_insert)
        session.flush()

    logger.info("Saved %d new security alerts (%d duplicates skipped).", len(to_insert), skipped)
    return len(to_insert), skipped


def get_security_alerts(
    session: Session,
    severity: Optional[str] = None,
    rule_name: Optional[str] = None,
    review_status: Optional[str] = None,
) -> list[SecurityAlert]:
    """Retrieve security alerts filtered by severity, rule, or review status."""
    stmt = select(SecurityAlert)

    if severity and severity != "All":
        stmt = stmt.where(SecurityAlert.severity == severity.upper())
    if rule_name and rule_name != "All":
        stmt = stmt.where(SecurityAlert.rule_name == rule_name)
    if review_status and review_status != "All":
        stmt = stmt.where(SecurityAlert.review_status == review_status)

    stmt = stmt.order_by(SecurityAlert.detected_at.desc(), SecurityAlert.id.desc())
    return list(session.scalars(stmt).all())


def get_security_alerts_df(session: Session) -> pd.DataFrame:
    """Return all security alerts as a Pandas DataFrame."""
    alerts = get_security_alerts(session)
    columns = [
        "id",
        "rule_name",
        "ip_address",
        "username",
        "severity",
        "description",
        "recommended_action",
        "event_count",
        "detected_at",
        "review_status",
        "reviewed_at",
    ]
    if not alerts:
        return pd.DataFrame(columns=columns)

    rows = [
        {
            "id": a.id,
            "rule_name": a.rule_name,
            "ip_address": a.ip_address,
            "username": a.username or "—",
            "severity": a.severity,
            "description": a.description,
            "recommended_action": a.recommended_action,
            "event_count": a.event_count,
            "detected_at": a.detected_at,
            "review_status": a.review_status,
            "reviewed_at": a.reviewed_at,
        }
        for a in alerts
    ]
    return pd.DataFrame(rows, columns=columns)


def update_alert_review_status(
    session: Session,
    alert_id: int,
    review_status: str = "Reviewed",
) -> Optional[SecurityAlert]:
    """Update the human review status and timestamp of a specific security alert."""
    alert = session.get(SecurityAlert, int(alert_id))
    if alert is None:
        return None
    alert.review_status = review_status
    alert.reviewed_at = _utc_now() if review_status == "Reviewed" else None
    session.flush()
    return alert


# ---------------------------------------------------------------------------
# Application Settings
# ---------------------------------------------------------------------------

def get_all_settings(session: Session) -> dict[str, str]:
    """Return persisted settings merged with default fallbacks."""
    merged = dict(DEFAULT_SETTINGS)
    rows = session.scalars(select(ApplicationSetting)).all()
    for row in rows:
        merged[row.setting_name] = row.setting_value
    return merged


def update_settings(session: Session, updates: dict[str, Any]) -> dict[str, str]:
    """Persist updated configuration values in SQLite."""
    now = _utc_now()
    for name, value in updates.items():
        existing = session.scalar(
            select(ApplicationSetting).where(ApplicationSetting.setting_name == name)
        )
        if existing is not None:
            existing.setting_value = str(value)
            existing.updated_at = now
        else:
            session.add(
                ApplicationSetting(
                    setting_name=name,
                    setting_value=str(value),
                    updated_at=now,
                )
            )
    session.flush()
    return get_all_settings(session)


def restore_default_settings(session: Session) -> dict[str, str]:
    """Reset all persisted application settings back to factory defaults."""
    return update_settings(session, DEFAULT_SETTINGS)


# ---------------------------------------------------------------------------
# Data Management / Cleanup
# ---------------------------------------------------------------------------

def clear_demo_data(session: Session, only_source_files: Optional[list[str]] = None) -> dict[str, int]:
    """
    Remove demonstration login events, alerts, and dataset records.

    When `only_source_files` is provided, only records matching those source
    filenames are deleted; otherwise all events, alerts, and upload history are
    cleared while keeping `application_settings` intact.
    """
    if only_source_files:
        del_events = session.execute(
            delete(LoginEvent).where(LoginEvent.source_file.in_(only_source_files))
        ).rowcount or 0
        del_datasets = session.execute(
            delete(UploadedDataset).where(UploadedDataset.filename.in_(only_source_files))
        ).rowcount or 0
        # Re-evaluation of alerts is handled by caller or cleared if no events remain
        remaining_events = count_login_events(session)
        del_alerts = 0
        if remaining_events == 0:
            del_alerts = session.execute(delete(SecurityAlert)).rowcount or 0
    else:
        del_events = session.execute(delete(LoginEvent)).rowcount or 0
        del_alerts = session.execute(delete(SecurityAlert)).rowcount or 0
        del_datasets = session.execute(delete(UploadedDataset)).rowcount or 0

    session.flush()
    logger.info(
        "Cleared data: %d events, %d alerts, %d dataset records.",
        del_events,
        del_alerts,
        del_datasets,
    )
    return {
        "deleted_events": int(del_events),
        "deleted_alerts": int(del_alerts),
        "deleted_datasets": int(del_datasets),
    }
