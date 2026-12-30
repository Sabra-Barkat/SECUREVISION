"""Tests for SQLite initialization, ORM CRUD, deduplication, and persistence."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import sessionmaker

from database.connection import create_db_engine, get_session
from database.crud import (
    clear_demo_data,
    create_uploaded_dataset,
    get_all_settings,
    get_login_events,
    get_security_alerts,
    insert_login_events,
    insert_security_alerts,
    restore_default_settings,
    update_alert_review_status,
    update_settings,
)
from database.init_db import init_database


def _make_temp_session_factory(tmp_path: Path):
    db_path = tmp_path / "test_securevision.db"
    eng = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    factory = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)
    init_database(custom_engine=eng, custom_session_factory=factory)
    return eng, factory


def test_database_init_and_settings_persistence(tmp_path: Path) -> None:
    _, factory = _make_temp_session_factory(tmp_path)

    with get_session(factory) as session:
        defaults = get_all_settings(session)
        assert defaults["failed_login_threshold"] == "5"

        updated = update_settings(session, {"failed_login_threshold": "9"})
        assert updated["failed_login_threshold"] == "9"

    # Re-open new session to confirm persistence
    with get_session(factory) as session:
        persisted = get_all_settings(session)
        assert persisted["failed_login_threshold"] == "9"

        restored = restore_default_settings(session)
        assert restored["failed_login_threshold"] == "5"


def test_insert_retrieve_and_deduplicate_events(tmp_path: Path) -> None:
    _, factory = _make_temp_session_factory(tmp_path)
    sample_records = [
        {
            "username": "alice",
            "ip_address": "192.168.1.10",
            "timestamp": datetime(2026, 12, 16, 9, 30, 0),
            "status": "success",
        },
        {
            "username": "bob",
            "ip_address": "192.168.1.11",
            "timestamp": datetime(2026, 12, 16, 9, 35, 0),
            "status": "failed",
        },
    ]

    with get_session(factory) as session:
        ds = create_uploaded_dataset(session, "demo.csv", total_rows=2, valid_rows=2, invalid_rows=0)
        inserted, skipped = insert_login_events(session, sample_records, "demo.csv", dataset_id=ds.id)
        assert inserted == 2
        assert skipped == 0

        # Re-insert identical records -> skipped as duplicates
        inserted2, skipped2 = insert_login_events(session, sample_records, "demo.csv", dataset_id=ds.id)
        assert inserted2 == 0
        assert skipped2 == 2

        rows = get_login_events(session, username="alice")
        assert len(rows) == 1
        assert rows[0].ip_address == "192.168.1.10"


def test_alert_creation_dedup_and_review_update(tmp_path: Path) -> None:
    _, factory = _make_temp_session_factory(tmp_path)
    alert_payload = [
        {
            "rule_name": "RULE 1 — Repeated Failed Logins",
            "ip_address": "192.168.10.45",
            "username": "unknown_user",
            "severity": "HIGH",
            "description": "6 failed attempts in 15 minutes",
            "recommended_action": "Review account logs",
            "event_count": 6,
            "detected_at": datetime(2026, 12, 16, 14, 8, 0),
            "window_key": "r1:192.168.10.45:202612161401",
        }
    ]

    with get_session(factory) as session:
        added, skipped = insert_security_alerts(session, alert_payload)
        assert added == 1
        assert skipped == 0

        # Inserting same alert window again should skip
        added2, skipped2 = insert_security_alerts(session, alert_payload)
        assert added2 == 0
        assert skipped2 == 1

        alerts = get_security_alerts(session)
        assert len(alerts) == 1
        assert alerts[0].review_status == "Pending Review"

        updated = update_alert_review_status(session, alerts[0].id, "Reviewed")
        assert updated is not None
        assert updated.review_status == "Reviewed"
        assert updated.reviewed_at is not None

        cleared = clear_demo_data(session)
        assert cleared["deleted_alerts"] == 1
