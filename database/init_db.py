"""
Database initialization and health-check routines for SECUREVISION.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import Engine, select, text
from sqlalchemy.orm import sessionmaker

from config.settings import DEFAULT_SETTINGS
from database.connection import Base, SessionLocal, engine, get_session
from database.models import ApplicationSetting
from utils.logger import get_logger

logger = get_logger(__name__)


def init_database(
    custom_engine: Optional[Engine] = None,
    custom_session_factory: Optional[sessionmaker] = None,
) -> None:
    """
    Create all database tables if missing and seed default settings.

    Existing user-modified settings are preserved on restart.
    """
    target_engine = custom_engine or engine
    factory = custom_session_factory or (
        sessionmaker(bind=target_engine, autoflush=False, autocommit=False, expire_on_commit=False)
        if custom_engine is not None
        else SessionLocal
    )

    Base.metadata.create_all(bind=target_engine)

    with get_session(factory) as session:
        existing_names = set(
            session.scalars(select(ApplicationSetting.setting_name)).all()
        )
        added_count = 0
        for name, value in DEFAULT_SETTINGS.items():
            if name not in existing_names:
                session.add(ApplicationSetting(setting_name=name, setting_value=str(value)))
                added_count += 1
        if added_count > 0:
            logger.info("Seeded %d default application settings.", added_count)

    logger.info("Database initialization verified successfully.")


def check_db_connection(custom_engine: Optional[Engine] = None) -> tuple[bool, str]:
    """Verify SQLite connectivity for UI status indicators."""
    target_engine = custom_engine or engine
    try:
        with target_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, "Connected (SQLite)"
    except Exception as exc:
        logger.error("Database connection check failed: %s", exc)
        return False, f"Disconnected: {exc}"
