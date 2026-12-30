"""
SQLAlchemy ORM table definitions for SECUREVISION.

Tables:
1. login_events: Normalized authentication log entries (no passwords stored).
2. security_alerts: Defensive rule-based alerts requiring human review.
3. uploaded_datasets: Audit history of CSV dataset imports and validation counts.
4. application_settings: Persistent key/value configuration stored in SQLite.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.connection import Base


def _utc_now() -> datetime:
    """Return current UTC timestamp without tzinfo for consistent SQLite storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class UploadedDataset(Base):
    """Tracks CSV datasets uploaded or imported into SECUREVISION."""

    __tablename__ = "uploaded_datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    valid_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    invalid_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utc_now)
    dataset_status: Mapped[str] = mapped_column(String(64), nullable=False, default="Imported")

    login_events: Mapped[list["LoginEvent"]] = relationship(
        "LoginEvent",
        back_populates="dataset",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<UploadedDataset(id={self.id}, filename={self.filename!r}, "
            f"valid_rows={self.valid_rows}, status={self.dataset_status!r})>"
        )


class LoginEvent(Base):
    """Stores validated authentication log events without any credential secrets."""

    __tablename__ = "login_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_file: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utc_now)
    dataset_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("uploaded_datasets.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    dataset: Mapped[Optional["UploadedDataset"]] = relationship(
        "UploadedDataset",
        back_populates="login_events",
    )

    __table_args__ = (
        # Composite index for fast time-window + IP queries in analytics and detection
        Index("ix_login_events_ip_timestamp", "ip_address", "timestamp"),
        Index("ix_login_events_status_timestamp", "status", "timestamp"),
        UniqueConstraint(
            "username",
            "ip_address",
            "timestamp",
            "status",
            name="uq_login_event_identity",
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<LoginEvent(id={self.id}, username={self.username!r}, "
            f"ip={self.ip_address!r}, status={self.status!r})>"
        )


class SecurityAlert(Base):
    """Stores defensive rule-based alerts generated from authentication log analysis."""

    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    detected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    review_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="Pending Review", index=True
    )
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    window_key: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)

    __table_args__ = (
        Index("ix_security_alerts_rule_ip", "rule_name", "ip_address"),
    )

    def __repr__(self) -> str:
        return (
            f"<SecurityAlert(id={self.id}, rule={self.rule_name!r}, "
            f"ip={self.ip_address!r}, severity={self.severity!r})>"
        )


class ApplicationSetting(Base):
    """Stores user-configurable detection, upload, and reporting settings."""

    __tablename__ = "application_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    setting_name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    setting_value: Mapped[str] = mapped_column(String(512), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utc_now)

    def __repr__(self) -> str:
        return (
            f"<ApplicationSetting(name={self.setting_name!r}, "
            f"value={self.setting_value!r})>"
        )
