"""SQLAlchemy models for state persistence."""
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all models."""
    pass


class Engagement(Base):
    """A single pentest engagement."""
    __tablename__ = "engagements"

    id: Mapped[int] = mapped_column(primary_key=True)
    target: Mapped[str] = mapped_column(String(255))
    scope: Mapped[list] = mapped_column(JSON, default=list)
    phase: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(50), default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now()
    )

    findings: Mapped[list["FindingRecord"]] = relationship(back_populates="engagement")
    scans: Mapped[list["ScanHistory"]] = relationship(back_populates="engagement")


class FindingRecord(Base):
    """A finding from any phase, stored in DB."""
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    phase: Mapped[str] = mapped_column(String(50))
    type: Mapped[str] = mapped_column(String(50))
    severity: Mapped[str] = mapped_column(String(20))
    target: Mapped[str] = mapped_column(String(255))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    raw_output: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now()
    )

    engagement: Mapped["Engagement"] = relationship(back_populates="findings")


class ScanHistory(Base):
    """Track which scans have been run to prevent duplicates."""
    __tablename__ = "scan_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    tool: Mapped[str] = mapped_column(String(50))
    target: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now()
    )

    engagement: Mapped["Engagement"] = relationship(back_populates="scans")
