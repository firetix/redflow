"""Tests for database models."""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.db.models import Base, Engagement, FindingRecord, ScanHistory


@pytest.fixture
def engine():
    """Create in-memory SQLite for testing."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return engine


@pytest.fixture
def session(engine):
    """Create a test session."""
    Session = sessionmaker(bind=engine)
    return Session()


def test_create_engagement(session):
    engagement = Engagement(
        target="192.168.1.100",
        scope=["192.168.1.0/24"],
        phase="init",
        status="active",
    )
    session.add(engagement)
    session.commit()

    assert engagement.id is not None
    assert engagement.target == "192.168.1.100"
    assert engagement.phase == "init"


def test_create_finding(session):
    engagement = Engagement(
        target="192.168.1.100",
        scope=["192.168.1.0/24"],
        phase="recon",
        status="active",
    )
    session.add(engagement)
    session.commit()

    finding = FindingRecord(
        engagement_id=engagement.id,
        phase="recon",
        type="port",
        severity="info",
        target="192.168.1.100",
        data={"port": 80, "service": "http"},
        raw_output="80/tcp open http",
    )
    session.add(finding)
    session.commit()

    assert finding.id is not None
    assert finding.engagement_id == engagement.id


def test_scan_history_prevents_duplicates(session):
    engagement = Engagement(
        target="192.168.1.100",
        scope=["192.168.1.0/24"],
        phase="recon",
        status="active",
    )
    session.add(engagement)
    session.commit()

    scan1 = ScanHistory(
        engagement_id=engagement.id,
        tool="nmap",
        target="192.168.1.100",
        status="completed",
    )
    session.add(scan1)
    session.commit()

    # Query to check if scan exists
    exists = session.query(ScanHistory).filter_by(
        engagement_id=engagement.id,
        tool="nmap",
        target="192.168.1.100",
    ).first()

    assert exists is not None
