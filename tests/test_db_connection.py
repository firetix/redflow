"""Tests for database connection."""
import pytest
from sqlalchemy import text

from src.db.connection import get_engine, get_session


def test_get_engine_from_env(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    engine = get_engine()
    assert engine is not None
    assert "sqlite" in str(engine.url)


def test_get_session(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    # Reset cached engine
    import src.db.connection as conn_module
    conn_module._engine = None
    conn_module._SessionLocal = None

    with get_session() as session:
        assert session is not None
        result = session.execute(text("SELECT 1"))
        assert result.scalar() == 1
