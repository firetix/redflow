# Phase 1: Foundation Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Set up project structure, database, lab environment, and verify LangGraph runs in LangSmith Studio.

**Architecture:** Python project using LangGraph for orchestration, PostgreSQL for state persistence, Docker for lab environment (DVWA), and MCP for security tool integration.

**Tech Stack:** Python 3.11+, LangGraph, LangSmith, PostgreSQL, Docker, langchain-mcp-adapters

---

## Research References

> This plan has been validated against official documentation. See:
> - `docs/research/2025-12-03-best-practices-research.md` for full research notes
> - [LangGraph Docs](https://langchain-ai.github.io/langgraph/)
> - [langchain-mcp-adapters](https://github.com/langchain-ai/langchain-mcp-adapters)
> - [MCP for Security](https://github.com/cyproxio/mcp-for-security)

---

## Task 1: Project Setup

**Files:**
- Create: `pyproject.toml`
- Create: `.env.example`
- Create: `.gitignore`
- Create: `src/__init__.py`

**Step 1: Create pyproject.toml**

```toml
[project]
name = "redflow"
version = "0.1.0"
description = "AI-Orchestrated Pentesting Operator"
requires-python = ">=3.11"

dependencies = [
    "langgraph>=0.2.0",
    "langgraph-checkpoint-postgres>=2.0.0",  # PostgreSQL checkpointing
    "langchain-anthropic>=0.2.0",
    "langchain-mcp-adapters>=0.1.0",
    "langsmith>=0.1.0",
    "psycopg[binary,pool]>=3.1.0",  # Note: pool for connection pooling
    "sqlalchemy>=2.0.0",
    "alembic>=1.13.0",
    "typer>=0.12.0",
    "pydantic>=2.0.0",
    "python-dotenv>=1.0.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0.0",
    "pytest-asyncio>=0.23.0",
    "ruff>=0.1.0",
]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.pytest.ini_options]
asyncio_mode = "auto"
testpaths = ["tests"]

[tool.ruff]
line-length = 100
target-version = "py311"
```

**Step 2: Create .env.example**

```bash
# LangSmith
LANGCHAIN_TRACING_V2=true
LANGCHAIN_API_KEY=ls_...
LANGCHAIN_PROJECT=redflow-pentest

# Anthropic
ANTHROPIC_API_KEY=sk-ant-...

# Database
DATABASE_URL=postgresql://redflow:redflow@localhost:5432/redflow

# Lab
DVWA_URL=http://localhost:8080
```

**Step 3: Create .gitignore**

```
# Python
__pycache__/
*.py[cod]
*.egg-info/
dist/
.venv/
venv/

# Environment
.env

# IDE
.idea/
.vscode/
*.swp

# Testing
.pytest_cache/
.coverage
htmlcov/

# OS
.DS_Store
```

**Step 4: Create src/__init__.py**

```python
"""RedFlow: AI-Orchestrated Pentesting Operator."""
```

**Step 5: Create langgraph.json (Required for LangGraph Studio)**

> **IMPORTANT:** This file is required for LangGraph Studio to visualize and debug your graph.

```json
{
  "dependencies": ["./"],
  "graphs": {
    "pentest": "./src/graph/builder.py:build_graph"
  },
  "env": ".env"
}
```

**Step 6: Commit**

```bash
git add pyproject.toml .env.example .gitignore src/__init__.py langgraph.json
git commit -m "chore: initialize project structure"
```

---

## Task 2: Create Directory Structure

**Files:**
- Create: `src/graph/__init__.py`
- Create: `src/graph/state.py`
- Create: `src/graph/nodes/__init__.py`
- Create: `src/tools/__init__.py`
- Create: `src/tools/native/__init__.py`
- Create: `src/db/__init__.py`
- Create: `src/api/__init__.py`
- Create: `tests/__init__.py`
- Create: `lab/.gitkeep`

**Step 1: Create all directories and __init__ files**

```bash
mkdir -p src/graph/nodes src/tools/native src/db src/api tests lab
```

**Step 2: Create src/graph/__init__.py**

```python
"""LangGraph orchestration components."""
```

**Step 3: Create src/graph/nodes/__init__.py**

```python
"""Graph nodes for each pentest phase."""
```

**Step 4: Create src/tools/__init__.py**

```python
"""Tool definitions for MCP and native tools."""
```

**Step 5: Create src/tools/native/__init__.py**

```python
"""Native Python tools for custom logic."""
```

**Step 6: Create src/db/__init__.py**

```python
"""Database models and persistence."""
```

**Step 7: Create src/api/__init__.py**

```python
"""CLI and API interfaces."""
```

**Step 8: Create tests/__init__.py**

```python
"""Test suite for RedFlow."""
```

**Step 9: Create lab/.gitkeep**

```bash
touch lab/.gitkeep
```

**Step 10: Commit**

```bash
git add src/ tests/ lab/
git commit -m "chore: create directory structure"
```

---

## Task 3: Define State Schema

**Files:**
- Create: `src/graph/state.py`
- Create: `tests/test_state.py`

**Step 1: Write the failing test**

Create `tests/test_state.py`:

```python
"""Tests for PentestState schema."""
from src.graph.state import PentestState, Finding, Credential


def test_pentest_state_has_required_fields():
    state = PentestState(
        target="192.168.1.100",
        scope=["192.168.1.0/24"],
        phase="init",
        findings=[],
        credentials=[],
        human_approved=False,
        scan_history=set(),
    )
    assert state["target"] == "192.168.1.100"
    assert state["phase"] == "init"
    assert state["human_approved"] is False


def test_finding_structure():
    finding = Finding(
        id="f-001",
        phase="recon",
        type="port",
        severity="info",
        target="192.168.1.100",
        data={"port": 80, "service": "http"},
        raw_output="80/tcp open http",
    )
    assert finding["type"] == "port"
    assert finding["data"]["port"] == 80


def test_credential_structure():
    cred = Credential(
        id="c-001",
        source="config_file",
        username="admin",
        password="password123",
        target="192.168.1.100",
    )
    assert cred["username"] == "admin"
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_state.py -v`

Expected: FAIL with `ModuleNotFoundError: No module named 'src.graph.state'`

**Step 3: Write the implementation**

Create `src/graph/state.py`:

```python
"""State definitions for the pentest graph."""
from typing import TypedDict


class Finding(TypedDict):
    """A single finding from any phase."""
    id: str
    phase: str
    type: str  # port, vuln, credential, info
    severity: str  # critical, high, medium, low, info
    target: str
    data: dict
    raw_output: str


class Credential(TypedDict):
    """A harvested credential."""
    id: str
    source: str
    username: str
    password: str
    target: str


class PentestState(TypedDict):
    """Full state passed between graph nodes."""
    target: str
    scope: list[str]
    phase: str
    findings: list[Finding]
    credentials: list[Credential]
    human_approved: bool
    scan_history: set[str]
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_state.py -v`

Expected: 3 passed

**Step 5: Commit**

```bash
git add src/graph/state.py tests/test_state.py
git commit -m "feat: add PentestState schema with Finding and Credential types"
```

---

## Task 4: Docker Lab Environment

**Files:**
- Create: `lab/docker-compose.yml`
- Create: `lab/README.md`

**Step 1: Create lab/docker-compose.yml**

```yaml
version: "3.8"

services:
  # PostgreSQL for state persistence
  postgres:
    image: postgres:16-alpine
    container_name: redflow-postgres
    environment:
      POSTGRES_USER: redflow
      POSTGRES_PASSWORD: redflow
      POSTGRES_DB: redflow
    ports:
      - "5432:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U redflow"]
      interval: 5s
      timeout: 5s
      retries: 5

  # DVWA - Vulnerable web application for testing
  dvwa:
    image: vulnerables/web-dvwa:latest
    container_name: redflow-dvwa
    ports:
      - "8080:80"
    depends_on:
      - dvwa-db

  dvwa-db:
    image: mariadb:10.6
    container_name: redflow-dvwa-db
    environment:
      MYSQL_ROOT_PASSWORD: dvwa
      MYSQL_DATABASE: dvwa
      MYSQL_USER: dvwa
      MYSQL_PASSWORD: p@ssw0rd
    volumes:
      - dvwa_data:/var/lib/mysql

volumes:
  postgres_data:
  dvwa_data:
```

**Step 2: Create lab/README.md**

```markdown
# RedFlow Lab Environment

## Quick Start

```bash
# Start all services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f
```

## Services

| Service | URL | Credentials |
|---------|-----|-------------|
| PostgreSQL | localhost:5432 | redflow / redflow |
| DVWA | http://localhost:8080 | admin / password |

## DVWA Setup

1. Navigate to http://localhost:8080
2. Login with admin / password
3. Click "Create / Reset Database"
4. Set Security Level to "Low" for initial testing

## Known Vulnerabilities in DVWA (Low Security)

- SQL Injection on login and user ID lookup
- Command Injection on ping form
- File Upload arbitrary PHP
- XSS (Reflected and Stored)
- CSRF on password change
- File Inclusion (LFI/RFI)

## Teardown

```bash
docker-compose down -v  # -v removes volumes
```
```

**Step 3: Verify Docker Compose is valid**

Run: `docker-compose -f lab/docker-compose.yml config`

Expected: Valid YAML output, no errors

**Step 4: Commit**

```bash
git add lab/docker-compose.yml lab/README.md
rm lab/.gitkeep
git add lab/.gitkeep
git commit -m "feat: add Docker lab environment with PostgreSQL and DVWA"
```

---

## Task 5: Database Models

**Files:**
- Create: `src/db/models.py`
- Create: `tests/test_db_models.py`

**Step 1: Write the failing test**

Create `tests/test_db_models.py`:

```python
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
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_db_models.py -v`

Expected: FAIL with `ModuleNotFoundError: No module named 'src.db.models'`

**Step 3: Write the implementation**

Create `src/db/models.py`:

```python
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
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_db_models.py -v`

Expected: 3 passed

**Step 5: Commit**

```bash
git add src/db/models.py tests/test_db_models.py
git commit -m "feat: add SQLAlchemy models for Engagement, Finding, ScanHistory"
```

---

## Task 6: Database Connection

**Files:**
- Create: `src/db/connection.py`
- Create: `tests/test_db_connection.py`

**Step 1: Write the failing test**

Create `tests/test_db_connection.py`:

```python
"""Tests for database connection."""
import os
import pytest

from src.db.connection import get_engine, get_session


def test_get_engine_from_env(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    engine = get_engine()
    assert engine is not None
    assert "sqlite" in str(engine.url)


def test_get_session(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    with get_session() as session:
        assert session is not None
        # Should be able to execute a simple query
        result = session.execute("SELECT 1")
        assert result is not None
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_db_connection.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write the implementation**

Create `src/db/connection.py`:

```python
"""Database connection management."""
import os
from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from src.db.models import Base

_engine: Engine | None = None
_SessionLocal: sessionmaker | None = None


def get_engine() -> Engine:
    """Get or create the database engine."""
    global _engine
    if _engine is None:
        database_url = os.environ.get(
            "DATABASE_URL",
            "postgresql://redflow:redflow@localhost:5432/redflow"
        )
        _engine = create_engine(database_url)
    return _engine


def init_db() -> None:
    """Create all tables."""
    engine = get_engine()
    Base.metadata.create_all(engine)


@contextmanager
def get_session() -> Generator[Session, None, None]:
    """Get a database session as a context manager."""
    global _SessionLocal
    if _SessionLocal is None:
        _SessionLocal = sessionmaker(bind=get_engine())

    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
```

**Step 4: Update test to use text() for raw SQL**

Update `tests/test_db_connection.py`:

```python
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
```

**Step 5: Run test to verify it passes**

Run: `python -m pytest tests/test_db_connection.py -v`

Expected: 2 passed

**Step 6: Commit**

```bash
git add src/db/connection.py tests/test_db_connection.py
git commit -m "feat: add database connection management"
```

---

## Task 7: Empty LangGraph Skeleton

**Files:**
- Create: `src/graph/nodes/placeholder.py`
- Create: `src/graph/builder.py`
- Create: `tests/test_graph_builder.py`

**Step 1: Write the failing test**

Create `tests/test_graph_builder.py`:

```python
"""Tests for graph builder."""
import pytest

from src.graph.builder import build_graph
from src.graph.state import PentestState


def test_build_graph_returns_compiled_graph():
    graph = build_graph()
    assert graph is not None
    # Should have invoke method
    assert hasattr(graph, "invoke")


def test_graph_has_expected_nodes():
    graph = build_graph()
    # Get node names from the graph
    node_names = list(graph.nodes.keys())
    assert "recon" in node_names
    assert "human_gate_1" in node_names
    assert "vuln_scan" in node_names
    assert "human_gate_2" in node_names
    assert "exploit" in node_names


def test_graph_runs_with_initial_state():
    graph = build_graph()
    initial_state: PentestState = {
        "target": "192.168.1.100",
        "scope": ["192.168.1.0/24"],
        "phase": "init",
        "findings": [],
        "credentials": [],
        "human_approved": True,  # Auto-approve for test
        "scan_history": set(),
    }

    # Run the graph (placeholder nodes just pass through)
    result = graph.invoke(initial_state)
    assert result is not None
    assert result["target"] == "192.168.1.100"
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_graph_builder.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Create placeholder nodes**

Create `src/graph/nodes/placeholder.py`:

```python
"""Placeholder nodes for initial graph skeleton."""
from src.graph.state import PentestState


def recon_node(state: PentestState) -> PentestState:
    """Placeholder: Reconnaissance phase."""
    return {**state, "phase": "recon_complete"}


def human_gate_1_node(state: PentestState) -> PentestState:
    """Placeholder: First human approval gate."""
    # In real implementation, this uses interrupt()
    return {**state, "phase": "gate_1_passed"}


def vuln_scan_node(state: PentestState) -> PentestState:
    """Placeholder: Vulnerability scanning phase."""
    return {**state, "phase": "vuln_scan_complete"}


def human_gate_2_node(state: PentestState) -> PentestState:
    """Placeholder: Second human approval gate."""
    return {**state, "phase": "gate_2_passed"}


def exploit_node(state: PentestState) -> PentestState:
    """Placeholder: Exploitation phase."""
    return {**state, "phase": "exploit_complete"}


def post_exploit_node(state: PentestState) -> PentestState:
    """Placeholder: Post-exploitation phase."""
    return {**state, "phase": "complete"}
```

**Step 4: Create graph builder**

Create `src/graph/builder.py`:

```python
"""Build the pentest orchestration graph."""
from langgraph.graph import END, StateGraph

from src.graph.state import PentestState
from src.graph.nodes.placeholder import (
    exploit_node,
    human_gate_1_node,
    human_gate_2_node,
    post_exploit_node,
    recon_node,
    vuln_scan_node,
)


def build_graph() -> StateGraph:
    """Build and compile the pentest graph."""
    graph = StateGraph(PentestState)

    # Add nodes
    graph.add_node("recon", recon_node)
    graph.add_node("human_gate_1", human_gate_1_node)
    graph.add_node("vuln_scan", vuln_scan_node)
    graph.add_node("human_gate_2", human_gate_2_node)
    graph.add_node("exploit", exploit_node)
    graph.add_node("post_exploit", post_exploit_node)

    # Define edges
    graph.set_entry_point("recon")
    graph.add_edge("recon", "human_gate_1")

    # Conditional edge after gate 1
    graph.add_conditional_edges(
        "human_gate_1",
        lambda s: "continue" if s.get("human_approved", True) else "abort",
        {"continue": "vuln_scan", "abort": END},
    )

    graph.add_edge("vuln_scan", "human_gate_2")

    # Conditional edge after gate 2
    graph.add_conditional_edges(
        "human_gate_2",
        lambda s: "continue" if s.get("human_approved", True) else "abort",
        {"continue": "exploit", "abort": END},
    )

    graph.add_edge("exploit", "post_exploit")
    graph.add_edge("post_exploit", END)

    return graph.compile()
```

**Step 5: Run test to verify it passes**

Run: `python -m pytest tests/test_graph_builder.py -v`

Expected: 3 passed

**Step 6: Commit**

```bash
git add src/graph/nodes/placeholder.py src/graph/builder.py tests/test_graph_builder.py
git commit -m "feat: add LangGraph skeleton with placeholder nodes"
```

---

## Task 8: LangSmith Integration

**Files:**
- Create: `src/config.py`
- Create: `src/graph/runner.py`
- Create: `tests/test_runner.py`

**Step 1: Create config module**

Create `src/config.py`:

```python
"""Configuration management."""
import os
from pathlib import Path

from dotenv import load_dotenv

# Load .env file if it exists
env_path = Path(__file__).parent.parent / ".env"
if env_path.exists():
    load_dotenv(env_path)


def configure_langsmith() -> None:
    """Configure LangSmith tracing."""
    os.environ.setdefault("LANGCHAIN_TRACING_V2", "true")
    os.environ.setdefault("LANGCHAIN_PROJECT", "redflow-pentest")

    if not os.environ.get("LANGCHAIN_API_KEY"):
        print("Warning: LANGCHAIN_API_KEY not set. Tracing disabled.")
        os.environ["LANGCHAIN_TRACING_V2"] = "false"


def get_anthropic_api_key() -> str:
    """Get Anthropic API key."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise ValueError("ANTHROPIC_API_KEY environment variable not set")
    return key
```

**Step 2: Write the failing test**

Create `tests/test_runner.py`:

```python
"""Tests for graph runner."""
import pytest

from src.graph.runner import run_pentest
from src.graph.state import PentestState


def test_run_pentest_with_target():
    result = run_pentest(
        target="192.168.1.100",
        scope=["192.168.1.0/24"],
    )
    assert result is not None
    assert result["target"] == "192.168.1.100"
    assert result["phase"] == "complete"


def test_run_pentest_aborts_on_no_approval():
    result = run_pentest(
        target="192.168.1.100",
        scope=["192.168.1.0/24"],
        auto_approve=False,
    )
    assert result["phase"] != "complete"
```

**Step 3: Run test to verify it fails**

Run: `python -m pytest tests/test_runner.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 4: Create runner module**

Create `src/graph/runner.py`:

```python
"""Run the pentest graph."""
from typing import Optional

from src.config import configure_langsmith
from src.graph.builder import build_graph
from src.graph.state import PentestState


def run_pentest(
    target: str,
    scope: list[str],
    auto_approve: bool = True,
    thread_id: Optional[str] = None,
) -> PentestState:
    """
    Run a pentest against the target.

    Args:
        target: IP, domain, or CIDR to test
        scope: List of allowed targets/ranges
        auto_approve: If True, auto-approve human gates (for testing)
        thread_id: Optional thread ID for resuming

    Returns:
        Final state after graph execution
    """
    # Configure LangSmith tracing
    configure_langsmith()

    # Build the graph
    graph = build_graph()

    # Initial state
    initial_state: PentestState = {
        "target": target,
        "scope": scope,
        "phase": "init",
        "findings": [],
        "credentials": [],
        "human_approved": auto_approve,
        "scan_history": set(),
    }

    # Run configuration
    config = {}
    if thread_id:
        config["configurable"] = {"thread_id": thread_id}

    # Execute the graph
    result = graph.invoke(initial_state, config)

    return result
```

**Step 5: Run test to verify it passes**

Run: `python -m pytest tests/test_runner.py -v`

Expected: 2 passed

**Step 6: Commit**

```bash
git add src/config.py src/graph/runner.py tests/test_runner.py
git commit -m "feat: add graph runner with LangSmith configuration"
```

---

## Task 9: MCP Client Setup

**Files:**
- Create: `src/tools/mcp_client.py`
- Create: `tests/test_mcp_client.py`

**Step 1: Write the failing test**

Create `tests/test_mcp_client.py`:

```python
"""Tests for MCP client setup."""
import pytest

from src.tools.mcp_client import get_mcp_config, MCP_SERVERS


def test_mcp_servers_defined():
    assert "security-tools" in MCP_SERVERS
    assert MCP_SERVERS["security-tools"]["command"] == "npx"


def test_get_mcp_config_returns_dict():
    config = get_mcp_config()
    assert isinstance(config, dict)
    assert "security-tools" in config
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_mcp_client.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Create MCP client module**

Create `src/tools/mcp_client.py`:

> **IMPORTANT (v0.1.0+ Change):** `MultiServerMCPClient` no longer supports async context manager.
> It is now stateless by default - each tool invocation creates a fresh session.

```python
"""MCP client configuration for security tools."""
from typing import Any

# MCP server configurations
# These are existing community MCP servers for security tools
# See: https://github.com/cyproxio/mcp-for-security
MCP_SERVERS: dict[str, dict[str, Any]] = {
    "security-tools": {
        "command": "npx",
        "args": ["-y", "@cyproxio/mcp-for-security"],
        "transport": "stdio",  # Required: specify transport type
        "description": "Nmap, Nuclei, SQLMap, FFUF, Masscan (23 tools)",
    },
    "nuclei": {
        "command": "npx",
        "args": ["-y", "@mark3labs/nuclei-mcp"],
        "transport": "stdio",
        "description": "Dedicated Nuclei vulnerability scanner",
    },
}


def get_mcp_config(servers: list[str] | None = None) -> dict[str, dict[str, Any]]:
    """
    Get MCP configuration for specified servers.

    Args:
        servers: List of server names to include. If None, returns all.

    Returns:
        Dictionary of server configurations for MultiServerMCPClient
    """
    if servers is None:
        return MCP_SERVERS.copy()

    return {name: MCP_SERVERS[name] for name in servers if name in MCP_SERVERS}


def create_mcp_client(servers: list[str] | None = None):
    """
    Create an MCP client connected to security tool servers.

    NOTE: As of v0.1.0, MultiServerMCPClient is stateless.
    Each tool invocation creates a fresh session automatically.

    Usage:
        client = create_mcp_client()
        tools = await client.get_tools()
        # Use tools with LangGraph agent

    Returns:
        MultiServerMCPClient instance (not a context manager)
    """
    from langchain_mcp_adapters.client import MultiServerMCPClient

    config = get_mcp_config(servers)
    return MultiServerMCPClient(config)


async def get_security_tools():
    """
    Convenience function to get all security tools.

    Returns:
        List of LangChain-compatible tools from MCP servers
    """
    client = create_mcp_client(["security-tools"])
    return await client.get_tools()
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_mcp_client.py -v`

Expected: 2 passed

**Step 5: Commit**

```bash
git add src/tools/mcp_client.py tests/test_mcp_client.py
git commit -m "feat: add MCP client configuration for security tools"
```

---

## Task 10: CLI Entry Point

**Files:**
- Create: `src/api/cli.py`
- Create: `src/__main__.py`

**Step 1: Create CLI module**

Create `src/api/cli.py`:

```python
"""Command-line interface for RedFlow."""
import typer

from src.graph.runner import run_pentest

app = typer.Typer(
    name="redflow",
    help="AI-Orchestrated Pentesting Operator",
)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target IP, domain, or CIDR"),
    scope: list[str] = typer.Option(
        None,
        "--scope",
        "-s",
        help="Allowed scope (can specify multiple). Defaults to target only.",
    ),
    auto_approve: bool = typer.Option(
        False,
        "--auto-approve",
        "-y",
        help="Auto-approve human gates (for testing)",
    ),
):
    """
    Run a penetration test against the target.
    """
    if scope is None:
        scope = [target]

    typer.echo(f"Starting pentest against: {target}")
    typer.echo(f"Scope: {scope}")
    typer.echo(f"Auto-approve: {auto_approve}")
    typer.echo("-" * 40)

    result = run_pentest(
        target=target,
        scope=scope,
        auto_approve=auto_approve,
    )

    typer.echo("-" * 40)
    typer.echo(f"Final phase: {result['phase']}")
    typer.echo(f"Findings: {len(result['findings'])}")
    typer.echo(f"Credentials: {len(result['credentials'])}")


@app.command()
def lab():
    """
    Show instructions for setting up the lab environment.
    """
    typer.echo("Lab Setup Instructions")
    typer.echo("=" * 40)
    typer.echo()
    typer.echo("1. Start the lab environment:")
    typer.echo("   docker-compose -f lab/docker-compose.yml up -d")
    typer.echo()
    typer.echo("2. Wait for services to be healthy:")
    typer.echo("   docker-compose -f lab/docker-compose.yml ps")
    typer.echo()
    typer.echo("3. Setup DVWA:")
    typer.echo("   - Open http://localhost:8080")
    typer.echo("   - Login: admin / password")
    typer.echo("   - Click 'Create / Reset Database'")
    typer.echo("   - Set Security Level to 'Low'")
    typer.echo()
    typer.echo("4. Run a test scan:")
    typer.echo("   python -m src scan 127.0.0.1 --auto-approve")


if __name__ == "__main__":
    app()
```

**Step 2: Create __main__.py entry point**

Create `src/__main__.py`:

```python
"""Entry point for python -m src."""
from src.api.cli import app

if __name__ == "__main__":
    app()
```

**Step 3: Verify CLI works**

Run: `python -m src --help`

Expected output showing commands: `scan`, `lab`

**Step 4: Commit**

```bash
git add src/api/cli.py src/__main__.py
git commit -m "feat: add CLI entry point with scan and lab commands"
```

---

## Task 11: Integration Test - Full Stack

**Files:**
- Create: `tests/test_integration.py`

**Step 1: Create integration test**

Create `tests/test_integration.py`:

```python
"""Integration tests for the full stack."""
import pytest

from src.graph.builder import build_graph
from src.graph.runner import run_pentest
from src.graph.state import PentestState


class TestFullGraphExecution:
    """Test the complete graph execution flow."""

    def test_graph_executes_all_phases_when_approved(self):
        """Full flow with auto-approval should reach completion."""
        result = run_pentest(
            target="192.168.1.100",
            scope=["192.168.1.0/24"],
            auto_approve=True,
        )

        assert result["phase"] == "complete"
        assert result["target"] == "192.168.1.100"

    def test_graph_state_preserves_scope(self):
        """Scope should be preserved through all phases."""
        result = run_pentest(
            target="10.0.0.1",
            scope=["10.0.0.0/8", "192.168.0.0/16"],
            auto_approve=True,
        )

        assert result["scope"] == ["10.0.0.0/8", "192.168.0.0/16"]

    def test_graph_initializes_empty_findings(self):
        """Findings list should exist (empty until real tools run)."""
        result = run_pentest(
            target="192.168.1.100",
            scope=["192.168.1.0/24"],
            auto_approve=True,
        )

        assert isinstance(result["findings"], list)
        assert isinstance(result["credentials"], list)


class TestGraphStructure:
    """Test the graph structure is correct."""

    def test_graph_has_all_required_nodes(self):
        graph = build_graph()
        node_names = set(graph.nodes.keys())

        required_nodes = {
            "recon",
            "human_gate_1",
            "vuln_scan",
            "human_gate_2",
            "exploit",
            "post_exploit",
        }

        assert required_nodes.issubset(node_names)
```

**Step 2: Run all tests**

Run: `python -m pytest tests/ -v`

Expected: All tests pass

**Step 3: Commit**

```bash
git add tests/test_integration.py
git commit -m "test: add integration tests for full graph execution"
```

---

## Task 12: Verify in LangSmith Studio

**Files:** None (manual verification)

**Step 1: Create .env file with your keys**

```bash
cp .env.example .env
# Edit .env with your actual keys:
# LANGCHAIN_API_KEY=ls_...
# ANTHROPIC_API_KEY=sk-ant-...
```

**Step 2: Install dependencies**

Run: `pip install -e ".[dev]"`

**Step 3: Run a test scan**

Run: `python -m src scan 192.168.1.100 --auto-approve`

**Step 4: Verify in LangSmith**

1. Open https://smith.langchain.com
2. Navigate to project "redflow-pentest"
3. Find the trace from your scan
4. Verify you can see:
   - Graph execution flow
   - Each node's input/output state
   - Timing information

**Step 5: Take screenshot for validation**

Screenshot showing trace visible in LangSmith = Phase 1 Complete

**Step 6: Final commit**

```bash
git add -A
git commit -m "chore: Phase 1 Foundation complete - graph visible in LangSmith"
```

---

## Validation Checklist

- [ ] `python -m pytest tests/ -v` — All tests pass
- [ ] `docker-compose -f lab/docker-compose.yml up -d` — Lab starts
- [ ] `python -m src --help` — CLI works
- [ ] `python -m src scan 192.168.1.100 -y` — Graph runs
- [ ] LangSmith shows trace with all nodes visible

---

## Next Phase

After completing Phase 1:
1. Phase 2: Implement real recon node with nmap MCP integration
2. Phase 2: Add scope validation native tool
3. Phase 2: Implement Human Gate 1 with interrupt()
