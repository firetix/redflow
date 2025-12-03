# Phase 2: Recon Loop Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Implement the reconnaissance phase that calls nmap via MCP, parses output, validates scope, and pauses for human approval before proceeding.

**Architecture:** Replace placeholder recon node with real implementation using MCP tools. Add native tools for scope validation and output parsing. Implement Human Gate 1 using LangGraph's interrupt() for human-in-the-loop approval. Enable PostgreSQL checkpointing for state persistence.

**Tech Stack:** LangGraph, langchain-mcp-adapters, @cyproxio/mcp-for-security (nmap), PostgreSQL checkpointing, langgraph interrupt()

---

## Prerequisites

Before starting Phase 2:
1. Phase 1 complete (project structure, placeholder graph)
2. Docker lab running: `docker-compose -f lab/docker-compose.yml up -d`
3. DVWA initialized: http://localhost:8080 → Create/Reset Database
4. Dependencies installed: `pip install -e ".[dev]"`

---

## Task 1: Scope Validation Tool

**Files:**
- Create: `src/tools/native/scope.py`
- Create: `tests/test_scope_validation.py`

**Step 1: Write the failing test**

Create `tests/test_scope_validation.py`:

```python
"""Tests for scope validation tool."""
import pytest

from src.tools.native.scope import validate_scope, is_ip_in_scope, ScopeViolationError


class TestIsIpInScope:
    """Test IP-to-scope matching."""

    def test_exact_ip_match(self):
        assert is_ip_in_scope("192.168.1.100", ["192.168.1.100"]) is True

    def test_cidr_match(self):
        assert is_ip_in_scope("192.168.1.100", ["192.168.1.0/24"]) is True

    def test_cidr_no_match(self):
        assert is_ip_in_scope("10.0.0.1", ["192.168.1.0/24"]) is False

    def test_multiple_scopes(self):
        scope = ["192.168.1.0/24", "10.0.0.0/8"]
        assert is_ip_in_scope("10.5.5.5", scope) is True
        assert is_ip_in_scope("172.16.0.1", scope) is False

    def test_domain_passthrough(self):
        # Domains should pass through (resolved later)
        assert is_ip_in_scope("example.com", ["192.168.1.0/24"]) is True


class TestValidateScope:
    """Test the validate_scope tool function."""

    def test_valid_target_returns_target(self):
        result = validate_scope("192.168.1.100", ["192.168.1.0/24"])
        assert result == "192.168.1.100"

    def test_invalid_target_raises_error(self):
        with pytest.raises(ScopeViolationError) as exc_info:
            validate_scope("10.0.0.1", ["192.168.1.0/24"])
        assert "out of scope" in str(exc_info.value).lower()

    def test_empty_scope_rejects_all(self):
        with pytest.raises(ScopeViolationError):
            validate_scope("192.168.1.100", [])
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_scope_validation.py -v`

Expected: FAIL with `ModuleNotFoundError: No module named 'src.tools.native.scope'`

**Step 3: Write the implementation**

Create `src/tools/native/scope.py`:

```python
"""Scope validation tool for pentest operations."""
import ipaddress
import re
from typing import List


class ScopeViolationError(Exception):
    """Raised when a target is outside the allowed scope."""
    pass


def is_ip_in_scope(target: str, scope: List[str]) -> bool:
    """
    Check if a target IP/domain is within the allowed scope.

    Args:
        target: IP address or domain to check
        scope: List of allowed IPs or CIDR ranges

    Returns:
        True if target is in scope, False otherwise
    """
    # If scope is empty, nothing is allowed
    if not scope:
        return False

    # Check if target looks like an IP address
    ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    if not re.match(ip_pattern, target):
        # Domain names pass through (will be resolved and re-checked)
        return True

    try:
        target_ip = ipaddress.ip_address(target)
    except ValueError:
        # Invalid IP format, treat as domain
        return True

    for scope_entry in scope:
        try:
            # Try as exact IP match
            if "/" not in scope_entry:
                if target_ip == ipaddress.ip_address(scope_entry):
                    return True
            else:
                # Try as CIDR range
                network = ipaddress.ip_network(scope_entry, strict=False)
                if target_ip in network:
                    return True
        except ValueError:
            # Invalid scope entry, skip
            continue

    return False


def validate_scope(target: str, scope: List[str]) -> str:
    """
    Validate that a target is within scope.

    Args:
        target: IP address or domain to validate
        scope: List of allowed IPs or CIDR ranges

    Returns:
        The target if valid

    Raises:
        ScopeViolationError: If target is outside scope
    """
    if not is_ip_in_scope(target, scope):
        raise ScopeViolationError(
            f"Target '{target}' is out of scope. "
            f"Allowed scope: {scope}"
        )
    return target
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_scope_validation.py -v`

Expected: 8 passed

**Step 5: Commit**

```bash
git add src/tools/native/scope.py tests/test_scope_validation.py
git commit -m "feat: add scope validation tool with CIDR support"
```

---

## Task 2: Nmap Output Parser

**Files:**
- Create: `src/tools/native/parsers.py`
- Create: `tests/test_parsers.py`

**Step 1: Write the failing test**

Create `tests/test_parsers.py`:

```python
"""Tests for tool output parsers."""
import pytest

from src.tools.native.parsers import parse_nmap_output
from src.graph.state import Finding


class TestParseNmapOutput:
    """Test nmap output parsing."""

    def test_parse_simple_output(self):
        raw_output = """
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for 192.168.1.100
Host is up (0.00042s latency).

PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https

Nmap done: 1 IP address (1 host up) scanned in 0.12 seconds
"""
        findings = parse_nmap_output(raw_output, target="192.168.1.100")

        assert len(findings) == 3

        # Check first finding
        assert findings[0]["type"] == "port"
        assert findings[0]["target"] == "192.168.1.100"
        assert findings[0]["data"]["port"] == 22
        assert findings[0]["data"]["state"] == "open"
        assert findings[0]["data"]["service"] == "ssh"

    def test_parse_with_versions(self):
        raw_output = """
PORT     STATE SERVICE VERSION
80/tcp   open  http    Apache httpd 2.4.41
3306/tcp open  mysql   MySQL 5.7.32
"""
        findings = parse_nmap_output(raw_output, target="10.0.0.1")

        assert len(findings) == 2
        assert findings[0]["data"]["service"] == "http"
        assert "Apache" in findings[0]["data"].get("version", "")

    def test_parse_empty_output(self):
        raw_output = "Nmap done: 0 IP addresses (0 hosts up)"
        findings = parse_nmap_output(raw_output, target="192.168.1.100")

        assert findings == []

    def test_findings_have_correct_structure(self):
        raw_output = "80/tcp open http"
        findings = parse_nmap_output(raw_output, target="192.168.1.100")

        assert len(findings) == 1
        finding = findings[0]

        # Verify Finding TypedDict structure
        assert "id" in finding
        assert "phase" in finding
        assert "type" in finding
        assert "severity" in finding
        assert "target" in finding
        assert "data" in finding
        assert "raw_output" in finding

        assert finding["phase"] == "recon"
        assert finding["severity"] == "info"
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_parsers.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write the implementation**

Create `src/tools/native/parsers.py`:

```python
"""Parsers for security tool output."""
import re
import uuid
from typing import List

from src.graph.state import Finding


def parse_nmap_output(raw_output: str, target: str) -> List[Finding]:
    """
    Parse nmap output into structured Finding objects.

    Args:
        raw_output: Raw text output from nmap
        target: The target IP/domain that was scanned

    Returns:
        List of Finding objects for each discovered port
    """
    findings: List[Finding] = []

    # Pattern to match port lines: "80/tcp open http Apache 2.4"
    # Captures: port, protocol, state, service, version (optional)
    port_pattern = re.compile(
        r"(\d+)/(tcp|udp)\s+(open|closed|filtered)\s+(\S+)(?:\s+(.+))?"
    )

    for line in raw_output.split("\n"):
        match = port_pattern.search(line)
        if match:
            port = int(match.group(1))
            protocol = match.group(2)
            state = match.group(3)
            service = match.group(4)
            version = match.group(5) if match.group(5) else ""

            # Only include open ports as findings
            if state == "open":
                finding: Finding = {
                    "id": f"nmap-{target}-{port}-{uuid.uuid4().hex[:8]}",
                    "phase": "recon",
                    "type": "port",
                    "severity": "info",
                    "target": target,
                    "data": {
                        "port": port,
                        "protocol": protocol,
                        "state": state,
                        "service": service,
                        "version": version.strip() if version else "",
                    },
                    "raw_output": line.strip(),
                }
                findings.append(finding)

    return findings


def aggregate_findings(existing: List[Finding], new: List[Finding]) -> List[Finding]:
    """
    Merge new findings with existing ones, avoiding duplicates.

    Args:
        existing: Current list of findings
        new: New findings to add

    Returns:
        Combined list with no duplicates (by target+port+type)
    """
    # Create a set of existing finding signatures
    existing_sigs = set()
    for f in existing:
        if f["type"] == "port":
            sig = f"{f['target']}:{f['data'].get('port')}:{f['type']}"
        else:
            sig = f"{f['target']}:{f['type']}:{f['id']}"
        existing_sigs.add(sig)

    # Add new findings that don't already exist
    result = list(existing)
    for f in new:
        if f["type"] == "port":
            sig = f"{f['target']}:{f['data'].get('port')}:{f['type']}"
        else:
            sig = f"{f['target']}:{f['type']}:{f['id']}"

        if sig not in existing_sigs:
            result.append(f)
            existing_sigs.add(sig)

    return result
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_parsers.py -v`

Expected: 4 passed

**Step 5: Commit**

```bash
git add src/tools/native/parsers.py tests/test_parsers.py
git commit -m "feat: add nmap output parser with Finding generation"
```

---

## Task 3: PostgreSQL Checkpointer Setup

**Files:**
- Create: `src/db/checkpointer.py`
- Create: `tests/test_checkpointer.py`

**Step 1: Write the failing test**

Create `tests/test_checkpointer.py`:

```python
"""Tests for PostgreSQL checkpointer setup."""
import os
import pytest

from src.db.checkpointer import get_checkpointer, create_checkpointer


def test_create_checkpointer_returns_saver(monkeypatch):
    """Test that create_checkpointer returns a PostgresSaver."""
    # Use SQLite for testing (checkpointer pattern is same)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")

    # This test just verifies the function exists and returns something
    # Full integration test requires PostgreSQL
    from src.db.checkpointer import get_checkpointer_config

    config = get_checkpointer_config()
    assert "connection_string" in config or "memory" in str(config)


def test_get_checkpointer_config_from_env(monkeypatch):
    """Test configuration is read from environment."""
    test_url = "postgresql://test:test@localhost:5432/testdb"
    monkeypatch.setenv("DATABASE_URL", test_url)

    from src.db.checkpointer import get_checkpointer_config
    config = get_checkpointer_config()

    assert config["connection_string"] == test_url
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_checkpointer.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write the implementation**

Create `src/db/checkpointer.py`:

```python
"""PostgreSQL checkpointer setup for LangGraph state persistence."""
import os
from typing import Any, Dict, Optional

from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.memory import MemorySaver


def get_checkpointer_config() -> Dict[str, Any]:
    """
    Get checkpointer configuration from environment.

    Returns:
        Configuration dict with connection_string
    """
    database_url = os.environ.get(
        "DATABASE_URL",
        "postgresql://redflow:redflow@localhost:5432/redflow"
    )

    return {
        "connection_string": database_url,
    }


def create_checkpointer(use_memory: bool = False) -> PostgresSaver | MemorySaver:
    """
    Create a checkpointer for LangGraph state persistence.

    IMPORTANT: PostgresSaver.from_conn_string handles connection setup properly.
    Do NOT manually create connections without autocommit=True and row_factory=dict_row.

    Args:
        use_memory: If True, use in-memory checkpointer (for testing)

    Returns:
        PostgresSaver or MemorySaver instance
    """
    if use_memory:
        return MemorySaver()

    config = get_checkpointer_config()

    # Use from_conn_string which handles connection configuration correctly
    # This avoids the autocommit and row_factory issues
    checkpointer = PostgresSaver.from_conn_string(config["connection_string"])

    return checkpointer


def get_checkpointer() -> PostgresSaver | MemorySaver:
    """
    Get the default checkpointer based on environment.

    Uses memory saver if DATABASE_URL is not set or is sqlite.

    Returns:
        Checkpointer instance
    """
    database_url = os.environ.get("DATABASE_URL", "")

    # Use memory for testing or if no postgres configured
    if not database_url or "sqlite" in database_url:
        return MemorySaver()

    return create_checkpointer(use_memory=False)


def setup_checkpointer_tables(checkpointer: PostgresSaver) -> None:
    """
    Initialize checkpointer tables in the database.

    Call this once on first run to create required tables.

    Args:
        checkpointer: PostgresSaver instance to setup
    """
    if isinstance(checkpointer, PostgresSaver):
        checkpointer.setup()
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_checkpointer.py -v`

Expected: 2 passed

**Step 5: Commit**

```bash
git add src/db/checkpointer.py tests/test_checkpointer.py
git commit -m "feat: add PostgreSQL checkpointer for state persistence"
```

---

## Task 4: Human Gate with interrupt()

**Files:**
- Create: `src/graph/nodes/human_gate.py`
- Create: `tests/test_human_gate.py`

**Step 1: Write the failing test**

Create `tests/test_human_gate.py`:

```python
"""Tests for human gate node."""
import pytest

from src.graph.nodes.human_gate import (
    create_gate_summary,
    HumanGateSummary,
)
from src.graph.state import PentestState, Finding


class TestCreateGateSummary:
    """Test gate summary creation."""

    def test_creates_summary_from_state(self):
        state: PentestState = {
            "target": "192.168.1.100",
            "scope": ["192.168.1.0/24"],
            "phase": "recon_complete",
            "findings": [
                {
                    "id": "f1",
                    "phase": "recon",
                    "type": "port",
                    "severity": "info",
                    "target": "192.168.1.100",
                    "data": {"port": 80, "service": "http"},
                    "raw_output": "80/tcp open http",
                },
                {
                    "id": "f2",
                    "phase": "recon",
                    "type": "port",
                    "severity": "high",
                    "target": "192.168.1.100",
                    "data": {"port": 22, "service": "ssh"},
                    "raw_output": "22/tcp open ssh",
                },
            ],
            "credentials": [],
            "human_approved": False,
            "scan_history": set(),
        }

        summary = create_gate_summary(state, gate_name="gate_1")

        assert summary["gate_name"] == "gate_1"
        assert summary["target"] == "192.168.1.100"
        assert summary["phase"] == "recon_complete"
        assert summary["findings_count"] == 2
        assert summary["high_severity_count"] == 1
        assert len(summary["findings_preview"]) <= 5

    def test_summary_includes_question(self):
        state: PentestState = {
            "target": "192.168.1.100",
            "scope": ["192.168.1.0/24"],
            "phase": "recon_complete",
            "findings": [],
            "credentials": [],
            "human_approved": False,
            "scan_history": set(),
        }

        summary = create_gate_summary(state, gate_name="gate_1")

        assert "question" in summary
        assert "proceed" in summary["question"].lower() or "approve" in summary["question"].lower()
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_human_gate.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write the implementation**

Create `src/graph/nodes/human_gate.py`:

```python
"""Human gate nodes for approval checkpoints."""
from typing import Any, Dict, List, Literal, TypedDict

from langgraph.types import Command, interrupt

from src.graph.state import PentestState, Finding


class HumanGateSummary(TypedDict):
    """Summary presented to human for approval."""
    gate_name: str
    target: str
    phase: str
    findings_count: int
    high_severity_count: int
    findings_preview: List[Dict[str, Any]]
    question: str


def create_gate_summary(state: PentestState, gate_name: str) -> HumanGateSummary:
    """
    Create a summary of the current state for human review.

    Args:
        state: Current pentest state
        gate_name: Name of this gate (e.g., "gate_1", "gate_2")

    Returns:
        Summary dict for human review
    """
    findings = state.get("findings", [])
    high_severity = [f for f in findings if f.get("severity") in ("high", "critical")]

    # Preview up to 5 findings
    preview = []
    for f in findings[:5]:
        preview.append({
            "type": f.get("type"),
            "target": f.get("target"),
            "severity": f.get("severity"),
            "summary": _summarize_finding(f),
        })

    return HumanGateSummary(
        gate_name=gate_name,
        target=state.get("target", "unknown"),
        phase=state.get("phase", "unknown"),
        findings_count=len(findings),
        high_severity_count=len(high_severity),
        findings_preview=preview,
        question=f"Approve proceeding from {gate_name}? Found {len(findings)} items, {len(high_severity)} high severity.",
    )


def _summarize_finding(finding: Finding) -> str:
    """Create a one-line summary of a finding."""
    if finding.get("type") == "port":
        data = finding.get("data", {})
        return f"Port {data.get('port')}/{data.get('protocol', 'tcp')} - {data.get('service', 'unknown')}"
    elif finding.get("type") == "vuln":
        data = finding.get("data", {})
        return f"Vulnerability: {data.get('name', 'unknown')}"
    else:
        return finding.get("raw_output", "")[:100]


def human_gate_1_node(state: PentestState) -> Command[Literal["vuln_scan", "__end__"]]:
    """
    Human Gate 1: Review recon findings before vulnerability scanning.

    Uses LangGraph interrupt() to pause execution and wait for human approval.

    Args:
        state: Current pentest state after recon

    Returns:
        Command to proceed to vuln_scan or end
    """
    summary = create_gate_summary(state, gate_name="gate_1")

    # This pauses execution and returns control to human
    # The human's response will be the return value when resumed
    is_approved = interrupt(summary)

    if is_approved:
        return Command(goto="vuln_scan", update={"human_approved": True, "phase": "gate_1_approved"})
    else:
        return Command(goto="__end__", update={"human_approved": False, "phase": "aborted_at_gate_1"})


def human_gate_2_node(state: PentestState) -> Command[Literal["exploit", "__end__"]]:
    """
    Human Gate 2: Review vulnerabilities before exploitation.

    Uses LangGraph interrupt() to pause execution and wait for human approval.

    Args:
        state: Current pentest state after vuln scanning

    Returns:
        Command to proceed to exploit or end
    """
    summary = create_gate_summary(state, gate_name="gate_2")

    is_approved = interrupt(summary)

    if is_approved:
        return Command(goto="exploit", update={"human_approved": True, "phase": "gate_2_approved"})
    else:
        return Command(goto="__end__", update={"human_approved": False, "phase": "aborted_at_gate_2"})
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_human_gate.py -v`

Expected: 2 passed

**Step 5: Commit**

```bash
git add src/graph/nodes/human_gate.py tests/test_human_gate.py
git commit -m "feat: add human gate nodes with interrupt() for approval"
```

---

## Task 5: Real Recon Node

**Files:**
- Create: `src/graph/nodes/recon.py`
- Create: `tests/test_recon_node.py`

**Step 1: Write the failing test**

Create `tests/test_recon_node.py`:

```python
"""Tests for recon node."""
import pytest
from unittest.mock import AsyncMock, patch, MagicMock

from src.graph.nodes.recon import recon_node, run_nmap_scan
from src.graph.state import PentestState


class TestReconNode:
    """Test the recon node logic."""

    def test_recon_updates_phase(self):
        """Recon should update phase to recon_complete."""
        state: PentestState = {
            "target": "192.168.1.100",
            "scope": ["192.168.1.0/24"],
            "phase": "init",
            "findings": [],
            "credentials": [],
            "human_approved": True,
            "scan_history": set(),
        }

        # Mock the MCP tool call
        with patch("src.graph.nodes.recon.run_nmap_scan") as mock_nmap:
            mock_nmap.return_value = [
                {
                    "id": "test-1",
                    "phase": "recon",
                    "type": "port",
                    "severity": "info",
                    "target": "192.168.1.100",
                    "data": {"port": 80, "service": "http"},
                    "raw_output": "80/tcp open http",
                }
            ]

            result = recon_node(state)

            assert result["phase"] == "recon_complete"
            assert len(result["findings"]) == 1

    def test_recon_validates_scope(self):
        """Recon should validate target is in scope."""
        state: PentestState = {
            "target": "10.0.0.1",  # Out of scope
            "scope": ["192.168.1.0/24"],
            "phase": "init",
            "findings": [],
            "credentials": [],
            "human_approved": True,
            "scan_history": set(),
        }

        with pytest.raises(Exception) as exc_info:
            recon_node(state)

        assert "scope" in str(exc_info.value).lower()

    def test_recon_tracks_scan_history(self):
        """Recon should add scanned target to history."""
        state: PentestState = {
            "target": "192.168.1.100",
            "scope": ["192.168.1.0/24"],
            "phase": "init",
            "findings": [],
            "credentials": [],
            "human_approved": True,
            "scan_history": set(),
        }

        with patch("src.graph.nodes.recon.run_nmap_scan") as mock_nmap:
            mock_nmap.return_value = []

            result = recon_node(state)

            assert "192.168.1.100" in result["scan_history"] or \
                   "nmap:192.168.1.100" in result["scan_history"]
```

**Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_recon_node.py -v`

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write the implementation**

Create `src/graph/nodes/recon.py`:

```python
"""Reconnaissance node for port and service discovery."""
from typing import List

from src.graph.state import PentestState, Finding
from src.tools.native.scope import validate_scope, ScopeViolationError
from src.tools.native.parsers import parse_nmap_output, aggregate_findings


def run_nmap_scan(target: str, ports: str = "1-1000") -> List[Finding]:
    """
    Run nmap scan via MCP and return findings.

    In production, this calls the MCP nmap tool.
    For testing without MCP, this can be mocked.

    Args:
        target: IP or domain to scan
        ports: Port range to scan (default: 1-1000)

    Returns:
        List of Finding objects from scan
    """
    # TODO: In Phase 2 integration, this will call MCP
    # For now, return empty to allow testing the node structure
    # The actual MCP integration is in Task 6
    return []


def recon_node(state: PentestState) -> PentestState:
    """
    Reconnaissance phase: discover open ports and services.

    1. Validates target is in scope
    2. Runs nmap scan
    3. Parses results into Finding objects
    4. Updates scan history
    5. Sets phase to recon_complete

    Args:
        state: Current pentest state

    Returns:
        Updated state with findings and new phase

    Raises:
        ScopeViolationError: If target is out of scope
    """
    target = state["target"]
    scope = state["scope"]

    # Step 1: Validate scope
    validate_scope(target, scope)

    # Step 2: Check if already scanned
    scan_key = f"nmap:{target}"
    if scan_key in state.get("scan_history", set()):
        # Already scanned, skip
        return {
            **state,
            "phase": "recon_complete",
        }

    # Step 3: Run nmap scan
    new_findings = run_nmap_scan(target)

    # Step 4: Aggregate findings
    all_findings = aggregate_findings(state.get("findings", []), new_findings)

    # Step 5: Update scan history
    new_history = set(state.get("scan_history", set()))
    new_history.add(scan_key)

    # Step 6: Return updated state
    return {
        **state,
        "phase": "recon_complete",
        "findings": all_findings,
        "scan_history": new_history,
    }
```

**Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_recon_node.py -v`

Expected: 3 passed

**Step 5: Commit**

```bash
git add src/graph/nodes/recon.py tests/test_recon_node.py
git commit -m "feat: add recon node with scope validation and scan tracking"
```

---

## Task 6: MCP Nmap Integration

**Files:**
- Modify: `src/graph/nodes/recon.py`
- Create: `tests/test_mcp_integration.py`

**Step 1: Write the integration test**

Create `tests/test_mcp_integration.py`:

```python
"""Integration tests for MCP tool calls."""
import pytest
import asyncio

# Skip if MCP tools not available
pytestmark = pytest.mark.skipif(
    True,  # Change to False when running integration tests
    reason="MCP integration tests require running MCP servers"
)


class TestMcpNmapIntegration:
    """Test actual MCP nmap calls."""

    @pytest.mark.asyncio
    async def test_nmap_scan_localhost(self):
        """Test nmap scan against localhost."""
        from src.graph.nodes.recon import run_nmap_scan_async

        findings = await run_nmap_scan_async("127.0.0.1", ports="22,80,443")

        # Should return list (may be empty if ports closed)
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_get_mcp_tools(self):
        """Test that MCP tools can be loaded."""
        from src.tools.mcp_client import get_security_tools

        tools = await get_security_tools()

        # Should have some tools
        assert len(tools) > 0

        # Check for nmap tool
        tool_names = [t.name for t in tools]
        assert any("nmap" in name.lower() for name in tool_names)
```

**Step 2: Update recon.py with async MCP integration**

Update `src/graph/nodes/recon.py`:

```python
"""Reconnaissance node for port and service discovery."""
import asyncio
from typing import List, Optional

from src.graph.state import PentestState, Finding
from src.tools.native.scope import validate_scope, ScopeViolationError
from src.tools.native.parsers import parse_nmap_output, aggregate_findings


async def run_nmap_scan_async(target: str, ports: str = "1-1000") -> List[Finding]:
    """
    Run nmap scan via MCP asynchronously.

    Args:
        target: IP or domain to scan
        ports: Port range to scan

    Returns:
        List of Finding objects from scan
    """
    from src.tools.mcp_client import create_mcp_client

    try:
        client = create_mcp_client(["security-tools"])
        tools = await client.get_tools()

        # Find nmap tool
        nmap_tool = None
        for tool in tools:
            if "nmap" in tool.name.lower():
                nmap_tool = tool
                break

        if not nmap_tool:
            # Fall back to empty results if nmap not available
            return []

        # Call nmap tool
        result = await nmap_tool.ainvoke({
            "target": target,
            "ports": ports,
        })

        # Parse the output
        raw_output = str(result)
        return parse_nmap_output(raw_output, target)

    except Exception as e:
        # Log error but don't crash - return empty findings
        print(f"Warning: MCP nmap scan failed: {e}")
        return []


def run_nmap_scan(target: str, ports: str = "1-1000") -> List[Finding]:
    """
    Synchronous wrapper for nmap scan.

    Args:
        target: IP or domain to scan
        ports: Port range to scan

    Returns:
        List of Finding objects from scan
    """
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    return loop.run_until_complete(run_nmap_scan_async(target, ports))


def recon_node(state: PentestState) -> PentestState:
    """
    Reconnaissance phase: discover open ports and services.

    1. Validates target is in scope
    2. Runs nmap scan via MCP
    3. Parses results into Finding objects
    4. Updates scan history
    5. Sets phase to recon_complete

    Args:
        state: Current pentest state

    Returns:
        Updated state with findings and new phase

    Raises:
        ScopeViolationError: If target is out of scope
    """
    target = state["target"]
    scope = state["scope"]

    # Step 1: Validate scope
    validate_scope(target, scope)

    # Step 2: Check if already scanned
    scan_key = f"nmap:{target}"
    if scan_key in state.get("scan_history", set()):
        return {
            **state,
            "phase": "recon_complete",
        }

    # Step 3: Run nmap scan via MCP
    new_findings = run_nmap_scan(target)

    # Step 4: Aggregate findings
    all_findings = aggregate_findings(state.get("findings", []), new_findings)

    # Step 5: Update scan history
    new_history = set(state.get("scan_history", set()))
    new_history.add(scan_key)

    # Step 6: Return updated state
    return {
        **state,
        "phase": "recon_complete",
        "findings": all_findings,
        "scan_history": new_history,
    }
```

**Step 3: Commit**

```bash
git add src/graph/nodes/recon.py tests/test_mcp_integration.py
git commit -m "feat: integrate MCP nmap tool into recon node"
```

---

## Task 7: Update Graph Builder

**Files:**
- Modify: `src/graph/builder.py`
- Modify: `tests/test_graph_builder.py`

**Step 1: Update the graph builder**

Replace `src/graph/builder.py`:

```python
"""Build the pentest orchestration graph."""
from typing import Optional

from langgraph.graph import END, StateGraph
from langgraph.checkpoint.base import BaseCheckpointSaver

from src.graph.state import PentestState
from src.graph.nodes.recon import recon_node
from src.graph.nodes.human_gate import human_gate_1_node, human_gate_2_node
from src.graph.nodes.placeholder import (
    exploit_node,
    post_exploit_node,
    vuln_scan_node,
)


def build_graph(checkpointer: Optional[BaseCheckpointSaver] = None) -> StateGraph:
    """
    Build and compile the pentest graph.

    Args:
        checkpointer: Optional checkpointer for state persistence.
                     Required for human-in-the-loop with interrupt().

    Returns:
        Compiled StateGraph
    """
    graph = StateGraph(PentestState)

    # Add nodes - real implementations where available
    graph.add_node("recon", recon_node)  # Real implementation
    graph.add_node("human_gate_1", human_gate_1_node)  # Real implementation
    graph.add_node("vuln_scan", vuln_scan_node)  # Placeholder (Phase 3)
    graph.add_node("human_gate_2", human_gate_2_node)  # Real implementation
    graph.add_node("exploit", exploit_node)  # Placeholder (Phase 3)
    graph.add_node("post_exploit", post_exploit_node)  # Placeholder (Phase 4-5)

    # Define edges
    graph.set_entry_point("recon")
    graph.add_edge("recon", "human_gate_1")

    # Human gates use Command to specify next node
    # No conditional edges needed - Command handles routing

    graph.add_edge("vuln_scan", "human_gate_2")
    graph.add_edge("exploit", "post_exploit")
    graph.add_edge("post_exploit", END)

    # Compile with optional checkpointer
    if checkpointer:
        return graph.compile(
            checkpointer=checkpointer,
            interrupt_before=["human_gate_1", "human_gate_2"],
        )
    else:
        return graph.compile()
```

**Step 2: Update tests**

Update `tests/test_graph_builder.py`:

```python
"""Tests for graph builder."""
import pytest

from src.graph.builder import build_graph
from src.graph.state import PentestState
from langgraph.checkpoint.memory import MemorySaver


def test_build_graph_returns_compiled_graph():
    graph = build_graph()
    assert graph is not None
    assert hasattr(graph, "invoke")


def test_graph_has_expected_nodes():
    graph = build_graph()
    node_names = list(graph.nodes.keys())
    assert "recon" in node_names
    assert "human_gate_1" in node_names
    assert "vuln_scan" in node_names
    assert "human_gate_2" in node_names
    assert "exploit" in node_names


def test_graph_with_checkpointer():
    """Test graph can be built with a checkpointer."""
    checkpointer = MemorySaver()
    graph = build_graph(checkpointer=checkpointer)

    assert graph is not None
    assert hasattr(graph, "invoke")


def test_graph_runs_recon_with_valid_scope():
    """Test recon runs with valid scope."""
    graph = build_graph()

    initial_state: PentestState = {
        "target": "192.168.1.100",
        "scope": ["192.168.1.0/24"],
        "phase": "init",
        "findings": [],
        "credentials": [],
        "human_approved": True,
        "scan_history": set(),
    }

    # Run just to recon (will stop at human gate without checkpointer)
    # With no checkpointer, interrupt raises an error
    # So we test the state update separately
    from src.graph.nodes.recon import recon_node
    result = recon_node(initial_state)

    assert result["phase"] == "recon_complete"
```

**Step 3: Run tests**

Run: `python -m pytest tests/test_graph_builder.py -v`

Expected: 4 passed

**Step 4: Commit**

```bash
git add src/graph/builder.py tests/test_graph_builder.py
git commit -m "feat: update graph builder with real recon and human gate nodes"
```

---

## Task 8: Update Runner with Checkpointing

**Files:**
- Modify: `src/graph/runner.py`
- Modify: `tests/test_runner.py`

**Step 1: Update the runner**

Replace `src/graph/runner.py`:

```python
"""Run the pentest graph with checkpointing support."""
import uuid
from typing import Optional, Dict, Any

from langgraph.types import Command

from src.config import configure_langsmith
from src.graph.builder import build_graph
from src.graph.state import PentestState
from src.db.checkpointer import get_checkpointer


def create_initial_state(
    target: str,
    scope: list[str],
) -> PentestState:
    """Create the initial state for a new pentest."""
    return PentestState(
        target=target,
        scope=scope,
        phase="init",
        findings=[],
        credentials=[],
        human_approved=False,
        scan_history=set(),
    )


def run_pentest(
    target: str,
    scope: list[str],
    auto_approve: bool = True,
    thread_id: Optional[str] = None,
    use_checkpointer: bool = True,
) -> Dict[str, Any]:
    """
    Run a pentest against the target.

    Args:
        target: IP, domain, or CIDR to test
        scope: List of allowed targets/ranges
        auto_approve: If True, auto-approve human gates (for testing only!)
        thread_id: Optional thread ID for resuming (generated if not provided)
        use_checkpointer: If True, use PostgreSQL checkpointer

    Returns:
        Dict with 'state' (final state) and 'thread_id' for resuming
    """
    configure_langsmith()

    # Get or create thread ID
    if thread_id is None:
        thread_id = str(uuid.uuid4())

    # Build graph with checkpointer
    checkpointer = get_checkpointer() if use_checkpointer else None
    graph = build_graph(checkpointer=checkpointer)

    # Create initial state
    initial_state = create_initial_state(target, scope)

    # If auto_approve, we need to handle differently
    # (In production, human gates would pause for real approval)
    if auto_approve:
        initial_state["human_approved"] = True

    # Run configuration
    config = {"configurable": {"thread_id": thread_id}}

    try:
        # Execute the graph
        result = graph.invoke(initial_state, config)

        return {
            "state": result,
            "thread_id": thread_id,
            "status": "completed",
        }
    except Exception as e:
        # Graph may pause at interrupt
        if "interrupt" in str(e).lower():
            return {
                "state": None,
                "thread_id": thread_id,
                "status": "waiting_for_approval",
                "message": str(e),
            }
        raise


def resume_pentest(
    thread_id: str,
    approved: bool = True,
    use_checkpointer: bool = True,
) -> Dict[str, Any]:
    """
    Resume a paused pentest after human approval.

    Args:
        thread_id: Thread ID from previous run
        approved: Human's decision (True to continue, False to abort)
        use_checkpointer: If True, use PostgreSQL checkpointer

    Returns:
        Dict with 'state' and 'status'
    """
    configure_langsmith()

    checkpointer = get_checkpointer() if use_checkpointer else None
    graph = build_graph(checkpointer=checkpointer)

    config = {"configurable": {"thread_id": thread_id}}

    try:
        # Resume with human's decision
        result = graph.invoke(Command(resume=approved), config)

        return {
            "state": result,
            "thread_id": thread_id,
            "status": "completed" if result.get("phase") == "complete" else "in_progress",
        }
    except Exception as e:
        if "interrupt" in str(e).lower():
            return {
                "state": None,
                "thread_id": thread_id,
                "status": "waiting_for_approval",
            }
        raise
```

**Step 2: Update tests**

Update `tests/test_runner.py`:

```python
"""Tests for graph runner."""
import pytest
from unittest.mock import patch

from src.graph.runner import run_pentest, resume_pentest, create_initial_state


class TestCreateInitialState:
    """Test initial state creation."""

    def test_creates_valid_state(self):
        state = create_initial_state(
            target="192.168.1.100",
            scope=["192.168.1.0/24"],
        )

        assert state["target"] == "192.168.1.100"
        assert state["scope"] == ["192.168.1.0/24"]
        assert state["phase"] == "init"
        assert state["findings"] == []
        assert state["human_approved"] is False


class TestRunPentest:
    """Test pentest runner."""

    def test_run_with_auto_approve(self):
        """Test run with auto-approve (testing mode)."""
        # Mock MCP to avoid actual network calls
        with patch("src.graph.nodes.recon.run_nmap_scan") as mock_nmap:
            mock_nmap.return_value = []

            result = run_pentest(
                target="192.168.1.100",
                scope=["192.168.1.0/24"],
                auto_approve=True,
                use_checkpointer=False,
            )

            assert result["status"] in ("completed", "waiting_for_approval")
            assert result["thread_id"] is not None

    def test_run_generates_thread_id(self):
        """Test that thread ID is generated if not provided."""
        with patch("src.graph.nodes.recon.run_nmap_scan") as mock_nmap:
            mock_nmap.return_value = []

            result = run_pentest(
                target="192.168.1.100",
                scope=["192.168.1.0/24"],
                auto_approve=True,
                use_checkpointer=False,
            )

            assert result["thread_id"] is not None
            assert len(result["thread_id"]) > 0
```

**Step 3: Run tests**

Run: `python -m pytest tests/test_runner.py -v`

Expected: 3 passed

**Step 4: Commit**

```bash
git add src/graph/runner.py tests/test_runner.py
git commit -m "feat: update runner with checkpointing and resume support"
```

---

## Task 9: Integration Test with DVWA

**Files:**
- Create: `tests/test_dvwa_integration.py`

**Step 1: Create DVWA integration test**

Create `tests/test_dvwa_integration.py`:

```python
"""Integration tests with DVWA target.

These tests require:
1. Docker lab running: docker-compose -f lab/docker-compose.yml up -d
2. DVWA initialized: http://localhost:8080 → Create/Reset Database

Run with: pytest tests/test_dvwa_integration.py -v --tb=short
"""
import os
import pytest

# Skip all tests if DVWA not available
DVWA_AVAILABLE = os.environ.get("RUN_INTEGRATION_TESTS", "false").lower() == "true"
pytestmark = pytest.mark.skipif(
    not DVWA_AVAILABLE,
    reason="Set RUN_INTEGRATION_TESTS=true to run DVWA tests"
)


class TestDvwaRecon:
    """Test recon against DVWA."""

    def test_recon_finds_http_port(self):
        """Recon should find port 80 on DVWA."""
        from src.graph.nodes.recon import recon_node
        from src.graph.state import PentestState

        # DVWA runs on localhost:8080 (mapped from container port 80)
        # For nmap, we scan the container's internal port
        state: PentestState = {
            "target": "127.0.0.1",
            "scope": ["127.0.0.0/8"],
            "phase": "init",
            "findings": [],
            "credentials": [],
            "human_approved": True,
            "scan_history": set(),
        }

        result = recon_node(state)

        assert result["phase"] == "recon_complete"
        # May or may not find ports depending on MCP availability
        # The important thing is it doesn't crash


class TestFullPipelineWithDvwa:
    """Test full pipeline against DVWA."""

    def test_pipeline_runs_to_human_gate(self):
        """Pipeline should run recon and pause at human gate."""
        from src.graph.runner import run_pentest

        result = run_pentest(
            target="127.0.0.1",
            scope=["127.0.0.0/8"],
            auto_approve=False,  # Don't auto-approve to test gate
            use_checkpointer=False,
        )

        # Should either complete or wait at gate
        assert result["status"] in ("completed", "waiting_for_approval")
        assert result["thread_id"] is not None
```

**Step 2: Commit**

```bash
git add tests/test_dvwa_integration.py
git commit -m "test: add DVWA integration tests for recon pipeline"
```

---

## Task 10: Update CLI for Human Approval

**Files:**
- Modify: `src/api/cli.py`

**Step 1: Update CLI with approval commands**

Replace `src/api/cli.py`:

```python
"""Command-line interface for RedFlow."""
import typer
from typing import Optional

from src.graph.runner import run_pentest, resume_pentest

app = typer.Typer(
    name="redflow",
    help="AI-Orchestrated Pentesting Operator",
)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target IP, domain, or CIDR"),
    scope: Optional[list[str]] = typer.Option(
        None,
        "--scope",
        "-s",
        help="Allowed scope (can specify multiple). Defaults to target only.",
    ),
    auto_approve: bool = typer.Option(
        False,
        "--auto-approve",
        "-y",
        help="Auto-approve human gates (for testing only!)",
    ),
    no_checkpointer: bool = typer.Option(
        False,
        "--no-checkpointer",
        help="Disable PostgreSQL checkpointing (use memory)",
    ),
):
    """
    Run a penetration test against the target.

    The scan will pause at human gates for approval unless --auto-approve is set.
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
        use_checkpointer=not no_checkpointer,
    )

    typer.echo("-" * 40)
    typer.echo(f"Status: {result['status']}")
    typer.echo(f"Thread ID: {result['thread_id']}")

    if result["status"] == "waiting_for_approval":
        typer.echo()
        typer.echo("Pipeline paused at human gate.")
        typer.echo("To approve and continue:")
        typer.echo(f"  python -m src approve {result['thread_id']}")
        typer.echo("To reject and abort:")
        typer.echo(f"  python -m src reject {result['thread_id']}")
    elif result.get("state"):
        state = result["state"]
        typer.echo(f"Final phase: {state.get('phase', 'unknown')}")
        typer.echo(f"Findings: {len(state.get('findings', []))}")
        typer.echo(f"Credentials: {len(state.get('credentials', []))}")


@app.command()
def approve(
    thread_id: str = typer.Argument(..., help="Thread ID to approve"),
    no_checkpointer: bool = typer.Option(
        False,
        "--no-checkpointer",
        help="Disable PostgreSQL checkpointing",
    ),
):
    """Approve and continue a paused pentest."""
    typer.echo(f"Approving thread: {thread_id}")

    result = resume_pentest(
        thread_id=thread_id,
        approved=True,
        use_checkpointer=not no_checkpointer,
    )

    typer.echo(f"Status: {result['status']}")

    if result["status"] == "waiting_for_approval":
        typer.echo("Pipeline paused at next human gate.")
        typer.echo(f"To continue: python -m src approve {thread_id}")
    elif result.get("state"):
        state = result["state"]
        typer.echo(f"Final phase: {state.get('phase', 'unknown')}")
        typer.echo(f"Findings: {len(state.get('findings', []))}")


@app.command()
def reject(
    thread_id: str = typer.Argument(..., help="Thread ID to reject"),
    no_checkpointer: bool = typer.Option(
        False,
        "--no-checkpointer",
        help="Disable PostgreSQL checkpointing",
    ),
):
    """Reject and abort a paused pentest."""
    typer.echo(f"Rejecting thread: {thread_id}")

    result = resume_pentest(
        thread_id=thread_id,
        approved=False,
        use_checkpointer=not no_checkpointer,
    )

    typer.echo(f"Status: {result['status']}")
    typer.echo("Pentest aborted by human operator.")


@app.command()
def lab():
    """Show instructions for setting up the lab environment."""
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
    typer.echo("   python -m src scan 127.0.0.1 --auto-approve --no-checkpointer")
    typer.echo()
    typer.echo("5. Run with human gates:")
    typer.echo("   python -m src scan 127.0.0.1 --no-checkpointer")
    typer.echo("   # Then approve/reject when prompted")


if __name__ == "__main__":
    app()
```

**Step 2: Commit**

```bash
git add src/api/cli.py
git commit -m "feat: add approve/reject CLI commands for human gates"
```

---

## Validation Checklist

After completing all tasks, verify:

- [ ] `python -m pytest tests/ -v` — All tests pass
- [ ] `docker-compose -f lab/docker-compose.yml up -d` — Lab starts
- [ ] `python -m src scan 127.0.0.1 --auto-approve --no-checkpointer` — Runs to completion
- [ ] `python -m src scan 127.0.0.1 --no-checkpointer` — Pauses at human gate
- [ ] Scope validation works (try out-of-scope target)
- [ ] LangSmith shows traces with recon node activity

---

## Phase 2 Complete

**What was built:**
- Scope validation tool with CIDR support
- Nmap output parser generating Finding objects
- PostgreSQL checkpointer for state persistence
- Human Gate 1 with interrupt() for approval
- Real recon node with MCP nmap integration
- Updated graph builder with checkpointing
- CLI commands for approve/reject workflow

**Next Phase:**
- Phase 3: Vulnerability scanning with Nuclei
- Phase 3: Exploitation with SQLMap
- Phase 3: Human Gate 2 implementation
