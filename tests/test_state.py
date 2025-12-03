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
