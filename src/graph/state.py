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
