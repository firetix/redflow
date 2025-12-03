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
