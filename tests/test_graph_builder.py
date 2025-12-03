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
