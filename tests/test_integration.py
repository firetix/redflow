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
