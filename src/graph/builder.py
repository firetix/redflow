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
