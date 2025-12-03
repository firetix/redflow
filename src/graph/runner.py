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
