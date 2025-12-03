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
