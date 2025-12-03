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
