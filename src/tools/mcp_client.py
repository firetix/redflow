"""MCP client configuration for security tools."""
from typing import Any, Dict, List, Optional

# MCP server configurations
# These are existing community MCP servers for security tools
# See: https://github.com/cyproxio/mcp-for-security
MCP_SERVERS: Dict[str, Dict[str, Any]] = {
    "security-tools": {
        "command": "npx",
        "args": ["-y", "@cyproxio/mcp-for-security"],
        "transport": "stdio",  # Required: specify transport type
        "description": "Nmap, Nuclei, SQLMap, FFUF, Masscan (23 tools)",
    },
    "nuclei": {
        "command": "npx",
        "args": ["-y", "@mark3labs/nuclei-mcp"],
        "transport": "stdio",
        "description": "Dedicated Nuclei vulnerability scanner",
    },
}


def get_mcp_config(servers: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """
    Get MCP configuration for specified servers.

    Args:
        servers: List of server names to include. If None, returns all.

    Returns:
        Dictionary of server configurations for MultiServerMCPClient
    """
    if servers is None:
        return MCP_SERVERS.copy()

    return {name: MCP_SERVERS[name] for name in servers if name in MCP_SERVERS}


def create_mcp_client(servers: Optional[List[str]] = None):
    """
    Create an MCP client connected to security tool servers.

    NOTE: As of v0.1.0, MultiServerMCPClient is stateless.
    Each tool invocation creates a fresh session automatically.

    Usage:
        client = create_mcp_client()
        tools = await client.get_tools()
        # Use tools with LangGraph agent

    Returns:
        MultiServerMCPClient instance (not a context manager)
    """
    from langchain_mcp_adapters.client import MultiServerMCPClient

    config = get_mcp_config(servers)
    return MultiServerMCPClient(config)


async def get_security_tools():
    """
    Convenience function to get all security tools.

    Returns:
        List of LangChain-compatible tools from MCP servers
    """
    client = create_mcp_client(["security-tools"])
    return await client.get_tools()
