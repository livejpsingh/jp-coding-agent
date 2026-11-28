"""LangGraph + MCP integration helpers for jp-coding-agent.

Allows any LangGraph application (using `langchain-mcp-adapters` or `langgraph`)
to connect to jp-coding-agent's MCP stdio server as a tool & skill provider.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


def get_langgraph_mcp_server_config(
    workspace_root: str | Path = ".",
    python_executable: str | None = None,
) -> dict[str, Any]:
    """Returns a MultiServerMCPClient-compatible config dict for LangGraph."""
    root = Path(workspace_root).resolve()
    python_dir = str((root / "python").resolve())
    return {
        "jp-coding-agent": {
            "command": python_executable or sys.executable,
            "args": ["-m", "agent_core.cli", "mcp-serve", "--repo", str(root)],
            "transport": "stdio",
            "env": {"PYTHONPATH": python_dir},
        }
    }


async def load_langgraph_mcp_tools(workspace_root: str | Path = ".") -> list[Any]:
    """Loads jp-coding-agent MCP tools for LangGraph via langchain-mcp-adapters."""
    try:
        from langchain_mcp_adapters.client import (  # type: ignore[import-not-found]
            MultiServerMCPClient,
        )
    except ImportError as exc:  # pragma: no cover - optional runtime dependency
        raise RuntimeError(
            "Install langchain-mcp-adapters to load MCP tools in LangGraph: "
            "pip install langchain-mcp-adapters langgraph"
        ) from exc

    client = MultiServerMCPClient(get_langgraph_mcp_server_config(workspace_root))
    return await client.get_tools()
