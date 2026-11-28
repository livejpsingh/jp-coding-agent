"""Tests for the standards-compliant MCP stdio server and LangGraph adapter."""

from __future__ import annotations

import json
from collections.abc import Coroutine
from pathlib import Path
from typing import Any, TypeVar

from agent_core.langgraph_mcp import get_langgraph_mcp_server_config
from agent_core.mcp_stdio import CodingAgentMcpServer

_T = TypeVar("_T")


def _run_coro(coro: Coroutine[Any, Any, _T]) -> _T:
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Coroutine yielded unexpectedly")


def test_mcp_initialize_and_capabilities(tmp_path: Path) -> None:
    server = CodingAgentMcpServer(tmp_path)
    resp = _run_coro(server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
    assert resp is not None
    assert resp["result"]["serverInfo"]["name"] == "jp-coding-agent"
    assert "tools" in resp["result"]["capabilities"]
    assert "resources" in resp["result"]["capabilities"]
    assert "prompts" in resp["result"]["capabilities"]

    notif = _run_coro(
        server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    assert notif is None


def test_mcp_tools_list_and_security_scan(tmp_path: Path) -> None:
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    server = CodingAgentMcpServer(tmp_path)

    tools_resp = _run_coro(
        server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    )
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {
        "workflow_start",
        "workflow_status",
        "workflow_approve",
        "security_scan",
        "skill_manifest",
        "workspace_read",
        "workspace_search",
    }.issubset(tool_names)

    scan_resp = _run_coro(
        server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {"files": ["clean.py"]}},
            }
        )
    )
    assert scan_resp is not None
    payload = json.loads(scan_resp["result"]["content"][0]["text"])
    assert payload["blocked"] is False
    assert payload["sarif"]["version"] == "2.1.0"


def test_mcp_skills_resources_and_prompts(tmp_path: Path) -> None:
    skills = tmp_path / ".agents" / "skills" / "backend-coder"
    skills.mkdir(parents=True)
    (skills / "SKILL.md").write_text("# Backend Coder Skill\n", encoding="utf-8")

    server = CodingAgentMcpServer(tmp_path)
    res_list = _run_coro(
        server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
    )
    assert res_list is not None
    assert res_list["result"]["resources"][0]["uri"] == "skill://backend-coder"

    res_read = _run_coro(
        server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "skill://backend-coder"},
            }
        )
    )
    assert res_read is not None
    assert "Backend Coder Skill" in res_read["result"]["contents"][0]["text"]

    prompts = _run_coro(
        server.handle_message({"jsonrpc": "2.0", "id": 6, "method": "prompts/list"})
    )
    assert prompts is not None
    assert prompts["result"]["prompts"][0]["name"] == "backend-coder"


def test_langgraph_mcp_config_helper(tmp_path: Path) -> None:
    cfg = get_langgraph_mcp_server_config(tmp_path)
    assert "jp-coding-agent" in cfg
    assert cfg["jp-coding-agent"]["transport"] == "stdio"
    assert "mcp-serve" in cfg["jp-coding-agent"]["args"]
