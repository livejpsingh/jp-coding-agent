"""Workspace MCP server enforcing role permissions, path guards, and secret redaction."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import AgentRole
from .security_guards import (
    ToolName,
    assert_tool_permission,
    assert_workspace_path_allowed,
    redact_secrets,
)


@dataclass
class McpToolResponse:
    id: str | int
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None


class WorkspaceMcpServer:
    """JSON-RPC MCP server for workspace.read, workspace.search, and sarif.parse."""

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()

    def list_tools(self) -> list[dict[str, str]]:
        return [
            {
                "name": ToolName.WORKSPACE_READ.value,
                "description": "Read a file inside the workspace (allow/deny enforced)",
            },
            {
                "name": ToolName.WORKSPACE_SEARCH.value,
                "description": "List files in a workspace directory",
            },
            {
                "name": ToolName.SARIF_PARSE.value,
                "description": "Parse and summarize a SARIF 2.1.0 security report",
            },
        ]

    async def handle_request(self, req: dict[str, Any]) -> McpToolResponse:
        req_id = req.get("id", 0)
        method = req.get("method")

        if method == "tools/list":
            return McpToolResponse(id=req_id, result={"tools": self.list_tools()})

        if method == "tools/call":
            params = req.get("params") or {}
            raw_tool = params.get("name")
            role_raw = params.get("role", AgentRole.ORCHESTRATOR.value)
            args = params.get("arguments") or {}

            if not raw_tool:
                return McpToolResponse(
                    id=req_id, error={"code": -32602, "message": "Missing tool name"}
                )

            try:
                tool = ToolName(raw_tool)
                role = AgentRole(role_raw)
                assert_tool_permission(role, tool)

                if tool == ToolName.WORKSPACE_READ:
                    resolved = assert_workspace_path_allowed(
                        self.workspace_root, str(args.get("path", ""))
                    )
                    content = resolved.read_text(encoding="utf-8")
                    return McpToolResponse(id=req_id, result={"content": redact_secrets(content)})

                if tool == ToolName.WORKSPACE_SEARCH:
                    resolved = assert_workspace_path_allowed(
                        self.workspace_root, str(args.get("dir", "."))
                    )
                    entries = [
                        {"name": p.name, "type": "directory" if p.is_dir() else "file"}
                        for p in sorted(resolved.iterdir(), key=lambda x: x.name)
                    ]
                    return McpToolResponse(id=req_id, result={"entries": entries})

                if tool == ToolName.SARIF_PARSE:
                    resolved = assert_workspace_path_allowed(
                        self.workspace_root, str(args.get("path", ""))
                    )
                    sarif = json.loads(resolved.read_text(encoding="utf-8"))
                    count = sum(len(r.get("results") or []) for r in (sarif.get("runs") or []))
                    return McpToolResponse(
                        id=req_id,
                        result={"version": sarif.get("version"), "resultCount": count},
                    )

                return McpToolResponse(
                    id=req_id,
                    error={"code": -32601, "message": f"Unsupported MCP tool: {raw_tool}"},
                )
            except Exception as exc:  # noqa: BLE001
                return McpToolResponse(
                    id=req_id,
                    error={"code": -32000, "message": redact_secrets(str(exc))},
                )

        return McpToolResponse(
            id=req_id, error={"code": -32601, "message": f"Unknown method: {method}"}
        )
