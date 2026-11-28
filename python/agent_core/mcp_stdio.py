"""Standards-compliant MCP (Model Context Protocol) stdio server for jp-coding-agent.

Compatible with:
- LangGraph (`langchain-mcp-adapters` / `MultiServerMCPClient`)
- VS Code Copilot / Cursor / Windsurf / JetBrains AI Assistant
- OpenAI Agents SDK, CrewAI, and Agno MCP clients
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from .llm_security import compute_skill_manifest
from .mcp_server import WorkspaceMcpServer
from .models import AgentRole, HumanDecisionAction, WorkflowPhase
from .orchestrator import (
    DeliveryOrchestrator,
    create_initial_workflow_state,
    submit_human_decision,
)
from .security_guards import ToolName, redact_secrets
from .security_review import run_security_review

MCP_PROTOCOL_VERSION = "2024-11-05"


class CodingAgentMcpServer:
    """Full MCP JSON-RPC 2.0 server exposing tools, resources (skills), and prompts."""

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.skills_dir = self.workspace_root / ".agents" / "skills"
        self.workspace_mcp = WorkspaceMcpServer(self.workspace_root)

    def _tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "workflow_start",
                "description": (
                    "Start a stateful LangGraph-compatible feature delivery workflow "
                    "(pauses before FINAL_APPROVAL_GATE)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "feature_id": {"type": "string", "description": "Feature ID (e.g. FEAT-1)"},
                        "request": {"type": "string", "description": "Feature request description"},
                        "changed_files": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional list of changed relative file paths",
                        },
                    },
                    "required": ["feature_id", "request"],
                },
            },
            {
                "name": "workflow_status",
                "description": "Get the latest checkpointed state of a workflow by workflow_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workflow_id": {"type": "string"},
                    },
                    "required": ["workflow_id"],
                },
            },
            {
                "name": "workflow_approve",
                "description": (
                    "Submit a HumanGate decision (approve_and_commit, request_changes, "
                    "reject, abort) and resume."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workflow_id": {"type": "string"},
                        "action": {
                            "type": "string",
                            "enum": [a.value for a in HumanDecisionAction],
                        },
                        "confirmation_input": {"type": "string"},
                    },
                    "required": ["workflow_id", "action", "confirmation_input"],
                },
            },
            {
                "name": "security_scan",
                "description": (
                    "Run AST + OWASP Top 10 + LLM Top 10 (LLM01-LLM10) security scan "
                    "and return SARIF 2.1.0."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "files": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                    },
                    "required": ["files"],
                },
            },
            {
                "name": "skill_manifest",
                "description": "Compute SHA-256 integrity manifest for .agents/skills/*/SKILL.md.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "workspace_read",
                "description": "Read a workspace file (path-guarded and secret-redacted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "workspace_search",
                "description": "List files and directories inside a workspace directory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"dir": {"type": "string", "default": "."}},
                },
            },
        ]

    def _list_skills(self) -> list[str]:
        if not self.skills_dir.exists():
            return []
        return sorted(p.parent.name for p in self.skills_dir.rglob("SKILL.md"))

    async def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        # Notifications have no id and expect no response
        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            result = await self._dispatch(method, params)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": redact_secrets(str(exc))},
            }

    async def _dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            return {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {"name": "jp-coding-agent", "version": "0.1.0"},
            }

        if method == "ping":
            return {}

        if method == "tools/list":
            return {"tools": self._tool_definitions()}

        if method == "tools/call":
            return await self._call_tool(
                str(params.get("name", "")),
                dict(params.get("arguments") or {}),
            )

        if method == "resources/list":
            return {
                "resources": [
                    {
                        "uri": f"skill://{name}",
                        "name": f"Skill: {name}",
                        "mimeType": "text/markdown",
                    }
                    for name in self._list_skills()
                ]
            }

        if method == "resources/read":
            uri = str(params.get("uri", ""))
            if not uri.startswith("skill://"):
                raise ValueError(f"Unsupported resource URI: {uri}")
            name = uri.removeprefix("skill://")
            skill_path = (self.skills_dir / name / "SKILL.md").resolve()
            if not skill_path.is_file() or not skill_path.is_relative_to(self.skills_dir.resolve()):
                raise FileNotFoundError(f"Skill not found: {name}")
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": skill_path.read_text(encoding="utf-8"),
                    }
                ]
            }

        if method == "prompts/list":
            return {
                "prompts": [
                    {"name": name, "description": f"Execute the {name} agent skill"}
                    for name in self._list_skills()
                ]
            }

        if method == "prompts/get":
            name = str(params.get("name", ""))
            skill_path = (self.skills_dir / name / "SKILL.md").resolve()
            if not skill_path.is_file():
                raise FileNotFoundError(f"Prompt/skill not found: {name}")
            return {
                "description": f"Instructions for {name}",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": skill_path.read_text(encoding="utf-8"),
                        },
                    }
                ],
            }

        raise ValueError(f"Unsupported MCP method: {method}")

    async def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        payload: Any
        if name == "workflow_start":
            orch = DeliveryOrchestrator(self.workspace_root)
            state = create_initial_workflow_state(
                feature_id=str(args["feature_id"]),
                request=str(args["request"]),
                repository_root=self.workspace_root,
            )
            state.changed_files = list(args.get("changed_files") or [])
            paused = await orch.start(
                state,
                stop_before_phases={WorkflowPhase.FINAL_APPROVAL_GATE},
            )
            payload = {
                "workflow_id": paused.workflow_id,
                "feature_id": paused.feature_id,
                "phase": paused.phase.value,
                "escalation": paused.escalation.failure_summary if paused.escalation else None,
            }
        elif name == "workflow_status":
            orch = DeliveryOrchestrator(self.workspace_root)
            loaded = orch.checkpoint_store.load_latest(str(args["workflow_id"]))
            if loaded is None:
                raise FileNotFoundError(f"Workflow '{args['workflow_id']}' not found.")
            payload = {
                "workflow_id": loaded.workflow_id,
                "feature_id": loaded.feature_id,
                "phase": loaded.phase.value,
                "changed_files": loaded.changed_files,
            }
        elif name == "workflow_approve":
            orch = DeliveryOrchestrator(self.workspace_root)
            loaded = orch.checkpoint_store.load_latest(str(args["workflow_id"]))
            if loaded is None:
                raise FileNotFoundError(f"Workflow '{args['workflow_id']}' not found.")
            submit_human_decision(
                loaded,
                action=HumanDecisionAction(args["action"]),
                confirmation_input=str(args.get("confirmation_input", "")),
            )
            orch.checkpoint_store.save(loaded)
            completed = await orch.resume(loaded.workflow_id)
            payload = {
                "workflow_id": completed.workflow_id,
                "phase": completed.phase.value,
                "commit_hash": completed.commit.hash if completed.commit else None,
            }
        elif name == "security_scan":
            report = run_security_review(self.workspace_root, list(args.get("files") or []))
            payload = {
                "blocked": report.blocked,
                "finding_count": len(report.findings),
                "sarif": report.sarif,
            }
        elif name == "skill_manifest":
            payload = compute_skill_manifest(self.skills_dir)
        elif name == "workspace_read":
            resp = await self.workspace_mcp.handle_request(
                {
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": ToolName.WORKSPACE_READ.value,
                        "role": AgentRole.ORCHESTRATOR.value,
                        "arguments": {"path": args.get("path", "")},
                    },
                }
            )
            if resp.error:
                raise ValueError(resp.error["message"])
            payload = resp.result
        elif name == "workspace_search":
            resp = await self.workspace_mcp.handle_request(
                {
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": ToolName.WORKSPACE_SEARCH.value,
                        "role": AgentRole.ORCHESTRATOR.value,
                        "arguments": {"dir": args.get("dir", ".")},
                    },
                }
            )
            if resp.error:
                raise ValueError(resp.error["message"])
            payload = resp.result
        else:
            raise ValueError(f"Unknown MCP tool: {name}")

        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": False,
        }


async def run_mcp_stdio(workspace_root: str | Path = ".") -> None:
    server = CodingAgentMcpServer(workspace_root)
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = await server.handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def run_mcp_stdio_sync(workspace_root: str | Path = ".") -> None:
    asyncio.run(run_mcp_stdio(workspace_root))
