"""JSON-RPC 2.0 stdio bridge and optional FastAPI HTTP server for jp-coding-agent."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from .models import HumanDecisionAction, WorkflowPhase
from .orchestrator import (
    DeliveryOrchestrator,
    create_initial_workflow_state,
    submit_human_decision,
)
from .security_guards import redact_secrets
from .security_review import run_security_review


class AgentRpcDispatcher:
    """Handles JSON-RPC 2.0 requests from the VS Code TypeScript bridge or CLI."""

    async def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        try:
            result = await self._dispatch(method, params)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": redact_secrets(str(exc))},
            }

    async def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "health":
            return {"status": "ok", "engine": "python", "version": "0.1.0"}

        repo_root = params.get("repository_root")
        if not repo_root:
            raise ValueError("Missing required parameter: repository_root")

        if method == "security.scan":
            files = list(params.get("files") or [])
            scan_type = str(params.get("scan_type", "full"))
            report = run_security_review(repo_root, files, scan_type=scan_type)
            return {
                "scan_type": report.scan_type,
                "timestamp": report.timestamp,
                "blocked": report.blocked,
                "requires_medium_acknowledgment": report.requires_medium_acknowledgment,
                "finding_count": len(report.findings),
                "sarif": report.sarif,
            }

        orch = DeliveryOrchestrator(repo_root)

        if method == "workflow.start":
            feature_id = str(params["feature_id"])
            request_text = str(params["request"])
            stop_before = {
                WorkflowPhase(p)
                for p in (params.get("stop_before_phases") or ["FINAL_APPROVAL_GATE"])
            }
            initial = create_initial_workflow_state(
                feature_id=feature_id,
                request=request_text,
                repository_root=repo_root,
                workflow_id=params.get("workflow_id"),
            )
            state = await orch.start(initial, stop_before_phases=stop_before)
            return state.to_dict()

        if method == "workflow.status":
            workflow_id = str(params["workflow_id"])
            state = orch.checkpoint_store.load_latest(workflow_id)
            if state is None:
                raise FileNotFoundError(f"Workflow '{workflow_id}' not found.")
            return state.to_dict()

        if method == "workflow.resume":
            workflow_id = str(params["workflow_id"])
            stop_before = {WorkflowPhase(p) for p in (params.get("stop_before_phases") or [])}
            state = await orch.resume(workflow_id, stop_before_phases=stop_before)
            return state.to_dict()

        if method == "workflow.approve":
            workflow_id = str(params["workflow_id"])
            state = orch.checkpoint_store.load_latest(workflow_id)
            if state is None:
                raise FileNotFoundError(f"Workflow '{workflow_id}' not found.")
            decision = submit_human_decision(
                state,
                action=HumanDecisionAction(params["action"]),
                confirmation_input=str(params.get("confirmation_input", "")),
                acknowledged_finding_ids=list(params.get("acknowledged_finding_ids") or []),
                approved_migration_files=list(params.get("approved_migration_files") or []),
                comments=params.get("comments"),
            )
            orch.checkpoint_store.save(state)
            return {"decision": decision.action.value, "confirmed": decision.confirmed}

        raise ValueError(f"Unknown RPC method: {method}")


async def serve_stdio() -> None:
    """Line-delimited JSON-RPC 2.0 loop over stdin/stdout for VS Code bridge."""
    dispatcher = AgentRpcDispatcher()
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = await dispatcher.handle_request(req)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


def create_fastapi_app() -> Any:
    """Creates a FastAPI app exposing the RPC dispatcher if fastapi is installed."""
    try:
        from fastapi import FastAPI  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - optional runtime dependency
        raise RuntimeError(
            "FastAPI is not installed. Install optional dependencies with: pip install -e '.[full]'"
        ) from exc

    app = FastAPI(title="jp-coding-agent Python Core", version="0.1.0")
    dispatcher = AgentRpcDispatcher()

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return await dispatcher._dispatch("health", {})

    @app.post("/rpc")
    async def rpc(payload: dict[str, Any]) -> dict[str, Any]:
        return await dispatcher.handle_request(payload)

    return app


def run_stdio_sync() -> None:
    asyncio.run(serve_stdio())
