"""Comprehensive pytest suite for jp-coding-agent Python core."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Coroutine
from pathlib import Path
from typing import Any, TypeVar

import pytest

from agent_core.budgets import check_budgets
from agent_core.checkpoint import CheckpointStore
from agent_core.mcp_server import WorkspaceMcpServer
from agent_core.models import (
    AgentRole,
    BudgetLimits,
    HumanDecisionAction,
    WorkflowPhase,
)
from agent_core.orchestrator import (
    DeliveryOrchestrator,
    create_initial_workflow_state,
    submit_human_decision,
)
from agent_core.security_guards import (
    PermissionError,
    ToolName,
    assert_tool_permission,
    assert_workspace_path_allowed,
    redact_secrets,
    validate_migration_sql,
    validate_shell_command,
)
from agent_core.security_review import run_security_review
from agent_core.server import AgentRpcDispatcher

_T = TypeVar("_T")


def _run_coro(coro: Coroutine[Any, Any, _T]) -> _T:
    """Drives non-blocking async coroutines without needing OS socketpairs."""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Coroutine yielded unexpectedly in synchronous test")


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.check_call(
        ["git", "init"], cwd=repo_dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL
    )
    subprocess.check_call(
        ["git", "config", "user.email", "test@example.com"], cwd=repo_dir, stdin=subprocess.DEVNULL
    )
    subprocess.check_call(
        ["git", "config", "user.name", "Test User"], cwd=repo_dir, stdin=subprocess.DEVNULL
    )
    (repo_dir / "README.md").write_text("# Test Repo\n", encoding="utf-8")
    subprocess.check_call(["git", "add", "README.md"], cwd=repo_dir, stdin=subprocess.DEVNULL)
    subprocess.check_call(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "chore: init"],
        cwd=repo_dir,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
    )


def test_role_permissions_and_guards(tmp_path: Path) -> None:
    assert_tool_permission(AgentRole.SECURITY_REVIEWER, ToolName.SECURITY_SCAN)
    with pytest.raises(PermissionError):
        assert_tool_permission(AgentRole.SECURITY_REVIEWER, ToolName.GIT_COMMIT)

    with pytest.raises(ValueError, match="outside workspace"):
        assert_workspace_path_allowed(tmp_path, "../../etc/passwd")
    with pytest.raises(ValueError, match="sensitive file"):
        assert_workspace_path_allowed(tmp_path, ".env.local")

    with pytest.raises(ValueError, match="dangerous command"):
        validate_shell_command("git push origin main")

    validate_migration_sql("CREATE TABLE items (id INT);", "ephemeral://testcontainers")
    with pytest.raises(ValueError, match="ephemeral"):
        validate_migration_sql("CREATE TABLE items (id INT);", "postgres://prod-db.internal/app")


def test_secret_redaction_and_checkpoint(tmp_path: Path) -> None:
    raw = "token=sk-1234567890abcdef1234567890abcdef"
    assert "[REDACTED]" in redact_secrets(raw)

    store = CheckpointStore(tmp_path)
    state = create_initial_workflow_state(
        feature_id="FEAT-100",
        request=f"Use {raw}",
        repository_root=tmp_path,
        workflow_id="wf-sec-test",
    )
    store.save(state)
    loaded = store.load_latest("wf-sec-test")
    assert loaded is not None
    assert "sk-1234567890" not in loaded.request
    assert "[REDACTED]" in loaded.request


def test_ast_and_regex_owasp_security_review(tmp_path: Path) -> None:
    vuln = tmp_path / "unsafe.py"
    vuln.write_text(
        "import subprocess\n"
        "API_KEY = 'sk-1234567890abcdef123456'\n"
        "def run(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    report = run_security_review(tmp_path, ["unsafe.py"])
    assert report.blocked is True
    rule_ids = {f.id for f in report.findings}
    assert "PY-AST-003" in rule_ids
    assert "SEC-001" in rule_ids
    assert report.sarif["version"] == "2.1.0"
    assert len(report.sarif["runs"][0]["results"]) >= 2


def test_budget_enforcement(tmp_path: Path) -> None:
    state = create_initial_workflow_state(
        feature_id="FEAT-BUDGET",
        request="Test budgets",
        repository_root=tmp_path,
        budget_limits=BudgetLimits(max_total_iterations=1),
    )
    state.iteration_counts.total_iterations = 1
    res = check_budgets(state)
    assert res.within_budget is False
    assert "Maximum total iterations" in (res.reason or "")


def test_orchestrator_pause_approve_and_scoped_commit(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    # Dirty file that must NOT be committed by the workflow
    (tmp_path / "unrelated.txt").write_text("user local work\n", encoding="utf-8")

    orch = DeliveryOrchestrator(tmp_path)
    initial = create_initial_workflow_state(
        feature_id="FEAT-200",
        request="Add health endpoint",
        repository_root=tmp_path,
        workflow_id="wf-e2e-py",
    )
    feature_file = tmp_path / "health.py"
    feature_file.write_text("def health() -> dict:\n    return {'ok': True}\n", encoding="utf-8")
    initial.changed_files = ["health.py"]

    paused = _run_coro(orch.start(initial, stop_before_phases={WorkflowPhase.FINAL_APPROVAL_GATE}))
    assert paused.phase == WorkflowPhase.FINAL_APPROVAL_GATE

    submit_human_decision(
        paused,
        action=HumanDecisionAction.APPROVE_AND_COMMIT,
        confirmation_input="FEAT-200",
    )
    orch.checkpoint_store.save(paused)

    completed = _run_coro(orch.resume(paused.workflow_id))
    assert completed.phase == WorkflowPhase.COMPLETED
    assert completed.commit is not None
    assert completed.commit.committed_files == ["health.py"]
    assert completed.commit.pushed is False
    assert (tmp_path / "unrelated.txt").exists()


def test_rpc_dispatcher_health_and_scan(tmp_path: Path) -> None:
    (tmp_path / "clean.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    dispatcher = AgentRpcDispatcher()

    health = _run_coro(dispatcher.handle_request({"jsonrpc": "2.0", "id": 1, "method": "health"}))
    assert health["result"]["engine"] == "python"

    scan = _run_coro(
        dispatcher.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "security.scan",
                "params": {"repository_root": str(tmp_path), "files": ["clean.py"]},
            }
        )
    )
    assert scan["result"]["blocked"] is False
    assert scan["result"]["finding_count"] == 0
    assert json.loads(json.dumps(scan["result"]["sarif"]))["version"] == "2.1.0"


def test_mcp_server_read_search_and_permissions(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("SECRET = 'sk-1234567890abcdef123456'\n", encoding="utf-8")
    mcp = WorkspaceMcpServer(tmp_path)

    listed = _run_coro(mcp.handle_request({"id": 1, "method": "tools/list"}))
    assert listed.result is not None
    assert len(listed.result["tools"]) == 3

    read_res = _run_coro(
        mcp.handle_request(
            {
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "workspace.read",
                    "role": "orchestrator",
                    "arguments": {"path": "app.py"},
                },
            }
        )
    )
    assert read_res.result is not None
    assert "[REDACTED]" in read_res.result["content"]

    denied = _run_coro(
        mcp.handle_request(
            {
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "workspace.read",
                    "role": "orchestrator",
                    "arguments": {"path": ".env"},
                },
            }
        )
    )
    assert denied.error is not None
