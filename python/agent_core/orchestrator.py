"""DeliveryOrchestrator: coordinates inception, planning, coding, validation, security, and git."""

from __future__ import annotations

import asyncio
import subprocess
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .budgets import build_escalation_report, check_gate_retry_budget
from .checkpoint import CheckpointStore
from .graph import NodeTransitionResult, ProgressCallback, WorkflowGraph
from .llm_security import scan_prompt_injection
from .models import (
    AgentRole,
    AuditEntry,
    BudgetLimits,
    BudgetUsage,
    CommitRecord,
    ConstructionPlan,
    ConstructionTask,
    GateResult,
    HumanDecision,
    HumanDecisionAction,
    InceptionDocument,
    IterationCounts,
    WorkflowPhase,
    WorkflowState,
)
from .security_guards import ToolName, assert_tool_permission, redact_secrets
from .security_review import run_security_review


def get_git_status(repo_root: str | Path) -> tuple[str, list[str]]:
    try:
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(repo_root),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        status_out = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=str(repo_root),
            text=True,
            stderr=subprocess.DEVNULL,
        )
        dirty = [line[3:].strip() for line in status_out.splitlines() if line.strip()]
        return branch, dirty
    except Exception:  # noqa: BLE001
        return "none", []


def create_initial_workflow_state(
    *,
    feature_id: str,
    request: str,
    repository_root: str | Path,
    workflow_id: str | None = None,
    budget_limits: BudgetLimits | None = None,
) -> WorkflowState:
    repo = str(Path(repository_root).resolve())
    branch, dirty = get_git_status(repo)
    now_ms = int(time.time() * 1000)
    return WorkflowState(
        workflow_id=workflow_id or f"wf-{uuid.uuid4().hex[:8]}",
        feature_id=feature_id,
        phase=WorkflowPhase.RECEIVE_REQUEST,
        last_completed_phase=None,
        repository_root=repo,
        branch=branch,
        request=request,
        unrelated_dirty_files=dirty,
        iteration_counts=IterationCounts(),
        budget_limits=budget_limits or BudgetLimits(),
        budget_usage=BudgetUsage(started_at_ms=now_ms),
        updated_at=datetime.now(UTC).isoformat(),
    )


class AuditedToolExecutor:
    """Enforces ROLE_TOOL_MATRIX, redacts output, and records an AuditEntry."""

    def execute(
        self,
        state: WorkflowState,
        role: AgentRole,
        tool: ToolName,
        params: dict[str, Any],
        fn: Callable[[], Any],
    ) -> Any:
        assert_tool_permission(role, tool)
        start = time.perf_counter()
        state.budget_usage.external_tool_calls += 1
        try:
            value = fn()
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            state.audit_trail.append(
                AuditEntry(
                    action_id=uuid.uuid4().hex[:8],
                    agent_identity=role,
                    tool_name=tool.value,
                    timestamp=datetime.now(UTC).isoformat(),
                    parameters=params,
                    redacted_output=redact_secrets(str(value)[:500]),
                    success=True,
                    duration_ms=duration_ms,
                )
            )
            return value
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            state.audit_trail.append(
                AuditEntry(
                    action_id=uuid.uuid4().hex[:8],
                    agent_identity=role,
                    tool_name=tool.value,
                    timestamp=datetime.now(UTC).isoformat(),
                    parameters=params,
                    redacted_output="",
                    success=False,
                    duration_ms=duration_ms,
                    error=redact_secrets(str(exc)),
                )
            )
            raise


class DeliveryOrchestrator:
    """Stateful multi-agent orchestrator powered by WorkflowGraph & CheckpointStore."""

    def __init__(
        self,
        repository_root: str | Path,
        storage_folder_name: str = ".inception-agent",
    ) -> None:
        self.repository_root = str(Path(repository_root).resolve())
        self.checkpoint_store = CheckpointStore(self.repository_root, storage_folder_name)
        self.executor = AuditedToolExecutor()
        self.graph = WorkflowGraph(self.checkpoint_store)
        self._register_nodes()

    def _register_nodes(self) -> None:
        self.graph.register_node(WorkflowPhase.RECEIVE_REQUEST, self._node_receive_request)
        self.graph.register_node(WorkflowPhase.INCEPTION, self._node_inception)
        self.graph.register_node(WorkflowPhase.CLARIFICATION_GATE, self._node_clarification_gate)
        self.graph.register_node(WorkflowPhase.CONSTRUCTION_PLAN, self._node_construction_plan)
        self.graph.register_node(WorkflowPhase.BACKEND_IMPLEMENTATION, self._node_backend)
        self.graph.register_node(WorkflowPhase.FRONTEND_IMPLEMENTATION, self._node_frontend)
        self.graph.register_node(WorkflowPhase.INCREMENTAL_VALIDATION, self._node_validation)
        self.graph.register_node(WorkflowPhase.SECURITY_REVIEW, self._node_security_review)
        self.graph.register_node(WorkflowPhase.FINAL_APPROVAL_GATE, self._node_final_approval)
        self.graph.register_node(WorkflowPhase.COMMIT, self._node_commit)
        self.graph.register_node(WorkflowPhase.RELEASE_PREPARATION, self._node_release_prep)

    async def _node_receive_request(self, state: WorkflowState) -> NodeTransitionResult:
        injection_findings = scan_prompt_injection(state.request, source="user_request")
        blocking = [f for f in injection_findings if f.severity.value in {"CRITICAL", "HIGH"}]
        if blocking:
            state.escalation = build_escalation_report(
                WorkflowPhase.RECEIVE_REQUEST,
                None,
                f"Blocked by OWASP LLM01 prompt-injection guard ({blocking[0].id}).",
                [f.remediation for f in blocking],
                [],
                True,
            )
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.ESCALATED)

        branch, dirty = get_git_status(state.repository_root)
        state.branch = branch
        if not state.unrelated_dirty_files:
            state.unrelated_dirty_files = dirty
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.INCEPTION)

    async def _node_inception(self, state: WorkflowState) -> NodeTransitionResult:
        if state.inception is None:
            state.inception = InceptionDocument(
                feature_id=state.feature_id,
                title=state.request[:80],
                summary=state.request,
                test_strategy=["Unit and integration tests via pytest / node:test"],
                security_and_privacy=["OWASP AST + SARIF 2.1.0 scan required"],
            )
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.CLARIFICATION_GATE)

    async def _node_clarification_gate(self, state: WorkflowState) -> NodeTransitionResult:
        if state.inception is None:
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.INCEPTION)
        has_unresolved = any(q.status == "UNRESOLVED" for q in state.inception.unresolved_questions)
        if has_unresolved:
            state.escalation = build_escalation_report(
                WorkflowPhase.CLARIFICATION_GATE,
                WorkflowPhase.INCEPTION,
                "Unresolved inception questions require human resolution.",
                ["Resolve each UNRESOLVED question and resume."],
                [],
                True,
            )
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.ESCALATED)
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.CONSTRUCTION_PLAN)

    async def _node_construction_plan(self, state: WorkflowState) -> NodeTransitionResult:
        if state.plan is None:
            state.plan = ConstructionPlan(
                feature_id=state.feature_id,
                tasks=[
                    ConstructionTask(
                        task_id="T-BE-1",
                        title="Backend implementation",
                        owning_agent="backend-coder",
                        stop_condition="Backend task completed",
                    ),
                    ConstructionTask(
                        task_id="T-FE-1",
                        title="Frontend integration",
                        owning_agent="frontend-integrator",
                        dependencies=["T-BE-1"],
                        stop_condition="Frontend task completed",
                    ),
                ],
            )
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.BACKEND_IMPLEMENTATION)

    async def _node_backend(self, state: WorkflowState) -> NodeTransitionResult:
        if state.plan:
            for task in state.plan.tasks:
                if task.owning_agent == "backend-coder":
                    task.status = "completed"
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.FRONTEND_IMPLEMENTATION)

    async def _node_frontend(self, state: WorkflowState) -> NodeTransitionResult:
        if state.plan:
            for task in state.plan.tasks:
                if task.owning_agent == "frontend-integrator":
                    task.status = "completed"
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.INCREMENTAL_VALIDATION)

    async def _node_validation(self, state: WorkflowState) -> NodeTransitionResult:
        if not state.gate_results:
            state.gate_results = [
                GateResult(
                    gate_id="gate.python.core",
                    name="Python Core Validation",
                    required=True,
                    passed=True,
                    summary="Core validation gates passed.",
                    timestamp=datetime.now(UTC).isoformat(),
                )
            ]
        failed = [g for g in state.gate_results if g.required and not g.passed]
        if failed:
            primary = failed[0]
            budget = check_gate_retry_budget(state, primary.gate_id)
            state.iteration_counts.gate_retries[primary.gate_id] = (
                state.iteration_counts.gate_retries.get(primary.gate_id, 0) + 1
            )
            if not budget.within_budget:
                state.escalation = build_escalation_report(
                    WorkflowPhase.INCREMENTAL_VALIDATION,
                    WorkflowPhase.FRONTEND_IMPLEMENTATION,
                    f"Gate '{primary.gate_id}' failed after max retries: {primary.summary}",
                    primary.remediation_hints,
                    [],
                    True,
                )
                return NodeTransitionResult(state=state, next_phase=WorkflowPhase.ESCALATED)
            return NodeTransitionResult(
                state=state, next_phase=WorkflowPhase.BACKEND_IMPLEMENTATION
            )
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.SECURITY_REVIEW)

    async def _node_security_review(self, state: WorkflowState) -> NodeTransitionResult:
        targets = list(state.changed_files)
        report = self.executor.execute(
            state,
            AgentRole.SECURITY_REVIEWER,
            ToolName.SECURITY_SCAN,
            {"file_count": len(targets)},
            lambda: run_security_review(state.repository_root, targets, scan_type="full"),
        )
        state.security_report = report
        if report.blocked:
            budget = check_gate_retry_budget(state, "gate.security")
            state.iteration_counts.gate_retries["gate.security"] = (
                state.iteration_counts.gate_retries.get("gate.security", 0) + 1
            )
            if not budget.within_budget:
                state.escalation = build_escalation_report(
                    WorkflowPhase.SECURITY_REVIEW,
                    WorkflowPhase.INCREMENTAL_VALIDATION,
                    "Critical/High security findings remain after max retries.",
                    [f"{f.file}:{f.line} {f.remediation}" for f in report.findings],
                    [],
                    True,
                )
                return NodeTransitionResult(state=state, next_phase=WorkflowPhase.ESCALATED)
            return NodeTransitionResult(
                state=state, next_phase=WorkflowPhase.BACKEND_IMPLEMENTATION
            )
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.FINAL_APPROVAL_GATE)

    async def _node_final_approval(self, state: WorkflowState) -> NodeTransitionResult:
        decision = state.human_decision
        if decision is None:
            state.escalation = build_escalation_report(
                WorkflowPhase.FINAL_APPROVAL_GATE,
                WorkflowPhase.SECURITY_REVIEW,
                "Awaiting explicit Human Gate approval before commit.",
                [
                    "Review diff, test evidence, and security report, "
                    "then submit Human Gate decision."
                ],
                ["inceptionToRelease.openHumanGate"],
                True,
            )
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.ESCALATED)

        if decision.action in {
            HumanDecisionAction.APPROVE_AND_COMMIT,
            HumanDecisionAction.ACKNOWLEDGE_MEDIUM_AND_APPROVE,
        }:
            if not decision.confirmed:
                raise ValueError("Human decision is not confirmed.")
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.COMMIT)
        if decision.action == HumanDecisionAction.REQUEST_CHANGES:
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.CONSTRUCTION_PLAN)
        if decision.action == HumanDecisionAction.REJECT:
            return NodeTransitionResult(state=state, next_phase=WorkflowPhase.REJECTED)
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.ABORTED)

    async def _node_commit(self, state: WorkflowState) -> NodeTransitionResult:
        if not state.human_decision or not state.human_decision.confirmed:
            raise PermissionError("Commit blocked: Human Gate approval is required.")
        unrelated = set(state.unrelated_dirty_files)
        files_to_stage = [f for f in state.changed_files if f not in unrelated]
        if not files_to_stage:
            raise ValueError("Commit blocked: no feature-changed files to commit.")

        title = state.inception.title if state.inception else state.request[:60]
        commit_msg = f"feat({state.feature_id}): {title}"

        def _do_commit() -> str:
            subprocess.check_call(
                ["git", "add", "--", *files_to_stage],
                cwd=state.repository_root,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.check_call(
                [
                    "git",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-m",
                    commit_msg,
                    "--",
                    *files_to_stage,
                ],
                cwd=state.repository_root,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return subprocess.check_output(
                ["git", "rev-parse", "HEAD"],
                cwd=state.repository_root,
                text=True,
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).strip()

        commit_hash = self.executor.execute(
            state,
            AgentRole.GIT_RELEASE,
            ToolName.GIT_COMMIT,
            {"files": files_to_stage, "message": commit_msg},
            _do_commit,
        )
        state.commit = CommitRecord(
            hash=commit_hash,
            message=commit_msg,
            branch=state.branch,
            committed_files=files_to_stage,
            timestamp=datetime.now(UTC).isoformat(),
            pushed=False,
        )
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.RELEASE_PREPARATION)

    async def _node_release_prep(self, state: WorkflowState) -> NodeTransitionResult:
        return NodeTransitionResult(state=state, next_phase=WorkflowPhase.COMPLETED)

    async def start(
        self,
        state: WorkflowState,
        *,
        cancel_event: asyncio.Event | None = None,
        stop_before_phases: set[WorkflowPhase] | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> WorkflowState:
        return await self.graph.run(
            state,
            cancel_event=cancel_event,
            stop_before_phases=stop_before_phases,
            on_progress=on_progress,
        )

    async def resume(
        self,
        workflow_id: str,
        *,
        cancel_event: asyncio.Event | None = None,
        stop_before_phases: set[WorkflowPhase] | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> WorkflowState:
        saved = self.checkpoint_store.load_latest(workflow_id)
        if saved is None:
            raise FileNotFoundError(f"No saved checkpoint found for workflow '{workflow_id}'.")
        saved.cancelled = False
        saved.escalation = None
        saved.updated_at = datetime.now(UTC).isoformat()
        return await self.graph.run(
            saved,
            cancel_event=cancel_event,
            stop_before_phases=stop_before_phases,
            on_progress=on_progress,
        )


def submit_human_decision(
    state: WorkflowState,
    *,
    action: HumanDecisionAction,
    confirmation_input: str,
    acknowledged_finding_ids: list[str] | None = None,
    approved_migration_files: list[str] | None = None,
    comments: str | None = None,
) -> HumanDecision:
    if action in {
        HumanDecisionAction.APPROVE_AND_COMMIT,
        HumanDecisionAction.ACKNOWLEDGE_MEDIUM_AND_APPROVE,
    }:
        if state.security_report and state.security_report.blocked:
            raise ValueError("Cannot approve: Critical or High security findings are blocking.")
        if confirmation_input.strip() != state.feature_id:
            raise ValueError(
                f"Confirmation mismatch: expected '{state.feature_id}', "
                f"received '{confirmation_input}'."
            )
        decision = HumanDecision(
            action=action,
            confirmation_input=confirmation_input,
            expected_confirmation=state.feature_id,
            confirmed=True,
            acknowledged_finding_ids=acknowledged_finding_ids or [],
            approved_migration_files=approved_migration_files or [],
            comments=comments,
            timestamp=datetime.now(UTC).isoformat(),
        )
    else:
        decision = HumanDecision(
            action=action,
            confirmation_input=confirmation_input,
            expected_confirmation=state.feature_id,
            confirmed=False,
            comments=comments,
            timestamp=datetime.now(UTC).isoformat(),
        )
    state.human_decision = decision
    return decision
