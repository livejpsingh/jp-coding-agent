"""Budget limits, retry enforcement, and structured escalation reports."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime

from .models import BudgetLimits, EscalationReport, WorkflowPhase, WorkflowState

DEFAULT_BUDGET_LIMITS = BudgetLimits()


@dataclass
class BudgetCheckResult:
    within_budget: bool
    reason: str | None = None


def check_budgets(state: WorkflowState, now_ms: int | None = None) -> BudgetCheckResult:
    current_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    elapsed_ms = current_ms - state.budget_usage.started_at_ms
    limits = state.budget_limits

    if state.iteration_counts.total_iterations >= limits.max_total_iterations:
        return BudgetCheckResult(
            within_budget=False,
            reason=(
                f"Maximum total iterations reached "
                f"({state.iteration_counts.total_iterations}/{limits.max_total_iterations})."
            ),
        )
    if state.budget_usage.tokens_used >= limits.max_token_budget:
        return BudgetCheckResult(
            within_budget=False,
            reason=(
                f"Maximum token budget reached "
                f"({state.budget_usage.tokens_used}/{limits.max_token_budget})."
            ),
        )
    if elapsed_ms >= limits.max_execution_ms:
        return BudgetCheckResult(
            within_budget=False,
            reason=(
                f"Maximum execution time reached "
                f"({round(elapsed_ms / 1000)}s/{round(limits.max_execution_ms / 1000)}s)."
            ),
        )
    if state.budget_usage.external_tool_calls >= limits.max_external_tool_calls:
        return BudgetCheckResult(
            within_budget=False,
            reason=(
                f"Maximum external tool calls reached "
                f"({state.budget_usage.external_tool_calls}/{limits.max_external_tool_calls})."
            ),
        )
    return BudgetCheckResult(within_budget=True)


def check_task_retry_budget(
    state: WorkflowState, task_id: str, custom_limit: int | None = None
) -> BudgetCheckResult:
    used = state.iteration_counts.task_retries.get(task_id, 0)
    limit = custom_limit if custom_limit is not None else state.budget_limits.max_task_retries
    if used >= limit:
        return BudgetCheckResult(
            within_budget=False,
            reason=f"Maximum retries reached for task {task_id} ({used}/{limit}).",
        )
    return BudgetCheckResult(within_budget=True)


def check_gate_retry_budget(state: WorkflowState, gate_id: str) -> BudgetCheckResult:
    used = state.iteration_counts.gate_retries.get(gate_id, 0)
    limit = state.budget_limits.max_gate_retries
    if used >= limit:
        return BudgetCheckResult(
            within_budget=False,
            reason=f"Maximum retries reached for gate {gate_id} ({used}/{limit}).",
        )
    return BudgetCheckResult(within_budget=True)


def build_escalation_report(
    phase: WorkflowPhase,
    last_completed_phase: WorkflowPhase | None,
    failure_summary: str,
    candidate_remediation: list[str],
    commands_needed: list[str],
    human_can_unblock: bool = True,
) -> EscalationReport:
    return EscalationReport(
        current_phase=phase,
        last_completed_step=last_completed_phase,
        failure_summary=failure_summary,
        candidate_remediation=candidate_remediation,
        commands_needed=commands_needed,
        human_can_unblock=human_can_unblock,
        timestamp=datetime.now(UTC).isoformat(),
    )
