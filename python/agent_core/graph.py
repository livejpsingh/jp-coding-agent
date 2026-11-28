"""LangGraph-compatible async state machine with checkpoint-per-transition."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from .budgets import build_escalation_report, check_budgets
from .checkpoint import CheckpointStore
from .models import TERMINAL_PHASES, WorkflowPhase, WorkflowState

try:
    from langgraph.graph import StateGraph as LangGraphStateGraph  # type: ignore[import-not-found]

    HAS_LANGGRAPH = True
except ImportError:  # pragma: no cover - optional runtime dependency
    LangGraphStateGraph = None
    HAS_LANGGRAPH = False


@dataclass
class NodeTransitionResult:
    state: WorkflowState
    next_phase: WorkflowPhase


NodeHandler = Callable[[WorkflowState], Awaitable[NodeTransitionResult]]
ProgressCallback = Callable[[WorkflowState, str], None]


@dataclass
class GraphTransition:
    from_phase: WorkflowPhase
    to_phase: WorkflowPhase
    timestamp: str


class WorkflowGraph:
    """Async workflow state machine with LangGraph parity and checkpointing."""

    def __init__(self, checkpoint_store: CheckpointStore) -> None:
        self.checkpoint_store = checkpoint_store
        self._nodes: dict[WorkflowPhase, NodeHandler] = {}
        self._transitions: list[GraphTransition] = []

    def register_node(self, phase: WorkflowPhase, handler: NodeHandler) -> None:
        self._nodes[phase] = handler

    @property
    def transitions(self) -> list[GraphTransition]:
        return list(self._transitions)

    async def run(
        self,
        initial_state: WorkflowState,
        *,
        cancel_event: asyncio.Event | None = None,
        stop_before_phases: set[WorkflowPhase] | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> WorkflowState:
        stop_set = stop_before_phases or set()
        state = initial_state
        state.updated_at = datetime.now(UTC).isoformat()
        self.checkpoint_store.save(state)

        while state.phase not in TERMINAL_PHASES:
            if (cancel_event and cancel_event.is_set()) or state.cancelled:
                state.cancelled = True
                state.phase = WorkflowPhase.CANCELLED
                state.updated_at = datetime.now(UTC).isoformat()
                self.checkpoint_store.save(state)
                if on_progress:
                    on_progress(state, "Workflow cancelled safely.")
                break

            if state.phase in stop_set:
                self.checkpoint_store.save(state)
                if on_progress:
                    on_progress(state, f"Paused at gate: {state.phase.value}")
                break

            budget_check = check_budgets(state)
            if not budget_check.within_budget:
                state.escalation = build_escalation_report(
                    state.phase,
                    state.last_completed_phase,
                    budget_check.reason or "Budget exhausted.",
                    [
                        "Increase configured budget limits or resolve blocking failures manually.",
                        "Resume from the last checkpoint after addressing the root cause.",
                    ],
                    ["inceptionToRelease.resumeWorkflow"],
                    True,
                )
                state.phase = WorkflowPhase.ESCALATED
                state.updated_at = datetime.now(UTC).isoformat()
                self.checkpoint_store.save(state)
                if on_progress:
                    on_progress(state, f"Escalated: {budget_check.reason}")
                break

            handler = self._nodes.get(state.phase)
            if handler is None:
                state.last_error = f"No handler registered for phase {state.phase.value}"
                state.escalation = build_escalation_report(
                    state.phase,
                    state.last_completed_phase,
                    f"Missing graph node handler for phase {state.phase.value}",
                    ["Register the missing phase handler and resume."],
                    [],
                    False,
                )
                state.phase = WorkflowPhase.ESCALATED
                state.updated_at = datetime.now(UTC).isoformat()
                self.checkpoint_store.save(state)
                break

            current_phase = state.phase
            if on_progress:
                on_progress(state, f"Executing phase: {current_phase.value}")

            try:
                result = await handler(state)
                next_phase = result.next_phase
                self._transitions.append(
                    GraphTransition(
                        from_phase=current_phase,
                        to_phase=next_phase,
                        timestamp=datetime.now(UTC).isoformat(),
                    )
                )
                state = result.state
                state.last_completed_phase = current_phase
                state.phase = next_phase
                state.iteration_counts.total_iterations += 1
                state.budget_usage.elapsed_ms = (
                    int(time.time() * 1000) - state.budget_usage.started_at_ms
                )
                state.updated_at = datetime.now(UTC).isoformat()
                self.checkpoint_store.save(state)
            except Exception as exc:  # noqa: BLE001
                if cancel_event and cancel_event.is_set():
                    state.cancelled = True
                    state.phase = WorkflowPhase.CANCELLED
                else:
                    state.last_error = str(exc)
                    state.escalation = build_escalation_report(
                        current_phase,
                        state.last_completed_phase,
                        str(exc),
                        ["Inspect the failure details and resume from the saved checkpoint."],
                        [],
                        True,
                    )
                    state.phase = WorkflowPhase.ESCALATED
                state.updated_at = datetime.now(UTC).isoformat()
                self.checkpoint_store.save(state)
                break

        return state
