"""Redacted checkpoint persistence, history tracking, and evidence export."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import (
    BudgetLimits,
    BudgetUsage,
    CommitRecord,
    HumanDecision,
    HumanDecisionAction,
    InceptionDocument,
    IterationCounts,
    WorkflowPhase,
    WorkflowState,
)
from .security_guards import redact_object


@dataclass
class CheckpointSnapshot:
    checkpoint_id: str
    workflow_id: str
    phase: WorkflowPhase
    saved_at: str
    state: dict[str, Any]


class CheckpointStore:
    def __init__(
        self, workspace_root: str | Path, storage_folder_name: str = ".inception-agent"
    ) -> None:
        self.base_dir = Path(workspace_root) / storage_folder_name
        self.checkpoints_dir = self.base_dir / "checkpoints"
        self.history_dir = self.base_dir / "history"

    def _ensure_dirs(self) -> None:
        self.checkpoints_dir.mkdir(parents=True, exist_ok=True)
        self.history_dir.mkdir(parents=True, exist_ok=True)

    def _latest_path(self, workflow_id: str) -> Path:
        return self.checkpoints_dir / f"{workflow_id}.latest.json"

    def save(self, state: WorkflowState) -> CheckpointSnapshot:
        self._ensure_dirs()
        sanitized_state = redact_object(state.to_dict())
        ts_ms = int(time.time() * 1000)
        snapshot = CheckpointSnapshot(
            checkpoint_id=f"{state.workflow_id}-{state.phase.value}-{ts_ms}",
            workflow_id=state.workflow_id,
            phase=state.phase,
            saved_at=datetime.now(UTC).isoformat(),
            state=sanitized_state,
        )
        payload = json.dumps(asdict(snapshot), indent=2)
        self._latest_path(state.workflow_id).write_text(payload, encoding="utf-8")
        (self.history_dir / f"{snapshot.checkpoint_id}.json").write_text(payload, encoding="utf-8")
        return snapshot

    def load_latest_dict(self, workflow_id: str) -> dict[str, Any] | None:
        latest = self._latest_path(workflow_id)
        if not latest.exists():
            return None
        parsed = json.loads(latest.read_text(encoding="utf-8"))
        return parsed.get("state")

    def load_latest(self, workflow_id: str) -> WorkflowState | None:
        raw = self.load_latest_dict(workflow_id)
        if raw is None:
            return None
        return _hydrate_workflow_state(raw)

    def list_workflow_ids(self) -> list[str]:
        if not self.checkpoints_dir.exists():
            return []
        return sorted(
            p.name.removesuffix(".latest.json")
            for p in self.checkpoints_dir.iterdir()
            if p.is_file() and p.name.endswith(".latest.json")
        )

    def export_evidence(self, workflow_id: str, output_path: str | Path) -> Path:
        raw = self.load_latest_dict(workflow_id)
        if raw is None:
            raise FileNotFoundError(f"No checkpoint found for workflow '{workflow_id}'.")
        bundle = {
            "exportedAt": datetime.now(UTC).isoformat(),
            "workflowId": raw.get("workflow_id"),
            "featureId": raw.get("feature_id"),
            "phase": raw.get("phase"),
            "inception": raw.get("inception"),
            "plan": raw.get("plan"),
            "gateResults": raw.get("gate_results"),
            "securityReport": raw.get("security_report"),
            "humanDecision": raw.get("human_decision"),
            "commit": raw.get("commit"),
            "budgetUsage": raw.get("budget_usage"),
            "auditTrail": raw.get("audit_trail"),
        }
        resolved = Path(output_path).resolve()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(redact_object(bundle), indent=2), encoding="utf-8")
        return resolved

    def reset(self, workflow_id: str, confirmed: bool) -> None:
        if not confirmed:
            raise ValueError("Workflow reset requires explicit confirmation.")
        latest = self._latest_path(workflow_id)
        if latest.exists():
            latest.unlink()
        if self.history_dir.exists():
            for item in self.history_dir.iterdir():
                if item.name.startswith(f"{workflow_id}-") and item.name.endswith(".json"):
                    item.unlink()


def _hydrate_workflow_state(raw: dict[str, Any]) -> WorkflowState:
    ic = raw.get("iteration_counts") or {}
    bl = raw.get("budget_limits") or {}
    bu = raw.get("budget_usage") or {}
    hd = raw.get("human_decision")
    inc = raw.get("inception")
    cm = raw.get("commit")
    last_phase = raw.get("last_completed_phase")
    return WorkflowState(
        workflow_id=raw["workflow_id"],
        feature_id=raw["feature_id"],
        phase=WorkflowPhase(raw["phase"]),
        last_completed_phase=WorkflowPhase(last_phase) if last_phase else None,
        repository_root=raw["repository_root"],
        branch=raw.get("branch", "main"),
        request=raw.get("request", ""),
        inception=(
            InceptionDocument(
                feature_id=inc["feature_id"],
                title=inc["title"],
                summary=inc["summary"],
            )
            if isinstance(inc, dict)
            else None
        ),
        changed_files=list(raw.get("changed_files", [])),
        unrelated_dirty_files=list(raw.get("unrelated_dirty_files", [])),
        human_decision=(
            HumanDecision(
                action=HumanDecisionAction(hd["action"]),
                confirmation_input=hd.get("confirmation_input", ""),
                expected_confirmation=hd.get("expected_confirmation", ""),
                confirmed=bool(hd.get("confirmed", False)),
                acknowledged_finding_ids=list(hd.get("acknowledged_finding_ids", [])),
                approved_migration_files=list(hd.get("approved_migration_files", [])),
                comments=hd.get("comments"),
                timestamp=hd.get("timestamp", ""),
            )
            if isinstance(hd, dict)
            else None
        ),
        commit=(
            CommitRecord(
                hash=cm["hash"],
                message=cm["message"],
                branch=cm["branch"],
                committed_files=list(cm.get("committed_files", [])),
                timestamp=cm.get("timestamp", ""),
                pushed=bool(cm.get("pushed", False)),
            )
            if isinstance(cm, dict)
            else None
        ),
        iteration_counts=IterationCounts(
            total_iterations=ic.get("total_iterations", 0),
            task_retries=dict(ic.get("task_retries", {})),
            gate_retries=dict(ic.get("gate_retries", {})),
        ),
        budget_limits=BudgetLimits(**bl) if bl else BudgetLimits(),
        budget_usage=BudgetUsage(**bu) if bu else BudgetUsage(),
        cancelled=bool(raw.get("cancelled", False)),
        last_error=raw.get("last_error"),
        updated_at=raw.get("updated_at", ""),
    )
