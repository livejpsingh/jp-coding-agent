"""Typed domain models for the jp-coding-agent Python orchestration core."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class WorkflowPhase(StrEnum):
    RECEIVE_REQUEST = "RECEIVE_REQUEST"
    INCEPTION = "INCEPTION"
    CLARIFICATION_GATE = "CLARIFICATION_GATE"
    CONSTRUCTION_PLAN = "CONSTRUCTION_PLAN"
    BACKEND_IMPLEMENTATION = "BACKEND_IMPLEMENTATION"
    FRONTEND_IMPLEMENTATION = "FRONTEND_IMPLEMENTATION"
    INCREMENTAL_VALIDATION = "INCREMENTAL_VALIDATION"
    SECURITY_REVIEW = "SECURITY_REVIEW"
    FINAL_APPROVAL_GATE = "FINAL_APPROVAL_GATE"
    COMMIT = "COMMIT"
    RELEASE_PREPARATION = "RELEASE_PREPARATION"
    COMPLETED = "COMPLETED"
    ESCALATED = "ESCALATED"
    CANCELLED = "CANCELLED"
    REJECTED = "REJECTED"
    ABORTED = "ABORTED"


TERMINAL_PHASES: frozenset[WorkflowPhase] = frozenset(
    {
        WorkflowPhase.COMPLETED,
        WorkflowPhase.ESCALATED,
        WorkflowPhase.CANCELLED,
        WorkflowPhase.REJECTED,
        WorkflowPhase.ABORTED,
    }
)


class AgentRole(StrEnum):
    ORCHESTRATOR = "orchestrator"
    INCEPTION = "inception"
    PLANNER = "planner"
    BACKEND_CODER = "backend-coder"
    FRONTEND_INTEGRATOR = "frontend-integrator"
    QA_VALIDATOR = "qa-validator"
    SECURITY_REVIEWER = "security-reviewer"
    HUMAN_GATE = "human-gate"
    GIT_RELEASE = "git-release"


class SecuritySeverity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class HumanDecisionAction(StrEnum):
    APPROVE_AND_COMMIT = "approve_and_commit"
    ACKNOWLEDGE_MEDIUM_AND_APPROVE = "acknowledge_medium_and_approve"
    REJECT = "reject"
    REQUEST_CHANGES = "request_changes"
    ABORT = "abort"


@dataclass
class ModelAttribution:
    provider: str
    model: str
    tokens_used: int
    timestamp: str


@dataclass
class UnresolvedQuestion:
    id: str
    question: str
    proposed_answer: str
    justification: str
    status: str = "UNRESOLVED"  # UNRESOLVED | RESOLVED | APPROVED_ASSUMPTION
    resolved_by: str | None = None
    answer: str | None = None


@dataclass
class MigrationProposal:
    file_name: str
    summary: str
    rollback_notes: str
    compatibility_notes: str
    sql: str | None = None
    tested_on_ephemeral_db: bool = False
    human_approved: bool = False


@dataclass
class InceptionDocument:
    feature_id: str
    title: str
    summary: str
    user_stories: list[dict[str, Any]] = field(default_factory=list)
    dto_and_entity_changes: list[str] = field(default_factory=list)
    frontend_plan: dict[str, Any] = field(default_factory=dict)
    migration_proposal: MigrationProposal | None = None
    test_strategy: list[str] = field(default_factory=list)
    security_and_privacy: list[str] = field(default_factory=list)
    unresolved_questions: list[UnresolvedQuestion] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)
    markdown_path: str | None = None
    json_path: str | None = None
    attribution: ModelAttribution | None = None


@dataclass
class ConstructionTask:
    task_id: str
    title: str
    owning_agent: str  # backend-coder | frontend-integrator
    requirement_traceability: list[str] = field(default_factory=list)
    affected_files: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    validation_command: str = ""
    acceptance_criteria: list[str] = field(default_factory=list)
    estimated_retry_limit: int = 3
    stop_condition: str = ""
    status: str = "pending"
    retries: int = 0
    last_error: str | None = None


@dataclass
class ConstructionPlan:
    feature_id: str
    tasks: list[ConstructionTask] = field(default_factory=list)
    attribution: ModelAttribution | None = None


@dataclass
class GateResult:
    gate_id: str
    name: str
    required: bool
    passed: bool
    summary: str
    timestamp: str
    remediation_hints: list[str] = field(default_factory=list)
    evidence_path: str | None = None
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityFinding:
    id: str
    file: str
    line: int
    owasp_category: str
    cwe_id: str
    severity: SecuritySeverity
    evidence: str
    impact: str
    remediation: str
    acknowledged: bool = False
    acknowledged_by: str | None = None


@dataclass
class SecurityReport:
    scan_type: str
    timestamp: str
    findings: list[SecurityFinding] = field(default_factory=list)
    sarif_path: str | None = None
    sarif: dict[str, Any] = field(default_factory=dict)
    blocked: bool = False
    requires_medium_acknowledgment: bool = False
    attribution: ModelAttribution | None = None


@dataclass
class HumanDecision:
    action: HumanDecisionAction
    confirmation_input: str
    expected_confirmation: str
    confirmed: bool
    acknowledged_finding_ids: list[str] = field(default_factory=list)
    approved_migration_files: list[str] = field(default_factory=list)
    comments: str | None = None
    timestamp: str = ""


@dataclass
class CommitRecord:
    hash: str
    message: str
    branch: str
    committed_files: list[str]
    timestamp: str
    pushed: bool = False


@dataclass
class AuditEntry:
    action_id: str
    agent_identity: AgentRole
    tool_name: str
    timestamp: str
    parameters: dict[str, Any]
    redacted_output: str
    success: bool
    duration_ms: float
    error: str | None = None


@dataclass
class IterationCounts:
    total_iterations: int = 0
    task_retries: dict[str, int] = field(default_factory=dict)
    gate_retries: dict[str, int] = field(default_factory=dict)


@dataclass
class BudgetLimits:
    max_total_iterations: int = 20
    max_task_retries: int = 3
    max_gate_retries: int = 3
    max_token_budget: int = 200_000
    max_execution_ms: int = 30 * 60 * 1000
    max_external_tool_calls: int = 100


@dataclass
class BudgetUsage:
    tokens_used: int = 0
    external_tool_calls: int = 0
    started_at_ms: int = 0
    elapsed_ms: int = 0


@dataclass
class EscalationReport:
    current_phase: WorkflowPhase
    last_completed_step: WorkflowPhase | None
    failure_summary: str
    candidate_remediation: list[str]
    commands_needed: list[str]
    human_can_unblock: bool
    timestamp: str


@dataclass
class WorkflowState:
    workflow_id: str
    feature_id: str
    phase: WorkflowPhase
    last_completed_phase: WorkflowPhase | None
    repository_root: str
    branch: str
    request: str
    inception: InceptionDocument | None = None
    plan: ConstructionPlan | None = None
    changed_files: list[str] = field(default_factory=list)
    unrelated_dirty_files: list[str] = field(default_factory=list)
    gate_results: list[GateResult] = field(default_factory=list)
    security_report: SecurityReport | None = None
    human_decision: HumanDecision | None = None
    commit: CommitRecord | None = None
    iteration_counts: IterationCounts = field(default_factory=IterationCounts)
    budget_limits: BudgetLimits = field(default_factory=BudgetLimits)
    budget_usage: BudgetUsage = field(default_factory=BudgetUsage)
    audit_trail: list[AuditEntry] = field(default_factory=list)
    escalation: EscalationReport | None = None
    cancelled: bool = False
    last_error: str | None = None
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
