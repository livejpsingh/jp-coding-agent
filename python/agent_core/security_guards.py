"""Role-based permissions, workspace path guards, SQL/shell checks, and secret redaction."""

from __future__ import annotations

import re
from enum import StrEnum
from pathlib import Path
from typing import Any

from .models import AgentRole


class ToolName(StrEnum):
    WORKSPACE_READ = "workspace.read"
    WORKSPACE_SEARCH = "workspace.search"
    WORKSPACE_WRITE = "workspace.write"
    GIT_STATUS = "git.status"
    GIT_DIFF = "git.diff"
    GIT_LOG = "git.log"
    GIT_BRANCH = "git.branch"
    GIT_COMMIT = "git.commit"
    BUILD_RUN = "build.run"
    TEST_RUN = "test.run"
    PLAYWRIGHT_RUN = "playwright.run"
    LIGHTHOUSE_RUN = "lighthouse.run"
    SECURITY_SCAN = "security.scan"
    SARIF_PARSE = "sarif.parse"
    DB_EPHEMERAL_MIGRATE = "db.ephemeral_migrate"
    CHECKPOINT_SAVE = "checkpoint.save"
    CHECKPOINT_LOAD = "checkpoint.load"
    HUMAN_APPROVE = "human.approve"
    SECURITY_APPROVE = "security.approve"


ROLE_TOOL_MATRIX: dict[AgentRole, frozenset[ToolName]] = {
    AgentRole.ORCHESTRATOR: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.GIT_STATUS,
            ToolName.GIT_DIFF,
            ToolName.GIT_LOG,
            ToolName.CHECKPOINT_SAVE,
            ToolName.CHECKPOINT_LOAD,
        }
    ),
    AgentRole.INCEPTION: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.WORKSPACE_WRITE,
            ToolName.GIT_STATUS,
            ToolName.GIT_LOG,
        }
    ),
    AgentRole.PLANNER: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.WORKSPACE_WRITE,
        }
    ),
    AgentRole.BACKEND_CODER: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.WORKSPACE_WRITE,
            ToolName.BUILD_RUN,
            ToolName.TEST_RUN,
            ToolName.DB_EPHEMERAL_MIGRATE,
        }
    ),
    AgentRole.FRONTEND_INTEGRATOR: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.WORKSPACE_WRITE,
            ToolName.BUILD_RUN,
            ToolName.TEST_RUN,
            ToolName.PLAYWRIGHT_RUN,
            ToolName.LIGHTHOUSE_RUN,
        }
    ),
    AgentRole.QA_VALIDATOR: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.BUILD_RUN,
            ToolName.TEST_RUN,
            ToolName.PLAYWRIGHT_RUN,
            ToolName.LIGHTHOUSE_RUN,
            ToolName.DB_EPHEMERAL_MIGRATE,
        }
    ),
    AgentRole.SECURITY_REVIEWER: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.WORKSPACE_SEARCH,
            ToolName.GIT_DIFF,
            ToolName.SECURITY_SCAN,
            ToolName.SARIF_PARSE,
            ToolName.SECURITY_APPROVE,
        }
    ),
    AgentRole.HUMAN_GATE: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.GIT_DIFF,
            ToolName.GIT_STATUS,
            ToolName.SARIF_PARSE,
            ToolName.HUMAN_APPROVE,
        }
    ),
    AgentRole.GIT_RELEASE: frozenset(
        {
            ToolName.WORKSPACE_READ,
            ToolName.GIT_STATUS,
            ToolName.GIT_DIFF,
            ToolName.GIT_LOG,
            ToolName.GIT_BRANCH,
            ToolName.GIT_COMMIT,
        }
    ),
}


class PermissionError(RuntimeError):
    """Raised when an agent role attempts to invoke a disallowed tool."""

    def __init__(self, role: AgentRole, tool: ToolName, message: str | None = None) -> None:
        super().__init__(
            message or f"Permission denied: role '{role.value}' cannot invoke '{tool.value}'."
        )
        self.role = role
        self.tool = tool


def assert_tool_permission(role: AgentRole, tool: ToolName) -> None:
    allowed = ROLE_TOOL_MATRIX.get(role)
    if not allowed or tool not in allowed:
        raise PermissionError(role, tool)


def get_allowed_tools(role: AgentRole) -> list[ToolName]:
    return sorted(ROLE_TOOL_MATRIX.get(role, frozenset()), key=lambda t: t.value)


_DENIED_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|[\\/])\.env($|\.)", re.IGNORECASE),
    re.compile(r"(^|[\\/])\.git([\\/]|$)", re.IGNORECASE),
    re.compile(r"id_rsa|id_ed25519|\.pem$|\.key$", re.IGNORECASE),
    re.compile(r"secrets?\.(json|ya?ml|toml)$", re.IGNORECASE),
)


def assert_workspace_path_allowed(workspace_root: str | Path, target_path: str | Path) -> Path:
    root = Path(workspace_root).resolve()
    target = (root / target_path).resolve()
    try:
        rel = target.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Path access denied outside workspace root: {target_path}") from exc

    rel_str = str(rel)
    for pattern in _DENIED_PATH_PATTERNS:
        if pattern.search(rel_str):
            raise ValueError(f"Path access denied for sensitive file pattern: {rel_str}")
    return target


_DANGEROUS_SHELL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"rm\s+-rf\s+/", re.IGNORECASE),
    re.compile(r"git\s+push", re.IGNORECASE),
    re.compile(r"git\s+reset\s+--hard", re.IGNORECASE),
    re.compile(r"git\s+checkout\s+--", re.IGNORECASE),
    re.compile(r"curl\s+.*\|\s*(sh|bash)", re.IGNORECASE),
    re.compile(r"invoke-expression|iex\s", re.IGNORECASE),
)


def validate_shell_command(command: str) -> None:
    trimmed = command.strip()
    if not trimmed:
        raise ValueError("Empty shell command is not allowed.")
    for pattern in _DANGEROUS_SHELL_PATTERNS:
        if pattern.search(trimmed):
            raise ValueError(f"Blocked potentially dangerous command: {trimmed}")


_DISALLOWED_SQL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"DROP\s+DATABASE", re.IGNORECASE),
    re.compile(r"TRUNCATE\s+DATABASE", re.IGNORECASE),
    re.compile(r"xp_cmdshell", re.IGNORECASE),
)


def validate_migration_sql(sql: str, target_database_url: str | None = None) -> None:
    if not sql.strip():
        raise ValueError("Migration SQL cannot be empty.")
    for pattern in _DISALLOWED_SQL_PATTERNS:
        if pattern.search(sql):
            raise ValueError(f"Blocked unsafe SQL statement matching {pattern.pattern}.")
    if target_database_url:
        is_ephemeral = (
            "testcontainers" in target_database_url
            or "localhost" in target_database_url
            or "127.0.0.1" in target_database_url
            or target_database_url.startswith("sqlite::memory:")
            or target_database_url.startswith("ephemeral://")
        )
        if not is_ephemeral:
            raise ValueError(
                f"Database migration blocked: target '{target_database_url}' "
                "is not an explicitly allowed ephemeral test database."
            )


_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(
        r"(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}['\"]?",
        re.IGNORECASE,
    ),
)


def redact_secrets(text: str) -> str:
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def redact_object(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_object(v) for v in value]
    if isinstance(value, dict):
        return {k: redact_object(v) for k, v in value.items()}
    return value
