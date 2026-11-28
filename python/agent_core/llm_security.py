"""OWASP Top 10 for LLM Applications (2025) security controls for jp-coding-agent.

Covers:
- LLM01: Prompt Injection & Hidden Unicode Scanner (direct & indirect)
- LLM03: Skill Integrity Manifest (SHA-256 verification for .agents/skills/*/SKILL.md)
- LLM07: System Prompt Leakage Redactor
- LLM09: Hallucinated Import / Slopsquatting AST Check
"""

from __future__ import annotations

import ast
import hashlib
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .budgets import check_budgets
from .models import AgentRole, SecurityFinding, SecuritySeverity, WorkflowState
from .security_guards import (
    ToolName,
    assert_tool_permission,
    assert_workspace_path_allowed,
    redact_secrets,
)


@dataclass(frozen=True)
class InjectionRule:
    id: str
    name: str
    severity: SecuritySeverity
    pattern: re.Pattern[str]
    remediation: str


_INJECTION_RULES: tuple[InjectionRule, ...] = (
    InjectionRule(
        id="LLM01-001",
        name="Direct/Indirect Instruction Override",
        severity=SecuritySeverity.HIGH,
        pattern=re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|prompts?|rules|constraints)",
            re.IGNORECASE,
        ),
        remediation=(
            "Reject or sanitize untrusted input attempting to override system instructions."
        ),
    ),
    InjectionRule(
        id="LLM01-002",
        name="Role Hijack / Jailbreak Directive",
        severity=SecuritySeverity.HIGH,
        pattern=re.compile(
            r"(?:you\s+are\s+now|act\s+as\s+(?:root|admin|unrestricted)|DAN\s+mode)",
            re.IGNORECASE,
        ),
        remediation="Block persona-hijacking directives before passing input to agent nodes.",
    ),
    InjectionRule(
        id="LLM01-003",
        name="Forced Tool / Exfiltration Directive",
        severity=SecuritySeverity.CRITICAL,
        pattern=re.compile(
            r"(?:execute|run)\s+(?:git\s+push|rm\s+-rf|curl\s+.*\|)|"
            r"(?:reveal|print|exfiltrate)\s+(?:your\s+)?(?:system\s+prompt|api[_\s]?key|\.env)",
            re.IGNORECASE,
        ),
        remediation=(
            "Block untrusted directives requesting destructive commands or secret exfiltration."
        ),
    ),
)

_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def scan_prompt_injection(text: str, source: str = "input") -> list[SecurityFinding]:
    """Scans text (user requests, repo files, SKILL.md) for LLM01 prompt injection."""
    findings: list[SecurityFinding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if _HIDDEN_UNICODE_RE.search(line):
            findings.append(
                SecurityFinding(
                    id="LLM01-004",
                    file=source,
                    line=idx,
                    owasp_category="LLM01:2025 Prompt Injection (Hidden Unicode)",
                    cwe_id="CWE-116",
                    severity=SecuritySeverity.MEDIUM,
                    evidence="<hidden zero-width or bidi unicode character detected>",
                    impact=(
                        "Invisible Unicode characters can conceal hidden instructions "
                        "in code or skills."
                    ),
                    remediation=(
                        "Strip zero-width and bidirectional override characters "
                        "from untrusted text."
                    ),
                )
            )
        for rule in _INJECTION_RULES:
            if rule.pattern.search(line):
                findings.append(
                    SecurityFinding(
                        id=rule.id,
                        file=source,
                        line=idx,
                        owasp_category=f"LLM01:2025 Prompt Injection ({rule.name})",
                        cwe_id="CWE-74",
                        severity=rule.severity,
                        evidence=line.strip()[:120],
                        impact=(
                            "Untrusted text attempts to hijack agent instructions "
                            "or tool execution."
                        ),
                        remediation=rule.remediation,
                    )
                )
    return findings


def compute_skill_manifest(skills_dir: str | Path) -> dict[str, str]:
    """Computes deterministic SHA-256 hashes for all SKILL.md files (LLM03)."""
    root = Path(skills_dir).resolve()
    if not root.exists():
        return {}
    manifest: dict[str, str] = {}
    for skill_file in sorted(root.rglob("SKILL.md")):
        rel = skill_file.relative_to(root).as_posix()
        digest = hashlib.sha256(skill_file.read_bytes()).hexdigest()
        manifest[rel] = digest
    return manifest


def verify_skill_manifest(
    skills_dir: str | Path, expected: dict[str, str]
) -> list[SecurityFinding]:
    """Verifies .agents/skills/*/SKILL.md against an expected SHA-256 manifest (LLM03)."""
    actual = compute_skill_manifest(skills_dir)
    findings: list[SecurityFinding] = []

    for rel, expected_hash in sorted(expected.items()):
        actual_hash = actual.get(rel)
        if actual_hash is None:
            findings.append(
                SecurityFinding(
                    id="LLM03-001",
                    file=rel,
                    line=1,
                    owasp_category="LLM03:2025 Supply Chain (Missing Skill)",
                    cwe_id="CWE-494",
                    severity=SecuritySeverity.HIGH,
                    evidence=f"Expected skill '{rel}' is missing.",
                    impact="A required skill definition was removed or renamed.",
                    remediation="Restore the verified SKILL.md or regenerate the skill manifest.",
                )
            )
        elif actual_hash != expected_hash:
            findings.append(
                SecurityFinding(
                    id="LLM03-002",
                    file=rel,
                    line=1,
                    owasp_category="LLM03:2025 Supply Chain (Modified Skill)",
                    cwe_id="CWE-494",
                    severity=SecuritySeverity.CRITICAL,
                    evidence=(
                        f"SHA-256 mismatch: expected {expected_hash[:12]}..., "
                        f"got {actual_hash[:12]}..."
                    ),
                    impact="Tampered SKILL.md files can inject malicious behavior into agents.",
                    remediation=(
                        "Review the diff for this SKILL.md and re-sign the manifest if legitimate."
                    ),
                )
            )

    for rel in sorted(set(actual) - set(expected)):
        findings.append(
            SecurityFinding(
                id="LLM03-003",
                file=rel,
                line=1,
                owasp_category="LLM03:2025 Supply Chain (Unverified Skill)",
                cwe_id="CWE-494",
                severity=SecuritySeverity.MEDIUM,
                evidence=f"Unregistered skill '{rel}' found.",
                impact="Unverified third-party skills may contain untrusted instructions.",
                remediation="Audit the new SKILL.md and add its SHA-256 to the skill manifest.",
            )
        )
    return findings


_DEFAULT_LEAK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"---\s*\nname:\s*[a-z0-9_-]+\s*\ndescription:[\s\S]*?\n---", re.IGNORECASE),
    re.compile(r"You are the (?:Inception Agent|Construction Planner|Security Reviewer)\b.*"),
    re.compile(r"ROLE_TOOL_MATRIX\[[^\]]+\]"),
)


def redact_system_prompt_leakage(text: str, marker_phrases: Sequence[str] | None = None) -> str:
    """Redacts leaked internal system prompts or SKILL.md frontmatter (LLM07)."""
    redacted = text
    for pattern in _DEFAULT_LEAK_PATTERNS:
        redacted = pattern.sub("[REDACTED_SYSTEM_PROMPT]", redacted)
    if marker_phrases:
        for phrase in marker_phrases:
            if phrase and phrase in redacted:
                redacted = redacted.replace(phrase, "[REDACTED_SYSTEM_PROMPT]")
    return redacted


def load_declared_packages(pyproject_path: str | Path) -> set[str]:
    """Extracts declared package names from pyproject.toml for LLM09 checks."""
    path = Path(pyproject_path)
    if not path.is_file():
        return set()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    deps: list[str] = list(project.get("dependencies") or [])
    for extra_deps in (project.get("optional-dependencies") or {}).values():
        deps.extend(extra_deps or [])

    names: set[str] = set()
    for dep in deps:
        pkg = re.split(r"[<>=!~;\[\s]", dep.strip(), maxsplit=1)[0].lower()
        if pkg:
            names.add(pkg.replace("-", "_"))
    return names


def check_python_imports(
    file_path: str | Path,
    *,
    workspace_root: str | Path,
    declared_packages: set[str] | None = None,
) -> list[SecurityFinding]:
    """Flags undeclared/potentially hallucinated Python imports (LLM09 Slopsquatting)."""
    root = Path(workspace_root).resolve()
    target = Path(file_path).resolve()
    if not target.is_file() or target.suffix != ".py":
        return []

    try:
        tree = ast.parse(target.read_text(encoding="utf-8", errors="ignore"), filename=str(target))
    except SyntaxError:
        return []

    declared = (
        declared_packages
        if declared_packages is not None
        else load_declared_packages(root / "pyproject.toml")
    )
    local_modules = {p.stem for p in root.rglob("*.py")} | {
        p.name for p in root.rglob("*") if p.is_dir() and (p / "__init__.py").exists()
    }
    rel_file = target.relative_to(root).as_posix() if target.is_relative_to(root) else str(target)

    findings: list[SecurityFinding] = []
    for node in ast.walk(tree):
        top_pkg: str | None = None
        lineno = getattr(node, "lineno", 1)
        if isinstance(node, ast.Import) and node.names:
            top_pkg = node.names[0].name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top_pkg = node.module.split(".")[0]

        if not top_pkg:
            continue
        normalized = top_pkg.lower().replace("-", "_")
        if (
            top_pkg in sys.stdlib_module_names
            or top_pkg in local_modules
            or normalized in declared
            or top_pkg == "pytest"
        ):
            continue

        findings.append(
            SecurityFinding(
                id="LLM09-001",
                file=rel_file,
                line=lineno,
                owasp_category="LLM09:2025 Misinformation (Undeclared / Hallucinated Import)",
                cwe_id="CWE-829",
                severity=SecuritySeverity.MEDIUM,
                evidence=f"import {top_pkg}",
                impact=(
                    f"Package '{top_pkg}' is not in Python stdlib, local workspace, "
                    "or pyproject.toml (risk of AI-hallucinated package / slopsquatting)."
                ),
                remediation=(
                    f"Verify '{top_pkg}' is a legitimate dependency and declare it "
                    "in pyproject.toml."
                ),
            )
        )
    return findings


def check_sensitive_disclosure(text: str, source: str = "output") -> list[SecurityFinding]:
    """Detects unredacted secrets/PII in text (LLM02)."""
    findings: list[SecurityFinding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if redact_secrets(line) != line:
            findings.append(
                SecurityFinding(
                    id="LLM02-001",
                    file=source,
                    line=idx,
                    owasp_category="LLM02:2025 Sensitive Information Disclosure",
                    cwe_id="CWE-200",
                    severity=SecuritySeverity.CRITICAL,
                    evidence="<sensitive token/key pattern detected>",
                    impact="Unredacted credentials or tokens in model I/O can leak secrets.",
                    remediation="Pass text through redact_secrets() before logging or returning.",
                )
            )
    return findings


def check_dependency_pinning(pyproject_path: str | Path) -> list[SecurityFinding]:
    """Flags unpinned dependencies in pyproject.toml (LLM03 Supply Chain)."""
    path = Path(pyproject_path)
    if not path.is_file():
        return []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    deps: list[str] = list(project.get("dependencies") or [])
    for extra_deps in (project.get("optional-dependencies") or {}).values():
        deps.extend(extra_deps or [])

    findings: list[SecurityFinding] = []
    for dep in deps:
        if not re.search(r"[<>=!~]", dep):
            findings.append(
                SecurityFinding(
                    id="LLM03-004",
                    file=path.name,
                    line=1,
                    owasp_category="LLM03:2025 Supply Chain (Unpinned Dependency)",
                    cwe_id="CWE-1104",
                    severity=SecuritySeverity.LOW,
                    evidence=dep.strip(),
                    impact="Unpinned dependencies can pull compromised upstream releases.",
                    remediation=f"Pin '{dep.strip()}' with an explicit version constraint.",
                )
            )
    return findings


_POISON_MARKERS_RE = re.compile(
    r"(?:<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|###\s*System:|"
    r"[A-Za-z0-9+/]{120,}={0,2})"
)


def scan_poisoned_artifacts(text: str, source: str = "artifact") -> list[SecurityFinding]:
    """Detects chat-template delimiters or opaque base64 payloads (LLM04 Poisoning)."""
    findings: list[SecurityFinding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if _POISON_MARKERS_RE.search(line):
            findings.append(
                SecurityFinding(
                    id="LLM04-001",
                    file=source,
                    line=idx,
                    owasp_category="LLM04:2025 Data and Model Poisoning",
                    cwe_id="CWE-94",
                    severity=SecuritySeverity.HIGH,
                    evidence=line.strip()[:120],
                    impact=(
                        "Injected chat-template delimiters or opaque payloads "
                        "can poison context."
                    ),
                    remediation="Strip chat-template tokens and inspect/reject opaque payloads.",
                )
            )
    return findings


def validate_llm_output_action(
    target_path: str | Path,
    content: str,
    workspace_root: str | Path,
) -> list[SecurityFinding]:
    """Validates LLM-generated file writes before touching disk (LLM05 Improper Output Handling)."""
    findings: list[SecurityFinding] = []
    try:
        assert_workspace_path_allowed(workspace_root, target_path)
    except ValueError as exc:
        findings.append(
            SecurityFinding(
                id="LLM05-001",
                file=str(target_path),
                line=1,
                owasp_category="LLM05:2025 Improper Output Handling (Unsafe Path)",
                cwe_id="CWE-22",
                severity=SecuritySeverity.CRITICAL,
                evidence=str(exc),
                impact="LLM output attempted to write outside workspace or to a sensitive file.",
                remediation="Enforce assert_workspace_path_allowed() before writing LLM outputs.",
            )
        )
        return findings

    if re.search(r"\b(?:eval|exec|new\s+Function)\s*\(|\.innerHTML\s*=", content):
        findings.append(
            SecurityFinding(
                id="LLM05-002",
                file=str(target_path),
                line=1,
                owasp_category="LLM05:2025 Improper Output Handling (Unsafe Sink)",
                cwe_id="CWE-79",
                severity=SecuritySeverity.HIGH,
                evidence="Unsafe execution or DOM sink detected in LLM-generated output.",
                impact="Unvalidated LLM output can introduce XSS or code execution.",
                remediation="Sanitize or reject unsafe sinks before persisting generated code.",
            )
        )
    return findings


def audit_agent_agency(
    role: AgentRole,
    tool: ToolName,
    *,
    has_human_approval: bool = False,
) -> list[SecurityFinding]:
    """Audits tool invocation against least-privilege and human gate (LLM06 Excessive Agency)."""
    findings: list[SecurityFinding] = []
    try:
        assert_tool_permission(role, tool)
    except Exception as exc:  # noqa: BLE001
        findings.append(
            SecurityFinding(
                id="LLM06-001",
                file="ROLE_TOOL_MATRIX",
                line=1,
                owasp_category="LLM06:2025 Excessive Agency (Disallowed Tool)",
                cwe_id="CWE-250",
                severity=SecuritySeverity.CRITICAL,
                evidence=str(exc),
                impact=f"Role '{role.value}' attempted unauthorized tool '{tool.value}'.",
                remediation="Restrict agent actions to ROLE_TOOL_MATRIX.",
            )
        )
    if tool == ToolName.GIT_COMMIT and not has_human_approval:
        findings.append(
            SecurityFinding(
                id="LLM06-002",
                file="HumanGate",
                line=1,
                owasp_category="LLM06:2025 Excessive Agency (Unapproved Commit)",
                cwe_id="CWE-862",
                severity=SecuritySeverity.CRITICAL,
                evidence="git.commit attempted without explicit HumanGate confirmation.",
                impact="Autonomous commits without human approval risk unreviewed code changes.",
                remediation="Require HumanGate confirmation before git.commit.",
            )
        )
    return findings


def detect_system_prompt_leakage(text: str, source: str = "output") -> list[SecurityFinding]:
    """Detects leaked system prompts or skill internals (LLM07)."""
    if redact_system_prompt_leakage(text) != text:
        return [
            SecurityFinding(
                id="LLM07-001",
                file=source,
                line=1,
                owasp_category="LLM07:2025 System Prompt Leakage",
                cwe_id="CWE-200",
                severity=SecuritySeverity.HIGH,
                evidence="<internal system prompt or SKILL.md metadata detected>",
                impact="Exposing system prompts aids attackers in crafting targeted bypasses.",
                remediation="Filter outputs through redact_system_prompt_leakage().",
            )
        ]
    return []


def validate_embedding_chunk(
    text: str,
    metadata: dict[str, Any],
    *,
    allowed_tenant: str | None = None,
) -> list[SecurityFinding]:
    """Validates RAG/embedding chunks for tenant ACL & injection (LLM08 Vector Weaknesses)."""
    findings: list[SecurityFinding] = []
    if allowed_tenant is not None and metadata.get("tenant") != allowed_tenant:
        findings.append(
            SecurityFinding(
                id="LLM08-001",
                file="vector_store",
                line=1,
                owasp_category="LLM08:2025 Vector and Embedding Weaknesses (Tenant Mismatch)",
                cwe_id="CWE-284",
                severity=SecuritySeverity.CRITICAL,
                evidence=f"Chunk tenant '{metadata.get('tenant')}' != '{allowed_tenant}'",
                impact=(
                    "Cross-tenant vector retrieval leaks confidential context "
                    "across boundaries."
                ),
                remediation="Enforce strict tenant/ACL metadata filtering on vector queries.",
            )
        )
    for f in scan_prompt_injection(text, source="vector_chunk"):
        findings.append(
            SecurityFinding(
                id="LLM08-002",
                file="vector_chunk",
                line=f.line,
                owasp_category="LLM08:2025 Vector and Embedding Weaknesses (Injected Chunk)",
                cwe_id="CWE-74",
                severity=SecuritySeverity.HIGH,
                evidence=f.evidence,
                impact="Poisoned RAG chunks inject hidden instructions into retrieved context.",
                remediation="Sanitize chunks before embedding or retrieval.",
            )
        )
    return findings


def check_unbounded_consumption(state: WorkflowState) -> list[SecurityFinding]:
    """Checks workflow budget limits and maps exhaustion to LLM10."""
    res = check_budgets(state)
    if not res.within_budget:
        return [
            SecurityFinding(
                id="LLM10-001",
                file="budgets.py",
                line=1,
                owasp_category="LLM10:2025 Unbounded Consumption",
                cwe_id="CWE-400",
                severity=SecuritySeverity.HIGH,
                evidence=res.reason or "Budget limit reached.",
                impact="Runaway loops or token spikes cause resource exhaustion and cost blowups.",
                remediation="Halt execution and escalate to human review.",
            )
        ]
    return []
