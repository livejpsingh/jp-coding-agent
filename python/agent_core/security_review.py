"""Pro-level AST + Regex OWASP Top 10 / ASVS 5.0 security scanner emitting SARIF 2.1.0."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .llm_security import check_python_imports, scan_prompt_injection
from .models import SecurityFinding, SecurityReport, SecuritySeverity
from .security_guards import assert_workspace_path_allowed


@dataclass(frozen=True)
class SecurityRule:
    id: str
    name: str
    owasp_category: str
    cwe_id: str
    severity: SecuritySeverity
    pattern: re.Pattern[str]
    impact: str
    remediation: str


REGEX_RULES: tuple[SecurityRule, ...] = (
    SecurityRule(
        id="SEC-001",
        name="Hardcoded Secret or API Key",
        owasp_category="A07:2021 Identification and Authentication Failures / ASVS V2",
        cwe_id="CWE-798",
        severity=SecuritySeverity.CRITICAL,
        pattern=re.compile(
            r"(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
            re.IGNORECASE,
        ),
        impact="Credentials committed to source code can be extracted and abused.",
        remediation="Move credentials to VS Code SecretStorage or environment variables.",
    ),
    SecurityRule(
        id="SEC-002",
        name="Dynamic Code Execution (eval / new Function / exec)",
        owasp_category="A03:2021 Injection / ASVS V5",
        cwe_id="CWE-95",
        severity=SecuritySeverity.HIGH,
        pattern=re.compile(r"\b(?:eval|exec|new\s+Function)\s*\("),
        impact="Untrusted input reaching dynamic execution enables arbitrary code execution.",
        remediation="Replace eval/exec/new Function with safe parsing or explicit dispatch.",
    ),
    SecurityRule(
        id="SEC-003",
        name="Potential SQL String Interpolation",
        owasp_category="A03:2021 Injection / ASVS V5.3",
        cwe_id="CWE-89",
        severity=SecuritySeverity.HIGH,
        pattern=re.compile(
            r"(?:SELECT|INSERT|UPDATE|DELETE)\s+.*(?:\$\{[^}]+\}|\{[^}]+\})", re.IGNORECASE
        ),
        impact="Interpolating variables into SQL queries risks SQL injection.",
        remediation="Use parameterized queries or prepared statements.",
    ),
    SecurityRule(
        id="SEC-004",
        name="Insecure HTTP Endpoint",
        owasp_category="A02:2021 Cryptographic Failures / ASVS V9",
        cwe_id="CWE-319",
        severity=SecuritySeverity.MEDIUM,
        pattern=re.compile(
            r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[a-zA-Z0-9.-]+", re.IGNORECASE
        ),
        impact="Cleartext HTTP traffic exposes data in transit to interception.",
        remediation="Use HTTPS with TLS 1.2+ for non-local endpoints.",
    ),
    SecurityRule(
        id="SEC-005",
        name="Unsafe innerHTML Assignment",
        owasp_category="A03:2021 Injection (XSS) / ASVS V5.3",
        cwe_id="CWE-79",
        severity=SecuritySeverity.MEDIUM,
        pattern=re.compile(r"\.innerHTML\s*="),
        impact="Assigning unsanitized HTML to innerHTML can lead to Cross-Site Scripting.",
        remediation="Use textContent or a vetted HTML sanitizer.",
    ),
    SecurityRule(
        id="SEC-006",
        name="Debug Console Logging",
        owasp_category="A09:2021 Security Logging and Monitoring Failures",
        cwe_id="CWE-532",
        severity=SecuritySeverity.LOW,
        pattern=re.compile(r"\bconsole\.debug\("),
        impact="Verbose debug logs may leak internal state in production.",
        remediation="Remove console.debug or route through a redacted logger.",
    ),
)


def _scan_python_ast(rel_path: str, content: str) -> list[SecurityFinding]:
    """Deep AST inspection for Python files (shell=True, pickle.loads, subprocess, eval/exec)."""
    findings: list[SecurityFinding] = []
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return findings

    lines = content.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = _resolve_call_name(node.func)
            lineno = getattr(node, "lineno", 1)
            line_text = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else func_name

            if func_name in {"eval", "exec"}:
                findings.append(
                    SecurityFinding(
                        id="PY-AST-001",
                        file=rel_path,
                        line=lineno,
                        owasp_category="A03:2021 Injection / ASVS V5",
                        cwe_id="CWE-95",
                        severity=SecuritySeverity.HIGH,
                        evidence=line_text[:120],
                        impact=f"Calling {func_name}() can execute arbitrary Python code.",
                        remediation="Use ast.literal_eval() or explicit dispatch instead.",
                    )
                )
            elif func_name == "pickle.loads" or func_name == "pickle.load":
                findings.append(
                    SecurityFinding(
                        id="PY-AST-002",
                        file=rel_path,
                        line=lineno,
                        owasp_category="A08:2021 Software and Data Integrity Failures",
                        cwe_id="CWE-502",
                        severity=SecuritySeverity.HIGH,
                        evidence=line_text[:120],
                        impact=(
                            "Deserializing untrusted pickle data leads to remote code execution."
                        ),
                        remediation="Use JSON or a schema-validated format instead of pickle.",
                    )
                )
            elif func_name.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append(
                    SecurityFinding(
                        id="PY-AST-003",
                        file=rel_path,
                        line=lineno,
                        owasp_category="A03:2021 Command Injection / ASVS V5.3",
                        cwe_id="CWE-78",
                        severity=SecuritySeverity.HIGH,
                        evidence=line_text[:120],
                        impact="subprocess with shell=True exposes the command to shell injection.",
                        remediation="Pass an argument list with shell=False.",
                    )
                )
    return findings


def _resolve_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _severity_to_sarif_level(sev: SecuritySeverity) -> str:
    if sev in {SecuritySeverity.CRITICAL, SecuritySeverity.HIGH}:
        return "error"
    if sev == SecuritySeverity.MEDIUM:
        return "warning"
    return "note"


def build_sarif_log(findings: list[SecurityFinding]) -> dict[str, Any]:
    unique_rules: dict[str, SecurityFinding] = {}
    for f in findings:
        unique_rules.setdefault(f.id, f)

    return {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "jp-coding-agent-python-security",
                        "version": "0.1.0",
                        "rules": [
                            {
                                "id": f.id,
                                "name": f.owasp_category,
                                "shortDescription": {"text": f"{f.cwe_id}: {f.impact}"},
                                "properties": {"severity": f.severity.value, "cweId": f.cwe_id},
                            }
                            for f in unique_rules.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.id,
                        "level": _severity_to_sarif_level(f.severity),
                        "message": {
                            "text": (
                                f"[{f.severity.value}] {f.owasp_category} "
                                f"({f.cwe_id}): {f.remediation}"
                            )
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                        "properties": {"evidence": f.evidence, "severity": f.severity.value},
                    }
                    for f in findings
                ],
            }
        ],
    }


def run_security_review(
    repository_root: str | Path,
    target_files: list[str],
    scan_type: str = "full",
) -> SecurityReport:
    root = Path(repository_root).resolve()
    findings: list[SecurityFinding] = []
    seen_keys: set[tuple[str, int, str]] = set()

    for rel in target_files:
        try:
            resolved = assert_workspace_path_allowed(root, rel)
        except ValueError:
            continue
        if not resolved.is_file():
            continue
        try:
            content = resolved.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if resolved.suffix == ".py":
            for f in _scan_python_ast(rel, content):
                key = (f.file, f.line, f.id)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(f)
            for f in check_python_imports(resolved, workspace_root=root):
                key = (f.file, f.line, f.id)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(f)

        for f in scan_prompt_injection(content, source=rel):
            key = (f.file, f.line, f.id)
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(f)

        for idx, line in enumerate(content.splitlines(), start=1):
            for rule in REGEX_RULES:
                if rule.pattern.search(line):
                    key = (rel, idx, rule.id)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        findings.append(
                            SecurityFinding(
                                id=rule.id,
                                file=rel,
                                line=idx,
                                owasp_category=rule.owasp_category,
                                cwe_id=rule.cwe_id,
                                severity=rule.severity,
                                evidence=line.strip()[:120],
                                impact=rule.impact,
                                remediation=rule.remediation,
                            )
                        )

    sarif = build_sarif_log(findings)
    blocked = any(
        f.severity in {SecuritySeverity.CRITICAL, SecuritySeverity.HIGH} for f in findings
    )
    requires_medium = any(
        f.severity == SecuritySeverity.MEDIUM and not f.acknowledged for f in findings
    )
    return SecurityReport(
        scan_type=scan_type,
        timestamp=datetime.now(UTC).isoformat(),
        findings=findings,
        sarif=sarif,
        blocked=blocked,
        requires_medium_acknowledgment=requires_medium,
    )
