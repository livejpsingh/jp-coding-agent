---
name: owasp-security-review
description: Read-only OWASP Top 10 / ASVS 5.0 security audit producing SARIF 2.1.0 JSON.
---
# OWASP Security Review Skill

- **Trigger Conditions**: `SECURITY_REVIEW` phase after validation gates pass.
- **Required Inputs**: `changedFiles[]`, `repositoryRoot`.
- **Allowed Tools & Permissions**: `workspace.read`, `workspace.search`, `git.diff`, `security.scan`, `sarif.parse`, `security.approve`. Denied: `workspace.write`, `git.commit`.
- **Expected Output Schema**: `SecurityReport` + `.inception-agent/reports/security-{featureId}.sarif.json` (SARIF 2.1.0).
- **Validation Logic**: `CRITICAL` or `HIGH` findings set `blocked: true` and return to `BACKEND_IMPLEMENTATION`. `MEDIUM` findings require explicit human acknowledgment.
- **Failure & Escalation**: Escalate if `CRITICAL`/`HIGH` findings persist after `maxGateRetries`.
- **Example Invocation**: Invoked automatically at `SECURITY_REVIEW` phase.
