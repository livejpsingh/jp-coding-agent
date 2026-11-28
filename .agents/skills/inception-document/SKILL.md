---
name: inception-document
description: Convert a feature request into a construction-ready inception specification and JSON artifact.
---
# Inception Document Skill

- **Trigger Conditions**: New feature request at `INCEPTION` phase.
- **Required Inputs**: `featureId`, `request`, `repositoryRoot`, `branch`.
- **Allowed Tools & Permissions**: `workspace.read`, `workspace.search`, `workspace.write` (`.inception-agent/artifacts/`), `git.status`, `git.log`.
- **Expected Output Schema**: `InceptionDocument` (`inception-{featureId}.md` and `inception-{featureId}.json`).
- **Validation Logic**: Every `unresolvedQuestions[]` entry must be `RESOLVED` or `APPROVED_ASSUMPTION` before `CLARIFICATION_GATE` passes.
- **Failure & Escalation**: Pause at `CLARIFICATION_GATE` -> `ESCALATED` with `humanCanUnblock: true` if any question remains `UNRESOLVED`.
- **Example Invocation**: `@delivery /start Add rate limiting to /api/orders`
