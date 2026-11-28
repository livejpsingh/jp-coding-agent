---
name: test-validator
description: Independently execute build, unit/integration tests, coverage, Lighthouse, and migration gates.
---
# Test Validator Skill

- **Trigger Conditions**: `INCREMENTAL_VALIDATION` phase.
- **Required Inputs**: `WorkflowState`, `GateThresholds`, `ValidationCommandConfig`.
- **Allowed Tools & Permissions**: `workspace.read`, `workspace.search`, `build.run`, `test.run`, `playwright.run`, `lighthouse.run`, `db.ephemeral_migrate`. Denied: `workspace.write`.
- **Expected Output Schema**: `GateResult[]` with `gateId`, `required`, `passed`, `summary`, `evidencePath`, `timestamp`, `remediationHints`.
- **Validation Logic**: Every required gate must pass with machine-verifiable evidence.
- **Failure & Escalation**: Route back to responsible implementation agent up to `maxGateRetries`, then escalate.
- **Example Invocation**: Invoked automatically at `INCREMENTAL_VALIDATION` phase.
