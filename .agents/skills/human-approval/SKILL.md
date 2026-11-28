---
name: human-approval
description: Present diff, test evidence, security findings, and migrations for explicit human confirmation.
---
# Human Approval Skill

- **Trigger Conditions**: `FINAL_APPROVAL_GATE` phase.
- **Required Inputs**: `WorkflowState` with `gateResults`, `securityReport`, `changedFiles`.
- **Allowed Tools & Permissions**: `workspace.read`, `git.diff`, `git.status`, `sarif.parse`, `human.approve`. Denied: `workspace.write`, `git.commit`.
- **Expected Output Schema**: `HumanDecision` (`confirmed: true` only when `confirmationInput === featureId`).
- **Validation Logic**: Block approval if `securityReport.blocked` is true, required gates failed, Medium findings are unacknowledged, or migrations are unapproved.
- **Failure & Escalation**: Pause at `FINAL_APPROVAL_GATE` until human submits decision.
- **Example Invocation**: `@delivery /approve` or `Delivery Agent: Open Human Approval Gate`
