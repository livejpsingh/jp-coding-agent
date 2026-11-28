---
name: git-release
description: Stage and commit only feature-changed files after explicit human approval; never push automatically.
---
# Git Release Skill

- **Trigger Conditions**: `COMMIT` phase after `FINAL_APPROVAL_GATE` confirms approval.
- **Required Inputs**: `WorkflowState` with `humanDecision.confirmed === true` and `changedFiles[]`.
- **Allowed Tools & Permissions**: `workspace.read`, `git.status`, `git.diff`, `git.log`, `git.branch`, `git.commit`.
- **Expected Output Schema**: `CommitRecord` (`hash`, `message`, `branch`, `committedFiles`, `pushed: false`).
- **Validation Logic**: Refuse commit if `humanDecision.confirmed !== true`, `securityReport.blocked === true`, or `changedFiles` only contains `unrelatedDirtyFiles`.
- **Failure & Escalation**: Escalate if Git commit fails or pre-commit hooks modify files.
- **Example Invocation**: Invoked automatically at `COMMIT` phase after human approval.
