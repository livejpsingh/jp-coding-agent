---
name: backend-coder
description: Implement backend services, controllers, DTOs, tests, and Flyway migration proposals.
---
# Backend Coder Skill

- **Trigger Conditions**: `BACKEND_IMPLEMENTATION` phase with `backend-coder` tasks.
- **Required Inputs**: `ConstructionTask[]`, `InceptionDocument`.
- **Allowed Tools & Permissions**: `workspace.read`, `workspace.search`, `workspace.write`, `build.run`, `test.run`, `db.ephemeral_migrate`. Denied: `security.approve`, `git.commit`, `human.approve`.
- **Expected Output Schema**: `ImplementationOutput` (`files[]`, optional `migrationSql`, `notes`).
- **Validation Logic**: Enforce `assertWorkspacePathAllowed`, `checkTaskRetryBudget`, and Flyway naming `V{seq}__{desc}.sql`.
- **Failure & Escalation**: Retry up to `estimatedRetryLimit`, then escalate with exact failures and modified files.
- **Example Invocation**: Invoked automatically at `BACKEND_IMPLEMENTATION` phase.
