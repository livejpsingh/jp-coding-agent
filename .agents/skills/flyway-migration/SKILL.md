---
name: flyway-migration
description: Generate and validate versioned Flyway SQL migrations against ephemeral databases only.
---
# Flyway Migration Skill

- **Trigger Conditions**: `InceptionDocument.migrationProposal` is present during `BACKEND_IMPLEMENTATION`.
- **Required Inputs**: `fileName` (`V{seq}__{desc}.sql`), `sql`, `ephemeralDbUrl`.
- **Allowed Tools & Permissions**: `db.ephemeral_migrate`, `workspace.write` (`migrations/`).
- **Expected Output Schema**: Versioned `.sql` file + `testedOnEphemeralDb: true`.
- **Validation Logic**: Reject non-ephemeral DB URLs; block `DROP DATABASE` / `xp_cmdshell`; require human approval at `FINAL_APPROVAL_GATE` before commit.
- **Failure & Escalation**: Block workflow if SQL validation fails or target DB is non-ephemeral.
- **Example Invocation**: Invoked by `backend-coder` when schema changes are required.
