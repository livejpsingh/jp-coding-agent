# Prompt: Build a Multi-Agent Inception-to-Release VS Code Agent

You are a senior software architect and implementation agent. Build a reliable, extensible VS Code plugin that orchestrates a team of specialized AI agents for an end-to-end software feature delivery workflow.

Do not stop at producing a prototype. Design and implement a maintainable system that can demonstrate the complete workflow, support resume and recovery, and provide objective pass/fail quality gates.

## 1. Goal

Create a VS Code agent that accepts a feature request and coordinates these stages:

1. Inception
2. Construction planning and implementation
3. Incremental validation
4. Security review
5. Human approval
6. Commit
7. Optional release preparation

The developer must approve the final changes before any commit or push. The agent must never commit or push without explicit human confirmation.

## 2. Core Product Requirements

- Operate as a VS Code Chat Participant or equivalent VS Code agent integration.
- Use VS Code workspace context, open files, Git state, and project conventions.
- Support multiple application stacks while keeping the workflow independent of framework details.
- Use a stateful orchestration graph rather than an unbounded prompt chain.
- Persist checkpoints after every stage so the workflow can be resumed.
- Use cancellation, timeout, iteration, and token budgets.
- Escalate to a human instead of retrying indefinitely.
- Separate generation from validation.
- Run validation incrementally and again at release gates.
- Make every gate produce a machine-readable result and a human-readable summary.
- Prefer composable skills over monolithic prompts.
- Treat database schema changes as versioned artifacts that require human approval.
- Never execute database migrations autonomously.
- Never create or expose credentials, API keys, or secrets.

## 3. Recommended Architecture

Use LangGraph in Python or a directly equivalent typed state machine if the selected implementation language requires another framework.

Design the graph with explicit nodes, typed state, conditional edges, and checkpoints:

```text
Receive Request
  -> Inception
  -> Clarification Gate
  -> Construction Plan
  -> Backend Implementation
  -> Frontend Implementation
  -> Incremental Validation
  -> Security Review
  -> Final Approval Gate
  -> Commit
  -> Optional Release Preparation
```

Expected conditional paths include:

- Incomplete inception -> clarification
- Validation failure -> return to the responsible implementation agent
- Maximum iteration reached -> human escalation
- Security Critical or High finding -> block and return to implementation
- Medium finding -> require human acknowledgment
- Approval rejected -> stop or revise
- Approval approved -> commit

## 4. Model Access

Do not claim that an LLM-powered agent can operate with no model endpoint.

Implement model access using VS Code's Language Model API where available. Otherwise, support a one-time provider configuration with VS Code secret storage.

For a configured provider:

- Store credentials in VS Code secret storage, not source files.
- Allow model selection and token limits.
- Report which model/provider generated each artifact.
- Do not expose secrets in prompts, logs, diagnostics, or Git history.
- Provide a clear setup status and actionable configuration error.

## 5. Specialized Agents

### 5.1 Inception Agent

Purpose: Convert a feature request into a construction-ready specification.

Input:

- Feature request
- Repository structure
- Existing API conventions
- Existing data model
- Relevant design and coding standards

Produce:

- Feature ID
- User stories
- Acceptance criteria in Given/When/Then format
- OpenAPI 3.1 endpoint proposal when the feature adds or changes APIs
- Proposed DTO and entity changes
- Frontend component and state plan
- Proposed Flyway migration name and summary
- Test strategy
- Security and privacy considerations
- Explicit unresolved questions
- Proposed answers or justified assumptions
- Dependencies and implementation risks

Do not unlock construction until every unresolved question is marked `RESOLVED`, or a human explicitly approves the assumption/default.

Store the result as a markdown document, for example `inception-{feature-id}.md`, and a machine-readable JSON equivalent.

### 5.2 Construction Planner

Purpose: Break the approved inception document into implementation tasks.

For every task, record:

- Task ID
- Owning agent
- Requirement traceability
- Affected files
- Dependencies
- Validation command
- Acceptance criteria
- Estimated retry limit
- Stop condition

Produce a dependency-aware task plan and reject circular or unbounded task sequences.

### 5.3 Backend Microservice Coder

Purpose: Implement backend behavior from the approved inception and construction plan.

Generate or modify:

- Controllers or route handlers
- Services or use cases
- Repositories or data access code
- DTOs and request/response models
- OpenAPI annotations or schemas
- Validation logic
- Unit and integration tests
- Flyway migration SQL

Database rules:

- Generate migrations such as `V{sequence}__{description}.sql`.
- Include clear comments for compatibility and rollback considerations.
- Never execute the migration against a real database.
- Validate migrations only against an ephemeral test database, preferably with Testcontainers.
- Require human review and approval before SQL is merged or executed.

Before reporting success:

- Run the project-appropriate build and test commands.
- Fix failed tests up to the configured retry limit.
- Report exact failures, modified files, and remaining risks.

### 5.4 Frontend Integration Agent

Purpose: Connect approved API contracts to the application UI.

Generate or modify:

- Components and screens
- API clients
- Loading, empty, error, and retry states
- Type-safe API models
- State management
- Accessibility behavior
- Playwright end-to-end tests
- Unit/component tests

Before reporting success:

- Run affected component tests and E2E tests.
- Compare UI behavior with the API contract.
- Verify console errors.
- Check loading and error states.
- For the affected route, collect Lighthouse JSON and enforce objective thresholds.

Do not describe UI work as "optimized" without a report containing the required measurements.

### 5.5 QA/Validation Agent

Purpose: Independently validate implementation behavior.

Check:

- Acceptance criteria
- Unit tests
- Integration tests
- E2E tests
- API contract compatibility
- Code coverage
- Build success
- Runtime startup
- Console and application logs
- Migration test success in an ephemeral database
- Performance and accessibility thresholds

Default measurable gates should be configurable per project, for example:

- Build: pass
- Unit test suite: pass
- Line coverage: at least 80% for new or changed backend code
- Lighthouse Performance: at least 90 for affected routes
- Lighthouse Accessibility: at least 90 for affected routes
- API response target: project-specific and documented
- Playwright: pass
- No Critical or High security findings

A gate must have a stable ID, required/optional status, result, evidence path, timestamp, and remediation hints.

### 5.6 Security Review Agent

Purpose: Independently audit code changes for security defects.

The Security Review Agent must:

- Use read-only or review-focused permissions.
- Not apply fixes itself.
- Audit changes against the OWASP Top 10 and OWASP ASVS 5.0.
- Map findings to CWE IDs where applicable.
- Report file, line, OWASP category, CWE ID, severity, evidence, impact, and remediation.
- Use incremental scans for changed files and a complete scan at the final gate.
- Produce SARIF 2.1.0 JSON.
- Block the workflow for any Critical or High finding.
- Require explicit human acknowledgment for Medium findings.
- Record Low findings for visibility.

Do not allow a coding agent to approve its own security work.

### 5.7 Human Gate Coordinator

Purpose: Present a clear, auditable approval decision.

After validation and security review:

- Open a VS Code diff view.
- Summarize all agent outputs.
- Link test evidence and coverage reports.
- Link the security report.
- List all database migration files and migration risks.
- Display unresolved Medium findings and required acknowledgments.
- Require the human to type the feature ID or another configured confirmation value.
- Require an explicit approval action.

Approval options:

- Approve and commit
- Reject
- Request changes
- Acknowledge Medium findings and approve
- Abort

No commit or push may occur until explicit approval is recorded in workflow state.

## 6. Git and Release Behavior

- Detect repository status before implementation.
- Do not discard or overwrite unrelated user changes.
- Create or switch branches only with the user's permission.
- Generate a descriptive commit message tied to the feature ID.
- Before commit, show the final diff and changed-file summary.
- Commit only after the Human Gate passes.
- Never push, open a pull request, deploy, or publish a package unless separately requested and approved.
- Record commit hash and checkpoint state after a successful commit.
- If pre-commit hooks modify files, re-run relevant validation and return to the Human Gate.

## 7. Skills Model

Represent capabilities as composable skills under `.agents/skills/` or an equivalent project standard.

Each skill should contain:

- `SKILL.md`
- Trigger conditions
- Required inputs
- Allowed tools and permissions
- Expected output schema
- Validation logic
- Failure and escalation behavior
- Example invocations

Proposed initial skills:

- `inception-document`
- `construction-planner`
- `backend-coder`
- `frontend-integrator`
- `flyway-migration`
- `test-validator`
- `owasp-security-review`
- `human-approval`
- `git-release`

Keep framework-specific logic in skill instructions or adapters, not in the orchestration core.

## 8. Tool and MCP Integration

Use MCP or VS Code contributed tools for capabilities that should be isolated or audited.

Suggested tools:

- Git status/diff/log/commit
- Workspace file search and read
- File edit
- Build and test runner
- Playwright runner
- Lighthouse runner
- Security scanner
- SARIF parser
- Testcontainers database runner
- Checkpoint storage
- VS Code webview UI
- Model-provider configuration

Every external tool call must have:

- A unique action ID
- Agent identity
- Timestamp
- Parameters
- Redacted output
- Success or failure
- Duration

Enforce tool permissions by agent role. For example:

- Coder may edit source files but not approve security.
- Security Reviewer may read and report but not edit.
- Release Agent may commit only after approval.
- Migration tools may run SQL only against explicitly allowed ephemeral databases.

## 9. State and Persistence

Persist typed workflow state after each graph transition.

Minimum state fields:

```json
{
  "workflowId": "string",
  "featureId": "string",
  "phase": "string",
  "repositoryRoot": "string",
  "branch": "string",
  "request": "string",
  "inception": "object|null",
  "plan": "object|null",
  "changedFiles": ["string"],
  "gateResults": ["object"],
  "securityReport": "object|null",
  "humanDecision": "object|null",
  "commit": "object|null",
  "iterationCounts": "object",
  "budgets": "object",
  "auditTrail": ["object"]
}
```

Store resumable checkpoints separately from logs and secrets.

Support:

- Resume from the last checkpoint
- Replay a graph step
- Cancel an active workflow
- Inspect completed steps
- Export workflow evidence
- Re-run failed gates
- Reset failed workflow state only with confirmation

## 10. Budgets and Loop Prevention

Define limits before work starts.

Example defaults:

- Maximum total iterations: 10
- Maximum retries per coding task: 3
- Maximum retries per gate: 3
- Maximum feature token budget: project-configurable
- Maximum feature execution time: project-configurable
- Maximum external-tool calls: project-configurable

Stop and escalate when any limit is reached.

Before escalating, provide:

- Current phase
- Last completed step
- Failure summary
- Candidate remediation
- Commands or actions needed
- Whether a human decision can safely unblock progress

## 11. Security and Privacy

- Apply the principle of least privilege.
- Redact secrets and sensitive values from prompts and logs.
- Never add credentials to generated files.
- Avoid sending private repository content to providers unless the provider is approved for the project.
- Use workspace allow/deny lists for tools and file access.
- Validate all generated shell commands and migration SQL before execution.
- Protect approval actions from accidental or ambiguous confirmation.
- Do not let prompt text or repository content override system-level safety or tool permissions.

## 12. VS Code UX

Provide a clear workflow panel or webview with:

- Current phase
- Completed and blocked stages
- Open unresolved questions
- Human Gate controls
- Diff summary
- Test status
- Security status
- Budget usage
- Checkpoint state
- Cancel and resume controls

Integrate with:

- VS Code Explorer
- Source Control
- Problems panel
- Output channel
- Chat participant
- Diff editor
- Commands and configuration

## 13. Engineering Requirements

- Add tests for orchestration, graph routing, checkpointing, permissions, gates, and budget exhaustion.
- Test human-gate bypass prevention.
- Test resume after cancellation and process restart.
- Test security blocking behavior.
- Test database migration rules.
- Test unrelated Git change protection.
- Use typed models or schemas for agent outputs.
- Make provider integrations replaceable through interfaces.
- Avoid hard-coding one framework or language in the core orchestration.
- Document setup, configuration, extension development, packaging, and local testing.

## 14. Required Deliverables

Implement the complete system and return:

1. Architecture overview
2. Folder and module structure
3. State and graph definitions
4. Agent and skill definitions
5. Tool/MCP integration
6. VS Code Chat Participant and workflow UI
7. Human approval and Git commit implementation
8. Security and validation report schemas
9. Unit and integration tests
10. Setup and usage documentation
11. Example feature demonstration
12. Known limitations and follow-up work

Do not claim a gate passed unless its evidence is present and machine-verifiable.

## 15. Implementation Method

Work in small, verifiable increments:

1. Inspect the repository and existing conventions.
2. Define the workflow state and output schemas.
3. Implement one graph skeleton and checkpointing.
4. Implement Inception and the clarification gate.
5. Implement planning and one backend or frontend implementation skill.
6. Add validation tools and objective gates.
7. Add security review and SARIF generation.
8. Implement the Human Gate and approval state.
9. Implement protected commit behavior.
10. Add resume, cancellation, and budget handling.
11. Add VS Code UX and documentation.
12. Run the smallest relevant tests, then the broader affected suite.

At each implementation step:

- Inspect existing project patterns before editing.
- Make precise changes.
- Add focused tests for new behavior.
- Run targeted validation.
- Report what passed, what failed, and why.
- Preserve unrelated workspace changes.

## 16. Final Acceptance Criteria

The implementation is complete when:

- A feature request becomes an inception document with resolved questions.
- The construction plan is traceable to acceptance criteria.
- Backend and frontend implementation are separated from independent validation.
- Database migrations are proposed and tested only against ephemeral databases.
- Validation thresholds are measurable and machine-readable.
- Security findings block or require acknowledgment according to severity.
- The Human Gate requires explicit confirmation.
- Commit cannot occur without approval.
- No push or deployment occurs without separate approval.
- The workflow survives VS Code restarts through checkpoints.
- Cancellation and timeout stop active work safely.
- Tests cover critical routing, permission, and approval behavior.
