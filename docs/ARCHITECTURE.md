# Architecture — jp-coding-agent

`jp-coding-agent` is a pure-**Python** (`>=3.11`), stateful multi-agent orchestration engine that takes a feature request through inception, construction planning, implementation, automated verification, AST + OWASP security auditing, and human-gated Git commit.

---

## 1. Design Principles

1. **Explicit State Machine over Ad-Hoc Loops**: Every phase is a registered async node in `WorkflowGraph` (`python/agent_core/graph.py`), with deterministic transitions, cancellation checks (`asyncio.Event`), and budget enforcement before each step.
2. **Checkpoint-First Durability**: `CheckpointStore` (`python/agent_core/checkpoint.py`) persists redacted workflow state after every transition so workflows can pause at human gates, recover from failures, or export audit evidence.
3. **Least-Privilege Execution**: Every tool invocation passes through `AuditedToolExecutor` (`python/agent_core/orchestrator.py`), which enforces `ROLE_TOOL_MATRIX` (`python/agent_core/security_guards.py`), validates workspace paths, blocks dangerous shell/SQL patterns, redacts secrets, and appends an `AuditEntry`.
4. **Human-in-the-Loop Safety**: No commit occurs without explicit human confirmation (`confirmation_input == feature_id`). Unrelated dirty files in the repository are preserved, and `git push` is never executed automatically.
5. **Zero-Friction Core with Optional Pro Stack**: Runs out of the box on Python 3.11+ standard library, with seamless support for `langgraph`, `langchain-core`, `pydantic`, `fastapi`, `uvicorn`, and `mcp` via `pip install -e ".[full]"`.

---

## 2. High-Level System Overview

```text
+-----------------------------------------------------------------------+
|                     Interfaces & Transports                           |
|   CLI (cli.py)  |  JSON-RPC 2.0 stdio (server.py)  |  FastAPI (/rpc)  |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|              DeliveryOrchestrator (orchestrator.py)                   |
|  +-----------------------+  +------------------+  +----------------+  |
|  | WorkflowGraph         |  | CheckpointStore  |  | Budget Guards  |  |
|  | (LangGraph-compatible)|  | (.inception-agent|  | (iterations,   |  |
|  |                       |  |  checkpoints/)   |  |  tokens, time) |  |
|  +-----------------------+  +------------------+  +----------------+  |
+-----------------------------------+-----------------------------------+
                                    |
          +-------------------------+-------------------------+
          v                         v                         v
+-------------------+   +-----------------------+   +-------------------+
| Quality & Security|   | AuditedToolExecutor   |   | WorkspaceMcpServer|
| - AST + Regex     |-->| - ROLE_TOOL_MATRIX    |   | - workspace.read  |
|   OWASP Scanner   |   | - Path allow/deny     |   | - workspace.search|
| - SARIF 2.1.0     |   | - Shell/SQL guards    |   | - sarif.parse     |
| - Validation Gates|   | - Secret redaction    |   +-------------------+
+-------------------+   +-----------------------+
```

---

## 3. Workflow State Machine

`DeliveryOrchestrator` (`python/agent_core/orchestrator.py`) registers async node handlers on `WorkflowGraph` (`python/agent_core/graph.py`) for each `WorkflowPhase` defined in `python/agent_core/models.py`.

### Phase Flow

```mermaid
flowchart TD
    RECEIVE_REQUEST --> INCEPTION
    INCEPTION --> CLARIFICATION_GATE
    CLARIFICATION_GATE -->|Unresolved questions| ESCALATED
    CLARIFICATION_GATE -->|All resolved| CONSTRUCTION_PLAN

    CONSTRUCTION_PLAN --> BACKEND_IMPLEMENTATION
    BACKEND_IMPLEMENTATION --> FRONTEND_IMPLEMENTATION
    FRONTEND_IMPLEMENTATION --> INCREMENTAL_VALIDATION

    INCREMENTAL_VALIDATION -->|Required gate failed| BACKEND_IMPLEMENTATION
    INCREMENTAL_VALIDATION -->|Retry budget exhausted| ESCALATED
    INCREMENTAL_VALIDATION -->|All required gates pass| SECURITY_REVIEW

    SECURITY_REVIEW -->|CRITICAL/HIGH findings| BACKEND_IMPLEMENTATION
    SECURITY_REVIEW -->|Retry budget exhausted| ESCALATED
    SECURITY_REVIEW -->|No blocking findings| FINAL_APPROVAL_GATE

    FINAL_APPROVAL_GATE -->|No decision yet| ESCALATED
    FINAL_APPROVAL_GATE -->|request_changes| CONSTRUCTION_PLAN
    FINAL_APPROVAL_GATE -->|reject| REJECTED
    FINAL_APPROVAL_GATE -->|abort| ABORTED
    FINAL_APPROVAL_GATE -->|approve_and_commit / acknowledge_medium_and_approve| COMMIT

    COMMIT --> RELEASE_PREPARATION
    RELEASE_PREPARATION --> COMPLETED
```

### Terminal & Pause Semantics

- **Terminal phases**: `COMPLETED`, `ESCALATED`, `CANCELLED`, `REJECTED`, `ABORTED`.
- **Pause before gate**: `WorkflowGraph.run()` accepts `stop_before_phases={WorkflowPhase.FINAL_APPROVAL_GATE}` so the workflow pauses cleanly before the Human Approval Gate without entering `ESCALATED`.
- **Cancellation**: Controlled via `asyncio.Event`; sets `cancelled=True`, transitions to `CANCELLED`, and saves a checkpoint.
- **Resume**: `DeliveryOrchestrator.resume(workflow_id)` loads `<workflow_id>.latest.json` from `CheckpointStore`, clears `cancelled` and `escalation`, and resumes execution from the saved `phase`.

---

## 4. Security, Permissions & Guardrails

### Role-Based Tool Matrix (`python/agent_core/security_guards.py`)

`AuditedToolExecutor.execute()` calls `assert_tool_permission(role, tool)` before running any operation:

| Role | Allowed Tools |
| :--- | :--- |
| `orchestrator` | `workspace.read`, `workspace.search`, `git.status`, `git.diff`, `git.log`, `checkpoint.save`, `checkpoint.load` |
| `inception` | `workspace.read`, `workspace.search`, `workspace.write`, `git.status`, `git.log` |
| `planner` | `workspace.read`, `workspace.search`, `workspace.write` |
| `backend-coder` | `workspace.read`, `workspace.search`, `workspace.write`, `build.run`, `test.run`, `db.ephemeral_migrate` |
| `frontend-integrator` | `workspace.read`, `workspace.search`, `workspace.write`, `build.run`, `test.run`, `playwright.run`, `lighthouse.run` |
| `qa-validator` | `workspace.read`, `workspace.search`, `build.run`, `test.run`, `playwright.run`, `lighthouse.run`, `db.ephemeral_migrate` |
| `security-reviewer` | `workspace.read`, `workspace.search`, `git.diff`, `security.scan`, `sarif.parse`, `security.approve` |
| `human-gate` | `workspace.read`, `git.diff`, `git.status`, `sarif.parse`, `human.approve` |
| `git-release` | `workspace.read`, `git.status`, `git.diff`, `git.log`, `git.branch`, `git.commit` |

### Path, Command & SQL Guards

- **Path allow/deny (`assert_workspace_path_allowed`)**: Blocks traversal outside `repository_root` and denies access to `.env*`, `.git/`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, and `secrets.(json|ya?ml|toml)`.
- **Shell command validation (`validate_shell_command`)**: Blocks empty commands and dangerous patterns (`rm -rf /`, `git push`, `git reset --hard`, `git checkout --`, `curl ... | sh|bash`, `Invoke-Expression` / `iex`).
- **SQL & ephemeral DB enforcement (`validate_migration_sql`)**: Blocks `DROP DATABASE`, `TRUNCATE DATABASE`, `xp_cmdshell`, and requires any target database URL to match an ephemeral target (`testcontainers`, `localhost`, `127.0.0.1`, `sqlite::memory:`, or `ephemeral://`).
- **Secret redaction (`redact_secrets` / `redact_object`)**: Redacts API keys, bearer tokens, and secrets before persisting checkpoints, audit logs, evidence bundles, or RPC/MCP responses.

---

## 5. Budgets, Checkpoints & Evidence

### Budget Enforcement (`python/agent_core/budgets.py`)

Before every node execution in `WorkflowGraph.run()`, `check_budgets()` verifies:

- `total_iterations < max_total_iterations` (default `20`)
- `tokens_used < max_token_budget` (default `200,000`)
- `elapsed_ms < max_execution_ms` (default `30` minutes)
- `external_tool_calls < max_external_tool_calls` (default `100`)

Exhausting any budget or retry limit (`max_task_retries=3`, `max_gate_retries=3`) transitions the workflow to `ESCALATED` with an `EscalationReport`.

### Checkpoint Storage (`python/agent_core/checkpoint.py`)

State is stored under `<repository_root>/.inception-agent/`:

- `checkpoints/<workflow_id>.latest.json` — Latest redacted `CheckpointSnapshot`
- `history/<workflow_id>-<phase>-<timestamp>.json` — Phase-by-phase transition history
- `export_evidence(workflow_id, output_path)` — Exports a redacted evidence bundle

---

## 6. AST + Regex OWASP Security Review (`python/agent_core/security_review.py`)

`run_security_review()` combines Python **AST inspection** (for `.py` files) with **OWASP Top 10 / ASVS 5.0 regex rules** and emits **SARIF 2.1.0** JSON:

| Rule ID | Severity | Detection |
| :--- | :--- | :--- |
| `PY-AST-001` | `HIGH` | Python AST `eval()` / `exec()` calls (`CWE-95`) |
| `PY-AST-002` | `HIGH` | Python AST `pickle.load()` / `pickle.loads()` (`CWE-502`) |
| `PY-AST-003` | `HIGH` | Python AST `subprocess.*(..., shell=True)` (`CWE-78`) |
| `SEC-001` | `CRITICAL` | Hardcoded secret or API key (`CWE-798`) |
| `SEC-002` | `HIGH` | Dynamic code execution `eval` / `exec` / `new Function` (`CWE-95`) |
| `SEC-003` | `HIGH` | SQL string interpolation (`CWE-89`) |
| `SEC-004` | `MEDIUM` | Insecure `http://` endpoint (`CWE-319`) |
| `SEC-005` | `MEDIUM` | Unsafe `.innerHTML =` assignment (`CWE-79`) |
| `SEC-006` | `LOW` | Debug `console.debug(` logging (`CWE-532`) |
| `LLM01-001..004` | `CRITICAL`–`MEDIUM` | OWASP LLM01 prompt injection & hidden zero-width Unicode (`CWE-74`, `CWE-116`) |
| `LLM02-001` | `CRITICAL` | OWASP LLM02 unredacted secret/PII disclosure (`CWE-200`) |
| `LLM03-001..004` | `CRITICAL`–`LOW` | OWASP LLM03 `.agents/skills/*/SKILL.md` SHA-256 integrity & unpinned dependencies (`CWE-494`, `CWE-1104`) |
| `LLM04-001` | `HIGH` | OWASP LLM04 poisoned chat-template delimiters / opaque payloads (`CWE-94`) |
| `LLM05-001..002` | `CRITICAL`–`HIGH` | OWASP LLM05 unsafe output path or code/DOM sink (`CWE-22`, `CWE-79`) |
| `LLM06-001..002` | `CRITICAL` | OWASP LLM06 excessive agency / unapproved commit (`CWE-250`, `CWE-862`) |
| `LLM07-001` | `HIGH` | OWASP LLM07 system prompt / skill metadata leakage (`CWE-200`) |
| `LLM08-001..002` | `CRITICAL`–`HIGH` | OWASP LLM08 vector tenant ACL mismatch & chunk injection (`CWE-284`, `CWE-74`) |
| `LLM09-001` | `MEDIUM` | OWASP LLM09 undeclared / hallucinated Python import check (`CWE-829`) |
| `LLM10-001` | `HIGH` | OWASP LLM10 unbounded consumption / budget exhaustion (`CWE-400`) |

---

## 7. Testing & Verification

Tests live in `python/tests/test_agent_core.py` and run via `pytest`:

```bash
python -m pytest -v
python -m ruff check python
```
