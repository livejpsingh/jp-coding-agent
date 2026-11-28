# jp-coding-agent

A stateful, pure-**Python** multi-agent orchestration engine (**Inception-to-Release Multi-Agent**) that drives end-to-end software feature delivery—from **Inception** and **Construction Planning** through **Implementation**, **Incremental Validation**, **AST + OWASP Security Review (SARIF 2.1.0)**, **Human Approval Gate**, and **Protected Git Commit**.

> Looking for deep technical details? Read the [Architecture Document](docs/ARCHITECTURE.md).

---

## Key Capabilities

- **LangGraph-Compatible State Machine (`python/agent_core/graph.py`, `orchestrator.py`)**: Explicit `WorkflowPhase` nodes, conditional transitions, cancellation support, and automatic redacted checkpoint persistence after every transition (`checkpoint.py`).
- **Role-Based Least Privilege (`python/agent_core/security_guards.py`)**: Enforces `ROLE_TOOL_MATRIX` per agent role (`orchestrator`, `inception`, `planner`, `backend-coder`, `frontend-integrator`, `qa-validator`, `security-reviewer`, `human-gate`, `git-release`), workspace path allow/deny rules, shell/SQL safety checks, and secret redaction.
- **Budget & Retry Guardrails (`python/agent_core/budgets.py`)**: Enforces limits on total graph iterations, per-task retries, per-gate retries, token usage, execution time, and external tool calls, escalating with a structured `EscalationReport` when exhausted.
- **Full OWASP Top 10 + LLM Top 10 (2025) Security (`python/agent_core/security_review.py`, `llm_security.py`)**: Covers Python AST risks (`eval`/`exec`, `pickle.loads`, `subprocess(..., shell=True)`), OWASP Top 10 / ASVS 5.0, and **all 10 OWASP LLM Top 10 (LLM01–LLM10)** controls—emitting **SARIF 2.1.0** JSON.
- **Human Approval Gate & Protected Git Commit (`python/agent_core/orchestrator.py`)**: Requires explicit `feature_id` confirmation before staging and committing *only* feature-changed files—preserving unrelated dirty files and never pushing automatically.
- **Workspace MCP Server & FastAPI / JSON-RPC (`python/agent_core/mcp_server.py`, `server.py`)**: Provides `workspace.read`, `workspace.search`, `sarif.parse`, JSON-RPC 2.0 `stdio` transport, and an optional FastAPI HTTP server.
- **Composable Skills (`.agents/skills/`)**: 9 modular `SKILL.md` definitions decoupled from the orchestration core.

---

## Project Structure

```text
jp-coding-agent/
├── .agents/skills/            # Modular SKILL.md definitions for each agent capability
├── docs/
│   ├── ARCHITECTURE.md        # Detailed system architecture, diagrams, and design decisions
│   └── IDE_SETUP.md           # Step-by-step setup for VS Code, IntelliJ, PyCharm, Android Studio, Cursor
├── python/
│   ├── agent_core/
│   │   ├── __init__.py        # Public package exports
│   │   ├── budgets.py         # Budget limits, retry enforcement, EscalationReport (LLM10)
│   │   ├── checkpoint.py      # Redacted CheckpointStore, history, evidence export
│   │   ├── cli.py             # CLI entrypoint (serve-stdio, serve-http, security-scan, status, skill-manifest)
│   │   ├── demo.py            # End-to-end runnable demo in an isolated temp Git repo
│   │   ├── graph.py           # LangGraph-compatible async WorkflowGraph state machine
│   │   ├── langgraph_mcp.py   # LangGraph MultiServerMCPClient adapter
│   │   ├── llm_security.py    # OWASP LLM Top 10 (2025) controls (LLM01-LLM10)
│   │   ├── mcp_server.py      # Workspace MCP tool handler (workspace.read, workspace.search, sarif.parse)
│   │   ├── mcp_stdio.py       # Standards-compliant MCP stdio server (tools, resources, prompts)
│   │   ├── models.py          # Typed StrEnum & dataclass domain models
│   │   ├── orchestrator.py    # DeliveryOrchestrator, AuditedToolExecutor, HumanGate, Git commit
│   │   ├── security_guards.py # ROLE_TOOL_MATRIX, path/shell/SQL guards, secret redaction
│   │   ├── security_review.py # Python AST + Regex OWASP + LLM scanner & SARIF 2.1.0 generator
│   │   └── server.py          # JSON-RPC 2.0 stdio server & optional FastAPI app
│   └── tests/
│       ├── test_agent_core.py # Core orchestration, checkpoint, git, MCP, and RPC tests
│       └── test_llm_security.py # OWASP LLM Top 10 (LLM01-LLM10) security tests
├── CONTRIBUTING.md            # Open-source contribution guidelines
├── LICENSE                    # MIT License
├── pyproject.toml             # Python 3.11+ package, optional LangGraph/FastAPI stack, Ruff & Pytest
└── README.md
```

---

## Quick Start

### Prerequisites

- **Python** `>= 3.11` (core engine runs on standard library with zero required runtime dependencies; optional `[full]` stack adds `langgraph`, `langchain-core`, `pydantic`, `fastapi`, `uvicorn`, `mcp`)
- **Git** installed and available on `PATH`

### Run Tests, Lint, and Demo

```bash
# Run pytest suite
python -m pytest -v

# Lint with Ruff
python -m ruff check python

# Run end-to-end demo in an isolated temporary Git repository
set PYTHONPATH=python
python -m agent_core.demo
```

### CLI & Server Commands

```bash
# Scan files for OWASP / AST / LLM Top 10 security issues (outputs SARIF 2.1.0 JSON)
python -m agent_core.cli security-scan --repo . python/agent_core/server.py

# Generate SHA-256 integrity manifest for .agents/skills/*/SKILL.md (LLM03)
python -m agent_core.cli skill-manifest --skills-dir .agents/skills

# List saved workflow checkpoints
python -m agent_core.cli status --repo .

# Start standards-compliant MCP stdio server (LangGraph, VS Code, Cursor, CrewAI, Agno)
python -m agent_core.cli mcp-serve --repo .

# Start JSON-RPC 2.0 stdio bridge server
python -m agent_core.cli serve-stdio

# Optional: install full LangGraph + FastAPI + Pydantic + MCP stack & start HTTP server
pip install -e ".[full,dev]"
python -m agent_core.cli serve-http --port 8765
```

---

## OWASP LLM Top 10 (2025) Security Coverage

`jp-coding-agent` implements built-in defenses across all 10 categories in `python/agent_core/llm_security.py`:

| ID | Risk | Built-in Control |
| :--- | :--- | :--- |
| `LLM01` | Prompt Injection | `scan_prompt_injection()` — blocks instruction overrides, jailbreaks, and hidden Unicode |
| `LLM02` | Sensitive Info Disclosure | `redact_secrets()`, `check_sensitive_disclosure()` — redacts API/AWS keys, JWTs, PEM keys |
| `LLM03` | Supply Chain Vulnerabilities | `compute_skill_manifest()`, `verify_skill_manifest()`, `check_dependency_pinning()` |
| `LLM04` | Data and Model Poisoning | `scan_poisoned_artifacts()` — detects chat-template delimiters and opaque base64 payloads |
| `LLM05` | Improper Output Handling | `validate_llm_output_action()` — path allow/deny + unsafe sink validation before disk write |
| `LLM06` | Excessive Agency | `ROLE_TOOL_MATRIX` + `audit_agent_agency()` + mandatory `HumanGate` before `git.commit` |
| `LLM07` | System Prompt Leakage | `redact_system_prompt_leakage()`, `detect_system_prompt_leakage()` |
| `LLM08` | Vector & Embedding Weaknesses | `validate_embedding_chunk()` — tenant ACL filtering + RAG chunk injection scanning |
| `LLM09` | Misinformation | `check_python_imports()` — AST check against stdlib, local modules, and `pyproject.toml` |
| `LLM10` | Unbounded Consumption | `check_budgets()` + `check_unbounded_consumption()` — iteration, token, time & retry caps |

---

## Documentation & Community

- [Architecture Document](docs/ARCHITECTURE.md) — State machine lifecycle, agent responsibilities, permission matrix, AST/OWASP security scanner, checkpointing, and MCP/FastAPI server design.
- [Multi-IDE Setup Guide](docs/IDE_SETUP.md) — Step-by-step instructions for using skills and the Python engine in **VS Code**, **IntelliJ IDEA**, **PyCharm**, **Android Studio**, **Cursor**, **Windsurf**, and CLI/CI.
- [Contributing Guide](CONTRIBUTING.md) — Local setup, testing, linting, and PR guidelines.
- [MIT License](LICENSE) — Open-source license for community use.
