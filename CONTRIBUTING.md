# Contributing to jp-coding-agent

Thank you for contributing to **jp-coding-agent**! This project is open source under the [MIT License](LICENSE).

---

## Development Setup

```bash
git clone https://github.com/<your-org>/jp-coding-agent.git
cd jp-coding-agent

# Create a virtual environment (Python 3.11+)
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate

# Install dev & optional full stack (LangGraph, FastAPI, Pydantic, MCP)
pip install -e ".[full,dev]"
```

## Running Tests & Linting

Before opening a pull request, ensure all tests and lint checks pass:

```bash
python -m pytest -v
python -m ruff check python
```

## Pull Request Guidelines

1. Keep changes focused and modular inside `python/agent_core/` or `.agents/skills/`.
2. Add or update unit tests in `python/tests/` for any new behavior.
3. Never commit secrets, `.env` files, or `.inception-agent/` checkpoint artifacts.
4. Update `README.md` or `docs/` if you add new CLI commands, MCP tools, or skills.
