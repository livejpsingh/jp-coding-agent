# Multi-IDE Guide — Using jp-coding-agent & Its Skills Across Any IDE

`jp-coding-agent` is designed as a **pure-Python, IDE-agnostic** multi-agent system. Its modular skills live in `.agents/skills/*/SKILL.md`, and its orchestration, security scanner, and MCP server run via Python (`python -m agent_core.cli`).

Below is step-by-step guidance for using `jp-coding-agent` in **VS Code**, **JetBrains IDEs (IntelliJ IDEA, PyCharm, Android Studio)**, **Cursor / Windsurf**, and **any terminal-based editor**.

---

## Available Agent Skills (`.agents/skills/`)

| Skill | Purpose |
| :--- | :--- |
| `inception-document` | Convert a feature request into a structured specification (`Markdown` + `JSON`). |
| `construction-planner` | Break an approved inception spec into a dependency-aware `ConstructionPlan`. |
| `backend-coder` | Implement backend services, controllers, DTOs, tests, and migrations. |
| `flyway-migration` | Generate and validate versioned Flyway SQL migrations against ephemeral DBs only. |
| `frontend-integrator` | Connect approved API contracts to UI components, state, accessibility, and E2E tests. |
| `test-validator` | Execute build, unit/integration tests, coverage, Lighthouse, and migration gates. |
| `owasp-security-review` | Run read-only OWASP Top 10 / ASVS 5.0 audit producing SARIF 2.1.0 JSON. |
| `human-approval` | Present diff, test evidence, security findings, and migrations for human confirmation. |
| `git-release` | Stage and commit only feature-changed files after explicit approval; never auto-push. |

---

## 1. Visual Studio Code (VS Code)

### Step 1: Open & Configure Python
1. Open the `jp-coding-agent` folder in VS Code.
2. Install the **Python** extension (`ms-python.python`).
3. Press `Ctrl+Shift+P` → **Python: Select Interpreter** → choose your Python 3.11+ environment (`.venv`).

### Step 2: Use Agent Skills with Copilot / AI Extensions
1. VS Code AI agents (GitHub Copilot Agent Mode, Antigravity, Roo Code, Cline) automatically discover `.agents/skills/*/SKILL.md` in the workspace root, or you can reference them directly in chat:
   - *"Follow `.agents/skills/inception-document/SKILL.md` to spec out a user profile endpoint."*
   - *"Run `.agents/skills/owasp-security-review/SKILL.md` on my changed files."*

### Step 3: Run the Python Engine & Security Scanner in VS Code
1. Open the integrated terminal (`Ctrl+\``) and run:
   ```bash
   python -m agent_core.cli security-scan --repo . python/agent_core/server.py
   ```
2. Or configure `jp-coding-agent` as an **MCP stdio server** in `.vscode/mcp.json`:
   ```json
   {
     "servers": {
       "jp-coding-agent": {
         "command": "python",
         "args": ["-m", "agent_core.cli", "serve-stdio"],
         "env": {
           "PYTHONPATH": "${workspaceFolder}/python"
         }
       }
     }
   }
   ```

---

## 2. JetBrains IDEs (IntelliJ IDEA, PyCharm, Android Studio)

All JetBrains IDEs (**IntelliJ IDEA**, **PyCharm**, **Android Studio**, **WebStorm**, **GoLand**) share the same plugin & External Tools architecture.

### Step 1: Configure Python SDK
1. Open **Settings / Preferences** (`Ctrl+Alt+S` on Windows/Linux, `Cmd+,` on macOS).
2. Go to:
   - **PyCharm**: **Project → Python Interpreter**
   - **IntelliJ IDEA / Android Studio**: **Project Structure (`Ctrl+Alt+Shift+S`) → SDKs → Add Python SDK** (install the **Python** plugin in IntelliJ/Android Studio if not already enabled).
3. Select your Python 3.11+ interpreter or `.venv`.

### Step 2: Use Skills in JetBrains AI Assistant / Junie / GitHub Copilot
1. Open your AI Chat panel in IntelliJ IDEA, PyCharm, or Android Studio.
2. Attach or reference any skill file from `.agents/skills/`:
   - In **JetBrains AI Assistant**: use `#file:.agents/skills/backend-coder/SKILL.md` (or drag the `SKILL.md` into the chat context).
   - For **Android Studio**: combine `frontend-integrator`, `test-validator`, and `owasp-security-review` skills when building Android/Kotlin + backend features.

### Step 3: Add One-Click External Tools (Security Scan & Status)
1. Open **Settings → Tools → External Tools → `+`**.
2. Create **JP-Agent Security Scan**:
   - **Program**: `$PyInterpreterDirectory$/python` (or `python`)
   - **Arguments**: `-m agent_core.cli security-scan --repo "$ProjectFileDir$" "$FilePathRelativeToProjectRoot$"`
   - **Working directory**: `$ProjectFileDir$`
   - **Environment variables**: `PYTHONPATH=$ProjectFileDir$/python`
3. Right-click any file in the Project tree → **External Tools → JP-Agent Security Scan** to run the AST + OWASP SARIF scan directly inside IntelliJ, PyCharm, or Android Studio.

### Step 4: Connect via MCP (JetBrains AI Assistant)
If your JetBrains IDE supports MCP servers (**Settings → Tools → AI Assistant → Model Context Protocol (MCP)**), add:
- **Command**: `python`
- **Arguments**: `-m agent_core.cli serve-stdio`
- **Working Directory**: `<path-to-repo>`
- **Environment**: `PYTHONPATH=<path-to-repo>/python`

---

## 3. Cursor & Windsurf

1. Open `jp-coding-agent` in **Cursor** or **Windsurf**.
2. Reference skills in Composer / Cascade using `@.agents/skills/<skill-name>/SKILL.md` (e.g., `@.agents/skills/construction-planner/SKILL.md`).
3. Add `jp-coding-agent` to your MCP config (`~/.cursor/mcp.json` or `.cursor/mcp.json`):
   ```json
   {
     "mcpServers": {
       "jp-coding-agent": {
         "command": "python",
         "args": ["-m", "agent_core.cli", "serve-stdio"],
         "env": {
           "PYTHONPATH": "${workspaceFolder}/python"
         }
       }
     }
   }
   ```

---

## 4. Any Other IDE / CLI / CI-CD Pipeline (Neovim, Eclipse, Sublime, GitHub Actions)

Because `jp-coding-agent` has a standalone CLI and optional FastAPI HTTP server, it works in **any** editor or CI environment:

1. **Terminal / Editor Task Runner**:
   ```bash
   set PYTHONPATH=python   # macOS/Linux: export PYTHONPATH=python
   python -m agent_core.cli security-scan --repo . path/to/changed_file.py
   python -m agent_core.cli status --repo .
   ```
2. **HTTP / REST Mode (FastAPI)**:
   ```bash
   pip install -e ".[full]"
   python -m agent_core.cli serve-http --host 127.0.0.1 --port 8765
   ```
   Send JSON-RPC 2.0 requests to `POST http://127.0.0.1:8765/rpc` (e.g. `{"jsonrpc": "2.0", "id": 1, "method": "health"}`).
3. **CI/CD (GitHub Actions)**:
   Run `python -m pytest -v` and `python -m agent_core.cli security-scan` as PR checks and upload the SARIF 2.1.0 output to GitHub Code Scanning.
