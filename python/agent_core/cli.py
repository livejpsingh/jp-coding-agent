"""CLI entrypoint for jp-coding-agent Python core."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checkpoint import CheckpointStore
from .llm_security import compute_skill_manifest
from .mcp_stdio import run_mcp_stdio_sync
from .security_review import run_security_review
from .server import run_stdio_sync


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jp-agent",
        description="Pro-level Python orchestration engine for jp-coding-agent.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve-stdio", help="Run JSON-RPC 2.0 stdio server for VS Code bridge")

    http_cmd = sub.add_parser("serve-http", help="Run FastAPI HTTP server (requires .[full])")
    http_cmd.add_argument("--host", default="127.0.0.1")
    http_cmd.add_argument("--port", type=int, default=8765)

    scan_cmd = sub.add_parser("security-scan", help="Run OWASP AST + regex scan and emit SARIF")
    scan_cmd.add_argument("--repo", default=".")
    scan_cmd.add_argument("files", nargs="+")

    status_cmd = sub.add_parser("status", help="List saved workflow checkpoints")
    status_cmd.add_argument("--repo", default=".")

    skill_cmd = sub.add_parser("skill-manifest", help="Compute SHA-256 manifest for .agents/skills")
    skill_cmd.add_argument("--skills-dir", default=".agents/skills")

    mcp_cmd = sub.add_parser(
        "mcp-serve",
        help="Run standards-compliant MCP stdio server (LangGraph, VS Code, Cursor, CrewAI, Agno)",
    )
    mcp_cmd.add_argument("--repo", default=".")

    args = parser.parse_args(argv)

    if args.command == "serve-stdio":
        run_stdio_sync()
        return 0

    if args.command == "serve-http":
        import uvicorn  # type: ignore[import-not-found]

        from .server import create_fastapi_app

        uvicorn.run(create_fastapi_app(), host=args.host, port=args.port)
        return 0

    if args.command == "security-scan":
        report = run_security_review(args.repo, args.files)
        print(
            json.dumps(
                {
                    "blocked": report.blocked,
                    "findings": len(report.findings),
                    "sarif": report.sarif,
                },
                indent=2,
            )
        )
        return 1 if report.blocked else 0

    if args.command == "status":
        store = CheckpointStore(Path(args.repo))
        print(json.dumps({"workflows": store.list_workflow_ids()}, indent=2))
        return 0

    if args.command == "skill-manifest":
        manifest = compute_skill_manifest(args.skills_dir)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "mcp-serve":
        run_mcp_stdio_sync(args.repo)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
