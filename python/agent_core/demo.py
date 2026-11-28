"""End-to-end runnable Python demo in an isolated temporary Git repository."""

from __future__ import annotations

import asyncio
import subprocess
import tempfile
from pathlib import Path

from .models import HumanDecisionAction, WorkflowPhase
from .orchestrator import (
    DeliveryOrchestrator,
    create_initial_workflow_state,
    submit_human_decision,
)


async def run_demo() -> None:
    with tempfile.TemporaryDirectory(prefix="jp-agent-demo-") as tmp:
        repo = Path(tmp)
        subprocess.check_call(["git", "init"], cwd=repo, stdout=subprocess.DEVNULL)
        subprocess.check_call(["git", "config", "user.email", "demo@example.com"], cwd=repo)
        subprocess.check_call(["git", "config", "user.name", "Demo Developer"], cwd=repo)
        (repo / "README.md").write_text("# Demo Service\n", encoding="utf-8")
        subprocess.check_call(["git", "add", "README.md"], cwd=repo)
        subprocess.check_call(
            ["git", "commit", "-m", "chore: init demo repo"],
            cwd=repo,
            stdout=subprocess.DEVNULL,
        )

        feature_id = "FEAT-DEMO-01"
        orch = DeliveryOrchestrator(repo)
        initial = create_initial_workflow_state(
            feature_id=feature_id,
            request="Add health endpoint",
            repository_root=repo,
        )
        (repo / "health.py").write_text(
            "def health() -> dict:\n    return {'ok': True}\n", encoding="utf-8"
        )
        initial.changed_files = ["health.py"]

        paused = await orch.start(
            initial,
            stop_before_phases={WorkflowPhase.FINAL_APPROVAL_GATE},
            on_progress=lambda s, msg: print(f"[{s.phase.value}] {msg}"),
        )

        submit_human_decision(
            paused,
            action=HumanDecisionAction.APPROVE_AND_COMMIT,
            confirmation_input=feature_id,
        )
        orch.checkpoint_store.save(paused)

        completed = await orch.resume(
            paused.workflow_id,
            on_progress=lambda s, msg: print(f"[{s.phase.value}] {msg}"),
        )
        print("\nDemo completed! Final phase:", completed.phase.value)
        print("Commit hash:", completed.commit.hash if completed.commit else None)
        print("Committed files:", completed.commit.committed_files if completed.commit else [])


def main() -> None:
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
