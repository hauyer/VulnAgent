"""Recovery cleanup is bound to the original Task workspace."""

from __future__ import annotations

from pathlib import Path

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.fuzz.mock import MockFuzzEngine


class _RecoveryRunner:
    def __init__(self, result: str = "no_orphan") -> None:
        self.result = result
        self.calls = 0

    def recover_orphaned_resources(self) -> str:
        self.calls += 1
        return self.result


def test_recovery_uses_only_the_original_run_workspace(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    run_id = "a" * 20
    workspace = root / run_id / "workspace"
    workspace.mkdir(parents=True)
    runner = _RecoveryRunner("orphan_container_removed")
    constructed: list[tuple[Path, str]] = []

    def factory(path: Path, image: str) -> _RecoveryRunner:
        constructed.append((path, image))
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=root,
        fallback=MockFuzzEngine(),
        runner_factory=factory,
    )

    result = engine.recover_interrupted_task_resources(
        task_id="task-1", run_id=run_id, image="research-base:fixed",
    )

    assert result == {"status": "orphan_container_removed", "reason": "verified"}
    assert constructed == [(workspace, "research-base:fixed")]
    assert runner.calls == 1


def test_recovery_refuses_missing_workspace_without_constructing_runner(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    constructed = False

    def factory(_path: Path, _image: str) -> _RecoveryRunner:
        nonlocal constructed
        constructed = True
        return _RecoveryRunner()

    engine = AutomationDiscoveryEngine(
        workspace_root=root,
        fallback=MockFuzzEngine(),
        runner_factory=factory,
    )

    result = engine.recover_interrupted_task_resources(
        task_id="task-1", run_id="b" * 20, image="research-base:fixed",
    )

    assert result == {
        "status": "blocked", "reason": "workspace_identity_unavailable",
    }
    assert constructed is False


def test_recovery_rejects_unknown_runner_outcome(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    (root / ("c" * 20) / "workspace").mkdir(parents=True)
    engine = AutomationDiscoveryEngine(
        workspace_root=root,
        fallback=MockFuzzEngine(),
        runner_factory=lambda _path, _image: _RecoveryRunner("maybe"),
    )

    result = engine.recover_interrupted_task_resources(
        task_id="task-1", run_id="c" * 20, image="research-base:fixed",
    )

    assert result == {
        "status": "blocked", "reason": "runner_recovery_outcome_invalid",
    }
