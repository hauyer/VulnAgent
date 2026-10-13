"""WSL/Docker backend command-construction tests (no daemon required)."""

from __future__ import annotations

import pytest

from vulnagent.harness.backends.wsl_docker import DockerRunSpec, WslDockerBackend


def test_run_argv_contains_hardening_flags() -> None:
    backend = WslDockerBackend(image="research-base:m0")
    spec = DockerRunSpec(
        image="research-base:m0",
        task_id="t9",
        container_name="va-t9",
        workspace_mount="/mnt/ws:/workspace",
    )
    argv = backend.build_run_argv(spec)
    joined = " ".join(argv)
    assert "--network none" in joined
    assert "--read-only" in joined
    assert "--cap-drop ALL" in joined
    assert "--security-opt no-new-privileges" in joined
    assert "--pids-limit 512" in joined
    assert "--ulimit core=0" in joined
    assert "-m 4g" in joined
    assert "--cpus 2.0" in joined
    assert argv[-1] == "/opt/vatools/kernel_supervisor.py"


@pytest.mark.asyncio
async def test_start_returns_container_name() -> None:
    backend = WslDockerBackend()
    # dry_run keeps the M0 command-layer contract testable without a daemon;
    # real execution is exercised separately (WP3).
    handle = await backend.start("t9", r"D:\tmp\ws", image="research-base:m0", dry_run=True)
    assert handle == "va-t9"
    assert backend.last_argv is not None
    assert "va-t9" in backend.last_argv
