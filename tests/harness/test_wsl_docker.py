"""WSL/Docker backend command-construction tests (no daemon required)."""

from __future__ import annotations

import pytest

import vulnagent.harness.backends.wsl_docker as wsl_docker
from vulnagent.harness.backend import KernelObservation
from vulnagent.harness.backends.wsl_docker import DockerRunSpec, WslDockerBackend
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE


def _spec(image: str = "research-base:test-fixture") -> DockerRunSpec:
    return DockerRunSpec(
        image=image,
        task_id="t9",
        container_name="va-t9",
        workspace_mount="/mnt/ws:/workspace",
    )


def test_run_argv_contains_hardening_flags() -> None:
    backend = WslDockerBackend(image="research-base:test-fixture")
    spec = _spec()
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
    # The image already declares the supervisor as ENTRYPOINT; repeating it as
    # a command made the container exit 2 with "unrecognized arguments".
    assert argv.count("/opt/vatools/kernel_supervisor.py") == 0
    assert argv[-1] == "research-base:test-fixture"
    assert "-i" in argv


def test_run_argv_plain_image_gets_no_extra_command() -> None:
    backend = WslDockerBackend(image="ubuntu:24.04")
    argv = backend.build_run_argv(_spec("ubuntu:24.04"), has_image_entrypoint=False)
    assert "-i" not in argv
    assert "--entrypoint" not in argv
    assert "/opt/vatools/kernel_supervisor.py" not in argv
    assert argv[-1] == "ubuntu:24.04"


@pytest.mark.asyncio
async def test_start_returns_container_name() -> None:
    backend = WslDockerBackend()
    # dry_run keeps the M0 command-layer contract testable without a daemon;
    # real execution is exercised separately (WP3).
    handle = await backend.start("t9", r"D:\tmp\ws", image="research-base:test-fixture", dry_run=True)
    assert handle == "va-t9"
    assert backend.last_argv is not None
    assert "va-t9" in backend.last_argv


def test_default_image_uses_single_source_constant() -> None:
    assert WslDockerBackend().image == DEFAULT_RESEARCH_IMAGE


def _fake_docker_backend(monkeypatch: pytest.MonkeyPatch) -> WslDockerBackend:
    """Backend whose daemon calls are stubbed (no daemon required)."""
    backend = WslDockerBackend(docker_bin="docker-fake")

    async def _available(image: str, *, docker_bin: str = "docker") -> None:
        return None

    monkeypatch.setattr(wsl_docker, "require_image_available", _available)
    return backend


@pytest.mark.asyncio
async def test_start_uses_image_entrypoint_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _fake_docker_backend(monkeypatch)
    monkeypatch.setattr(
        backend, "_image_entrypoint", lambda image: ("/opt/vatools/kernel_supervisor.py",)
    )

    async def _run(argv, *, stdin=None, timeout=None):
        if argv[1] == "inspect":
            return KernelObservation(status="error", stderr="no such container")
        return KernelObservation(status="ok", stdout="cid")

    monkeypatch.setattr(backend, "_run_process", _run)
    handle = await backend.start("t9", r"D:\tmp\ws", image="research-base:m1")
    assert handle == "va-t9"
    assert backend.last_argv is not None
    # Supervisor entrypoints are driven over stdin, never re-passed as cmd.
    assert "-i" in backend.last_argv
    assert backend.last_argv.count("/opt/vatools/kernel_supervisor.py") == 0


@pytest.mark.asyncio
async def test_start_skips_stdin_for_image_without_entrypoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _fake_docker_backend(monkeypatch)
    monkeypatch.setattr(backend, "_image_entrypoint", lambda image: ())

    async def _run(argv, *, stdin=None, timeout=None):
        if argv[1] == "inspect":
            return KernelObservation(status="error", stderr="no such container")
        return KernelObservation(status="ok", stdout="cid")

    monkeypatch.setattr(backend, "_run_process", _run)
    handle = await backend.start("t9", r"D:\tmp\ws", image="ubuntu:24.04")
    assert handle == "va-t9"
    assert backend.last_argv is not None
    assert "-i" not in backend.last_argv
    assert backend.last_argv[-1] == "ubuntu:24.04"


@pytest.mark.asyncio
async def test_exec_python_prefers_python3(monkeypatch: pytest.MonkeyPatch) -> None:
    backend = WslDockerBackend(docker_bin="docker-fake")
    backend._container_name = "va-t9"
    seen: list[list[str]] = []

    async def _run(argv, *, stdin=None, timeout=None):
        seen.append(list(argv))
        if "python3" in argv:
            return KernelObservation(status="ok", stdout="1\n", returncode=0)
        return KernelObservation(status="error", stderr="not found", returncode=127)

    monkeypatch.setattr(backend, "_run_process", _run)
    obs = await backend.exec_python("print(6 * 7)", 30)
    assert obs.status == "ok"
    assert seen == [
        ["docker-fake", "exec", "va-t9", "python3", "-c", "print(1)"],
        ["docker-fake", "exec", "-i", "va-t9", "python3", "-c", "print(6 * 7)"],
    ]


@pytest.mark.asyncio
async def test_exec_python_falls_back_to_python(monkeypatch: pytest.MonkeyPatch) -> None:
    backend = WslDockerBackend(docker_bin="docker-fake")
    backend._container_name = "va-t9"

    async def _run(argv, *, stdin=None, timeout=None):
        if argv[3] == "python3":
            return KernelObservation(status="error", stderr="not found", returncode=127)
        return KernelObservation(status="ok", stdout="", returncode=0)

    monkeypatch.setattr(backend, "_run_process", _run)
    obs = await backend.exec_python("print(1)", 30)
    assert obs.status == "ok"
    assert backend._python_interpreter == "python"


@pytest.mark.asyncio
async def test_exec_python_reports_missing_interpreter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = WslDockerBackend(docker_bin="docker-fake")
    backend._container_name = "va-t9"
    seen: list[list[str]] = []

    async def _run(argv, *, stdin=None, timeout=None):
        seen.append(list(argv))
        return KernelObservation(status="error", stderr="not found", returncode=127)

    monkeypatch.setattr(backend, "_run_process", _run)
    obs = await backend.exec_python("print(1)", 30)
    assert obs.status == "error"
    assert obs.returncode == 127
    assert obs.metadata["failure_class"] == "harness"
    assert "python3" in obs.stderr and "python" in obs.stderr
    # Both candidates probed, no third (never-silent) call attempted.
    assert len(seen) == 2
