"""Local subprocess backend tests (teaching-safe fallback)."""

from __future__ import annotations

import shutil
import sys

import pytest

from vulnagent.harness.backends.local_subprocess import (
    LocalBackendConfig,
    LocalSubprocessBackend,
)

_HAS_SH = shutil.which("sh") is not None


@pytest.fixture
def backend() -> LocalSubprocessBackend:
    return LocalSubprocessBackend(
        config=LocalBackendConfig(python=sys.executable, max_stdout_chars=2000)
    )


@pytest.mark.asyncio
async def test_exec_python_success(backend: LocalSubprocessBackend) -> None:
    await backend.start("t1", ".")
    obs = await backend.exec_python("print(6 * 7)", 30)
    assert obs.status == "ok"
    assert "42" in obs.stdout


@pytest.mark.asyncio
async def test_exec_python_syntax_error(backend: LocalSubprocessBackend) -> None:
    await backend.start("t1", ".")
    obs = await backend.exec_python("def broken(:", 30)
    assert obs.status == "error"
    assert "SyntaxError" in obs.stderr


@pytest.mark.asyncio
async def test_exec_shell_denylist_rejected(backend: LocalSubprocessBackend) -> None:
    await backend.start("t1", ".")
    obs = await backend.exec_shell("docker ps", 30)
    assert obs.status == "error"
    assert obs.killed_by_policy is True
    assert "denylisted" in obs.stderr


@pytest.mark.asyncio
async def test_exec_shell_network_rejected(backend: LocalSubprocessBackend) -> None:
    await backend.start("t1", ".")
    obs = await backend.exec_shell("curl http://127.0.0.1/x", 30)
    assert obs.status == "error"
    assert "network" in obs.stderr


@pytest.mark.asyncio
@pytest.mark.skipif(not _HAS_SH, reason="sh not available on this host")
async def test_exec_shell_allowed_command(backend: LocalSubprocessBackend) -> None:
    await backend.start("t1", ".")
    obs = await backend.exec_shell("printf ok", 30)
    assert obs.status == "ok"
    assert "ok" in obs.stdout


@pytest.mark.asyncio
async def test_close(backend: LocalSubprocessBackend) -> None:
    await backend.start("t1", ".")
    obs = await backend.close("done")
    assert obs.status == "ok"
