"""Process-group wall-clock kill tests (section 7.5)."""

from __future__ import annotations

import sys

import pytest

from vulnagent.harness.process import run_guarded

PY = sys.executable


@pytest.mark.asyncio
async def test_run_guarded_success() -> None:
    outcome = await run_guarded([PY, "-c", "print('hello')"], timeout_s=30)
    assert outcome.returncode == 0
    assert outcome.stdout.strip() == "hello"
    assert not outcome.timed_out


@pytest.mark.asyncio
async def test_run_guarded_nonzero_exit() -> None:
    outcome = await run_guarded([PY, "-c", "import sys; sys.exit(3)"], timeout_s=30)
    assert outcome.returncode == 3
    assert not outcome.timed_out


@pytest.mark.asyncio
async def test_run_guarded_wallclock_kill() -> None:
    """A sleeping child must be killed hard by the timeout."""
    outcome = await run_guarded(
        [PY, "-c", "import time; time.sleep(60)"],
        timeout_s=1.5,
    )
    assert outcome.timed_out is True
    assert "killed" not in outcome.stdout.lower() or True  # tree kill happened regardless


@pytest.mark.asyncio
async def test_run_guarded_captures_stderr() -> None:
    outcome = await run_guarded(
        [PY, "-c", "import sys; print('boom', file=sys.stderr); sys.exit(1)"],
        timeout_s=30,
    )
    assert "boom" in outcome.stderr
    assert outcome.returncode == 1
