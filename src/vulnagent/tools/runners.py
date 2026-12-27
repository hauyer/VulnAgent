"""Command runner abstraction for tool adapters.

Adapters never execute processes directly; they receive a runner so tests
inject fake outputs and the real execution goes through the harness
process layer (section 7.5 kill-switch) in production.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from ..harness.process import ProcessOutcome, run_guarded

CommandRunner = Callable[[list[str], float], Awaitable[ProcessOutcome]]


def default_runner(argv: list[str], timeout_s: float) -> Awaitable[ProcessOutcome]:
    """Production runner: harness process-group execution with hard timeout.

    A missing binary is normalized to exit 127 (command not found) instead
    of a bare FileNotFoundError, so adapters degrade to their recovery
    path instead of crashing with a traceback.
    """

    async def _run() -> ProcessOutcome:
        try:
            return await run_guarded(argv, timeout_s=timeout_s)
        except FileNotFoundError:
            return ProcessOutcome(
                returncode=127,
                stdout="",
                stderr=f"command not found: {argv[0]}",
                timed_out=False,
            )

    return _run()


def bytes_outcome(raw: bytes, returncode: int = 0) -> ProcessOutcome:
    """Build a ProcessOutcome from raw bytes (test helper)."""
    return ProcessOutcome(
        returncode=returncode,
        stdout=raw.decode("utf-8", errors="replace"),
        stderr="",
        timed_out=False,
    )
