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
    """Production runner: harness process-group execution with hard timeout."""
    return run_guarded(argv, timeout_s=timeout_s)


def bytes_outcome(raw: bytes, returncode: int = 0) -> ProcessOutcome:
    """Build a ProcessOutcome from raw bytes (test helper)."""
    return ProcessOutcome(
        returncode=returncode,
        stdout=raw.decode("utf-8", errors="replace"),
        stderr="",
        timed_out=False,
    )
