"""Shared test helpers for tool adapters (fake runner)."""

from __future__ import annotations

from typing import Any

from vulnagent.harness.process import ProcessOutcome


def fake_runner(
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    *,
    record: list[list[str]] | None = None,
) -> Any:
    """Return a CommandRunner that records argv and returns preset output."""

    async def runner(argv: list[str], timeout_s: float) -> ProcessOutcome:
        if record is not None:
            record.append(list(argv))
        return ProcessOutcome(
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
        )

    return runner
