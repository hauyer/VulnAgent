"""External hang watchdog: progress stall on a monotonic clock only.

Why this exists (2026-11-04 real hunt): libFuzzer's ``-timeout`` uses the wall
clock. A WSL2 clock jump made it print ``timeout after -2 seconds`` (negative
elapsed) and exit 70, killing 7 of 8 workers after 31 minutes. The journal for
that day recorded ``Clock change detected`` 199 times, and three independent
processes wrote a timeout artifact in the same second within 3 ms of each
other — that is one shared clock jump, not three target hangs.
``-ignore_timeouts`` only applies to ``-fork``/jobs modes, so a single process
cannot be rescued that way.

Therefore long campaigns pass ``-timeout=0`` (libFuzzer stops its internal
timer) and this external watchdog owns stopping. It uses ONLY
``time.monotonic()`` — ``CLOCK_MONOTONIC`` on Linux, ``QueryPerformanceCounter``
on Windows — which is unaffected by wall-clock adjustments. The decision is a
progress stall, not an absolute duration: if ``runs`` and ``cov`` stay
unchanged for ``stall_seconds``, the process is considered hung, killed, and a
``hang_detected`` record is written to ``artifacts/``.

Scope boundary: the watchdog only stops and records. It never writes a
finding, a severity or a confirmed state; whether a hang is a vulnerability is
a human decision.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from vulnagent.sandbox.native_toolchain import CommandResult

__all__ = [
    "DEFAULT_STALL_SECONDS",
    "HANG_EVIDENCE_SCHEMA",
    "HangEvent",
    "ProgressCommandRunner",
    "ProgressWatchdog",
    "run_with_watchdog",
    "write_hang_evidence",
]

#: Stalled seconds before a process is judged hung.
#:
#: libFuzzer's own default ``-timeout`` is 10 s; 120 s is 12x that, so a slow
#: but still-advancing unit is not killed, while a genuine stall is caught well
#: inside a typical 20-minute chunk. Wall-clock adjustments are irrelevant here
#: because the timer is monotonic.
DEFAULT_STALL_SECONDS = 120.0

HANG_EVIDENCE_SCHEMA = "vulnagent.fuzz.hang_detected"
HANG_EVIDENCE_VERSION = "1.0"

#: A runner that reports ``(runs, coverage)`` and returns True to request kill.
ProgressReporter = Callable[[int, int], bool]
ProgressCommandRunner = Callable[[Sequence[str], float, ProgressReporter], CommandResult]


@dataclass(frozen=True, slots=True)
class HangEvent:
    """Facts recorded when the watchdog stopped a stalled process."""

    stalled_seconds: float
    stall_limit_seconds: float
    runs: int
    coverage: int
    last_change_monotonic: float
    detected_monotonic: float
    output_tail: str


class ProgressWatchdog:
    """Progress-stall detector; the only clock it reads is monotonic."""

    def __init__(
        self,
        stall_seconds: float = DEFAULT_STALL_SECONDS,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(stall_seconds, bool) or not isinstance(stall_seconds, (int, float)):
            raise ValueError("stall_seconds must be a number")
        if stall_seconds <= 0:
            raise ValueError("stall_seconds must be positive")
        self._stall_seconds = float(stall_seconds)
        self._clock = clock
        self._last: tuple[int, int] | None = None
        self._last_change = clock()
        self._last_state = (0, 0)

    @property
    def stall_seconds(self) -> float:
        return self._stall_seconds

    def now(self) -> float:
        """Current monotonic reading (never a wall clock)."""

        return self._clock()

    def observe(self, runs: int, coverage: int) -> bool:
        """Return True when the process has made no progress for the limit."""

        now = self._clock()
        state = (int(runs), int(coverage))
        if self._last is None or state != self._last:
            self._last = state
            self._last_state = state
            self._last_change = now
            return False
        return (now - self._last_change) >= self._stall_seconds

    def event(self, *, output_tail: str, detected: float) -> HangEvent:
        return HangEvent(
            stalled_seconds=detected - self._last_change,
            stall_limit_seconds=self._stall_seconds,
            runs=self._last_state[0],
            coverage=self._last_state[1],
            last_change_monotonic=self._last_change,
            detected_monotonic=detected,
            output_tail=output_tail,
        )


def _tail(stdout: str, stderr: str, lines: int = 40) -> str:
    combined = "\n".join(part for part in (stdout, stderr) if part)
    return "\n".join(combined.splitlines()[-lines:])


def run_with_watchdog(
    runner: ProgressCommandRunner,
    argv: Sequence[str],
    timeout_s: float,
    *,
    watchdog: ProgressWatchdog,
) -> tuple[CommandResult, HangEvent | None]:
    """Run one process, killing it when progress stalls."""

    state: dict[str, object] = {"hang": False, "detected": 0.0}

    def report(runs: int, coverage: int) -> bool:
        if watchdog.observe(runs, coverage):
            state["hang"] = True
            state["detected"] = watchdog.now()
            return True
        return False

    result = runner(argv, timeout_s, report)
    if not state["hang"]:
        return result, None
    return result, watchdog.event(
        output_tail=_tail(result.stdout, result.stderr),
        detected=float(state["detected"]),
    )


def write_hang_evidence(
    event: HangEvent,
    path: Path,
    *,
    worker_id: int,
    argv: Sequence[str],
) -> Path:
    """Persist the stall facts; deliberately no finding/severity fields."""

    document = {
        "schema": HANG_EVIDENCE_SCHEMA,
        "version": HANG_EVIDENCE_VERSION,
        "worker_id": worker_id,
        "argv": list(argv),
        "decision": "stop_only",
        "writes_finding": False,
        "stall_limit_seconds": event.stall_limit_seconds,
        "stalled_seconds": event.stalled_seconds,
        "runs": event.runs,
        "coverage": event.coverage,
        "last_change_monotonic": event.last_change_monotonic,
        "detected_monotonic": event.detected_monotonic,
        "clock": "time.monotonic",
        "output_tail": event.output_tail,
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target
