"""Stage I-1: run-level trace (roadmap §2 I-1).

A single, append-only JSONL trace for one fuzz run: every phase (compile,
seed, fuzz, crash, verify, llm, mutate) emits a bounded span with timing,
budget consumption, coverage delta, and artifact paths. This makes a run
reproducible *and* reviewable after the fact — which the scattered logs were
not.

It is a passive recording artifact: it never alters the run, the contracts,
or the discovery state machine.
"""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator

__all__ = ["RunEvent", "RunTrace", "RUN_PHASES"]

RUN_PHASES = (
    "compile", "seed", "fuzz", "crash", "verify", "llm", "mutate",
)


@dataclass(frozen=True, slots=True)
class RunEvent:
    """One bounded trace event."""

    ts: float
    phase: str
    name: str
    actor: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)
    artifact_path: str | None = None


class RunTrace:
    """Append-only JSONL trace; one line per event."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def emit(
        self,
        phase: str,
        name: str,
        *,
        actor: str = "",
        artifact_path: str | None = None,
        **metrics: Any,
    ) -> RunEvent:
        if phase not in RUN_PHASES:
            raise ValueError(f"unknown phase {phase!r}; choose one of {RUN_PHASES}")
        ev = RunEvent(
            ts=time.time(), phase=phase, name=name, actor=actor,
            metrics=dict(metrics), artifact_path=artifact_path,
        )
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(ev), ensure_ascii=False) + "\n")
        return ev

    @contextmanager
    def span(
        self,
        phase: str,
        name: str,
        *,
        actor: str = "",
        **metrics: Any,
    ) -> Iterator[RunEvent]:
        """Context manager that emits enter/exit events with elapsed time."""
        enter = self.emit(phase, name, actor=actor, **metrics)
        t0 = time.time()
        try:
            yield enter
        finally:
            self.emit(
                phase, f"{name}.done", actor=actor,
                elapsed_s=round(time.time() - t0, 4),
            )

    def events(self) -> list[dict]:
        """Read back all recorded events, in order."""
        if not self.path.is_file():
            return []
        out: list[dict] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out
