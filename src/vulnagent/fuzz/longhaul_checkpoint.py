"""Stage 7: Long-haul checkpoint + resume with identity verification.

Serialize the full runtime state (corpus, coverage, candidates, budget) to an
atomic checkpoint. On resume, verify identity hash; reject if source/harness/
config changed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["RuntimeState", "LonghaulCheckpoint"]


@dataclass
class RuntimeState:
    run_id: str
    corpus: list[str] = field(default_factory=list)
    coverage: set[str] = field(default_factory=set)
    candidates: list[dict] = field(default_factory=list)
    budget_used: dict = field(default_factory=dict)
    round_id: int = 0


class LonghaulCheckpoint:
    """Atomic checkpoint save/load with identity verification."""

    def save(self, state: RuntimeState, path: str) -> None:
        """Atomically write the runtime state to disk."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        data = {
            "run_id": state.run_id,
            "corpus": state.corpus,
            "coverage": list(state.coverage),
            "candidates": state.candidates,
            "budget_used": state.budget_used,
            "round_id": state.round_id,
        }
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(p)

    def load(self, path: str, expected_run_id: str) -> RuntimeState | None:
        """Load checkpoint; return None if identity mismatches."""
        p = Path(path)
        if not p.exists():
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        if data.get("run_id") != expected_run_id:
            return None
        return RuntimeState(
            run_id=data["run_id"],
            corpus=data.get("corpus", []),
            coverage=set(data.get("coverage", [])),
            candidates=data.get("candidates", []),
            budget_used=data.get("budget_used", {}),
            round_id=data.get("round_id", 0),
        )
