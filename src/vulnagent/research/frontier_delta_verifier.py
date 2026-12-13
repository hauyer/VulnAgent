"""Three-round frontier-delta loop for real, bounded observations.

The verifier does not infer a branch flip from a model statement.  A caller
supplies three real callables:

* ``probe(candidate)`` returns the observed frontier stage and raw probe output;
* ``solve(round_index, observation)`` proposes the next bounded candidate;
* ``execute(candidate)`` runs the real target and reports whether it crashed.

The loop stops on a real crash, a missing candidate, or the round ceiling.  All
rounds are retained in the summary so a later report can distinguish a solved
frontier from an unavailable observation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable

__all__ = ["FrontierDeltaRound", "FrontierDeltaVerifier", "looks_like_crash"]


def looks_like_crash(output: str, rc: int | None, timed_out: bool = False) -> bool:
    if timed_out:
        return False
    text = str(output or "")
    return bool(
        "AddressSanitizer" in text
        or "UndefinedBehaviorSanitizer" in text
        or "runtime error:" in text
        or (rc is not None and rc != 0)
    )


@dataclass(slots=True)
class FrontierDeltaRound:
    round_index: int
    candidate_sha256: str = ""
    candidate_bytes: int = 0
    before_stage: int = -1
    after_stage: int = -1
    frontier_flipped: bool = False
    probe: dict[str, Any] = field(default_factory=dict)
    execution: dict[str, Any] = field(default_factory=dict)
    status: str = "not_started"
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "round_index": self.round_index,
            "candidate_sha256": self.candidate_sha256,
            "candidate_bytes": self.candidate_bytes,
            "before_stage": self.before_stage,
            "after_stage": self.after_stage,
            "frontier_flipped": self.frontier_flipped,
            "probe": dict(self.probe),
            "execution": dict(self.execution),
            "status": self.status,
            "error": self.error,
        }


class FrontierDeltaVerifier:
    """Drive at most ``max_rounds`` real frontier observations.

    ``probe`` and ``execute`` receive ``bytes``.  ``solve`` receives the round
    index (1-based) and the latest probe dictionary.  Returning ``None`` from
    ``solve`` is a real "no candidate" result, not a silent success.
    """

    def __init__(
        self,
        *,
        probe: Callable[[bytes], dict[str, Any]],
        solve: Callable[[int, dict[str, Any]], bytes | None],
        execute: Callable[[bytes], dict[str, Any]],
        max_rounds: int = 3,
    ) -> None:
        self.probe = probe
        self.solve = solve
        self.execute = execute
        self.max_rounds = max(1, int(max_rounds))

    def run(self, initial: bytes = b"") -> dict[str, Any]:
        candidate = bytes(initial or b"")
        try:
            current = dict(self.probe(candidate) or {})
        except Exception as exc:  # noqa: BLE001 - initial observation failure
            return {
                "schema": "frontier-delta-verifier/1",
                "rounds_requested": self.max_rounds,
                "rounds_attempted": 0,
                "crashed": False,
                "status": "probe_error",
                "error": f"{type(exc).__name__}: {exc}",
                "rounds": [],
            }
        rounds: list[FrontierDeltaRound] = []
        crashed = False
        for index in range(1, self.max_rounds + 1):
            before_stage = int(current.get("stage", -1))
            record = FrontierDeltaRound(
                round_index=index, before_stage=before_stage)
            try:
                proposed = self.solve(index, current)
            except Exception as exc:  # noqa: BLE001 - solver failure is reported
                record.status = "solver_error"
                record.error = f"{type(exc).__name__}: {exc}"
                rounds.append(record)
                break
            if proposed is None:
                record.status = "no_candidate"
                rounds.append(record)
                break
            candidate = bytes(proposed)
            record.candidate_sha256 = hashlib.sha256(candidate).hexdigest()
            record.candidate_bytes = len(candidate)
            try:
                observed = dict(self.probe(candidate) or {})
            except Exception as exc:  # noqa: BLE001 - probe failure is reported
                record.status = "probe_error"
                record.error = f"{type(exc).__name__}: {exc}"
                rounds.append(record)
                break
            record.probe = observed
            after_stage = int(observed.get("stage", -1))
            record.after_stage = after_stage
            record.frontier_flipped = after_stage > before_stage
            try:
                execution = dict(self.execute(candidate) or {})
            except Exception as exc:  # noqa: BLE001 - execution failure is reported
                record.status = "execute_error"
                record.error = f"{type(exc).__name__}: {exc}"
                rounds.append(record)
                break
            record.execution = execution
            crashed = bool(execution.get("crashed"))
            record.status = (
                "crash" if crashed
                else "frontier_advanced" if record.frontier_flipped
                else "frontier_stalled"
            )
            rounds.append(record)
            if crashed:
                break
            current = observed
        return {
            "schema": "frontier-delta-verifier/1",
            "rounds_requested": self.max_rounds,
            "rounds_attempted": len(rounds),
            "crashed": crashed,
            "status": "crash" if crashed else (
                "completed" if len(rounds) == self.max_rounds else "incomplete"),
            "rounds": [item.as_dict() for item in rounds],
        }
