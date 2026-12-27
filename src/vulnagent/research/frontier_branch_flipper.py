"""Bounded coverage-frontier branch flipping with real observations.

The flipper is deliberately a thin orchestrator around three injected ports:

* ``probe(candidate)`` returns a real frontier observation (stage/events);
* ``solve(round_index, observation)`` proposes the next candidate, or ``None``
  when no evidence-backed candidate exists;
* ``execute(candidate)`` runs the target and reports whether it crashed.

It never turns a model statement or a missing observation into a flip.  A
coverage plateau only *authorises* a flip attempt; the attempt itself is judged
by :class:`~vulnagent.research.frontier_delta_verifier.FrontierDeltaVerifier`
and the raw probe output stays in the result.

The symbolic helpers are read-only: they expose ``struct``/``zlib``/``hashlib``
and, when installed, ``z3``.  Callers may use them to construct candidates, but
the toolbox does not evaluate arbitrary source text and does not write files.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from types import ModuleType
from typing import Any, Callable

from vulnagent.research.coverage_frontier import FrontierBudgetGovernor
from vulnagent.research.frontier_delta_verifier import FrontierDeltaVerifier

__all__ = [
    "FrontierBranchFlipper",
    "FrontierFlipConfig",
    "SymbolicToolbox",
    "read_only_toolbox",
]


@dataclass(frozen=True, slots=True)
class FrontierFlipConfig:
    """Hard bounds for one flip attempt; no field is a success claim."""

    plateau_seconds: float = 45.0
    burst_seconds: float = 60.0
    max_rounds: int = 3
    min_gain_per_interval: int = 1

    def __post_init__(self) -> None:
        if float(self.plateau_seconds) <= 0:
            raise ValueError("plateau_seconds must be positive")
        if float(self.burst_seconds) <= 0:
            raise ValueError("burst_seconds must be positive")
        if int(self.max_rounds) < 1:
            raise ValueError("max_rounds must be >= 1")
        if int(self.min_gain_per_interval) < 1:
            raise ValueError("min_gain_per_interval must be >= 1")

    def as_dict(self) -> dict[str, Any]:
        return {
            "plateau_seconds": float(self.plateau_seconds),
            "burst_seconds": float(self.burst_seconds),
            "max_rounds": int(self.max_rounds),
            "min_gain_per_interval": int(self.min_gain_per_interval),
        }


@dataclass(frozen=True, slots=True)
class SymbolicToolbox:
    """Read-only modules available to candidate construction."""

    struct_module: ModuleType = struct
    zlib_module: ModuleType = zlib
    hashlib_module: ModuleType = hashlib
    z3_module: ModuleType | None = None

    def pack(self, fmt: str, *values: Any) -> bytes:
        return struct.pack(fmt, *values)

    def crc32(self, payload: bytes) -> int:
        return zlib.crc32(payload) & 0xFFFFFFFF

    def sha256(self, payload: bytes) -> str:
        return hashlib.sha256(payload).hexdigest()

    def has_z3(self) -> bool:
        return self.z3_module is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "struct": True,
            "zlib": True,
            "hashlib": True,
            "z3": self.has_z3(),
        }


def read_only_toolbox() -> SymbolicToolbox:
    """Return the read-only constructor toolbox; z3 is optional."""
    try:
        import z3  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - optional dependency, reported as False
        z3 = None
    return SymbolicToolbox(z3_module=z3)


class FrontierBranchFlipper:
    """Govern a plateau-triggered, bounded frontier flip.

    Parameters are callables, not model handles.  A caller that cannot produce
    an evidence-backed candidate must return ``None`` from ``solve``; the
    result then says ``no_candidate`` instead of pretending a flip happened.
    """

    def __init__(
        self,
        *,
        probe: Callable[[bytes], dict[str, Any]],
        solve: Callable[[int, dict[str, Any]], bytes | None],
        execute: Callable[[bytes], dict[str, Any]],
        config: FrontierFlipConfig | None = None,
        governor: FrontierBudgetGovernor | None = None,
        initial_edges: int = 0,
        initial_time_s: float = 0.0,
    ) -> None:
        self.config = config or FrontierFlipConfig()
        self.governor = governor or FrontierBudgetGovernor(
            plateau_seconds=self.config.plateau_seconds,
            min_gain_per_interval=self.config.min_gain_per_interval,
        )
        self.probe = probe
        self.solve = solve
        self.execute = execute
        self.initial_edges = max(0, int(initial_edges))
        if initial_time_s > 0:
            self.governor.observe(self.initial_edges, float(initial_time_s))
            # The first observation establishes the baseline; its plateau
            # counter must not count the pre-observation period.
            self.governor.plateau_elapsed_s = 0.0

    def observe(self, new_edges_total: int, now_s: float) -> dict[str, Any]:
        """Feed one real coverage observation and return the governor decision."""
        return dict(self.governor.observe(new_edges_total, now_s))

    @property
    def should_flip(self) -> bool:
        return self.governor.mode == "frontier_branch_flip"

    def run(self, initial: bytes = b"") -> dict[str, Any]:
        """Run at most ``max_rounds`` real flip rounds.

        The result keeps every raw probe/execute observation.  ``status`` is
        ``crash``, ``completed``, ``incomplete``, or a real failure class; it
        never claims a flip merely because the governor authorised one.
        """
        verifier = FrontierDeltaVerifier(
            probe=self.probe,
            solve=self.solve,
            execute=self.execute,
            max_rounds=self.config.max_rounds,
        )
        result = verifier.run(initial)
        result["schema"] = "frontier-branch-flipper/1"
        result["config"] = self.config.as_dict()
        result["governor"] = {
            "mode": self.governor.mode,
            "plateau_elapsed_s": round(self.governor.plateau_elapsed_s, 3),
            "decisions": list(self.governor.decisions),
        }
        result["toolbox"] = read_only_toolbox().as_dict()
        result["authorised_by_plateau"] = True
        result["frontier_flips"] = sum(
            1 for item in result.get("rounds", ())
            if isinstance(item, dict) and item.get("frontier_flipped")
        )
        return result

    def run_if_plateau(self, initial: bytes = b"") -> dict[str, Any]:
        """Run only when the governor's latest observation is a plateau."""
        if not self.should_flip:
            return {
                "schema": "frontier-branch-flipper/1",
                "status": "not_plateau",
                "authorised_by_plateau": False,
                "config": self.config.as_dict(),
                "governor": {
                    "mode": self.governor.mode,
                    "plateau_elapsed_s": round(
                        self.governor.plateau_elapsed_s, 3),
                    "decisions": list(self.governor.decisions),
                },
                "rounds": [],
                "frontier_flips": 0,
            }
        return self.run(initial)
