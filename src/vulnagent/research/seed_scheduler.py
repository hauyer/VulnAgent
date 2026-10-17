"""Per-seed promotion / minimization / retirement scheduling within ONE corpus.

WHY THIS IS A SEPARATE MODULE (audit of the existing scheduling layer):

  * ``research/energy_scheduler.py`` splits a wall-clock budget across *fuzz
    faces / targets* (macro scheduling). It never looks inside one corpus.
  * ``research/corpus_accumulator.py`` is an append-only, SHA-256-deduplicated
    on-disk corpus. It stores seeds; it never ranks, promotes or retires them.
  * ``research/mutator_corpus.py`` decides keep/drop of *candidates* during an
    offline probe pass via ``decide_keep``. It does not re-rank already-accepted
    seeds for the next round, and emits no retire/minimize policy.

The missing micro-decision -- "given the accumulated corpus, which seeds get
MORE fuzzing energy next round, which are redundant and should be minimized
away, and which are stale dead-weight to retire" -- is what this module adds.
It never runs fuzz, never deletes files; it only returns deterministic
scheduling decisions for the orchestrator to apply.

PROVENANCE FIELD ALIGNMENT (do not invent a parallel identity scheme):

``SeedRecord`` deliberately reuses the names that
``research.mutator_corpus.CorpusEntry`` already carries -- ``input_hash``
(``input_sha256`` of the bytes), ``parent_hash``, ``round_added`` -- plus the
probe-side ``coverage_delta`` cardinality from ``ProbeObservation``. The
campaign already records parent/mutation/acceptance/coverage-delta on its trace
events; this module consumes those same numbers instead of re-deriving them.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

__all__ = [
    "SeedRecord",
    "SeedDecision",
    "SeedScheduler",
]


@dataclass(frozen=True, slots=True)
class SeedRecord:
    """One corpus seed's scheduling facts (provenance aligned with
    ``mutator_corpus.CorpusEntry`` + ``ProbeObservation``)."""

    input_hash: str
    coverage_delta: int       # new features this seed contributed when accepted
    exec_us: int              # per-input execution cost (microseconds)
    age_rounds: int           # rounds since the seed was discovered
    parent_hash: str | None = None
    round_added: int = 0
    has_crash: bool = False
    mutation_method: str = "unknown"  # provenance: how the seed was produced


@dataclass(frozen=True, slots=True)
class SeedDecision:
    """One scheduling verdict for one seed."""

    input_hash: str
    action: str               # "promote" | "keep" | "minimize" | "retire"
    score: float
    reasons: tuple[str, ...]


class SeedScheduler:
    """Deterministic, testable per-seed energy/promotion policy.

    Score = coverage delta per microsecond (speed-aware, AFL-style) with a hard
    crash bonus -- a seed that reaches a crash is always promoted and never
    retired, whatever its age.
    """

    def __init__(
        self,
        *,
        min_promote_delta: int = 5,
        retire_after_rounds: int = 5,
        slow_exec_us: int = 5000,
        crash_bonus: float = 5000.0,
    ) -> None:
        self.min_promote_delta = min_promote_delta
        self.retire_after_rounds = retire_after_rounds
        self.slow_exec_us = slow_exec_us
        self.crash_bonus = crash_bonus

    def score(self, rec: SeedRecord) -> float:
        """Speed-aware novelty score: coverage edges per microsecond + crash bonus."""
        base = rec.coverage_delta * 1000.0 / max(rec.exec_us, 1)
        return base + (self.crash_bonus if rec.has_crash else 0.0)

    def schedule(self, records: Sequence[SeedRecord] | Iterable[SeedRecord]) -> list[SeedDecision]:
        records = list(records)
        if not records:
            return []
        # A "better seed" exists when some other seed clearly outscores this one.
        max_delta = max(r.coverage_delta for r in records)
        decisions: list[SeedDecision] = []
        for rec in records:
            score = self.score(rec)
            reasons: list[str] = []
            # 1. Crash-bearing seeds are precious: always promote, never retire.
            if rec.has_crash:
                reasons.append("crash_seed: preserve and re-run")
                decisions.append(SeedDecision(rec.input_hash, "promote", score, tuple(reasons)))
                continue
            # 2. Productive seeds: promote (extra energy next round).
            if rec.coverage_delta >= self.min_promote_delta:
                reasons.append(
                    f"coverage_delta={rec.coverage_delta}>= {self.min_promote_delta}"
                )
                if rec.exec_us > self.slow_exec_us:
                    reasons.append(
                        f"slow_exec_us={rec.exec_us}: promote but cap energy"
                    )
                decisions.append(SeedDecision(rec.input_hash, "promote", score, tuple(reasons)))
                continue
            # 3. Old, never-productive seeds with a productive alternative: retire.
            if rec.age_rounds >= self.retire_after_rounds and rec.coverage_delta == 0:
                reasons.append(
                    f"age_rounds={rec.age_rounds}>= {self.retire_after_rounds} "
                    "and never contributed coverage"
                )
                if max_delta >= self.min_promote_delta:
                    reasons.append("superseded by productive seeds")
                decisions.append(SeedDecision(rec.input_hash, "retire", score, tuple(reasons)))
                continue
            # 4. Small-delta but old seeds while a better seed exists: minimize
            #    (merge into the -merge=1 minimization pass rather than retire).
            if (
                rec.age_rounds >= self.retire_after_rounds
                and 0 < rec.coverage_delta < self.min_promote_delta
                and max_delta >= self.min_promote_delta
            ):
                reasons.append(
                    f"coverage_delta={rec.coverage_delta} below threshold and a "
                    "better seed exists: minimize"
                )
                decisions.append(SeedDecision(rec.input_hash, "minimize", score, tuple(reasons)))
                continue
            # 5. Otherwise keep on the normal rotation.
            reasons.append(
                f"coverage_delta={rec.coverage_delta}, age_rounds={rec.age_rounds}: keep"
            )
            decisions.append(SeedDecision(rec.input_hash, "keep", score, tuple(reasons)))
        return decisions
