"""WP6: one per-run feedback campaign — corpus identity, negative memory and
cost budget live together, instead of several parallel evolution programs
that each keep their own corpus and statistics.

Convergence rules this module owns:

* One :class:`CampaignSession` = one run identity. Every episode in the run
  mutates against the SAME :class:`~vulnagent.research.mutator_corpus.CorpusStore`:
  previous-generation inputs are kept, deduplicated by SHA-256 of the bytes,
  and each surviving candidate records its parent input, the observed change
  (acceptability / coverage delta / crash) and the probe cost. Multiple
  episodes of one run are NOT independent trials — the corpus accumulates.
* Offline ``mutate(bytes)`` only. This module never installs a libFuzzer
  ``LLVMFuzzerCustomMutator`` online callback; online mode stays a separate,
  not-yet-built path.
* Every probe, every target execution and every LLM call books into the same
  :class:`RunBudget`. A campaign must stop spending once the budget is
  exhausted; model calls and extra exploration probes are not free overhead.
* :class:`CampaignSummary` numbers are recomputed from the store and the ledger
  on every call. ``to_dict`` / JSON are projections; changing the export
  format never changes the conclusion.
* A summary rebuilt after the fact (e.g. reconstructed from a saved trace long
  after the run ended) is flagged ``backfilled=True``. It is a backfilled
  decision summary, not a live event, and callers must not present it as one.

Negative memory (:class:`~vulnagent.research.negative_memory.NegativeMemory`)
is the advisory gate for whether a sink x cwe is worth another episode: it is
identity-scoped and never blocks a probe once the episode started.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from vulnagent.research.mutator_corpus import (
    CorpusStore,
    MutatorTraceWriter,
    OfflinePassReport,
    ProbeCost,
    ProbeObservation,
    run_offline_mutator_pass,
)
from vulnagent.research.negative_memory import NegativeMemory

__all__ = [
    "CampaignSession",
    "CampaignSummary",
    "RunBudget",
]


# ---------------------------------------------------------------------------
# Unified cost ledger
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class RunBudget:
    """Everything one run spent, booked at the call site.

    ``wall_cap`` bounds the whole campaign (probes + executions + LLM calls).
    Counters are deliberately flat: a probe, an execution and a model call are
    all line items, so no "extra" exploration cost escapes the ledger.
    """

    probes: int = 0
    executions: int = 0
    llm_calls: int = 0
    wall_seconds: float = 0.0
    crashes: int = 0
    skipped_by_negative_memory: int = 0
    wall_cap: float | None = None

    def book_probe(self, *, probes: int = 1, wall_seconds: float = 0.0) -> None:
        self.probes += max(0, probes)
        self.wall_seconds += max(0.0, wall_seconds)

    def book_execution(self, *, wall_seconds: float = 0.0) -> None:
        self.executions += 1
        self.wall_seconds += max(0.0, wall_seconds)

    def book_llm_call(self, *, wall_seconds: float = 0.0) -> None:
        self.llm_calls += 1
        self.wall_seconds += max(0.0, wall_seconds)

    def note_crash(self) -> None:
        self.crashes += 1

    def note_skipped_by_negative_memory(self) -> None:
        self.skipped_by_negative_memory += 1

    @property
    def exhausted(self) -> bool:
        return self.wall_cap is not None and self.wall_seconds >= self.wall_cap

    def snapshot(self) -> dict[str, float]:
        """Projection of the ledger. Numbers must match the counters exactly."""
        return {
            "probes": self.probes,
            "executions": self.executions,
            "llm_calls": self.llm_calls,
            "wall_seconds": round(self.wall_seconds, 6),
            "crashes": self.crashes,
            "skipped_by_negative_memory": self.skipped_by_negative_memory,
            "wall_cap": self.wall_cap,
        }


# ---------------------------------------------------------------------------
# Recomputable campaign summary
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CampaignSummary:
    """Recomputed facts about one run.

    ``backfilled`` is True when this summary was rebuilt after the run ended
    (e.g. from a saved trace) rather than produced live. Backfilled summaries
    are history, not realtime events.
    """

    run_id: str
    episode_count: int
    input_count: int
    coverage_features: int
    productive_seeds: int
    crashes: int
    probes: int
    executions: int
    llm_calls: int
    wall_seconds: float
    skipped_by_negative_memory: int
    rejected_inputs: int
    duplicates_rejected: int
    backfilled: bool = False

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "episode_count": self.episode_count,
            "input_count": self.input_count,
            "coverage_features": self.coverage_features,
            "productive_seeds": self.productive_seeds,
            "crashes": self.crashes,
            "probes": self.probes,
            "executions": self.executions,
            "llm_calls": self.llm_calls,
            "wall_seconds": round(self.wall_seconds, 6),
            "skipped_by_negative_memory": self.skipped_by_negative_memory,
            "rejected_inputs": self.rejected_inputs,
            "duplicates_rejected": self.duplicates_rejected,
            "backfilled": self.backfilled,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


# ---------------------------------------------------------------------------
# The session: one corpus identity, one budget, one negative-memory store
# ---------------------------------------------------------------------------


class CampaignSession:
    """One fuzzing/feedback run: shared corpus, shared budget, advisory memory.

    Episodes share the accumulating :class:`CorpusStore`. The first episode's
    survivors are the next episode's parents and coverage baseline, so a run is
    a single evolving corpus — never N independent fresh trials.
    """

    def __init__(
        self,
        run_id: str,
        *,
        diversity_threshold: float = 0.15,
        max_seed_bytes: int = 65536,
        budget: RunBudget | None = None,
        negative_memory: NegativeMemory | None = None,
    ) -> None:
        self.run_id = run_id
        self.store = CorpusStore(
            diversity_threshold=diversity_threshold,
            max_seed_bytes=max_seed_bytes,
        )
        self.budget = budget or RunBudget()
        self.negative_memory = negative_memory or NegativeMemory()
        self._reports: list[OfflinePassReport] = []

    # -- baseline corpus ----------------------------------------------------

    def load_initial(self, seeds: Iterable[bytes]) -> int:
        """Pre-load the previous baseline corpus (initial seeds / extra_seeds).

        Existing survivors are kept, never replaced by a later probe result.
        """
        return self.store.load_existing(seeds)

    # -- negative-memory advisory gate --------------------------------------

    def should_skip_episode(
        self,
        sink: str,
        cwe: str,
        *,
        target: str = "",
        source_hash: str = "",
        harness_hash: str = "",
        config: str = "",
    ) -> bool:
        """True when this sink x cwe already failed for the same target identity.

        Books the skip into the budget so avoided work is visible in the
        summary. Identity fields must match exactly; a different target version
        or harness is a new experiment, not a repeat.
        """
        if self.negative_memory.is_repeated(
            sink, cwe,
            target=target, source_hash=source_hash,
            harness_hash=harness_hash, config=config,
        ):
            self.budget.note_skipped_by_negative_memory()
            return True
        return False

    def remember_failure(
        self,
        sink: str,
        cwe: str,
        reason: str,
        *,
        target: str = "",
        source_hash: str = "",
        harness_hash: str = "",
        config: str = "",
    ) -> None:
        self.negative_memory.remember(
            sink, cwe, reason,
            target=target, source_hash=source_hash,
            harness_hash=harness_hash, config=config,
        )

    # -- LLM calls are line items, not free overhead ------------------------

    def observe_llm_call(self, *, wall_seconds: float = 0.0) -> None:
        """Book one model invocation spent deciding the next mutation plan."""
        self.budget.book_llm_call(wall_seconds=wall_seconds)

    # -- one episode --------------------------------------------------------

    def _default_parents(self) -> tuple[bytes, ...]:
        """Mutate from effective ancestors first; fall back to the whole corpus."""
        ancestors = self.store.effective_ancestors()
        if ancestors:
            return tuple(e.data for e in ancestors)
        return self.store.seed_bytes()

    def episode(
        self,
        *,
        mutate: Callable[[bytes], bytes],
        probe: Callable[[bytes, frozenset[str]], ProbeObservation],
        parents: Iterable[bytes] | None = None,
        round_no: int = 1,
        observation_prompt: str = "",
        trace_writer: MutatorTraceWriter | None = None,
    ) -> OfflinePassReport:
        """Run one offline mutation episode against the shared accumulating corpus.

        ``mutate`` is the offline ``bytes -> bytes`` transform. The probe is an
        injected adapter; its cost (probes / wall / ft) is booked into this
        session's budget, and every crashed observation bumps the crash ledger.
        """
        if self.budget.exhausted:
            return OfflinePassReport(
                round_no=round_no, parents=0, candidates_probed=0,
                duplicates_rejected=0, kept=0, rejected=0,
                crashes=0, total_probes=0,
                corpus_digest_after=self.store.digest(),
            )

        booked = self.budget

        def booked_probe(data: bytes, baseline: frozenset[str]) -> ProbeObservation:
            obs = probe(data, baseline)
            cost: ProbeCost = obs.cost
            booked.book_probe(
                probes=cost.probes or 1,
                wall_seconds=cost.wall_seconds,
            )
            if obs.crashed:
                booked.note_crash()
            return obs

        parent_bytes = (
            tuple(parents) if parents is not None else self._default_parents()
        )

        report = run_offline_mutator_pass(
            store=self.store,
            parents=parent_bytes,
            mutate=mutate,
            probe=booked_probe,
            writer=trace_writer,
            observation_prompt=observation_prompt,
            round_no=round_no,
            run_id=self.run_id,
        )
        self._reports.append(report)
        return report

    # -- recomputable summary -----------------------------------------------

    def summary(self, *, backfilled: bool = False) -> CampaignSummary:
        """Recompute the run summary from the corpus store and the budget.

        Numbers are derived from current state on every call; nothing is
        cached. ``to_dict`` / ``to_json`` are pure projections of this result.
        """
        rejected = sum(r.rejected for r in self._reports)
        duplicates = sum(r.duplicates_rejected for r in self._reports)
        budget = self.budget
        return CampaignSummary(
            run_id=self.run_id,
            episode_count=len(self._reports),
            input_count=len(self.store),
            coverage_features=len(self.store.coverage_union()),
            productive_seeds=len(self.store.effective_ancestors()),
            crashes=budget.crashes,
            probes=budget.probes,
            executions=budget.executions,
            llm_calls=budget.llm_calls,
            wall_seconds=budget.wall_seconds,
            skipped_by_negative_memory=budget.skipped_by_negative_memory,
            rejected_inputs=rejected,
            duplicates_rejected=duplicates,
            backfilled=backfilled,
        )
