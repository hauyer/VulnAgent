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

    ``wall_cap`` bounds the WHOLE Task (build + model + probe + fuzz + minimize
    + verify). Counters are deliberately flat: a probe, an execution and a
    model call are all line items, so no "extra" exploration cost escapes the
    ledger.

    W5 adds a per-STAGE dimensional ledger on top (additive, never replacing
    the flat counters above): wall / calls / tokens are recorded separately per
    stage (build/model/probe/run/minimize/verify) so a vague single "seconds"
    number cannot hide where the budget actually went, and a follow-up action
    (retry, harness improvement, second episode block) can only RESERVE the
    REMAINING balance -- retries never reset the total.
    """

    probes: int = 0
    executions: int = 0
    llm_calls: int = 0
    wall_seconds: float = 0.0
    crashes: int = 0
    skipped_by_negative_memory: int = 0
    wall_cap: float | None = None
    #: W5: per-stage dimensional cost. stage -> {wall_seconds, calls, tokens}.
    stage_wall: dict[str, float] = field(default_factory=dict)
    stage_calls: dict[str, int] = field(default_factory=dict)
    stage_tokens: dict[str, int] = field(default_factory=dict)
    #: W5: per-stage reservation held for a follow-up action that has not spent
    #: yet. Reservations reduce ``available`` but do NOT add to wall_seconds;
    #: ``settle`` releases the reservation and books the actual spend.
    reserved: dict[str, float] = field(default_factory=dict)
    #: R6: stages whose token count could NOT be obtained from the provider.
    # A stage in here has an UNKNOWN token usage -- it is NEVER recorded as 0.
    stage_tokens_unknown: set[str] = field(default_factory=set)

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

    # -- W5: per-stage dimensional booking / reserve / settle --------------

    def book_stage(
        self,
        stage: str,
        *,
        wall_seconds: float = 0.0,
        calls: int = 0,
        tokens: int | None = 0,
    ) -> None:
        """Book one stage's actual spend into the dimensional ledger.

        Also advances the shared ``wall_seconds`` so the whole-Task cap sees it.
        A retry / improvement / second block MUST book against the same Task
        total; it never resets the balance.

        R6: ``tokens=None`` means the provider did not report a token count --
        the stage is then recorded as UNKNOWN (``stage_tokens_unknown``), never
        as 0 (which would falsely imply a free model call). The flat
        ``llm_calls`` / ``executions`` counters are reconciled here so the
        summary cannot disagree with the dimensional ledger.
        """
        w = max(0.0, wall_seconds)
        self.stage_wall[stage] = self.stage_wall.get(stage, 0.0) + w
        self.stage_calls[stage] = self.stage_calls.get(stage, 0) + max(0, calls)
        if tokens is None:
            self.stage_tokens_unknown.add(stage)
        else:
            self.stage_tokens[stage] = self.stage_tokens.get(stage, 0) + max(0, tokens)
        self.wall_seconds += w
        # Reconcile the flat counters with stage semantics so summary numbers
        # match the dimensional ledger.
        if stage == "model":
            self.llm_calls += max(1, calls) if calls else 1
        elif stage in ("run", "run_improve", "probe", "verify", "minimize"):
            self.executions += 1

    @property
    def _committed(self) -> float:
        return sum(self.reserved.values())

    @property
    def available(self) -> float | None:
        """Seconds still spendable on this Task after bookings + reservations.

        ``None`` when no cap is set. Reservations for not-yet-run follow-up
        actions reduce availability, so a second episode block cannot quietly
        re-spend the whole cap.
        """
        if self.wall_cap is None:
            return None
        return max(0.0, self.wall_cap - self.wall_seconds - self._committed)

    def reserve(self, stage: str, seconds: float) -> float:
        """Reserve up to ``seconds`` of the REMAINING balance for ``stage``.

        Returns the amount actually reserved (``<= seconds``, ``<= available``).
        The reservation is advisory: it reduces availability but books nothing
        until :meth:`settle`. A caller must size the follow-up action from the
        returned value, never from the original cap.
        """
        avail = self.available
        amt = max(0.0, min(max(0.0, seconds), avail if avail is not None else max(0.0, seconds)))
        self.reserved[stage] = self.reserved.get(stage, 0.0) + amt
        return amt

    def settle(
        self,
        stage: str,
        *,
        wall_seconds: float = 0.0,
        calls: int = 0,
        tokens: int = 0,
    ) -> None:
        """Release ``stage``'s reservation and book the ACTUAL spend.

        A failed / timed-out / cancelled action still settles for what it
        actually burned (the caller passes the measured spend), so cost is not
        lost when an action does not complete "successfully".
        """
        self.reserved[stage] = 0.0
        self.book_stage(stage, wall_seconds=wall_seconds, calls=calls, tokens=tokens)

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

    def task_snapshot(self) -> dict[str, object]:
        """W5: the whole-Task dimensional cost projection.

        wall / calls / tokens are split per stage (build/model/probe/run/
        minimize/verify) plus the shared totals and remaining balance. This is a
        pure projection of the ledger; nothing is cached.
        """
        return {
            "wall_cap": self.wall_cap,
            "wall_seconds": round(self.wall_seconds, 6),
            "available": (round(self.available, 6) if self.available is not None else None),
            "committed_reserved": round(self._committed, 6),
            "probes": self.probes,
            "executions": self.executions,
            "llm_calls": self.llm_calls,
            "crashes": self.crashes,
            "skipped_by_negative_memory": self.skipped_by_negative_memory,
            "stage_wall": {k: round(v, 6) for k, v in self.stage_wall.items()},
            "stage_calls": dict(self.stage_calls),
            "stage_tokens": dict(self.stage_tokens),
            "stage_tokens_unknown": sorted(self.stage_tokens_unknown),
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
    #: R4: number of research turns (decision->action units) actually executed
    #: inside the campaign. Distinct from ``episode_count`` (offline mutate
    #: passes) and from libFuzzer internal rounds.
    research_turns: int = 0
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
            "research_turns": self.research_turns,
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
        #: R4: count of research turns (decision->action units) executed.
        self.research_turns: int = 0

    def note_research_turn(self, n: int = 1) -> None:
        """Record that a research turn (decision -> real action) executed.

        This is distinct from an offline mutate episode and from a libFuzzer
        internal round; the summary reports it separately so the "after-the-fact
        single decision" can never be mistaken for a real multi-turn loop.
        """
        self.research_turns += max(0, n)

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
            research_turns=self.research_turns,
            backfilled=backfilled,
        )
