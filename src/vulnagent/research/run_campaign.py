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
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
import math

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
    _started_monotonic: float = field(
        default_factory=time.monotonic, init=False, repr=False,
    )
    #: Wall-clock already charged before the current process was started.
    #: Restored only from a validated task snapshot; keeping it separate from
    #: ``wall_seconds`` preserves the distinction between measured actions and
    #: elapsed coordination/downtime.
    _elapsed_before_resume: float = field(default=0.0, init=False, repr=False)
    _wall_seconds_before_resume: float = field(default=0.0, init=False, repr=False)
    _spent_seconds_before_resume: float = field(default=0.0, init=False, repr=False)
    #: AUD-18 D2: the fuzz campaign clock. Preparation (index build + taint) is
    #: timed and bounded separately by the caller and must NOT consume
    #: ``wall_cap``; after :meth:`begin_campaign` the fuzz balance starts from
    #: the full cap again. Offsets are cumulative totals captured at campaign
    #: start (0.0 until then, so an un-started ledger charges exactly as before).
    _campaign_started: bool = field(default=False, init=False, repr=False)
    _campaign_elapsed_offset: float = field(default=0.0, init=False, repr=False)
    _campaign_wall_offset: float = field(default=0.0, init=False, repr=False)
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

    def begin_campaign(self) -> None:
        """Start the fuzz budget from zero after preparation (AUD-18 D2).

        Everything booked before this call (index build, taint, build materials)
        is preparation: the caller bounds it separately and it must not eat the
        fuzz ``wall_cap``. Idempotent -- only the first call fixes the offsets,
        so a resumed ledger that already began its campaign cannot re-open it.
        """

        if self._campaign_started:
            return
        self._campaign_started = True
        self._campaign_elapsed_offset = self.elapsed_wall_seconds
        self._campaign_wall_offset = self.wall_seconds

    @property
    def preparation_seconds(self) -> float:
        """Preparation elapsed measured at campaign start (0 before it)."""

        return self._campaign_elapsed_offset if self._campaign_started else 0.0

    @property
    def _epoch_wall_start(self) -> float:
        return (
            self._campaign_wall_offset
            if self._campaign_started
            else self._wall_seconds_before_resume
        )

    @property
    def _epoch_elapsed_start(self) -> float:
        return (
            self._campaign_elapsed_offset
            if self._campaign_started
            else self._elapsed_before_resume
        )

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
    def elapsed_wall_seconds(self) -> float:
        """Actual elapsed time since this Task ledger was created."""
        return self._elapsed_before_resume + max(
            0.0, time.monotonic() - self._started_monotonic,
        )

    @classmethod
    def restore_from_task_snapshot(
        cls,
        snapshot: dict[str, object],
        *,
        task_id: str,
        run_id: str,
        execution_identity: dict[str, object],
        expected_wall_cap: float,
        now: datetime | None = None,
    ) -> "RunBudget":
        """Restore the shared ledger from one identity-bound Task snapshot.

        The caller must first establish that the surrounding Task/Context and
        Evidence checkpoint is trusted. This method validates the budget
        envelope itself, then charges every second since ``snapshot_at`` to
        elapsed wall time. It never accepts legacy or partial snapshots and
        does not authorize replay of any in-progress action.
        """

        def invalid(reason: str) -> ValueError:
            return ValueError(f"research budget snapshot rejected: {reason}")

        if not isinstance(snapshot, dict):
            raise invalid("snapshot_not_object")
        if snapshot.get("schema") != "research-task-budget-snapshot/3":
            raise invalid("unsupported_schema")
        if (
            not isinstance(task_id, str) or not task_id.strip()
            or not isinstance(run_id, str) or not run_id.strip()
        ):
            raise invalid("expected_identity_missing")
        if snapshot.get("task_id") != task_id or snapshot.get("task_run_id") != run_id:
            raise invalid("task_or_run_identity_mismatch")
        if snapshot.get("task_execution_identity_status") != "verified":
            raise invalid("task_execution_identity_unverified")
        if not isinstance(execution_identity, dict):
            raise invalid("execution_identity_not_object")
        if (
            execution_identity.get("schema") != "task-execution/2"
            or execution_identity.get("task_id") != task_id
            or execution_identity.get("run_id") != run_id
        ):
            raise invalid("execution_identity_mismatch")

        def aware_timestamp(value: object, field_name: str) -> datetime:
            if not isinstance(value, str) or not value:
                raise invalid(f"{field_name}_missing")
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise invalid(f"{field_name}_invalid") from exc
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise invalid(f"{field_name}_timezone_missing")
            return parsed

        execution_started = aware_timestamp(
            execution_identity.get("started_at"), "execution_started_at",
        )
        execution_deadline = aware_timestamp(
            execution_identity.get("deadline_at"), "execution_deadline_at",
        )
        execution_budget = execution_identity.get("requested_budget_seconds")
        if type(execution_budget) is not int or execution_budget <= 0:
            raise invalid("execution_budget_invalid")
        preparation_budget = execution_identity.get("preparation_budget_seconds")
        if preparation_budget is not None and (
            type(preparation_budget) is not int
            or preparation_budget < 0
            or preparation_budget > 1200
        ):
            raise invalid("execution_preparation_budget_invalid")
        expected_envelope = execution_budget + (preparation_budget or 0)
        if abs((execution_deadline - execution_started).total_seconds() - expected_envelope) > 1e-6:
            raise invalid("execution_budget_envelope_invalid")

        def finite_nonnegative(value: object, field_name: str) -> float:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise invalid(f"{field_name}_invalid")
            number = float(value)
            if not math.isfinite(number) or number < 0:
                raise invalid(f"{field_name}_invalid")
            return number

        def nonnegative_int(value: object, field_name: str) -> int:
            if type(value) is not int or value < 0:
                raise invalid(f"{field_name}_invalid")
            return value

        wall_cap = finite_nonnegative(snapshot.get("wall_cap"), "wall_cap")
        if wall_cap <= 0:
            raise invalid("wall_cap_invalid")
        expected = finite_nonnegative(expected_wall_cap, "expected_wall_cap")
        if not math.isclose(wall_cap, expected, rel_tol=0.0, abs_tol=1e-6):
            raise invalid("wall_cap_mismatch")
        if wall_cap > execution_budget:
            raise invalid("wall_cap_exceeds_task_budget")

        stamp_raw = snapshot.get("snapshot_at")
        if not isinstance(stamp_raw, str) or not stamp_raw:
            raise invalid("snapshot_time_missing")
        stamp = aware_timestamp(stamp_raw, "snapshot_time")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise invalid("current_time_timezone_missing")
        if stamp < execution_started or stamp > execution_deadline:
            raise invalid("snapshot_time_outside_task_envelope")
        downtime = (current - stamp).total_seconds()
        if not math.isfinite(downtime) or downtime < 0:
            raise invalid("snapshot_time_in_future")

        deadline_raw = snapshot.get("task_deadline_at")
        deadline = aware_timestamp(deadline_raw, "task_deadline")
        if deadline != execution_deadline:
            raise invalid("task_deadline_mismatch")
        if deadline <= current:
            raise invalid("task_deadline_expired")
        requested_budget = snapshot.get("requested_task_budget_seconds")
        if type(requested_budget) is not int or requested_budget <= 0:
            raise invalid("requested_task_budget_invalid")
        if requested_budget != execution_budget:
            raise invalid("requested_task_budget_mismatch")

        wall_seconds = finite_nonnegative(snapshot.get("wall_seconds"), "wall_seconds")
        elapsed = finite_nonnegative(
            snapshot.get("elapsed_wall_seconds"), "elapsed_wall_seconds",
        )
        available = finite_nonnegative(snapshot.get("available"), "available")
        committed = finite_nonnegative(
            snapshot.get("committed_reserved"), "committed_reserved",
        )
        reserved_raw = snapshot.get("reserved")
        if not isinstance(reserved_raw, dict):
            raise invalid("reserved_invalid")
        reserved: dict[str, float] = {}
        for key, value in reserved_raw.items():
            if not isinstance(key, str) or not key:
                raise invalid("reserved_key_invalid")
            reserved[key] = finite_nonnegative(value, "reserved_value")
        if not math.isclose(
            sum(reserved.values()), committed, rel_tol=0.0, abs_tol=2e-6,
        ):
            raise invalid("reserved_total_mismatch")
        resume_state = snapshot.get("resume_state")
        resume_fields = {
            "elapsed_before_resume_seconds",
            "wall_seconds_before_resume",
            "spent_seconds_before_resume",
        }
        if resume_state is None:
            # Earlier /3 snapshots predate process-epoch restoration and had
            # no prior downtime to account for.
            resume_state = {}
        if (
            not isinstance(resume_state, dict)
            or (resume_state and set(resume_state) != resume_fields)
        ):
            raise invalid("resume_state_invalid")
        elapsed_before_resume = finite_nonnegative(
            resume_state.get("elapsed_before_resume_seconds", 0.0),
            "elapsed_before_resume_seconds",
        )
        wall_seconds_before_resume = finite_nonnegative(
            resume_state.get("wall_seconds_before_resume", 0.0),
            "wall_seconds_before_resume",
        )
        spent_seconds_before_resume = finite_nonnegative(
            resume_state.get("spent_seconds_before_resume", 0.0),
            "spent_seconds_before_resume",
        )
        if (
            elapsed_before_resume > elapsed + 2e-6
            or wall_seconds_before_resume > wall_seconds + 2e-6
            or spent_seconds_before_resume > wall_cap + 2e-6
        ):
            raise invalid("resume_state_exceeds_snapshot")
        # AUD-18 D2: the fuzz campaign clock is optional. A snapshot without it
        # predates the split and MUST validate exactly as before (preparation
        # charged to ``wall_cap``); once present it is strictly checked.
        campaign_raw = snapshot.get("campaign")
        campaign_started = False
        campaign_elapsed_offset = 0.0
        campaign_wall_offset = 0.0
        if campaign_raw is not None:
            campaign_fields = {
                "started",
                "elapsed_offset_seconds",
                "wall_offset_seconds",
            }
            if (
                not isinstance(campaign_raw, dict)
                or set(campaign_raw) != campaign_fields
            ):
                raise invalid("campaign_state_invalid")
            if not isinstance(campaign_raw.get("started"), bool):
                raise invalid("campaign_started_invalid")
            campaign_started = campaign_raw["started"]
            campaign_elapsed_offset = finite_nonnegative(
                campaign_raw.get("elapsed_offset_seconds"),
                "campaign_elapsed_offset_seconds",
            )
            campaign_wall_offset = finite_nonnegative(
                campaign_raw.get("wall_offset_seconds"),
                "campaign_wall_offset_seconds",
            )
            if not campaign_started and (
                campaign_elapsed_offset != 0.0 or campaign_wall_offset != 0.0
            ):
                raise invalid("campaign_offsets_without_start")
            if campaign_started and (
                campaign_elapsed_offset > elapsed + 2e-6
                or campaign_wall_offset > wall_seconds + 2e-6
            ):
                raise invalid("campaign_offset_exceeds_snapshot")
        # Every completed process epoch is charged by the larger of measured
        # action wall time and elapsed wall time.  The cumulative charge at a
        # resume boundary therefore cannot be smaller than either cumulative
        # counter already written into that boundary.  Without this invariant,
        # a self-consistent but damaged snapshot could lower
        # spent_seconds_before_resume and raise available in tandem, silently
        # restoring budget that had already been consumed.
        charged_before = max(
            elapsed_before_resume - campaign_elapsed_offset
            if campaign_started else elapsed_before_resume,
            wall_seconds_before_resume - campaign_wall_offset
            if campaign_started else wall_seconds_before_resume,
        )
        if spent_seconds_before_resume + 2e-6 < max(0.0, charged_before):
            raise invalid("resume_prior_spend_understates_history")
        expected_available = max(
            0.0,
            wall_cap
            - spent_seconds_before_resume
            - max(
                wall_seconds - (
                    campaign_wall_offset
                    if campaign_started else wall_seconds_before_resume
                ),
                elapsed - (
                    campaign_elapsed_offset
                    if campaign_started else elapsed_before_resume
                ),
            )
            - committed,
        )
        if not math.isclose(available, expected_available, rel_tol=0.0, abs_tol=2e-6):
            raise invalid("available_balance_mismatch")

        stage_wall_raw = snapshot.get("stage_wall")
        stage_calls_raw = snapshot.get("stage_calls")
        stage_tokens_raw = snapshot.get("stage_tokens")
        if not all(isinstance(item, dict) for item in (
            stage_wall_raw, stage_calls_raw, stage_tokens_raw,
        )):
            raise invalid("stage_ledger_invalid")
        stage_wall: dict[str, float] = {}
        stage_calls: dict[str, int] = {}
        stage_tokens: dict[str, int] = {}
        for key, value in stage_wall_raw.items():
            if not isinstance(key, str) or not key:
                raise invalid("stage_wall_key_invalid")
            stage_wall[key] = finite_nonnegative(value, "stage_wall_value")
        for key, value in stage_calls_raw.items():
            if not isinstance(key, str) or not key:
                raise invalid("stage_calls_key_invalid")
            stage_calls[key] = nonnegative_int(value, "stage_calls_value")
        for key, value in stage_tokens_raw.items():
            if not isinstance(key, str) or not key:
                raise invalid("stage_tokens_key_invalid")
            stage_tokens[key] = nonnegative_int(value, "stage_tokens_value")
        unknown_tokens_raw = snapshot.get("stage_tokens_unknown")
        if (
            not isinstance(unknown_tokens_raw, list)
            or any(not isinstance(stage, str) or not stage for stage in unknown_tokens_raw)
            or len(set(unknown_tokens_raw)) != len(unknown_tokens_raw)
        ):
            raise invalid("stage_tokens_unknown_invalid")
        if sum(stage_wall.values()) > wall_seconds + 2e-6:
            raise invalid("stage_wall_exceeds_total")
        if any(
            stage not in stage_wall or stage not in stage_calls
            for stage in unknown_tokens_raw
        ):
            raise invalid("unknown_token_stage_missing")

        ledger = cls(
            probes=nonnegative_int(snapshot.get("probes"), "probes"),
            executions=nonnegative_int(snapshot.get("executions"), "executions"),
            llm_calls=nonnegative_int(snapshot.get("llm_calls"), "llm_calls"),
            wall_seconds=wall_seconds,
            crashes=nonnegative_int(snapshot.get("crashes"), "crashes"),
            skipped_by_negative_memory=nonnegative_int(
                snapshot.get("skipped_by_negative_memory"),
                "skipped_by_negative_memory",
            ),
            wall_cap=wall_cap,
            stage_wall=stage_wall,
            stage_calls=stage_calls,
            stage_tokens=stage_tokens,
            reserved=reserved,
            stage_tokens_unknown=set(unknown_tokens_raw),
        )
        current_epoch_wall = max(
            0.0,
            wall_seconds - (
                campaign_wall_offset
                if campaign_started else wall_seconds_before_resume
            ),
        )
        current_epoch_elapsed = max(
            0.0,
            elapsed - (
                campaign_elapsed_offset
                if campaign_started else elapsed_before_resume
            ),
        )
        ledger._elapsed_before_resume = elapsed + downtime
        ledger._wall_seconds_before_resume = wall_seconds
        ledger._spent_seconds_before_resume = (
            spent_seconds_before_resume
            + max(current_epoch_wall, current_epoch_elapsed)
            + downtime
        )
        if campaign_started:
            # The resumed process starts a fresh campaign epoch: preparation is
            # already outside the charge above and must not be subtracted twice,
            # while a later ``begin_campaign`` stays a no-op.
            ledger._campaign_started = True
            ledger._campaign_elapsed_offset = elapsed + downtime
            ledger._campaign_wall_offset = wall_seconds
        return ledger

    @property
    def available(self) -> float | None:
        """Seconds still spendable on this Task after bookings + reservations.

        ``None`` when no cap is set. Reservations for not-yet-run follow-up
        actions reduce availability, so a second episode block cannot quietly
        re-spend the whole cap.
        """
        if self.wall_cap is None:
            return None
        # AUD-18 D2: the balance is measured on the fuzz campaign clock, not on
        # the ledger-creation clock, so preparation never consumes the cap.
        epoch_elapsed = max(
            0.0, self.elapsed_wall_seconds - self._epoch_elapsed_start,
        )
        return self._available_for_epoch_elapsed(epoch_elapsed)

    def _available_for_epoch_elapsed(self, epoch_elapsed: float) -> float:
        """Compute balance against a captured current-epoch elapsed value."""
        # Within a process epoch, ``max`` avoids charging serial work twice in
        # measured actions and elapsed coordination. Validated process downtime
        # is already included in ``_spent_seconds_before_resume``.
        epoch_booked = max(0.0, self.wall_seconds - self._epoch_wall_start)
        spent = self._spent_seconds_before_resume + max(epoch_booked, epoch_elapsed)
        assert self.wall_cap is not None
        return max(0.0, self.wall_cap - spent - self._committed)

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
        return self.available is not None and self.available <= 0.0

    def snapshot(self) -> dict[str, float]:
        """Projection of the ledger. Numbers must match the counters exactly."""
        return {
            "probes": self.probes,
            "executions": self.executions,
            "llm_calls": self.llm_calls,
            "wall_seconds": round(self.wall_seconds, 6),
            "elapsed_wall_seconds": round(self.elapsed_wall_seconds, 6),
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
        epoch_elapsed = max(0.0, time.monotonic() - self._started_monotonic)
        campaign_elapsed = max(
            0.0,
            self._elapsed_before_resume + epoch_elapsed - self._epoch_elapsed_start,
        )
        available = (
            self._available_for_epoch_elapsed(campaign_elapsed)
            if self.wall_cap is not None else None
        )
        return {
            "snapshot_at": datetime.now(timezone.utc).isoformat(),
            "wall_cap": self.wall_cap,
            "wall_seconds": round(self.wall_seconds, 6),
            "elapsed_wall_seconds": round(
                self._elapsed_before_resume + epoch_elapsed, 6,
            ),
            "available": round(available, 6) if available is not None else None,
            "committed_reserved": round(self._committed, 6),
            "campaign": {
                "started": self._campaign_started,
                "elapsed_offset_seconds": round(self._campaign_elapsed_offset, 6),
                "wall_offset_seconds": round(self._campaign_wall_offset, 6),
            },
            "reserved": {k: round(v, 6) for k, v in self.reserved.items()},
            "probes": self.probes,
            "executions": self.executions,
            "llm_calls": self.llm_calls,
            "crashes": self.crashes,
            "skipped_by_negative_memory": self.skipped_by_negative_memory,
            "stage_wall": {k: round(v, 6) for k, v in self.stage_wall.items()},
            "stage_calls": dict(self.stage_calls),
            "stage_tokens": dict(self.stage_tokens),
            "stage_tokens_unknown": sorted(self.stage_tokens_unknown),
            "resume_state": {
                "elapsed_before_resume_seconds": round(
                    self._elapsed_before_resume, 6,
                ),
                "wall_seconds_before_resume": round(
                    self._wall_seconds_before_resume, 6,
                ),
                "spent_seconds_before_resume": round(
                    self._spent_seconds_before_resume, 6,
                ),
            },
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
        seed_hash: str = "",
        action_type: str = "",
        failure_category: str = "",
    ) -> bool:
        """True when this experiment identity already failed.

        Books the skip into the budget so avoided work is visible in the
        summary. The five-key identity (target/source + harness hash + seed hash
        + action type + failure category) must match; a different harness, seed
        or action is a new experiment, not a repeat.
        """
        if self.negative_memory.is_repeated(
            sink, cwe,
            target=target, source_hash=source_hash,
            harness_hash=harness_hash, config=config,
            seed_hash=seed_hash, action_type=action_type,
            failure_category=failure_category,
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
        seed_hash: str = "",
        action_type: str = "",
        failure_category: str = "",
    ) -> None:
        self.negative_memory.remember(
            sink, cwe, reason,
            target=target, source_hash=source_hash,
            harness_hash=harness_hash, config=config,
            seed_hash=seed_hash, action_type=action_type,
            failure_category=failure_category,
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
