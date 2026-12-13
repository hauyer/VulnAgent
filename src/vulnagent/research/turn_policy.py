"""W3: the single inter-TURN decision component for the research campaign.

This is NOT a second orchestrator. The existing ``AutomationDiscoveryEngine``
already owns the campaign loop (ingest -> build -> episode block -> candidates ->
verification). What was missing (W0 §4.2) is that the decision of *what to do
next* lived as scattered ``if`` branches with no trace and no observation-driven
memory. This module converges those decisions into ONE pure decision point:

    read the Observation of the just-finished episode block
      -> choose ONE next action (continue / improve_harness / probe_seed /
         stop_blocked / stop_exhausted)
      -> record WHY and HOW the next turn consumes this Observation.

The vocabulary mirrors :mod:`vulnagent.research.turn_controller` so the two do
not diverge: STOP_BLOCKED (environment), STOP_EXHAUSTED (budget / no signal),
EXECUTE-style continue / improve / probe. Crucially:

* a coverage gap / plateau never becomes a "the target is safe" verdict;
* an environment failure or budget exhaustion stops honestly (``under-
  observation`` / ``inconclusive``), it is NEVER recorded as a hypothesis being
  refuted;
* the policy only emits a DECISION; promoting a candidate to CONFIRMED stays
  exclusively with the independent Verification layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

__all__ = [
    "TurnAction", "TurnMemoryAdvice", "TurnDecision", "EpisodeObservation",
    "decide_next_turn",
]


class TurnAction:
    CONTINUE = "continue"                 # proceed to candidate hand-off / wrap-up
    IMPROVE_HARNESS = "improve_harness"    # target not effectively reached -> widen harness face
    PROBE_SEED = "probe_seed"              # plateaued coverage -> gate/adjust seed corpus
    FUZZ = "fuzz"                          # healthy growth + open leads -> another bounded block
    COLLECT_COVERAGE = "collect_coverage"   # coverage never measured -> re-collect before judging
    STOP_BLOCKED = "stop_environment_blocked"  # build/env failure; keep log, do not generalize
    STOP_EXHAUSTED = "stop_budget_or_no_signal"  # out of budget / no productive signal; inconclusive
    #: Stage F (guide 3.F.3): targeted coverage probe toward the leading
    #: hypothesis' callsite when the callsite was reached but the fault
    #: condition never fired (reachable-but-no-hit -> check constraints /
    #: structured input).
    TARGETED_PROBE = "targeted_probe"
    #: Stage F (guide 3.F.3 / ClusterFuzz handoff): a crash signature exists;
    #: route the input through an independent replay on the clean build before
    #: the formal verification layer. The loop itself never verifies.
    INDEPENDENT_REPLAY = "independent_replay"
    #: Stage F (guide 3.F.5): build/exec failure is an independent fact; the
    #: loop runs a repair action instead of stopping, and the failure is NEVER
    #: folded into "coverage 0 / no vulnerability".
    FIX_ENV = "fix_environment"


@dataclass(frozen=True, slots=True)
class EpisodeObservation:
    """What the just-finished episode block actually observed.

    Deliberately carries an explicit ``coverage_state`` (ok/error/unavailable/
    missing) so a tool failure can never be confused with a measured 0.
    """

    round_no: int
    crashes: int = 0
    #: libFuzzer ft (edge/feature) before and after the block; None = unmeasured.
    prev_ft: int | None = None
    current_ft: int | None = None
    #: "ok" | "error" | "unavailable" | "missing" (see coverage_layers.CoverageState).
    coverage_state: str = "missing"
    #: fraction of the static-reachable surface the block covered (0..1).
    gap_ratio: float = 0.0
    #: True/False only when source attribution is measured; None means unknown.
    target_effectively_tested: bool | None = None
    #: Provenance status for the target/harness/dependency coverage split.
    #: This is separate from ``coverage_state`` (fuzzer-level execution stats).
    target_attribution_state: str = "unknown"
    #: build / environment verdict of this block (RunVerdict value).
    build_verdict: str = "clean"
    #: seconds of the whole-Task budget still available (None = uncapped).
    remaining_budget_s: float | None = None
    #: The preceding execution was explicitly deferred by its own budget
    #: gate, even if another protected Task reserve remains available.
    execution_budget_exhausted: bool = False
    #: whether an LLM / harness-improvement capability is even available.
    harness_improvement_available: bool = False
    #: Stage F (3.F.4): functions actually hit this block (target provenance).
    hit_functions: tuple[str, ...] = ()
    #: Stage F (3.F.4): crash signatures observed this block (sanitizer group
    #: heads). Empty tuple = none; never fabricated.
    crash_signatures: tuple[str, ...] = ()
    #: Stage F (3.F.4): build / execution errors as INDEPENDENT facts. A
    #: non-empty list means the run itself failed -- it must NOT be folded into
    #: "coverage 0 / no vulnerability".
    build_errors: tuple[str, ...] = ()
    #: Stage F (3.F.2): whether the leading hypothesis' callsite function was
    #: dynamically hit. None = unknown (no coverage / not yet assessed).
    callsite_reached: bool | None = None
    #: Dynamic precision for the stable callsite mapping. Current coverage
    #: exports prove function hits only; branch/region/mechanism stay unknown.
    callsite_precision: str = ""
    callsite_id: str = ""
    #: Stable callsite IDs mapped from this episode's crash frames. A raw crash
    #: without this association is a candidate, not evidence for the current lead.
    crash_callsite_ids: tuple[str, ...] = ()

    def coverage_delta_value(self) -> int | None:
        """current_ft - prev_ft, or None when either side is unmeasured."""
        if self.prev_ft is None or self.current_ft is None:
            return None
        return self.current_ft - self.prev_ft


@dataclass(frozen=True, slots=True)
class TurnMemoryAdvice:
    """A caller-validated exact memory hit offered to the pure turn policy.

    The producer must only construct this value from a measured, exact-identity
    repository hit. The policy uses it to suppress the same action once; it is
    never a vulnerability verdict or a generalization to another experiment.
    """

    kind: str
    action: str
    evidence_id: str
    identity_sha256: str
    source_task_id: str = ""

    def is_valid(self) -> bool:
        """Return whether this is a sufficiently identified exact-memory hint."""
        import re

        return bool(
            self.kind == "exact_negative_harness_pair"
            and self.action == TurnAction.IMPROVE_HARNESS
            and self.evidence_id
            and re.fullmatch(r"[a-f0-9]{64}", self.identity_sha256)
        )

    def as_dict(self) -> dict[str, str]:
        """Return the compact, report-safe decision reference."""
        return {
            "kind": self.kind,
            "action": self.action,
            "evidence_id": self.evidence_id,
            "identity_sha256": self.identity_sha256,
            "source_task_id": self.source_task_id,
            "scope": "exact measured Harness pair only; not evidence of absence",
        }


@dataclass(frozen=True, slots=True)
class TurnDecision:
    """One traceable next-turn decision."""

    action: str
    reason: str
    next_uses: str
    coverage_delta: int | None = None
    remaining_budget_s: float | None = None
    #: the pre-execution hypothesis this action advances ("" = none open).
    hypothesis_id: str = ""
    #: exact repository memory that influenced this decision, when present.
    memory_advice: TurnMemoryAdvice | None = None


def _decide_next_turn_without_memory(
    obs: EpisodeObservation,
    *,
    hypotheses: tuple[object, ...] = (),
    ledger=None,
    plateau_rounds: int = 0,
    environment_repairable: bool = False,
    replay_handoff: bool = False,
    fuzz_available: bool = False,
    unavailable_focus_attempted: bool = False,
) -> TurnDecision:
    """Choose the next campaign action purely from this Observation.

    Args:
        obs: the observation of the just-finished episode block (the baseline).
        hypotheses: the bounded pre-execution candidate hypothesis set (C1).
            While open leads remain, healthy coverage growth keeps fuzzing
            (``FUZZ``) toward the leading hypothesis instead of wrapping up;
            without hypotheses the default is the historical ``CONTINUE``
            hand-off, except when unknown target attribution or measured global
            growth justifies another bounded fuzz observation.
        ledger: optional HypothesisLedger. When a plateau persists and another
            open lead exists, the policy switches the target lead instead of
            fuzzing the stalled one forever.
        plateau_rounds: consecutive bounded blocks ending with a sub-threshold
            coverage delta (<200). Drives the stage-F adjustment ladder:
            targeted probe -> switch lead -> wrap up.
        environment_repairable: when True, a build/exec failure emits
            ``FIX_ENV`` (repair branch) instead of ``STOP_BLOCKED``. The
            failure is an independent fact either way and NEVER becomes
            "coverage 0 / no vulnerability".
        replay_handoff: when True, an observed crash hands off via
            ``INDEPENDENT_REPLAY`` instead of the bare ``CONTINUE`` label. Both
            stop the loop at the candidate hand-off; the formal verification
            layer still owns the verdict.
        fuzz_available: whether the caller wired a bounded fuzz action. When
            target-source attribution is unknown but global coverage is growing,
            the policy may spend another bounded block instead of mistaking
            missing attribution for an unreachable target.

    Order of checks matters: environment failures and budget exhaustion stop
    first (they are never turned into coverage work); then the harness face is
    widened when the target was never effectively reached; then the stage-F
    adjustment ladder (targeted probe -> switch lead); otherwise continue to the
    candidate hand-off.
    """
    delta = (
        None if obs.prev_ft is None or obs.current_ft is None
        else obs.current_ft - obs.prev_ft
    )
    # G2: the single current lead is owned by the HypothesisLedger / research
    # scheduling state.  When a plateau switches A->B, A is marked SWITCHED and
    # drops out of open_leads(); ledger.lead() then returns B.  The old code
    # always picked hypotheses[0], which snapped back to A on the next turn.
    lead = None
    lead_id = ""
    lead_sink = ""
    if ledger is not None:
        lead_id = ledger.lead(
            remaining_budget_s=obs.remaining_budget_s,
        ) or ""
        # Resolve the lead object from the hypotheses tuple for sink/notes.
        for h in hypotheses:
            if getattr(h, "hypothesis_id", "") == lead_id:
                lead = h
                break
    # Only fall back to the static first hypothesis when there is no ledger.
    # With a ledger, an empty result means every lead is switched / deferred /
    # weakened; reviving hypotheses[0] here would silently reopen a dead lead.
    if not lead_id and hypotheses and ledger is None:
        lead = hypotheses[0]
        lead_id = getattr(lead, "hypothesis_id", "") or ""
    if lead is not None:
        lead_sink = getattr(lead, "target_sink", "") or ""

    # 1. Environment / build failure: an independent fact. Repair branch when
    #    a fix path is wired; otherwise stop, keep the log, do not generalize.
    #    Either way it is NEVER "coverage 0 / no vulnerability".
    if obs.build_verdict not in {"clean", "target_crash"} or obs.build_errors:
        if environment_repairable:
            return TurnDecision(
                action=TurnAction.FIX_ENV,
                reason=(
                    f"episode block verdict={obs.build_verdict} errors="
                    f"{list(obs.build_errors)}: the run itself failed. This is "
                    "an environment/build fact; run the repair branch, then "
                    "re-observe -- NOT a finding and NOT a refutation"
                ),
                next_uses="repair the build/exec environment on the same source "
                          "identity, rebuild, then produce a fresh "
                          "EpisodeObservation; do not count this round as "
                          "coverage or as evidence about the hypothesis",
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        return TurnDecision(
            action=TurnAction.STOP_BLOCKED,
            reason=(
                f"episode block verdict={obs.build_verdict}: the run itself failed; "
                "this is an environment/build problem, not a finding and not a refutation"
            ),
            next_uses="stop and keep the build/env log; record termination_reason accordingly; do not retried on the same identity",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 2. Budget exhaustion: stop honestly (under-observation / inconclusive).
    if (obs.execution_budget_exhausted
            or (obs.remaining_budget_s is not None and obs.remaining_budget_s <= 0)):
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason=(
                "execution budget gate deferred the episode; remaining Task reserves "
                "are not available to this action. Untested hypotheses stay under-observation"
                if obs.execution_budget_exhausted else
                "whole-Task budget exhausted: remaining 0s; no further experiment can "
                "run. Any untested hypothesis stays under-observation, NOT refuted"
            ),
            next_uses="stop; record termination_reason=budget_exhausted; emit no CONFIRMED from exhaustion; keep all logs",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 3. A real target crash this block -> hand off to independent replay /
    #    verification. The loop never promotes the candidate itself.
    if obs.crashes > 0:
        if replay_handoff:
            return TurnDecision(
                action=TurnAction.INDEPENDENT_REPLAY,
                reason=(
                    f"observed {obs.crashes} target crash(es) "
                    f"{list(obs.crash_signatures)[:3]}; route the crash input "
                    "through an independent replay on the clean build, then the "
                    "identity-bound candidate -> FuzzResult -> VerificationAgent"
                ),
                next_uses="replay the crashing input on a clean, identity-bound "
                          "build; the independent Verification layer owns "
                          "CONFIRMED/REJECTED",
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        return TurnDecision(
            action=TurnAction.CONTINUE,
            reason=(
                f"observed {obs.crashes} target fault(s); route through identity-bound "
                "candidate -> FuzzResult -> independent VerificationAgent"
            ),
            next_uses="build CANDIDATE + raw Evidence; the independent Verification layer owns CONFIRMED/REJECTED",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
            hypothesis_id=lead_id,
        )

    # 3.5 Coverage never measured at all (missing, NOT error/unavailable):
    #    re-collect the coverage profile before any reachability judgement;
    #    only afterwards do we decide between improving the harness and stopping.
    if obs.coverage_state == "missing":
        return TurnDecision(
            action=TurnAction.COLLECT_COVERAGE,
            reason=(
                "coverage profile never collected for this build identity; "
                "re-collect coverage before judging reachability -- missing is not 0"
            ),
            next_uses="run the coverage-instrumented binary / re-read cov sets on the SAME build; re-observe coverage_state",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 4. Coverage could not be measured: do NOT treat it as 0. A stable
    #    hypothesis callsite hit is still a real observation, however, and can
    #    justify exactly one bounded focus attempt on that lead. This is not a
    #    claim of coverage growth; the follow-up is useful to test the lead while
    #    the unavailable source-coverage state stays explicitly unknown.
    if obs.coverage_state != "ok":
        if (
            obs.coverage_state == "unavailable"
            and lead_id
            and fuzz_available
            and obs.target_effectively_tested is not False
            and not unavailable_focus_attempted
        ):
            return TurnDecision(
                action=TurnAction.FUZZ,
                reason=(
                    f"source coverage is unavailable and open lead {lead_id} "
                    "has no measured unreachable result; run one bounded "
                    "same-build experiment against this lead, keeping callsite "
                    "reachability and coverage growth unknown unless observed"
                ),
                next_uses=(
                    "use the resolved lead function for one bounded fuzz block "
                    "when supported, otherwise use the existing safe same-build "
                    "fallback; preserve unavailable coverage as unknown and re-observe"
                ),
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        if (obs.target_effectively_tested is None and fuzz_available
                and delta is not None and delta >= 200):
            return TurnDecision(
                action=TurnAction.FUZZ,
                reason=(
                    f"source-level coverage is {obs.coverage_state}, but libFuzzer "
                    f"reported {delta} additional inline features; continue one "
                    "bounded fuzz block while target-source reachability stays unknown"
                ),
                next_uses=(
                    "collect another bounded libFuzzer observation on the same build; "
                    "use ft growth only as global execution feedback, keep source "
                    "coverage and callsite reachability unknown"
                ),
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        if (obs.harness_improvement_available
                and obs.target_effectively_tested is False):
            return TurnDecision(
                action=TurnAction.IMPROVE_HARNESS,
                reason=(
                    f"coverage measurement state={obs.coverage_state} and the target was not "
                    "effectively tested; widening the harness face before drawing a conclusion"
                ),
                next_uses="rebuild/improve the harness against the uncovered entry surface; re-measure with the SAME build identity",
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason=(
                f"coverage state={obs.coverage_state} and no harness improvement path; "
                "coverage is unknown, not zero -- stop rather than claim safety"
                + (" after the bounded focus attempt" if unavailable_focus_attempted else "")
            ),
            next_uses="stop; record coverage_status honestly; no count=0 claim",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
            hypothesis_id=lead_id,
        )

    # 5. A measured zero target hit (only the harness wrapper ran): the fuzz
    #    corpus is not exercising the target -- widen the harness face.
    #    Unknown attribution deliberately falls through to the plateau/growth
    #    policy; it is not evidence that the target is unreachable.
    if obs.target_effectively_tested is False:
        if obs.harness_improvement_available:
            return TurnDecision(
                action=TurnAction.IMPROVE_HARNESS,
                reason=(
                    "dynamic coverage hit only the harness wrapper, not the target entry; "
                    "the seed/corpus cannot prove target gain until the harness reaches target code"
                ),
                next_uses="adjust the harness to branch into target entries; re-run the SAME build; never compare harness-only ft as target gain",
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason="harness never reached target code and no improvement capability; inconclusive",
            next_uses="stop; mark target_not_effectively_tested",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    if (obs.target_effectively_tested is None and fuzz_available
            and plateau_rounds == 0
            and (delta is None or delta < 200)):
        return TurnDecision(
            action=TurnAction.FUZZ,
            reason=(
                "target-source attribution is unknown and the first measured "
                "block has no clear feature growth; run one more bounded fuzz "
                "block to collect an independent observation before stopping"
            ),
            next_uses=(
                "compare the next block's execution and coverage facts; keep "
                "reachability unknown unless source attribution proves a hit "
                "or a measured zero"
            ),
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
            hypothesis_id=lead_id,
        )

    # An absent inline-ft baseline is unknown, not healthy growth. If the
    # hypothesis callsite was independently measured as hit, use the existing
    # structured probe boundary to test its input constraints; otherwise stop
    # this branch instead of repeatedly fuzzing on a fabricated delta.
    if delta is None:
        if obs.callsite_reached is True and lead_id:
            return TurnDecision(
                action=TurnAction.TARGETED_PROBE,
                reason=(
                    f"callsite of lead {lead_id} was dynamically reached, but the "
                    "libFuzzer inline-feature delta is unavailable; probe the "
                    "callsite's input constraints without inferring coverage growth"
                ),
                next_uses=(
                    "try one structured input at the reached callsite; preserve the "
                    "missing ft baseline as unknown and accept only measured evidence"
                ),
                coverage_delta=None,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason=(
                "libFuzzer inline-feature delta is unavailable and no reached "
                "hypothesis callsite supports a targeted probe; stop with "
                "productivity and reachability unresolved"
            ),
            next_uses=(
                "record ft growth as unknown; preserve any source-level observations "
                "and collect a valid INITED/DONE pair on a later run"
            ),
            coverage_delta=None,
            remaining_budget_s=obs.remaining_budget_s,
            hypothesis_id=lead_id,
        )

    # 6. Covered but stalled (flat or negative growth): the stage-F adjustment
    #    ladder. (a) the plateau persisted and another open lead exists ->
    #    switch lead instead of repeating a stalled experiment. (b) the lead's
    #    callsite WAS reached yet no fault fired -> the input constraints /
    #    structured format is suspect: run a targeted probe against that
    #    callsite. (c) otherwise gate/adjust seeds (historical behavior).
    if delta is not None and delta < 200:
        if plateau_rounds >= 2 and ledger is not None:
            nxt = ledger.next_lead(
                lead_id,
                remaining_budget_s=obs.remaining_budget_s,
            )
            if nxt:
                return TurnDecision(
                    action=TurnAction.FUZZ,
                    reason=(
                        f"coverage flat for {plateau_rounds} consecutive rounds on "
                        f"lead {lead_id} (delta={delta}); switching to open lead "
                        f"{nxt} rather than repeating a stalled experiment"
                    ),
                    next_uses="run the next bounded fuzz block toward the newly "
                              "selected lead; re-observe and re-rank leads",
                    coverage_delta=delta,
                    remaining_budget_s=obs.remaining_budget_s,
                    hypothesis_id=nxt,
                )
        if obs.callsite_reached is True and plateau_rounds >= 1:
            return TurnDecision(
                action=TurnAction.TARGETED_PROBE,
                reason=(
                    f"callsite of lead {lead_id or '?'} dynamically reached but no "
                    f"fault fired (plateau round {plateau_rounds}, ft delta={delta}); "
                    "the vulnerable input constraint/structured format is suspect "
                    "-- probe this callsite with structured / constraint-aware inputs"
                ),
                next_uses="synthesize a structured seed that drives the reached "
                          "callsite across its input-constraint branches; accept "
                          "only inputs that grow target coverage toward the lead",
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
                hypothesis_id=lead_id,
            )
        return TurnDecision(
            action=TurnAction.PROBE_SEED,
            reason=(
                f"coverage delta={delta} (<200): campaign plateaued; gate new seeds against "
                "the SAME build/budget and merge only those that grow target coverage"
            ),
            next_uses="seed gate: compare candidate seed vs existing corpus on the same build; accept -> merge -> next round consumes it",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
            hypothesis_id=lead_id,
        )

    # 7. Healthy growth, no crash: while a pre-execution hypothesis is still
    #    open, keep fuzzing toward it (another bounded block on the SAME build);
    #    only when no lead remains do we wrap to the candidate hand-off.
    if lead is not None:
        return TurnDecision(
            action=TurnAction.FUZZ,
            reason=(
                f"coverage grew by {delta} with no crash; open lead {lead_id} "
                f"(sink={lead_sink or 'unknown'}) not yet exercised -- continue bounded "
                "fuzzing on the same build/corpus instead of wrapping up early"
            ),
            next_uses="run another bounded fuzz block toward the open hypothesis; re-observe and re-rank leads; keep accumulating corpus",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
            hypothesis_id=lead_id,
        )
    if fuzz_available and delta is not None and delta >= 200:
        attribution = (
            "target-source attribution is unavailable"
            if obs.target_effectively_tested is None
            else "target code is measured as exercised"
        )
        return TurnDecision(
            action=TurnAction.FUZZ,
            reason=(
                f"global fuzz coverage grew by {delta} ({attribution}) and no "
                "open focused hypothesis remains; continue one bounded general "
                "fuzz block instead of ending while the corpus is productive"
            ),
            next_uses=(
                "collect another bounded general-fuzz observation; preserve "
                "source and callsite attribution at their measured precision"
            ),
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )
    return TurnDecision(
        action=TurnAction.CONTINUE,
        reason=(
            f"coverage grew by {delta} with no crash; no open hypothesis remains -- "
            "wrap to candidate hand-off"
        ),
        next_uses="continue; re-prioritize hypotheses by newly-covered functions; keep accumulating corpus",
        coverage_delta=delta,
        remaining_budget_s=obs.remaining_budget_s,
    )


def decide_next_turn(
    obs: EpisodeObservation,
    *,
    hypotheses: tuple[object, ...] = (),
    ledger=None,
    plateau_rounds: int = 0,
    environment_repairable: bool = False,
    replay_handoff: bool = False,
    fuzz_available: bool = False,
    unavailable_focus_attempted: bool = False,
    memory_advice: TurnMemoryAdvice | None = None,
) -> TurnDecision:
    """Choose the next action, optionally consuming one exact memory result.

    A validated exact negative Harness pair can suppress a proposed duplicate
    Harness action, but cannot refute a hypothesis or redirect the campaign to
    an unrelated action without new observations.
    """
    decision = _decide_next_turn_without_memory(
        obs,
        hypotheses=hypotheses,
        ledger=ledger,
        plateau_rounds=plateau_rounds,
        environment_repairable=environment_repairable,
        replay_handoff=replay_handoff,
        fuzz_available=fuzz_available,
        unavailable_focus_attempted=unavailable_focus_attempted,
    )
    if (
        not isinstance(memory_advice, TurnMemoryAdvice)
        or not memory_advice.is_valid()
        or decision.action != memory_advice.action
    ):
        return decision
    return replace(
        decision,
        action=TurnAction.STOP_EXHAUSTED,
        reason=(
            "exact-identity measured memory already covers this Harness pair; "
            "skip the duplicate experiment and keep the hypothesis unresolved "
            f"(source Evidence {memory_advice.evidence_id})"
        ),
        next_uses=(
            "stop this duplicate action; retain the measured memory Evidence; "
            "require a changed experiment identity or new Observation before retry"
        ),
        memory_advice=memory_advice,
    )
