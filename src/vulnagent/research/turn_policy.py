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

from dataclasses import dataclass, field

__all__ = ["TurnAction", "TurnDecision", "EpisodeObservation", "decide_next_turn"]


class TurnAction:
    CONTINUE = "continue"                 # proceed to candidate hand-off / wrap-up
    IMPROVE_HARNESS = "improve_harness"    # target not effectively reached -> widen harness face
    PROBE_SEED = "probe_seed"              # plateaued coverage -> gate/adjust seed corpus
    STOP_BLOCKED = "stop_environment_blocked"  # build/env failure; keep log, do not generalize
    STOP_EXHAUSTED = "stop_budget_or_no_signal"  # out of budget / no productive signal; inconclusive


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
    #: whether at least one TARGET function (not just the harness wrapper) ran.
    target_effectively_tested: bool = False
    #: build / environment verdict of this block (RunVerdict value).
    build_verdict: str = "clean"
    #: seconds of the whole-Task budget still available (None = uncapped).
    remaining_budget_s: float | None = None
    #: whether an LLM / harness-improvement capability is even available.
    harness_improvement_available: bool = False

    def coverage_delta_value(self) -> int | None:
        """current_ft - prev_ft, or None when either side is unmeasured."""
        if self.prev_ft is None or self.current_ft is None:
            return None
        return self.current_ft - self.prev_ft


@dataclass(frozen=True, slots=True)
class TurnDecision:
    """One traceable next-turn decision."""

    action: str
    reason: str
    next_uses: str
    coverage_delta: int | None = None
    remaining_budget_s: float | None = None


def decide_next_turn(obs: EpisodeObservation) -> TurnDecision:
    """Choose the next campaign action purely from this Observation.

    Order of checks matters: environment failures and budget exhaustion stop
    first (they are never turned into coverage work); then the harness face is
    widened when the target was never effectively reached; then seed probing on a
    plateau; otherwise continue to the candidate hand-off.
    """
    delta = (
        None if obs.prev_ft is None or obs.current_ft is None
        else obs.current_ft - obs.prev_ft
    )

    # 1. Environment / build failure: stop, keep the log, do not generalize.
    if obs.build_verdict not in {"clean", "target_crash"}:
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
    if obs.remaining_budget_s is not None and obs.remaining_budget_s <= 0:
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason=(
                "whole-Task budget exhausted: remaining 0s; no further experiment can "
                "run. Any untested hypothesis stays under-observation, NOT refuted"
            ),
            next_uses="stop; record termination_reason=budget_exhausted; emit no CONFIRMED from exhaustion; keep all logs",
            coverage_delta=delta,
            remaining_budget_s=0.0,
        )

    # 3. A real target crash this block -> continue to candidate hand-off.
    if obs.crashes > 0:
        return TurnDecision(
            action=TurnAction.CONTINUE,
            reason=(
                f"observed {obs.crashes} target fault(s); route through identity-bound "
                "candidate -> FuzzResult -> independent VerificationAgent"
            ),
            next_uses="build CANDIDATE + raw Evidence; the independent Verification layer owns CONFIRMED/REJECTED",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 4. Coverage could not be measured: do NOT treat it as 0. If the target was
    #    never effectively tested and we can still improve the harness, do so;
    #    otherwise stop honestly rather than claim a safe target.
    if obs.coverage_state != "ok":
        if obs.harness_improvement_available and not obs.target_effectively_tested:
            return TurnDecision(
                action=TurnAction.IMPROVE_HARNESS,
                reason=(
                    f"coverage measurement state={obs.coverage_state} and the target was not "
                    "effectively tested; widening the harness face before drawing a conclusion"
                ),
                next_uses="rebuild/improve the harness against the uncovered entry surface; re-measure with the SAME build identity",
                coverage_delta=delta,
                remaining_budget_s=obs.remaining_budget_s,
            )
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason=(
                f"coverage state={obs.coverage_state} and no harness improvement path; "
                "coverage is unknown, not zero -- stop rather than claim safety"
            ),
            next_uses="stop; record coverage_status honestly; no count=0 claim",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 5. Target never effectively reached (only the harness wrapper ran): the
    #    fuzz corpus is not exercising the target -- widen the harness face.
    if not obs.target_effectively_tested:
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
            )
        return TurnDecision(
            action=TurnAction.STOP_EXHAUSTED,
            reason="harness never reached target code and no improvement capability; inconclusive",
            next_uses="stop; mark target_not_effectively_tested",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 6. Covered but stalled (flat or negative growth): probe/adjust seeds.
    if delta is not None and delta < 200:
        return TurnDecision(
            action=TurnAction.PROBE_SEED,
            reason=(
                f"coverage delta={delta} (<200): campaign plateaued; gate new seeds against "
                "the SAME build/budget and merge only those that grow target coverage"
            ),
            next_uses="seed gate: compare candidate seed vs existing corpus on the same build; accept -> merge -> next round consumes it",
            coverage_delta=delta,
            remaining_budget_s=obs.remaining_budget_s,
        )

    # 7. Healthy growth, no crash: continue (wrap to candidate hand-off / next block).
    return TurnDecision(
        action=TurnAction.CONTINUE,
        reason=(
            f"coverage grew by {delta} with no crash; continue current strategy toward the "
            "next open hypothesis / candidate hand-off"
        ),
        next_uses="continue; re-prioritize hypotheses by newly-covered functions; keep accumulating corpus",
        coverage_delta=delta,
        remaining_budget_s=obs.remaining_budget_s,
    )
