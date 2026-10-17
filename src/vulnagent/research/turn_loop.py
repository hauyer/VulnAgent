"""R4: the bounded, observation-driven research turn loop.

This is NOT a second orchestrator. ``AutomationDiscoveryEngine`` already owns
the campaign (ingest -> build -> episode block -> candidates -> verification).
What P1-E / R4 found missing is that ``discovery.py`` used to compute ONE
``TurnDecision`` *after* all the work and never consumed it -- the inline
"improve harness" branch ran on its own conditions and at most once. This
module supplies the single bounded dispatcher that turns a decision into a real
next action and then reads the NEW observation:

    Observation -> decide_next_turn -> budget/permission gate
                -> execute Action -> NEW Observation -> decide ...

until the budget is exhausted, no new evidence appears, or a candidate is handed
off. The loop:

* keeps libFuzzer internal episode rounds (a block's ``rounds``) SEPARATE from
  research turns (decision -> action units); one turn may contain one episode
  block, and the two counters are never collapsed;
* never writes CONFIRMED/REJECTED -- a ``CONTINUE`` decision only stops the loop
  so the existing candidate hand-off / verification path runs;
* treats budget exhaustion / environment failure as an honest stop
  (under-observation / inconclusive), NEVER as a hypothesis being refuted;
* records every step (decision, gate result, action result, budget before/after)
  so a run is auditable turn by turn.

The action callables are injected: production wires them to the existing harness
improvement / seed-probe machinery (R2 sealed versions + R3 legality gates);
tests drive them with fakes. This module itself does no I/O, no docker and no
model calls.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnAction,
    decide_next_turn,
)

__all__ = [
    "TurnActionOutcome",
    "TurnStep",
    "TurnLoopResult",
    "run_research_turns",
]


@dataclass(frozen=True, slots=True)
class TurnActionOutcome:
    """Result of executing one research action.

    ``observation`` is the NEW observation the next decision reads. A skipped /
    no-op action MUST still return an observation (it usually echoes the input
    observation with the budget updated) so the loop can make a fresh, honest
    decision instead of blindly repeating the same action.
    """

    observation: EpisodeObservation
    #: machine-readable action result: improved | no_gain | build_failed |
    #: run_error | cancelled | probe_accepted | probe_rejected |
    #: skipped_preconditions | crashes | environment_blocked.
    status: str
    note: str = ""
    #: extra structured facts (ft before/after, accepted seed count, ...).
    facts: dict = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TurnStep:
    """One auditable research turn: decision -> gate -> action -> new observation."""

    round_no: int
    action: str
    reason: str
    #: allowed | budget_exhausted | preconditions_not_met | candidate_handoff |
    #: stopped.
    gate: str
    action_status: str
    coverage_delta: int | None
    budget_before: float | None
    budget_after: float | None
    note: str = ""
    facts: dict = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TurnLoopResult:
    steps: tuple[TurnStep, ...]
    final_observation: EpisodeObservation
    #: candidate_handoff | budget_exhausted | environment_blocked |
    #: no_signal | max_turns.
    stopped_reason: str

    @property
    def turn_count(self) -> int:
        return len(self.steps)


def run_research_turns(
    obs: EpisodeObservation,
    *,
    budget: RunBudget,
    improve_harness: Callable[[EpisodeObservation], TurnActionOutcome],
    probe_seed: Callable[[EpisodeObservation], TurnActionOutcome],
    max_turns: int = 3,
) -> TurnLoopResult:
    """Drive the bounded Observation -> decision -> action loop.

    Args:
        obs: the observation of the FIRST episode block (the baseline).
        budget: the shared whole-Task budget; it is checked before every action
            and actions are expected to settle in ``finally`` on their side.
        improve_harness: execute IMPROVE_HARNESS (production: the sealed,
            versioned harness rebuild + follow-up episode block).
        probe_seed: execute PROBE_SEED (production: same-build seed gate,
            accepted seeds merge into the accumulating corpus).
        max_turns: hard upper bound on research turns (budget). One turn = one
            decision->action unit, NOT one libFuzzer round.
    """
    if max_turns < 1:
        raise ValueError("max_turns must be >= 1")

    steps: list[TurnStep] = []
    stopped_reason = "max_turns"
    current = obs

    for round_no in range(1, max_turns + 1):
        decision = decide_next_turn(current)
        before = budget.available
        delta = decision.coverage_delta

        # --- stops the policy already chose (environment / exhaustion) ------
        if decision.action == TurnAction.STOP_BLOCKED:
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="stopped", action_status="environment_blocked",
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available, note=decision.next_uses,
            ))
            stopped_reason = "environment_blocked"
            break

        if decision.action == TurnAction.STOP_EXHAUSTED:
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="stopped",
                action_status=("budget_exhausted" if budget.exhausted else "no_signal"),
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available, note=decision.next_uses,
            ))
            stopped_reason = (
                "budget_exhausted" if budget.exhausted else "no_signal"
            )
            break

        # --- a real target fault this observation: hand off, do not loop ----
        if decision.action == TurnAction.CONTINUE:
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="candidate_handoff", action_status="candidate_handoff",
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available, note=decision.next_uses,
            ))
            stopped_reason = "candidate_handoff"
            break

        # --- IMPROVE_HARNESS / PROBE_SEED: gate on remaining balance --------
        if budget.available is not None and budget.available <= 0:
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="budget_exhausted", action_status="budget_exhausted",
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available,
                note="action not executed: whole-Task budget already spent",
            ))
            stopped_reason = "budget_exhausted"
            break

        if decision.action == TurnAction.IMPROVE_HARNESS:
            outcome = improve_harness(current)
        elif decision.action == TurnAction.PROBE_SEED:
            outcome = probe_seed(current)
        else:  # pragma: no cover - decide_next_turn only emits the known labels
            outcome = TurnActionOutcome(
                observation=current, status="unknown_action",
                note=f"unhandled action {decision.action}")

        after = budget.available
        steps.append(TurnStep(
            round_no=round_no, action=decision.action, reason=decision.reason,
            gate="allowed", action_status=outcome.status,
            coverage_delta=outcome.observation.coverage_delta_value(),
            budget_before=before, budget_after=after, note=outcome.note,
            facts=dict(outcome.facts),
        ))
        current = outcome.observation

    return TurnLoopResult(
        steps=tuple(steps), final_observation=current,
        stopped_reason=stopped_reason,
    )
