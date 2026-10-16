"""WP3: the single formal research turn controller.

Converges the previously independent "complete loops" into ONE turn cycle
that owns no other business. The formal research service drives a task through
this controller; every other research loop module is now either a capability it
calls, a compatibility forwarding entry, or an explicit research prototype.

One turn cycle (the only place the research decision loop lives):

    read shared facts (hypothesis queue + NegativeMemory)
      -> choose / update the active hypothesis
      -> pick ONE experiment
      -> execute (injected runner, via ``run_reflexion``)
      -> read the Observation
      -> adjust (remember negative memory, re-prioritize) or stop

Every turn emits a :class:`TurnEvent` recording ``action``, ``reason``,
``observation`` and ``next_uses``, so a run is traceable turn by turn and the
next turn demonstrably consumes the previous Observation.

Permission boundary (AGENTS.md §7/§9): the controller never writes
``CONFIRMED``/``REJECTED``. A ``confirmed_candidate`` Observation is handed
back to the evidence layer (``loop_executor``) which builds a ``CANDIDATE``
referencing raw Evidence; only the independent Verification layer may later
write the final state. Under-observation (``not_observed``) is recorded as a
negative memory and closed as unresolved — it is NEVER treated as a refutation.

Related modules after convergence:
  * ``reflexion_loop.run_reflexion`` -- capability: execute ONE experiment for a
    hypothesis and return its Observation (``HypothesisResult``). It is not a
    loop.
  * ``loop_executor`` -- compatibility entry that drives this controller and
    turns confirmed leads into ``CANDIDATE`` + ``Evidence`` (the proven
    evidence-first path).
  * ``research.driver.ResearchDriver`` -- research prototype: an LLM-role walker
    over the ``loop`` state machine with no production caller; it does not drive
    the formal cycle.
  * ``research_pipeline`` / ``experiments/research/run_longhaul.py`` -- research
    prototypes / experiment scripts; they do not own the formal turn loop.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.negative_memory import NegativeMemory
from vulnagent.research.reflexion_loop import HypothesisResult, run_reflexion

__all__ = [
    "TurnAction",
    "TurnEvent",
    "TurnCycleOutput",
    "run_turn_cycle",
]


class TurnAction:
    """Stable action labels recorded on every TurnEvent (string values)."""

    EXECUTE = "execute_experiment"
    STOP_BLOCKED = "stop_environment_blocked"
    STOP_SIMULATED = "stop_simulated_wiring"
    EXHAUSTED = "stop_no_open_hypothesis"


@dataclass(frozen=True, slots=True)
class TurnEvent:
    """One traceable research turn.

    Attributes:
        round: 1-based turn number.
        action: one of :class:`TurnAction`.
        hypothesis_id: the hypothesis chosen this turn ("" when none open).
        reason: WHY this action was taken (the decision, not the result).
        observation_status: the Observation status returned by ``run_reflexion``
            ("none" when the cycle stopped before executing).
        observation_reason: the Observation's own reason string.
        next_uses: HOW the next turn consumes this turn's Observation / state.
    """

    round: int
    action: str
    hypothesis_id: str
    reason: str
    observation_status: str
    observation_reason: str
    next_uses: str


@dataclass(frozen=True, slots=True)
class TurnCycleOutput:
    """Result of one controlled research cycle."""

    turn_events: tuple[TurnEvent, ...]
    #: ``(hypothesis, result, round_no)`` triples the runner reported as
    #: ``confirmed_candidate``. The evidence layer (loop_executor) turns these
    #: into CANDIDATE+Evidence; it never upgrades them itself.
    confirmed_leads: tuple[tuple, ...]
    #: hypothesis_ids closed without a confirmation (under-observation /
    #: inconclusive / untestable).
    unresolved: tuple[str, ...]
    #: why the cycle stopped: confirmed | exhausted | environment_blocked | simulated.
    stopped_reason: str


def run_turn_cycle(
    hypotheses: list[Hypothesis],
    fuzz_runner,
    *,
    task_id: str,
    target_id: str,
    max_rounds: int = 3,
    memory: NegativeMemory | None = None,
) -> TurnCycleOutput:
    """Drive the single formal research turn cycle to a stop.

    Args:
        hypotheses: the shared hypothesis queue (ordered by expected value).
        fuzz_runner: injected runner ``seed_text -> FuzzOutcome`` (real in
            production, controlled in tests). Never a placeholder in production.
        task_id: owning task (for traceability only; the controller does not
            touch the Task lifecycle).
        target_id: the target identity NegativeMemory is scoped to.
        max_rounds: hard upper bound on turns (budget).
        memory: shared negative-experience store; created when omitted. It is
            read BEFORE choosing each hypothesis and written when a turn yields
            under-observation.
    """
    memory = memory if memory is not None else NegativeMemory()
    events: list[TurnEvent] = []
    confirmed: list[tuple] = []
    unresolved: list[str] = []
    closed: set[str] = set()
    stopped_reason = "exhausted"

    def _open_hypotheses() -> list[Hypothesis]:
        # Read shared facts: skip leads that are already closed this run AND
        # skip a (sink x cwe) that already failed for THIS target identity.
        open: list[Hypothesis] = []
        for hyp in hypotheses:
            if hyp.hypothesis_id in closed:
                continue
            if memory.is_repeated(hyp.target_sink, hyp.cwe, target=target_id):
                continue
            open.append(hyp)
        return open

    for round_no in range(1, max_rounds + 1):
        open_hyps = _open_hypotheses()
        if not open_hyps:
            events.append(TurnEvent(
                round=round_no,
                action=TurnAction.EXHAUSTED,
                hypothesis_id="",
                reason=(
                    "no open hypothesis: every lead is closed this run, or its "
                    "(sink x cwe) is already a remembered failure for this target"
                ),
                observation_status="none",
                observation_reason="",
                next_uses="stop; the shared facts offer no further experiment to run",
            ))
            stopped_reason = "exhausted"
            break

        hyp = open_hyps[0]
        result: HypothesisResult = run_reflexion(hyp, fuzz_runner)

        # --- confirmed: hand the lead to the evidence layer, then continue
        # through the shared queue (do not stop after the first lead). ---
        if result.status == "confirmed_candidate":
            confirmed.append((hyp, result, round_no))
            closed.add(hyp.hypothesis_id)
            events.append(TurnEvent(
                round=round_no,
                action=TurnAction.EXECUTE,
                hypothesis_id=hyp.hypothesis_id,
                reason=(
                    "runner observed a sink-covered, causally-consistent fault; "
                    "hand to the evidence layer. This controller emits no "
                    "verdict -- CANDIDATE only."
                ),
                observation_status=result.status,
                observation_reason=result.reason,
                next_uses=(
                    f"build CANDIDATE + raw Evidence for {hyp.hypothesis_id}; "
                    "the independent Verification layer later writes "
                    "CONFIRMED/REJECTED; advance to the next open hypothesis"
                ),
            ))
            continue

        # --- environment failure: not a finding, keep the log, stop. ---
        if result.status == "environment_blocked":
            events.append(TurnEvent(
                round=round_no,
                action=TurnAction.STOP_BLOCKED,
                hypothesis_id=hyp.hypothesis_id,
                reason=(
                    "the run itself failed (harness/timeout/environment); this is "
                    "not a vulnerability finding and not a negative result"
                ),
                observation_status=result.status,
                observation_reason=result.reason,
                next_uses="stop and keep the environment log; do not generalize",
            ))
            stopped_reason = "environment_blocked"
            break

        # --- simulated runner: wiring validated, no verdict possible. ---
        if result.status == "simulated":
            events.append(TurnEvent(
                round=round_no,
                action=TurnAction.STOP_SIMULATED,
                hypothesis_id=hyp.hypothesis_id,
                reason="runner is a Mock; wiring validated, no confirm/refute verdict",
                observation_status=result.status,
                observation_reason=result.reason,
                next_uses="stop; a simulated run cannot feed a real research decision",
            ))
            stopped_reason = "simulated"
            break

        # --- under-observation: remember, close, re-prioritize next turn. ---
        if result.status == "not_observed":
            memory.remember(
                hyp.target_sink, hyp.cwe, result.reason, target=target_id,
            )
            closed.add(hyp.hypothesis_id)
            unresolved.append(hyp.hypothesis_id)
            events.append(TurnEvent(
                round=round_no,
                action=TurnAction.EXECUTE,
                hypothesis_id=hyp.hypothesis_id,
                reason=(
                    "sink not covered within budget: under-observation, NOT a "
                    "refutation. Remember the failure so this (sink x cwe) is "
                    "not retried on the same target."
                ),
                observation_status=result.status,
                observation_reason=result.reason,
                next_uses=(
                    f"NegativeMemory now records {hyp.target_sink} x {hyp.cwe} "
                    f"for {target_id}; next turn skips that repeat and selects "
                    "another open hypothesis"
                ),
            ))
            continue

        # --- covered-but-no-crash / untestable: inconclusive, close, move on. ---
        closed.add(hyp.hypothesis_id)
        unresolved.append(hyp.hypothesis_id)
        if result.status == "closed_unresolved":
            why = "sink covered but no crash; inconclusive, not falsified"
        elif result.status == "untestable":
            why = f"harness does not call the target API: {result.reason}"
        else:
            why = f"runner outcome {result.status}: inconclusive"
        events.append(TurnEvent(
            round=round_no,
            action=TurnAction.EXECUTE,
            hypothesis_id=hyp.hypothesis_id,
            reason=why,
            observation_status=result.status,
            observation_reason=result.reason,
            next_uses=(
                f"close {hyp.hypothesis_id}; next turn selects the next open "
                "hypothesis (negative memory still guards repeats)"
            ),
        ))

    if confirmed and stopped_reason == "exhausted":
        # The queue was worked to completion with at least one confirmed lead.
        stopped_reason = "confirmed"

    return TurnCycleOutput(
        turn_events=tuple(events),
        confirmed_leads=tuple(confirmed),
        unresolved=tuple(unresolved),
        stopped_reason=stopped_reason,
    )
