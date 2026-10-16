"""WP3: the single formal research turn controller — traceable multi-turn cycle.

Asserts the convergence required by WP3:
  * one module owns the turn cycle (read shared facts -> choose hypothesis ->
    one experiment -> Observation -> adjust/stop);
  * every turn records action / reason / observation / next_uses;
  * a real Observation changes what the NEXT turn selects (it is not a
    predetermined input sequence replayed for the record).
"""

from __future__ import annotations

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.negative_memory import NegativeMemory
from vulnagent.research.reflexion_loop import FuzzOutcome
from vulnagent.research.turn_controller import (
    TurnAction,
    run_turn_cycle,
)


def _h(hid: str, sink: str, cwe: str = "CWE-120") -> Hypothesis:
    return Hypothesis(
        hypothesis_id=hid, cwe=cwe, target_sink=sink,
        reach_chain=("entry", sink),
        falsification=f"if {sink} stays uncovered, the hypothesis dies",
    )


def test_three_turns_traceable_and_observation_drives_next_selection() -> None:
    """Turn1 under-observes h-strcpy; turn2 must NOT re-run it — it selects
    h-malloc because the prior Observation was remembered; turn3 is exhausted."""
    order: list[str] = []

    def runner(seed: str) -> FuzzOutcome:
        # The controller drives us in a fixed order; branch by call count.
        order.append(seed)
        if len(order) == 1:
            # first executed hypothesis = h-strcpy: sink not covered, no crash.
            return FuzzOutcome(False, False, source="real")
        # second executed hypothesis = h-malloc: covered but no crash.
        return FuzzOutcome(True, False, source="real")

    memory = NegativeMemory()
    out = run_turn_cycle(
        [_h("h-strcpy", "strcpy"), _h("h-malloc", "malloc", cwe="CWE-190")],
        runner,
        task_id="t1", target_id="demo",
        max_rounds=3, memory=memory,
    )

    # Three traceable turns were recorded.
    assert len(out.turn_events) == 3
    e1, e2, e3 = out.turn_events

    # Turn 1: executed h-strcpy, observed under-observation, next_uses records
    # the adjustment (remember negative memory, do not repeat).
    assert e1.round == 1
    assert e1.action == TurnAction.EXECUTE
    assert e1.hypothesis_id == "h-strcpy"
    assert e1.observation_status == "not_observed"
    assert "NegativeMemory" in e1.next_uses
    assert "strcpy" in e1.next_uses

    # Turn 2: the Observation genuinely changed the selection — the controller
    # did NOT re-run h-strcpy; it moved to h-malloc.
    assert e2.round == 2
    assert e2.hypothesis_id == "h-malloc"
    assert e2.hypothesis_id != "h-strcpy"
    assert e2.observation_status == "closed_unresolved"

    # Turn 3: no open hypothesis remains -> stop, traceably.
    assert e3.round == 3
    assert e3.action == TurnAction.EXHAUSTED
    assert out.stopped_reason == "exhausted"

    # The under-observation became a shared fact consumed by the controller.
    failures = memory.known_failures()
    assert len(failures) == 1
    assert failures[0].sink == "strcpy"
    assert failures[0].cwe == "CWE-120"

    # No confirmed lead: nothing should be promoted to a candidate.
    assert out.confirmed_leads == ()
    assert set(out.unresolved) == {"h-strcpy", "h-malloc"}


def test_preexisting_negative_memory_is_read_before_first_action() -> None:
    """The controller reads shared facts BEFORE choosing its first hypothesis:
    a remembered (sink x cwe) failure for this target is skipped on turn 1."""
    memory = NegativeMemory()
    memory.remember("strcpy", "CWE-120", "prior run: not observed", target="demo")

    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(True, False, source="real")  # covered, no crash

    out = run_turn_cycle(
        [_h("h-strcpy", "strcpy"), _h("h-malloc", "malloc", cwe="CWE-190")],
        runner,
        task_id="t1", target_id="demo",
        max_rounds=2, memory=memory,
    )

    # First executed turn already skipped h-strcpy (a remembered failure for
    # this target identity) and started on h-malloc.
    assert out.turn_events[0].hypothesis_id == "h-malloc"
    assert out.turn_events[0].observation_status == "closed_unresolved"
    assert "h-strcpy" not in out.unresolved


def test_confirmed_lead_stops_and_defers_verdict_to_evidence_layer() -> None:
    """A confirmed_candidate Observation stops the cycle and only requests a
    CANDIDATE; the controller never claims CONFIRMED."""
    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(
            True, True, source="real",
            harness_calls_target=True, fault_consistent=True,
        )

    out = run_turn_cycle(
        [_h("h-1", "strcpy")],
        runner,
        task_id="t1", target_id="demo",
        max_rounds=3,
    )

    assert out.stopped_reason == "confirmed"
    assert len(out.confirmed_leads) == 1
    hyp, result, round_no = out.confirmed_leads[0]
    assert hyp.hypothesis_id == "h-1"
    assert result.status == "confirmed_candidate"
    assert round_no == 1

    # The turn that observed the confirmation must hand off to the evidence +
    # independent verification layer and must NOT itself declare CONFIRMED.
    confirmed_events = [e for e in out.turn_events if e.observation_status == "confirmed_candidate"]
    assert len(confirmed_events) == 1
    e = confirmed_events[0]
    assert e.action == TurnAction.EXECUTE
    assert "CANDIDATE" in e.next_uses
    assert "Verification" in e.next_uses
    assert "CONFIRMED" not in e.action
