"""R4 acceptance: the bounded observation-driven research turn loop.

These tests drive ``run_research_turns`` directly with fake action callables, so
the three required paths are deterministic:

* failure-correction (an action fails, then a later action recovers);
* honest stop (budget exhausted / environment blocked -> under-observation,
  NEVER a hypothesis refuted, NEVER a CONFIRMED);
* candidate hand-off (an observed crash -> CONTINUE -> loop stops for the
  independent verifier).

They also pin: real increasing round numbers, the budget gate checked before an
action runs, and that libFuzzer internal episode rounds stay separate from
research turns (the loop counts decision->action units, not fuzz seconds).
"""
from __future__ import annotations

from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_loop import (
    TurnActionOutcome,
    run_research_turns,
)
from vulnagent.research.turn_policy import EpisodeObservation, TurnAction


def _obs(**kw) -> EpisodeObservation:
    base = dict(round_no=0, crashes=0, build_verdict="clean",
                coverage_state="ok", target_effectively_tested=True,
                remaining_budget_s=100.0, harness_improvement_available=True)
    base.update(kw)
    return EpisodeObservation(**base)


class TestThreeDifferentActions:
    def test_three_turns_different_actions(self) -> None:
        # Turn 1: target never reached -> improve harness.
        obs1 = _obs(target_effectively_tested=False, coverage_state="unavailable")

        # After improve: coverage ok, target reached, but plateaued.
        obs2 = _obs(prev_ft=5000, current_ft=5050, target_effectively_tested=True)

        # After probe: a crash was observed -> hand off.
        obs3 = _obs(crashes=1, prev_ft=5050, current_ft=5400)

        calls: list[str] = []

        def improve(o):
            calls.append("improve")
            return TurnActionOutcome(observation=obs2, status="improved")

        def probe(o):
            calls.append("probe")
            return TurnActionOutcome(observation=obs3, status="probe_accepted")

        res = run_research_turns(
            obs1, budget=RunBudget(wall_cap=1000.0),
            improve_harness=improve, probe_seed=probe, max_turns=5,
        )
        actions = [s.action for s in res.steps]
        assert actions == [TurnAction.IMPROVE_HARNESS, TurnAction.PROBE_SEED,
                           TurnAction.CONTINUE]
        # Real increasing round numbers, not a fixed round_no=1.
        assert [s.round_no for s in res.steps] == [1, 2, 3]
        assert res.stopped_reason == "candidate_handoff"
        # The crash observation never becomes a verdict here.
        assert res.final_observation.crashes == 1

    def test_failure_then_correction(self) -> None:
        # First improve attempt fails (build_failed) but leaves the target still
        # unreached -> the loop decides to improve AGAIN; the second attempt
        # recovers and reaches the target.
        obs_initial = _obs(target_effectively_tested=False,
                           coverage_state="unavailable")
        obs_after_failed = _obs(target_effectively_tested=False,
                                 coverage_state="unavailable")
        obs_recovered = _obs(prev_ft=5000, current_ft=8000)

        improve_results = [
            TurnActionOutcome(observation=obs_after_failed, status="build_failed"),
            TurnActionOutcome(observation=obs_recovered, status="improved"),
        ]
        calls = {"improve": 0}

        def improve(o):
            r = improve_results[calls["improve"]]
            calls["improve"] += 1
            return r

        def probe(o):  # pragma: no cover - not expected on this path
            raise AssertionError("probe should not run")

        res = run_research_turns(
            obs_initial, budget=RunBudget(wall_cap=1000.0),
            improve_harness=improve, probe_seed=probe, max_turns=5,
        )
        assert calls["improve"] == 2
        actions = [s.action for s in res.steps]
        assert actions[0] == TurnAction.IMPROVE_HARNESS
        assert res.steps[0].action_status == "build_failed"
        # The second improve recovered -> healthy growth -> CONTINUE.
        assert res.steps[-1].action == TurnAction.CONTINUE


class TestHonestStops:
    def test_budget_exhausted_does_not_execute_action_or_confirm(self) -> None:
        budget = RunBudget(wall_cap=10.0)
        budget.wall_seconds = 10.0  # fully spent
        # Policy says IMPROVE_HARNESS (target unreached), but the budget gate
        # must block it before it runs.
        obs = _obs(target_effectively_tested=False, coverage_state="unavailable",
                   remaining_budget_s=0.0)
        improve_called = {"n": 0}

        def improve(o):
            improve_called["n"] += 1
            return TurnActionOutcome(observation=o, status="improved")

        res = run_research_turns(
            obs, budget=budget, improve_harness=improve,
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            max_turns=3,
        )
        # The policy itself already returns STOP_EXHAUSTED on remaining<=0; if it
        # did not, the explicit budget gate must still block the action.
        assert improve_called["n"] == 0
        assert res.stopped_reason in ("budget_exhausted", "no_signal")
        # Explicitly: exhaustion never yields a confirmed candidate.
        assert res.final_observation.crashes == 0

    def test_environment_blocked_stops_not_refuted(self) -> None:
        obs = _obs(build_verdict="build_failed", coverage_state="error")
        res = run_research_turns(
            obs, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: (_ for _ in ()).throw(AssertionError("must not run")),
            probe_seed=lambda o: (_ for _ in ()).throw(AssertionError("must not run")),
            max_turns=3,
        )
        assert res.stopped_reason == "environment_blocked"
        assert res.steps[0].action == TurnAction.STOP_BLOCKED

    def test_no_signal_stop_is_inconclusive(self) -> None:
        # coverage unavailable, no improvement capability -> honest stop.
        obs = _obs(coverage_state="unavailable", target_effectively_tested=False,
                   harness_improvement_available=False, remaining_budget_s=100.0)
        res = run_research_turns(
            obs, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(observation=o, status="x"),
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            max_turns=3,
        )
        assert res.stopped_reason in ("budget_exhausted", "no_signal")
        assert res.steps[0].action == TurnAction.STOP_EXHAUSTED


class TestCandidateHandoff:
    def test_crash_stops_loop_immediately(self) -> None:
        obs = _obs(crashes=1, prev_ft=5000, current_ft=5200)
        res = run_research_turns(
            obs, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: (_ for _ in ()).throw(AssertionError("must not run")),
            probe_seed=lambda o: (_ for _ in ()).throw(AssertionError("must not run")),
            max_turns=3,
        )
        assert res.turn_count == 1
        assert res.steps[0].action == TurnAction.CONTINUE
        assert res.steps[0].gate == "candidate_handoff"
        assert res.stopped_reason == "candidate_handoff"


class TestBudgetGateBooking:
    def test_action_checks_balance_before_running(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        # Policy says IMPROVE_HARNESS but remaining balance is 0.
        obs = _obs(target_effectively_tested=False, coverage_state="unavailable",
                   remaining_budget_s=0.0)
        improve_called = {"n": 0}
        res = run_research_turns(
            obs, budget=budget,
            improve_harness=lambda o: (improve_called.__setitem__("n", 1) or
                                       TurnActionOutcome(observation=o, status="x")),
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            max_turns=3,
        )
        # remaining<=0 makes the policy itself stop; either way no action runs.
        assert improve_called["n"] == 0

    def test_booked_cost_is_visible_in_ledger(self) -> None:
        budget = RunBudget(wall_cap=1000.0)
        obs = _obs(target_effectively_tested=False, coverage_state="unavailable")
        obs2 = _obs(prev_ft=100, current_ft=500)

        def improve(o):
            budget.book_stage("run_improve", wall_seconds=12.0, calls=1)
            return TurnActionOutcome(observation=obs2, status="improved")

        res = run_research_turns(
            obs, budget=budget, improve_harness=improve,
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            max_turns=3,
        )
        snap = budget.task_snapshot()
        assert snap["stage_wall"]["run_improve"] == 12.0
        # executions reconciled from the run stage.
        assert snap["executions"] >= 1
