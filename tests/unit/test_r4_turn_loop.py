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

from dataclasses import replace

import pytest

from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_loop import (
    FocusActionReasoning,
    TurnActionOutcome,
    run_research_turns,
)
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnAction,
    TurnMemoryAdvice,
    decide_next_turn,
)
from vulnagent.research.hypothesis import Hypothesis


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
    def test_invalid_memory_advice_fails_open_to_deterministic_policy(self) -> None:
        decision = decide_next_turn(
            _obs(target_effectively_tested=False),
            memory_advice={"kind": "exact_negative_harness_pair"},  # type: ignore[arg-type]
        )

        assert decision.action == TurnAction.IMPROVE_HARNESS
        assert decision.memory_advice is None

    def test_formal_event_sink_persists_decision_before_action_and_observation_after(self) -> None:
        initial = _obs(
            target_effectively_tested=False, prev_ft=1000, current_ft=1000,
            hit_functions=tuple(f"function_{i}" for i in range(20)),
        )
        updated = _obs(
            target_effectively_tested=None,
            build_verdict="env_failure",
            crash_signatures=tuple(f"crash_{i}" for i in range(10)),
            build_errors=tuple(f"build_error_{i}" for i in range(5)),
        )
        events: list[tuple[str, dict, str]] = []

        def record_event(phase, payload):
            evidence_id = f"ev-{phase}-{len(events) + 1}"
            events.append((phase, payload, evidence_id))
            return evidence_id

        def improve(observation):
            assert len(events) == 2
            assert events[0][0] == "decision"
            assert events[0][1]["action"] == TurnAction.IMPROVE_HARNESS
            assert events[1][0] == "action_started"
            assert events[1][1]["requested_action"] == TurnAction.IMPROVE_HARNESS
            assert events[1][1]["actual_action"] is None
            return TurnActionOutcome(
                updated, "build_failed",
                facts={
                    "result_evidence_id": "ev-harness-pair-result",
                    "result_evidence_stage": "harness_coverage_improvement",
                },
            )

        result = run_research_turns(
            initial,
            budget=RunBudget(wall_cap=1000.0),
            improve_harness=improve,
            probe_seed=lambda observation: TurnActionOutcome(observation, "unused"),
            event_recorder=record_event,
            max_turns=1,
        )

        assert [phase for phase, _payload, _evidence_id in events] == [
            "decision", "action_started", "observation",
        ]
        assert events[2][1]["decision_evidence_id"] == events[0][2]
        assert events[2][1]["result_evidence_id"] == "ev-harness-pair-result"
        assert events[2][1]["result_evidence_stage"] == "harness_coverage_improvement"
        assert events[0][1]["operation_id"] == events[1][1]["operation_id"]
        assert events[1][1]["operation_id"] == events[2][1]["operation_id"]
        bounded_hits = events[0][1]["observation"]["hit_functions"]
        assert bounded_hits["count"] == 20
        assert len(bounded_hits["preview"]) == 16
        assert bounded_hits["truncated"] is True
        assert events[2][1]["observation"]["crash_signatures"]["truncated"] is True
        assert events[2][1]["observation"]["build_errors"]["truncated"] is True
        assert events[2][1]["actual_action_status"] == "unknown"
        assert result.steps[0].facts["decision_evidence_id"] == events[0][2]
        assert result.steps[0].facts["observation_evidence_id"] == events[2][2]

    def test_action_exception_is_durable_and_left_as_unknown_outcome(self) -> None:
        initial = _obs(target_effectively_tested=False, coverage_state="unavailable")
        events: list[tuple[str, dict, str]] = []

        def record_event(phase, payload):
            evidence_id = f"ev-{phase}-{len(events) + 1}"
            events.append((phase, payload, evidence_id))
            return evidence_id

        def fail_action(_observation):
            raise RuntimeError("synthetic runner failure")

        with pytest.raises(RuntimeError, match="synthetic runner failure"):
            run_research_turns(
                initial,
                budget=RunBudget(wall_cap=1000.0),
                improve_harness=fail_action,
                probe_seed=lambda observation: TurnActionOutcome(observation, "unused"),
                event_recorder=record_event,
                max_turns=1,
            )

        assert [phase for phase, _payload, _evidence_id in events] == [
            "decision", "action_started", "action_failed",
        ]
        operation_ids = {payload["operation_id"] for _phase, payload, _id in events}
        assert len(operation_ids) == 1
        assert events[-1][1]["failure_kind"] == "RuntimeError"
        assert events[-1][1]["outcome"] == "unknown; action may have partially executed"
        assert "synthetic runner failure" not in str(events[-1][1])

    def test_action_is_not_called_if_started_event_cannot_be_persisted(self) -> None:
        initial = _obs(target_effectively_tested=False, coverage_state="unavailable")
        calls: list[str] = []

        def record_event(phase, payload):
            if phase == "action_started":
                raise OSError("progress store unavailable")
            return "decision-evidence"

        def action(observation):
            calls.append("called")
            return TurnActionOutcome(observation, "unexpected")

        with pytest.raises(OSError, match="progress store unavailable"):
            run_research_turns(
                initial,
                budget=RunBudget(wall_cap=1000.0),
                improve_harness=action,
                probe_seed=lambda observation: TurnActionOutcome(observation, "unused"),
                event_recorder=record_event,
                max_turns=1,
            )
        assert calls == []

    def test_skipped_action_with_only_budget_settlement_stops_after_one_attempt(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-skip", cwe="CWE-415", target_sink="free",
            callsite="parser.c:10", callsite_id="cs-skip",
            falsification="independent same-build counterexample",
        )
        initial = _obs(
            prev_ft=None, current_ft=None, callsite_reached=True,
            callsite_id="cs-skip", callsite_precision="function_hit",
        )
        attempts: list[int] = []

        def skipped_probe(observation):
            attempts.append(1)
            return TurnActionOutcome(
                observation=replace(
                    observation,
                    remaining_budget_s=(observation.remaining_budget_s or 0) - 0.01,
                ),
                status="skipped_unsupported_constraint",
            )

        result = run_research_turns(
            initial,
            budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda observation: TurnActionOutcome(
                observation, "unused",
            ),
            probe_seed=lambda observation: TurnActionOutcome(observation, "unused"),
            targeted_probe=skipped_probe,
            callsite_reached_provider=lambda _hypothesis_id: (
                True, "function_hit", "cs-skip",
            ),
            hypotheses=(lead,),
            max_turns=3,
        )

        assert len(attempts) == 1
        assert result.turn_count == 1
        assert result.steps[0].action == TurnAction.TARGETED_PROBE
        assert result.steps[0].action_status == "skipped_unsupported_constraint"
        assert result.stopped_reason == "no_signal"

    def test_exact_memory_advice_is_a_pure_policy_input_and_keeps_uncertainty(self) -> None:
        initial = _obs(target_effectively_tested=False)
        memory = TurnMemoryAdvice(
            kind="exact_negative_harness_pair",
            action=TurnAction.IMPROVE_HARNESS,
            evidence_id="ev-prior-task-memory",
            identity_sha256="a" * 64,
            source_task_id="prior-task",
        )
        calls: list[str] = []

        result = run_research_turns(
            initial,
            budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda observation: calls.append("improve") or
                TurnActionOutcome(observation, "unexpected"),
            probe_seed=lambda observation: TurnActionOutcome(observation, "unused"),
            memory_advice=memory,
            max_turns=2,
        )

        assert calls == []
        assert result.stopped_reason == "no_signal"
        assert result.steps[0].action == TurnAction.STOP_EXHAUSTED
        assert "keep the hypothesis unresolved" in result.steps[0].reason
        assert result.steps[0].facts["decision_memory"] == memory.as_dict()

    def test_model_can_choose_one_lead_test_with_unknown_reachability(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-unmeasured", cwe="CWE-415", target_sink="free",
            callsite="archive_entry.c:159", callsite_id="cs-unmeasured",
            falsification="independent same-build counterexample",
        )
        initial = _obs(
            coverage_state="unavailable", target_effectively_tested=None,
            callsite_reached=None, callsite_id="",
        )
        calls: list[tuple[str, str]] = []

        def fuzz_for_hypothesis(observation, hypothesis_id):
            calls.append(("fuzz", hypothesis_id))
            return TurnActionOutcome(
                observation=replace(
                    observation, round_no=2, remaining_budget_s=80.0,
                    callsite_reached=None, callsite_id="",
                ),
                status="fuzz_block", note="one bounded same-build lead test",
                facts={"focus_status": "unresolved_callsite_general_fuzz"},
            )

        def reasoner(observation, hypothesis_id, open_hypotheses,
                     proposed_action, allowed_choices):
            calls.append(("reason", hypothesis_id))
            assert proposed_action == TurnAction.FUZZ
            assert "run_bounded_same_build_experiment" in allowed_choices
            assert "probe_seed" in allowed_choices
            assert observation.callsite_reached is None
            assert [item.hypothesis_id for item in open_hypotheses] == [
                "hyp-unmeasured",
            ]
            return FocusActionReasoning(
                choice="run_bounded_same_build_experiment",
                rationale=("Reachability is unmeasured; a bounded run can add execution "
                           "evidence, though general fallback cannot prove lead reachability."),
                provider="DeepSeekAdapter", model="deepseek-flash",
            )

        result = run_research_turns(
            initial, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(o, "unused"),
            probe_seed=lambda o: TurnActionOutcome(o, "unused"),
            fuzz_for_hypothesis=fuzz_for_hypothesis,
            focus_action_reasoner=reasoner,
            callsite_reached_provider=lambda _hid: (None, "unknown", ""),
            hypotheses=(lead,), max_turns=3,
        )

        assert calls == [("reason", "hyp-unmeasured"), ("fuzz", "hyp-unmeasured")]
        assert result.steps[0].action == TurnAction.FUZZ
        assert result.steps[0].facts["focus_status"] == "unresolved_callsite_general_fuzz"
        assert result.steps[0].facts["focus_action_reasoning"]["choice"] == (
            "run_bounded_same_build_experiment"
        )
        assert result.steps[1].action == TurnAction.STOP_EXHAUSTED
        assert "after the bounded focus attempt" in result.steps[1].reason

    def test_model_reasoned_unavailable_coverage_focus_is_bounded_and_traced(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-focused", cwe="CWE-415", target_sink="free",
            callsite="archive_entry.c:159", callsite_id="cs-focused",
            falsification="independent same-build counterexample",
        )
        initial = _obs(
            coverage_state="unavailable", target_effectively_tested=True,
            callsite_reached=True, callsite_id="cs-focused",
            callsite_precision="file_attributed_function_hit",
        )
        calls: list[tuple[str, str]] = []

        def fuzz_for_hypothesis(observation, hypothesis_id):
            calls.append(("fuzz", hypothesis_id))
            return TurnActionOutcome(
                observation=replace(
                    observation, round_no=2, remaining_budget_s=80.0,
                    callsite_reached=True,
                ),
                status="fuzz_block", note="one bounded same-build focus block",
                facts={"focus_status": "supported"},
            )

        def reasoner(observation, hypothesis_id, open_hypotheses,
                     proposed_action, allowed_choices):
            calls.append(("reason", hypothesis_id))
            assert proposed_action == TurnAction.FUZZ
            assert "stop_unknown" in allowed_choices
            assert observation.callsite_precision == "file_attributed_function_hit"
            assert [item.hypothesis_id for item in open_hypotheses] == ["hyp-focused"]
            return FocusActionReasoning(
                choice="run_bounded_same_build_experiment",
                rationale="Function hit supports reachability; fault mechanism remains unknown.",
                provider="DeepSeekAdapter", model="deepseek-flash",
                local_summary_provider="OllamaAdapter",
                local_summary_model="qwen2.5:7b-instruct-q4_K_M",
            )

        result = run_research_turns(
            initial, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(o, "unused"),
            probe_seed=lambda o: TurnActionOutcome(o, "unused"),
            fuzz_for_hypothesis=fuzz_for_hypothesis,
            focus_action_reasoner=reasoner,
            callsite_reached_provider=lambda _hid: (
                True, "file_attributed_function_hit", "cs-focused",
            ),
            hypotheses=(lead,), max_turns=3,
        )

        assert calls == [("reason", "hyp-focused"), ("fuzz", "hyp-focused")]
        assert result.steps[0].action == TurnAction.FUZZ
        assert result.steps[0].facts["focus_status"] == "supported"
        assert result.steps[0].facts["focus_action_reasoning"]["provider"] == "DeepSeekAdapter"
        assert result.steps[0].facts["focus_action_reasoning"]["local_summary_model"] == (
            "qwen2.5:7b-instruct-q4_K_M"
        )
        assert result.steps[1].action == TurnAction.STOP_EXHAUSTED
        assert result.steps[1].hypothesis_id == "hyp-focused"
        assert "unknown" in result.steps[1].reason

    def test_model_can_choose_seed_probe_for_an_open_lead(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-seed-choice", cwe="CWE-415", target_sink="free",
            callsite="archive_entry.c:159", callsite_id="cs-seed-choice",
            needed_seed_features=("valid nested entry",),
            falsification="independent same-build counterexample",
        )
        initial = _obs(
            coverage_state="unavailable", target_effectively_tested=True,
            callsite_reached=True, callsite_id="cs-seed-choice",
        )
        calls: list[str] = []

        def reasoner(observation, hypothesis_id, open_hypotheses,
                     proposed_action, allowed_choices):
            assert proposed_action == TurnAction.FUZZ
            assert hypothesis_id == "hyp-seed-choice"
            assert [item.hypothesis_id for item in open_hypotheses] == [
                "hyp-seed-choice",
            ]
            if not calls:
                assert "probe_seed" in allowed_choices
                calls.append("reason_probe")
                return FocusActionReasoning(
                    choice="probe_seed",
                    rationale="The lead needs structured input constraints tested.",
                    provider="DeepSeekAdapter", model="deepseek-flash",
                )
            calls.append("reason_stop")
            return FocusActionReasoning(
                choice="stop_unknown",
                rationale="The same-build seed gate already ran and coverage remains unknown.",
                provider="DeepSeekAdapter", model="deepseek-flash",
            )

        def probe_seed(observation):
            calls.append("probe_seed")
            return TurnActionOutcome(
                observation=replace(
                    observation, round_no=2, remaining_budget_s=80.0,
                ),
                status="probe_accepted", note="one seed increased lead-related coverage",
                facts={"accepted_seed_count": 1},
            )

        result = run_research_turns(
            initial, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(o, "unused"),
            probe_seed=probe_seed,
            fuzz_for_hypothesis=lambda o, hid: (
                calls.append("fuzz"), TurnActionOutcome(o, "unexpected_fuzz")
            )[1],
            focus_action_reasoner=reasoner,
            hypotheses=(lead,), max_turns=4,
        )

        assert calls == ["reason_probe", "probe_seed", "reason_stop"]
        assert result.steps[0].action == TurnAction.PROBE_SEED
        assert result.steps[0].action_status == "probe_accepted"
        assert result.steps[0].hypothesis_id == "hyp-seed-choice"
        assert result.steps[0].facts["focus_action_reasoning"]["choice"] == "probe_seed"
        assert result.steps[1].action == TurnAction.STOP_EXHAUSTED
        assert result.stopped_reason == "no_signal"

    def test_productive_unknown_coverage_round_is_reasoned_again(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-growing", cwe="CWE-415", target_sink="free",
            callsite="archive_entry.c:159", callsite_id="cs-growing",
            falsification="independent same-build counterexample",
        )
        initial = _obs(
            coverage_state="unavailable", target_effectively_tested=None,
            prev_ft=1000, current_ft=1000, remaining_budget_s=950,
        )
        calls: list[str] = []

        def fuzz(observation, hypothesis_id):
            calls.append(f"fuzz:{hypothesis_id}")
            next_ft = 1500 if observation.current_ft == 1000 else 1900
            return TurnActionOutcome(
                observation=replace(
                    observation, round_no=observation.round_no + 1,
                    prev_ft=observation.current_ft, current_ft=next_ft,
                    remaining_budget_s=observation.remaining_budget_s - 100,
                ),
                status="fuzz_block", note="bounded same-build observation",
            )

        def reasoner(observation, hypothesis_id, open_hypotheses,
                     proposed_action, allowed_choices):
            calls.append(f"reason:{hypothesis_id}")
            assert proposed_action == TurnAction.FUZZ
            assert "run_bounded_same_build_experiment" in allowed_choices
            assert [item.hypothesis_id for item in open_hypotheses] == [
                "hyp-growing",
            ]
            return FocusActionReasoning(
                choice="run_bounded_same_build_experiment",
                rationale=(
                    "A bounded repeat can use the new global feature gain; "
                    "source reachability remains unknown."
                ),
                provider="DeepSeekAdapter", model="deepseek-flash",
            )

        result = run_research_turns(
            initial, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(o, "unused"),
            probe_seed=lambda o: TurnActionOutcome(o, "unused"),
            fuzz_for_hypothesis=fuzz,
            focus_action_reasoner=reasoner,
            callsite_reached_provider=lambda _hid: (None, "unknown", ""),
            hypotheses=(lead,), max_turns=2,
        )

        assert calls == [
            "reason:hyp-growing", "fuzz:hyp-growing",
            "reason:hyp-growing", "fuzz:hyp-growing",
        ]
        assert [step.action for step in result.steps] == [
            TurnAction.FUZZ, TurnAction.FUZZ,
        ]
        assert result.steps[1].coverage_delta == 400
        assert result.steps[1].facts["focus_action_reasoning"]["provider"] == (
            "DeepSeekAdapter"
        )

    def test_reasoner_stop_preserves_unknown_and_does_not_fuzz(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-stop", cwe="CWE-415", target_sink="free",
            callsite="archive_entry.c:159", callsite_id="cs-stop",
            falsification="independent same-build counterexample",
        )
        obs = _obs(
            coverage_state="unavailable", target_effectively_tested=True,
            callsite_reached=True, callsite_id="cs-stop",
        )
        result = run_research_turns(
            obs, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(o, "unused"),
            probe_seed=lambda o: TurnActionOutcome(o, "unused"),
            fuzz_for_hypothesis=lambda *_: (_ for _ in ()).throw(
                AssertionError("the model selected an honest unknown stop")
            ),
            focus_action_reasoner=lambda *_: FocusActionReasoning(
                choice="stop_unknown", rationale="The required focus reserve cannot be met.",
                provider="DeepSeekAdapter",
            ),
            callsite_reached_provider=lambda _hid: (
                True, "file_attributed_function_hit", "cs-stop",
            ),
            hypotheses=(lead,), max_turns=2,
        )
        assert result.steps[0].action == TurnAction.STOP_EXHAUSTED
        assert result.steps[0].hypothesis_id == "hyp-stop"
        assert result.steps[0].facts["focus_action_reasoning"]["choice"] == "stop_unknown"
        assert "coverage" in result.steps[0].reason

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
        obs = _obs(coverage_state="unavailable", target_effectively_tested=None,
                   harness_improvement_available=False, remaining_budget_s=100.0)
        res = run_research_turns(
            obs, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(observation=o, status="x"),
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            max_turns=3,
        )
        assert res.stopped_reason in ("budget_exhausted", "no_signal")
        assert res.steps[0].action == TurnAction.STOP_EXHAUSTED

    def test_unavailable_source_coverage_keeps_fuzzing_on_inline_feature_growth(self) -> None:
        obs = _obs(
            coverage_state="unavailable",
            target_effectively_tested=None,
            target_attribution_state="unavailable",
            prev_ft=9333,
            current_ft=16382,
            remaining_budget_s=430.0,
        )
        calls: list[str] = []

        def fuzz(current):
            calls.append("fuzz")
            return TurnActionOutcome(
                observation=_obs(
                    coverage_state="unavailable",
                    target_effectively_tested=None,
                    target_attribution_state="unavailable",
                    prev_ft=16382,
                    current_ft=17000,
                    remaining_budget_s=300.0,
                ),
                status="fuzz_block",
                note="bounded run collected a new global ft observation",
            )

        result = run_research_turns(
            obs,
            budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda current: (_ for _ in ()).throw(
                AssertionError("source coverage is unknown; do not infer an empty gap")
            ),
            probe_seed=lambda current: (_ for _ in ()).throw(
                AssertionError("a productive general fuzz block is available")
            ),
            fuzz=fuzz,
            max_turns=1,
            harness_improvement_already_attempted=True,
        )

        assert calls == ["fuzz"]
        assert result.steps[0].action == TurnAction.FUZZ
        assert result.steps[0].coverage_delta == 618
        assert "source-level coverage is unavailable" in result.steps[0].reason
        assert "7049 additional inline features" in result.steps[0].reason
        assert result.final_observation.target_effectively_tested is None

    def test_unsupported_no_progress_action_is_not_repeated(self) -> None:
        """An unavailable experiment is recorded once and adds no stale evidence."""
        obs = _obs(
            prev_ft=100, current_ft=100,
            callsite_reached=True, callsite_precision="function_hit",
            callsite_id="cs-1234",
        )
        calls: list[str] = []

        def probe_seed(current):
            calls.append("seed")
            return TurnActionOutcome(
                observation=current, status="no_new_candidate",
            )

        def targeted_probe(current):
            calls.append("targeted")
            return TurnActionOutcome(
                observation=current, status="skipped_unsupported_constraint",
                note="no supported recipe for this target",
            )

        res = run_research_turns(
            obs, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda current: TurnActionOutcome(
                observation=current, status="not_needed"),
            probe_seed=probe_seed, targeted_probe=targeted_probe, max_turns=5,
        )

        assert calls == ["seed", "targeted"]
        assert res.turn_count == 2
        assert res.steps[-1].action_status == "skipped_unsupported_constraint"
        assert res.stopped_reason == "no_signal"

    def test_fixed_harness_attempt_is_not_repeated_without_new_observation(self) -> None:
        obs = _obs(
            target_effectively_tested=False,
            coverage_state="ok",
            prev_ft=10,
            current_ft=10,
            harness_improvement_available=True,
        )
        calls: list[str] = []
        result = run_research_turns(
            obs,
            budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda current: calls.append("improve") or
                TurnActionOutcome(observation=current, status="should_not_run"),
            probe_seed=lambda current: TurnActionOutcome(
                observation=current, status="unused",
            ),
            harness_improvement_already_attempted=True,
        )

        assert calls == []
        assert result.stopped_reason == "no_signal"
        assert result.steps[0].action == TurnAction.STOP_EXHAUSTED
        assert "already ran" in result.steps[0].reason


    def test_unknown_source_coverage_does_not_stop_a_growing_fuzz_run(self) -> None:
        obs = _obs(
            target_effectively_tested=None,
            target_attribution_state="unavailable",
            prev_ft=1000,
            current_ft=1000,
        )
        calls: list[str] = []

        def fuzz(current):
            calls.append("fuzz")
            return TurnActionOutcome(
                observation=_obs(
                    target_effectively_tested=None,
                    target_attribution_state="unavailable",
                    prev_ft=1400,
                    current_ft=1800,
                ),
                status="fuzz_block",
                note="bounded fuzz produced another global coverage observation",
            )

        result = run_research_turns(
            obs,
            budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda current: (_ for _ in ()).throw(
                AssertionError("unknown attribution must not trigger a harness rewrite")
            ),
            probe_seed=lambda current: (_ for _ in ()).throw(
                AssertionError("growing coverage should continue the fuzz block")
            ),
            fuzz=fuzz,
            max_turns=1,
            harness_improvement_already_attempted=True,
        )

        assert calls == ["fuzz"]
        assert result.steps[0].action == TurnAction.FUZZ
        assert result.stopped_reason == "max_turns"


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

    def test_action_aware_gate_keeps_post_fuzz_coverage_budget(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-coverage-refresh", cwe="CWE-415",
            target_sink="free", callsite="archive_entry.c:159",
            callsite_id="cs-coverage-refresh",
            falsification="independent same-build counterexample",
        )
        obs = _obs(
            coverage_state="unavailable", target_effectively_tested=True,
            callsite_reached=True, callsite_id="cs-coverage-refresh",
            callsite_precision="file_attributed_function_hit",
            remaining_budget_s=950.0,
        )
        actions: list[str] = []
        result = run_research_turns(
            obs,
            budget=RunBudget(wall_cap=800.0),
            improve_harness=lambda current: TurnActionOutcome(current, "unused"),
            probe_seed=lambda current: TurnActionOutcome(current, "unused"),
            fuzz_for_hypothesis=lambda *_args: actions.append("fuzz") or
                TurnActionOutcome(obs, "unexpected"),
            focus_action_reasoner=lambda *_args: FocusActionReasoning(
                choice="run_bounded_same_build_experiment",
                rationale="The lead remains under-observed.",
            ),
            callsite_reached_provider=lambda _hid: (
                True, "file_attributed_function_hit", "cs-coverage-refresh",
            ),
            minimum_action_budget_s=420.0,
            minimum_action_budget_for_decision=lambda _decision: 900.0,
            hypotheses=(lead,),
            max_turns=2,
        )

        assert actions == []
        assert result.steps[0].action == TurnAction.FUZZ
        assert result.steps[0].gate == "budget_exhausted"
        assert "900s action/coverage/readback reserve" in result.steps[0].note

    def test_bounded_fuzz_uses_leftover_when_source_coverage_is_unavailable(self) -> None:
        lead = Hypothesis(
            hypothesis_id="hyp-unavailable-coverage", cwe="CWE-415",
            target_sink="free", callsite="archive_entry.c:159",
            callsite_id="cs-unavailable-coverage",
            falsification="independent same-build counterexample",
        )
        obs = _obs(
            coverage_state="unavailable", target_effectively_tested=None,
            remaining_budget_s=857.0,
        )
        actions: list[str] = []
        result = run_research_turns(
            obs,
            budget=RunBudget(wall_cap=857.0),
            improve_harness=lambda current: TurnActionOutcome(current, "unused"),
            probe_seed=lambda current: TurnActionOutcome(current, "unused"),
            fuzz_for_hypothesis=lambda *_args: actions.append("fuzz") or
                TurnActionOutcome(obs, "fuzz_block"),
            focus_action_reasoner=lambda *_args: FocusActionReasoning(
                choice="run_bounded_same_build_experiment",
                rationale="The lead remains under-observed.",
            ),
            callsite_reached_provider=lambda _hid: (False, "unknown", ""),
            minimum_action_budget_s=420.0,
            minimum_action_budget_for_decision=lambda _decision: 420.0,
            hypotheses=(lead,),
            max_turns=1,
        )

        assert actions == ["fuzz"]
        assert result.steps[0].action == TurnAction.FUZZ
        assert result.steps[0].gate == "allowed"
        assert result.steps[0].action_status == "fuzz_block"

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
