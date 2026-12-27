"""Stage F closed-loop (guide 3.F) proven with FAKE action ports only.

No real target, no container, no model. Covers:

1. Per-callsite layered facts: declared / static-reachable / dynamic-hit are
   separate fields; unresolved paths and missing coverage stay unknown.
2. Hypothesis evidence ledger: support / oppose / unknown three columns; a
   build error NEVER becomes oppose or support.
3. The closed loop: baseline obs -> Planner picks IMPROVE_HARNESS -> fake action
   returns a NEW observation with coverage growth, no crash -> the decision
   trace records expected vs actual and the hypothesis update -> the next turn
   decides FUZZ from the NEW observation (not from a stale one).
4. Plateau ladder: probe_seed -> targeted_probe (callsite reached, no fault) ->
   FUZZ switched to the next open hypothesis.
5. Environment failure: FIX_ENV repair branch; the failure is logged as an
   environment fact and never folded into "no vulnerability".
6. The 5-tuple decision chain (evidence -> reason -> expected -> actual ->
   hypothesis-updated) reads back from the sealed trace.
"""
from __future__ import annotations

from types import SimpleNamespace

from vulnagent.research.callsite_status import build_callsite_facts
from vulnagent.research.coverage_layers import CoverageState
from vulnagent.research.hypothesis_state import HypothesisLedger
from vulnagent.research.turn_loop import TurnActionOutcome, run_research_turns
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnAction,
    decide_next_turn,
)
from vulnagent.research.run_campaign import RunBudget


def _budget() -> RunBudget:
    b = RunBudget(wall_cap=1000.0)
    return b


def _lead(hid: str, sink: str = "strcpy") -> SimpleNamespace:
    return SimpleNamespace(hypothesis_id=hid, target_sink=sink)


# ---------------------------------------------------------------------------
# F.1 layered callsite facts
# ---------------------------------------------------------------------------


class TestCallsiteFacts:
    def _index(self):
        ref = SimpleNamespace(
            stable_callsite_id="cs-1", file="src/a.c", line=42,
            callee_name="strcpy", enclosing_function="x_parse",
            entry_api="", entry_to_callsite_path=(),
        )
        ref2 = SimpleNamespace(
            stable_callsite_id="cs-2", file="src/b.c", line=7,
            callee_name="memcpy", enclosing_function="x_open",
            entry_api="", entry_to_callsite_path=("x_open",),
        )
        idx = SimpleNamespace(
            entry_api_names=("x_open",),
            call_sites=(ref, ref2),
        )
        return idx

    def test_layers_are_separate_fields(self) -> None:
        facts = build_callsite_facts(
            self._index(),
            static_reachable={"x_parse", "x_open"},
            observed={"x_open"},
            coverage_state=CoverageState.OK,
        )
        by_id = {f.callsite_id: f for f in facts}
        # declared: enclosing function is a declared entry.
        assert by_id["cs-2"].declared is True
        assert by_id["cs-1"].declared is False
        # static reachable: both in the static set.
        assert by_id["cs-1"].static_reachable is True
        assert by_id["cs-2"].static_reachable is True
        # dynamic hit: only x_open was observed this run.
        assert by_id["cs-1"].dynamic_hit is False
        assert by_id["cs-2"].dynamic_hit is True
        assert by_id["cs-1"].dynamic_precision == "unreached"
        assert by_id["cs-2"].dynamic_precision == "function_hit"
        assert by_id["cs-2"].region_hit is None
        assert by_id["cs-2"].mechanism_observed is None

    def test_unresolved_path_and_missing_coverage_stay_unknown(self) -> None:
        facts = build_callsite_facts(
            self._index(),
            static_reachable=set(),
            observed=set(),
            coverage_state="missing",
        )
        by_id = {f.callsite_id: f for f in facts}
        # Static facts decided nothing -> unknown, not False.
        assert by_id["cs-1"].static_reachable is None
        # Coverage missing -> dynamic hit unknown, never a measured 0.
        assert by_id["cs-1"].dynamic_hit is None
        # cs-1 has no entry->callsite path: unknown path, not assumed.
        assert by_id["cs-1"].path_resolved is False
        assert "unresolved" in by_id["cs-1"].unknown_reason
        # cs-2 path resolved; no unknown-path note for it.
        assert by_id["cs-2"].path_resolved is True

    def test_short_name_collision_keeps_coverage_attribution_unknown(self) -> None:
        index = SimpleNamespace(
            entry_api_names=(),
            call_sites=(
                SimpleNamespace(
                    stable_callsite_id="cs-archive", file="archive.c", line=10,
                    callee_name="strcpy", enclosing_function="archive::parse",
                    entry_api="", entry_to_callsite_path=(),
                ),
                SimpleNamespace(
                    stable_callsite_id="cs-zip", file="zip.c", line=20,
                    callee_name="memcpy", enclosing_function="zip::parse",
                    entry_api="", entry_to_callsite_path=(),
                ),
            ),
        )

        facts = build_callsite_facts(
            index, static_reachable={"parse"}, observed={"parse"},
            coverage_state=CoverageState.OK,
        )

        assert len(facts) == 2
        assert all(fact.static_reachable is None for fact in facts)
        assert all(fact.dynamic_hit is None for fact in facts)
        assert all(fact.dynamic_precision == "ambiguous_symbol" for fact in facts)
        assert all("attribution ambiguous" in fact.unknown_reason for fact in facts)

    def test_qualified_name_resolves_one_collision_but_not_its_peer(self) -> None:
        index = SimpleNamespace(
            entry_api_names=(),
            call_sites=(
                SimpleNamespace(
                    stable_callsite_id="cs-archive", file="archive.c", line=10,
                    callee_name="strcpy", enclosing_function="archive::parse",
                    entry_api="", entry_to_callsite_path=(),
                ),
                SimpleNamespace(
                    stable_callsite_id="cs-zip", file="zip.c", line=20,
                    callee_name="memcpy", enclosing_function="zip::parse",
                    entry_api="", entry_to_callsite_path=(),
                ),
            ),
        )

        facts = build_callsite_facts(
            index, static_reachable={"archive::parse"},
            observed={"archive::parse"}, coverage_state=CoverageState.OK,
        )
        by_id = {fact.callsite_id: fact for fact in facts}

        assert by_id["cs-archive"].static_reachable is True
        assert by_id["cs-archive"].dynamic_hit is True
        # The exact positive is trustworthy; absence of the peer remains
        # unknown because the profile's naming granularity may be mixed.
        assert by_id["cs-zip"].static_reachable is None
        assert by_id["cs-zip"].dynamic_hit is None

    def test_identical_unqualified_name_in_two_files_is_not_exact_evidence(self) -> None:
        index = SimpleNamespace(
            entry_api_names=(),
            call_sites=(
                SimpleNamespace(
                    stable_callsite_id="cs-a", file="src/a.c", line=10,
                    callee_name="strcpy", enclosing_function="parse",
                    entry_api="", entry_to_callsite_path=(),
                ),
                SimpleNamespace(
                    stable_callsite_id="cs-b", file="src/b.c", line=20,
                    callee_name="memcpy", enclosing_function="parse",
                    entry_api="", entry_to_callsite_path=(),
                ),
            ),
        )

        facts = build_callsite_facts(
            index, static_reachable={"parse"}, observed={"parse"},
            coverage_state=CoverageState.OK,
        )

        assert all(fact.static_reachable is None for fact in facts)
        assert all(fact.dynamic_hit is None for fact in facts)
        assert all(fact.dynamic_precision == "ambiguous_symbol" for fact in facts)


# ---------------------------------------------------------------------------
# F.2 hypothesis evidence ledger
# ---------------------------------------------------------------------------


class TestHypothesisLedger:
    def test_env_error_is_unknown_never_oppose(self) -> None:
        ledger = HypothesisLedger((_lead("h1"),))
        st = ledger.update(
            hypothesis_id="h1", round_no=1,
            observation=EpisodeObservation(
                round_no=1, crashes=0, build_verdict="build_failed",
                build_errors=("cc not found",), coverage_state="missing",
            ),
        )
        assert st.oppose == ()
        assert st.support == ()
        assert st.status == "open"
        assert any("build/exec error" in u for u in st.unknowns)

    def test_callsite_hit_no_fault_supports_and_keeps_unknown(self) -> None:
        ledger = HypothesisLedger((_lead("h1"),))
        st = ledger.update(
            hypothesis_id="h1", round_no=1,
            observation=EpisodeObservation(
                round_no=1, crashes=0, prev_ft=1000, current_ft=1300,
                build_verdict="clean", coverage_state=CoverageState.OK,
                target_effectively_tested=True, callsite_reached=True,
            ),
        )
        assert st.status == "strengthened"
        assert any("function_hit" in s for s in st.support)
        assert any("did not fire" in u for u in st.unknowns)

    def test_unmapped_crash_does_not_strengthen_current_lead(self) -> None:
        ledger = HypothesisLedger((_lead("h1"),))
        st = ledger.update(
            hypothesis_id="h1", round_no=1,
            observation=EpisodeObservation(
                round_no=1, crashes=1, build_verdict="target_crash",
                coverage_state=CoverageState.OK,
                crash_signatures=("heap-buffer-overflow",),
            ),
        )
        assert st.status == "open"
        assert st.support == ()
        assert any("not mapped to this lead" in u for u in st.unknowns)

    def test_crash_mapped_to_stable_lead_callsite_strengthens_lead(self) -> None:
        ledger = HypothesisLedger((_lead("h1"),))
        st = ledger.update(
            hypothesis_id="h1", round_no=1,
            observation=EpisodeObservation(
                round_no=1, crashes=1, build_verdict="target_crash",
                coverage_state=CoverageState.OK, callsite_id="cs-h1",
                crash_callsite_ids=("cs-h1",),
                crash_signatures=("heap-buffer-overflow",),
            ),
        )
        assert st.status == "strengthened"
        assert any("mapped to lead callsite cs-h1" in s for s in st.support)

    def test_post_action_callsite_fact_is_the_one_folded_into_ledger(self) -> None:
        hyp = _lead("h1")
        ledger = HypothesisLedger((hyp,))
        baseline = EpisodeObservation(
            round_no=1, prev_ft=1000, current_ft=1010,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True,
        )
        after = EpisodeObservation(
            round_no=2, prev_ft=1010, current_ft=1015,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True,
        )
        provider_calls = []

        def provider(lead_id):
            provider_calls.append(lead_id)
            if len(provider_calls) == 1:  # pre-action observation
                return True, "function_hit", "cs-h1"
            return False, "unreached", "cs-h1"  # new action's coverage

        result = run_research_turns(
            baseline, budget=_budget(),
            improve_harness=lambda o: TurnActionOutcome(after, "improved"),
            probe_seed=lambda o: TurnActionOutcome(after, "probe"),
            fuzz=lambda o: TurnActionOutcome(after, "fuzz"),
            hypotheses=(hyp,), ledger=ledger, max_turns=1,
            callsite_reached_provider=provider,
        )
        state = ledger.state("h1")
        assert len(provider_calls) == 2
        assert state is not None and state.status == "weakened"
        assert any("NOT dynamically hit" in item for item in state.oppose)
        assert result.steps[0].facts["result_callsite"]["dynamic_hit"] is False

    def test_lead_switch_marks_previous(self) -> None:
        ledger = HypothesisLedger((_lead("h1"), _lead("h2")))
        assert ledger.lead() == "h1"
        assert ledger.next_lead("h1") == "h2"
        ledger.mark_switched("h1", "plateau")
        assert ledger.state("h1").status == "switched"
        assert ledger.lead() == "h2"


# ---------------------------------------------------------------------------
# F.3/F.4 closed loop with fake action ports
# ---------------------------------------------------------------------------


class TestClosedLoop:
    def test_improve_harness_then_fuzz_from_new_observation(self) -> None:
        """Baseline (target never reached) -> IMPROVE_HARNESS -> coverage
        growth, no crash -> next turn decides FUZZ from the NEW observation."""
        baseline = EpisodeObservation(
            round_no=1, crashes=0, prev_ft=2000, current_ft=2000,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=False,
            harness_improvement_available=True, remaining_budget_s=100.0,
        )

        improved = EpisodeObservation(
            round_no=2, crashes=0, prev_ft=2000, current_ft=5000,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, callsite_reached=True,
            hit_functions=("x_parse",), remaining_budget_s=90.0,
        )

        def fake_improve(obs):
            return TurnActionOutcome(
                observation=improved, status="harness_accepted",
                note="harness widened; target now exercised",
                facts={"before_ft": 2000, "after_ft": 5000})

        fuzzed = EpisodeObservation(
            round_no=3, crashes=0, prev_ft=5000, current_ft=7200,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, callsite_reached=True,
            remaining_budget_s=80.0,
        )

        def fake_fuzz(obs):
            # The loop MUST pass the NEW (improved) observation here, not the
            # baseline -- otherwise ft would compare against 2000 again.
            assert obs.current_ft == 5000
            return TurnActionOutcome(
                observation=fuzzed, status="fuzz_block",
                note="bounded block on same build")

        ledger = HypothesisLedger((_lead("h1"),))
        res = run_research_turns(
            baseline, budget=_budget(),
            improve_harness=fake_improve, probe_seed=lambda o: None,  # not used
            fuzz=fake_fuzz, max_turns=2,
            hypotheses=(_lead("h1"),), ledger=ledger,
            task_id="t-f", run_id="run-f",
        )
        actions = [s.action for s in res.steps]
        assert actions == [TurnAction.IMPROVE_HARNESS, TurnAction.FUZZ]

        # 5-tuple reads back from the sealed trace.
        recs = {r["seq"]: r for r in res.trace.to_records()}
        first = recs[1]
        assert first["expected_change"]  # expected half recorded decision-first
        assert first["actual_outcome"]  # actual half closed after the action
        assert "harness_accepted" in first["actual_outcome"]
        assert first["hypothesis_updated"]  # ledger folded, crash OR not

        # The hypothesis ledger moved even though NO crash happened.
        st = ledger.state("h1")
        assert st.evidence_rounds == 2
        assert st.support

    def test_plateau_ladder_targeted_probe_then_switch_lead(self) -> None:
        round1 = EpisodeObservation(
            round_no=1, crashes=0, prev_ft=5000, current_ft=5050,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, callsite_reached=False,
            remaining_budget_s=100.0,
        )
        round2 = EpisodeObservation(
            round_no=2, crashes=0, prev_ft=5050, current_ft=5080,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, callsite_reached=True,
            remaining_budget_s=90.0,
        )
        round3 = EpisodeObservation(
            round_no=3, crashes=0, prev_ft=5080, current_ft=5090,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, callsite_reached=True,
            remaining_budget_s=80.0,
        )

        def fake_probe(obs):
            return TurnActionOutcome(observation=round2, status="seed_probed")

        def fake_targeted(obs):
            return TurnActionOutcome(
                observation=round3, status="targeted_probe_ran")

        def fake_fuzz(obs):
            return TurnActionOutcome(
                observation=round3, status="fuzz_block",
                note=f"fuzz toward {obs}")

        ledger = HypothesisLedger((_lead("h1"), _lead("h2")))
        res = run_research_turns(
            round1, budget=_budget(),
            improve_harness=lambda o: None, probe_seed=fake_probe,
            fuzz=fake_fuzz, targeted_probe=fake_targeted,
            max_turns=3, hypotheses=(_lead("h1"), _lead("h2")),
            ledger=ledger, task_id="t-f", run_id="run-f",
        )
        actions = [s.action for s in res.steps]
        # round1: plateau, callsite not reached -> seed gate.
        assert actions[0] == TurnAction.PROBE_SEED
        # round2: callsite reached, still flat -> targeted probe at constraints.
        assert actions[1] == TurnAction.TARGETED_PROBE
        # round3: plateau persisted, another open lead exists -> switch lead.
        assert actions[2] == TurnAction.FUZZ
        assert res.steps[2].hypothesis_id == "h2"
        # The previous lead is marked switched in the ledger.
        assert ledger.state("h1").status == "switched"

    def test_environment_failure_triggers_repair_branch_not_no_vuln(self) -> None:
        broken = EpisodeObservation(
            round_no=1, crashes=0, build_verdict="build_failed",
            build_errors=("linker: libsan failing",), coverage_state="missing",
            remaining_budget_s=100.0,
        )

        def fake_fix(obs):
            assert obs.build_verdict == "build_failed"
            repaired = EpisodeObservation(
                round_no=2, crashes=0, build_verdict="clean",
                coverage_state="missing", remaining_budget_s=90.0,
            )
            return TurnActionOutcome(
                observation=repaired, status="repaired",
                note="environment rebuilt on same source identity")

        recollected = EpisodeObservation(
            round_no=3, crashes=0, prev_ft=100, current_ft=100,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=False,
            harness_improvement_available=False,
            remaining_budget_s=80.0,
        )

        def fake_collect(obs):
            return TurnActionOutcome(
                observation=recollected, status="coverage_recollected")

        res = run_research_turns(
            broken, budget=_budget(),
            improve_harness=lambda o: None, probe_seed=lambda o: None,
            collect_coverage=fake_collect,
            fix_environment=fake_fix,
            environment_repairable=True,
            max_turns=3, task_id="t-f", run_id="run-f",
        )
        # First turn: repair branch, NOT a stop and NOT "no vulnerability".
        assert res.steps[0].action == TurnAction.FIX_ENV
        assert res.steps[0].action_status == "repaired"
        assert res.stopped_reason != "candidate_handoff"
        # The repaired observation was consumed: coverage re-collected next.
        assert res.steps[1].action == TurnAction.COLLECT_COVERAGE

    def test_replay_handoff_label_on_crash(self) -> None:
        crashed = EpisodeObservation(
            round_no=1, crashes=1, build_verdict="target_crash",
            coverage_state=CoverageState.OK,
            crash_signatures=("heap-buffer-overflow",),
            remaining_budget_s=100.0,
        )
        res = run_research_turns(
            crashed, budget=_budget(),
            improve_harness=lambda o: None, probe_seed=lambda o: None,
            max_turns=1, replay_handoff=True,
            hypotheses=(_lead("h1"),), task_id="t-f", run_id="run-f",
        )
        assert res.steps[0].action == TurnAction.INDEPENDENT_REPLAY
        assert res.stopped_reason == "candidate_handoff"


# ---------------------------------------------------------------------------
# unit: policy-level branches kept honest
# ---------------------------------------------------------------------------


class TestPolicyBranches:
    def test_env_failure_without_repair_stops_blocked(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, build_verdict="build_failed", remaining_budget_s=100.0,
        ))
        assert d.action == TurnAction.STOP_BLOCKED

    def test_env_failure_with_repair_emits_fix_env(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, build_verdict="build_failed",
            build_errors=("x",), remaining_budget_s=100.0,
        ), environment_repairable=True)
        assert d.action == TurnAction.FIX_ENV
        assert "environment" in d.reason

    def test_callsite_reached_plateau_emits_targeted_probe(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=0, prev_ft=5000, current_ft=5050,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, callsite_reached=True,
            remaining_budget_s=100.0,
        ), plateau_rounds=1)
        assert d.action == TurnAction.TARGETED_PROBE
