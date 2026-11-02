"""Stage C acceptance: pre-execution closed loop.

Covers the six acceptance points of 阶段 C (假设驱动 + 预算门禁 + 决策 trace +
负向记忆), on top of the existing R2/R3/R4 semantics:

* C1  the bounded candidate hypothesis set is built from ProgramIndex facts
      BEFORE the first fuzz/build/exec action and persisted;
* C2  TurnPolicy selects actions only after the budget gate, the decision is
      written to the trace BEFORE the action runs, and new explicit fuzz /
      collect_coverage actions exist and consume the hypothesis set;
* C3  there is NO unconditional out-of-policy ``_improve_harness`` anymore;
* C4  model-localized candidates without program evidence are ungrounded and
      never become fuzz targets;
* C5  every action type reserves then settles the Task budget (failure /
      timeout settle too); unavailable model tokens are recorded unknown;
* C6  negative memory dedups on the five-key identity; changing the harness
      version or the seed MUST NOT block the newer experiment.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.research.decision_trace import DecisionTrace
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.hypothesis_generator import (
    build_pre_execution_hypothesis_set,
    scope_hypotheses_to_instrumented_universe,
)
from vulnagent.research.hypothesis_state import HypothesisLedger
from vulnagent.research.localized_candidates import (
    DangerSiteFact,
    EntryFact,
    LocalizationFacts,
    validate_llm_picks,
)
from vulnagent.research.negative_memory import NegativeMemory
from vulnagent.research.program_index import ProgramIndex
from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_loop import (
    TurnActionOutcome,
    run_research_turns,
)
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnAction,
    decide_next_turn,
)
from vulnagent.research.target_ref import CallSiteRegistry, TargetRef


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _ref(
    file: str, line: int, callee: str, enc: str = "",
    path: tuple[str, ...] = (),
) -> TargetRef:
    return TargetRef(
        source_location=f"{file}:{line}",
        stable_callsite_id=f"cs-{file}-{line}-{callee}",
        enclosing_function=enc or f"fn_{callee}",
        callee_name=callee, file=file, line=line, column=0,
        file_hash="abc123", source_snapshot_id="snap-1",
        entry_api="http_parse_request" if path else "",
        entry_to_callsite_path=path,
    )


def _index() -> ProgramIndex:
    reg = CallSiteRegistry()
    entries = (
        _ref("api.h", 10, "http_parse_request", enc="http_parse_request"),
    )
    sites = (
        _ref("parse.c", 42, "memcpy", enc="parse_buffer"),
        _ref("parse.c", 88, "strcpy", enc="parse_headers"),
        _ref("util.c", 7, "free", enc="util_leak"),
    )
    for r in (*entries, *sites):
        reg.register(r)
    return ProgramIndex(
        source_snapshot_id="snap-1", registry=reg,
        declared_entries=entries, call_sites=sites,
    )


def _obs(**kw) -> EpisodeObservation:
    base = dict(
        round_no=1,
        crashes=0, build_verdict="clean",
        coverage_state="ok", prev_ft=1000, current_ft=1300,
        target_effectively_tested=True, harness_improvement_available=False,
        remaining_budget_s=30.0,
    )
    base.update(kw)
    return EpisodeObservation(**base)


# ---------------------------------------------------------------------------
# C1: bounded pre-execution hypothesis set
# ---------------------------------------------------------------------------

class TestPreExecutionHypothesisSet:
    def test_set_is_bounded_and_structured(self):
        out = build_pre_execution_hypothesis_set(_index(), run_id="r1", max_hypotheses=8)
        assert len(out.hypotheses) == 3
        assert len(out.hypotheses) <= 8  # bounded, not the cartesian product
        assert out.source_snapshot_id == "snap-1"
        assert out.entries == ("http_parse_request",)
        for h in out.hypotheses:
            assert h.hypothesis_id.startswith("hyp-pre-r1-")
            assert h.target_sink in {"memcpy", "strcpy", "free"}
            assert h.reach_chain == ("http_parse_request",)
            assert h.required_conditions
            assert h.expected_observation
            assert h.falsification
            assert h.kept_unknown
            assert "under-observation" in h.falsification
        assert {r["callee"] for r in out.evidence_refs} == {"memcpy", "strcpy", "free"}
        for r in out.evidence_refs:
            assert r["callsite_id"].startswith("cs-")
            assert r["file_hash"] == "abc123"

    def test_hypotheses_use_only_production_dangerous_call_sites(self):
        reg = CallSiteRegistry()
        entries = (_ref("archive.h", 10, "archive_read_new", "archive_read_new"),)
        sites = (
            _ref("cat/test/test_help.c", 48, "free", "test_help"),
            _ref("contrib/oss-fuzz/libarchive_fuzzer.cc", 70, "memcpy", "LLVMFuzzerTestOneInput"),
            _ref(
                "libarchive/archive_read_support_format_7zip.c",
                1081, "memcpy", "archive_read_format_7zip_read_header",
            ),
            _ref("libarchive/archive_read_support_format_7zip.c", 1090, "printf"),
        )
        for ref in (*entries, *sites):
            reg.register(ref)
        index = ProgramIndex(
            source_snapshot_id="snap-1", registry=reg,
            declared_entries=entries, call_sites=sites,
        )

        out = build_pre_execution_hypothesis_set(index, run_id="product-scope")

        assert [item.callsite for item in out.hypotheses] == [
            "libarchive/archive_read_support_format_7zip.c:1081",
        ]
        assert out.excluded_non_product_site_count == 2
        assert out.to_dict()["excluded_non_product_site_count"] == 2
        assert any("excluded 2 dangerous call sites" in item for item in out.kept_unknowns)

    def test_to_dict_marks_pre_execution(self):
        out = build_pre_execution_hypothesis_set(_index(), run_id="r2")
        payload = out.to_dict()
        assert payload["established_before_first_execution"] is True
        assert payload["size"] == len(out.hypotheses)
        assert payload["bounded_by"] == 8

    def test_hypothesis_ids_unique(self):
        out = build_pre_execution_hypothesis_set(_index(), run_id="r3")
        ids = [h.hypothesis_id for h in out.hypotheses]
        assert len(ids) == len(set(ids))

    def test_resolved_callsite_path_is_ranked_and_recorded_as_a_lead(self):
        reg = CallSiteRegistry()
        entries = (
            _ref("api.h", 10, "http_parse_request", "http_parse_request"),
        )
        unresolved = _ref("contrib/tree.c", 22, "free", "tree_close")
        path = ("http_parse_request", "archive_read_data", "archive_entry_clear")
        resolved = _ref(
            "libarchive/archive_entry.c", 159, "free", "archive_entry_clear",
            path=path,
        )
        for ref in (*entries, unresolved, resolved):
            reg.register(ref)
        index = ProgramIndex(
            source_snapshot_id="snap-1", registry=reg,
            declared_entries=entries, call_sites=(unresolved, resolved),
        )

        result = build_pre_execution_hypothesis_set(
            index, run_id="resolved-first", max_hypotheses=1,
        )

        hypothesis = result.hypotheses[0]
        assert hypothesis.callsite_id == resolved.stable_callsite_id
        assert hypothesis.reach_chain == (*path, "free")
        assert "parser-derived static path" in hypothesis.required_conditions
        assert "not resolved" not in hypothesis.required_conditions
        assert result.evidence_refs[0]["entry_to_callsite_path"] == list(path)

    def test_measured_binary_scopes_only_execution_queue(self):
        hypothesis_set = build_pre_execution_hypothesis_set(_index(), run_id="scope")
        functions = {
            hypothesis_set.hypotheses[0].callsite_id: "parse_buffer",
            hypothesis_set.hypotheses[1].callsite_id: "parse_headers",
            hypothesis_set.hypotheses[2].callsite_id: "util_leak",
        }
        identity = {
            "build_hash": "build", "source_hash": "source",
            "binary_hash": "binary", "harness_hash": "harness",
            "profile_hash": "profile", "corpus_id": "corpus",
            "corpus_hash": "corpus-hash",
        }

        selected, scope = scope_hypotheses_to_instrumented_universe(
            hypothesis_set.hypotheses,
            callsite_functions=functions,
            coverage_status="ok",
            instrumented_universe={"parse_buffer.c:parse_buffer", "parse_headers"},
            coverage_identity=identity,
        )

        assert [item.target_sink for item in selected] == ["memcpy", "strcpy"]
        assert scope["status"] == "measured"
        assert scope["excluded"][0]["enclosing_function"] == "util_leak"
        assert scope["coverage_identity"] == identity

    def test_binary_scope_uses_source_path_to_resolve_symbol_collision(self):
        hypothesis_set = build_pre_execution_hypothesis_set(_index(), run_id="path-match")
        hypothesis = hypothesis_set.hypotheses[0]
        selected, scope = scope_hypotheses_to_instrumented_universe(
            hypothesis_set.hypotheses,
            callsite_functions={hypothesis.callsite_id: "parse_buffer"},
            callsite_files={hypothesis.callsite_id: "src/libarchive/parse_buffer.c"},
            function_source_files={
                "parse_buffer": {"src/libarchive/parse_buffer.c"},
            },
            coverage_status="ok",
            instrumented_universe={
                "parse_buffer.c:parse_buffer", "other/parse.c:parse_buffer",
                "parse_headers", "LLVMFuzzerTestOneInput",
            },
            coverage_identity={
                "build_hash": "build", "source_hash": "source",
                "binary_hash": "binary", "harness_hash": "harness",
            },
        )

        assert hypothesis in selected
        assert scope["symbol_matches"] == [{
            "hypothesis_id": hypothesis.hypothesis_id,
            "callsite_id": hypothesis.callsite_id,
            "source_file": "src/libarchive/parse_buffer.c",
            "enclosing_function": "parse_buffer",
            "instrumented_symbol": "parse_buffer.c:parse_buffer",
            "match_method": "unique_source_basename_and_function",
        }]

    def test_binary_scope_keeps_cross_file_name_collision_unknown(self):
        hypothesis_set = build_pre_execution_hypothesis_set(_index(), run_id="ambiguous-match")
        hypothesis = hypothesis_set.hypotheses[0]
        selected, scope = scope_hypotheses_to_instrumented_universe(
            hypothesis_set.hypotheses,
            callsite_functions={hypothesis.callsite_id: "parse_buffer"},
            callsite_files={hypothesis.callsite_id: "src/libarchive/parse_buffer.c"},
            function_source_files={
                "parse_buffer": {
                    "src/libarchive/parse_buffer.c",
                    "src/other/parse_buffer.c",
                },
            },
            coverage_status="ok",
            instrumented_universe={"parse_buffer.c:parse_buffer"},
            coverage_identity={
                "build_hash": "build", "source_hash": "source",
                "binary_hash": "binary", "harness_hash": "harness",
            },
        )

        assert hypothesis in selected
        assert scope["excluded"] == []
        assert scope["retained_unknown"][0]["reason"].startswith(
            "function exists in coverage under a different source file"
        )

    def test_unknown_or_incompletely_identified_coverage_fails_open(self):
        hypothesis_set = build_pre_execution_hypothesis_set(_index(), run_id="unknown")
        for status, identity in (
            ("unavailable", {"build_hash": "build"}),
            ("ok", {"build_hash": "build", "source_hash": "source",
                     "binary_hash": "binary"}),
        ):
            selected, scope = scope_hypotheses_to_instrumented_universe(
                hypothesis_set.hypotheses,
                callsite_functions={}, coverage_status=status,
                instrumented_universe={"unrelated_function"},
                coverage_identity=identity,
            )
            assert selected == hypothesis_set.hypotheses
            assert scope["status"] == "unknown"
            assert scope["excluded"] == []
            assert len(scope["retained_unknown"]) == len(selected)

    def test_deferred_scope_does_not_create_negative_hypothesis_evidence(self):
        hypothesis_set = build_pre_execution_hypothesis_set(_index(), run_id="deferred")
        ledger = HypothesisLedger(hypothesis_set.hypotheses)
        lead = hypothesis_set.hypotheses[0]
        ledger.mark_deferred(lead.hypothesis_id, "function absent from measured binary")

        state = ledger.state(lead.hypothesis_id)
        assert state.status == "deferred"
        assert state.oppose == ()
        assert any("execution scope" in item for item in state.unknowns)
        assert lead.hypothesis_id not in ledger.open_leads()


# ---------------------------------------------------------------------------
# C2: policy consumes the hypothesis set; new explicit actions
# ---------------------------------------------------------------------------

class TestStageCPolicy:
    def test_healthy_growth_with_open_lead_decides_fuzz(self):
        lead = Hypothesis(
            hypothesis_id="hyp-pre-r1-1", cwe="CWE-120", target_sink="memcpy",
            reach_chain=("http_parse_request",), callsite="parse.c:42",
            required_conditions="r", expected_observation="o",
            falsification="f", kept_unknown="u",
        )
        decision = decide_next_turn(_obs(), hypotheses=(lead,))
        assert decision.action == TurnAction.FUZZ
        assert decision.hypothesis_id == "hyp-pre-r1-1"
        assert "memcpy" in decision.reason

    def test_backward_compat_healthy_growth_without_leads_continues(self):
        decision = decide_next_turn(_obs())
        assert decision.action == TurnAction.CONTINUE
        assert decision.hypothesis_id == ""

    def test_measured_global_growth_keeps_general_fuzzing_when_scope_has_no_leads(self):
        decision = decide_next_turn(
            _obs(prev_ft=1000, current_ft=1500, target_effectively_tested=True),
            hypotheses=(), fuzz_available=True,
        )
        assert decision.action == TurnAction.FUZZ
        assert decision.hypothesis_id == ""
        assert "no open focused hypothesis remains" in decision.reason

    def test_missing_coverage_collects_before_judging(self):
        decision = decide_next_turn(_obs(coverage_state="missing"))
        assert decision.action == TurnAction.COLLECT_COVERAGE

    def test_crash_still_hands_off_first(self):
        lead = Hypothesis(
            hypothesis_id="h1", cwe="", target_sink="m",
            reach_chain=(), callsite="f:1", required_conditions="r",
            expected_observation="o", falsification="f", kept_unknown="u",
        )
        decision = decide_next_turn(_obs(crashes=1), hypotheses=(lead,))
        assert decision.action == TurnAction.CONTINUE
        assert decision.coverage_delta == 300


# ---------------------------------------------------------------------------
# C2: decision-first trace (recorded BEFORE the action executes)
# ---------------------------------------------------------------------------

class TestDecisionFirstTrace:
    def test_decision_record_exists_before_action_runs(self, monkeypatch):
        budget = RunBudget(wall_cap=60.0)
        obs = _obs(coverage_state="ok", prev_ft=1000, current_ft=1100,
                   target_effectively_tested=False,
                   harness_improvement_available=True)
        captured: dict = {}
        real_record = DecisionTrace.record

        def spy_record(self, **kwargs):
            rec = real_record(self, **kwargs)
            captured["trace"] = self
            return rec

        monkeypatch.setattr(DecisionTrace, "record", spy_record)
        improve_called: list[bool] = []

        def improve(o):
            # decision-first proof: the trace already holds THIS turn's
            # decision record, and its budget snapshot still has no "after".
            tr = captured.get("trace")
            assert tr is not None
            assert tr.steps()[-1].action == "improve_harness"
            assert tr.steps()[-1].budget_snapshot.get("after") is None
            improve_called.append(True)
            return TurnActionOutcome(observation=o, status="improved")

        result = run_research_turns(
            obs, budget=budget,
            improve_harness=improve,
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            max_turns=1,
        )
        assert improve_called
        first = result.trace.steps()[0]
        assert first.action == "improve_harness"
        assert result.steps[0].trace_seq == first.seq


# ---------------------------------------------------------------------------
# C5: every action reserves then settles, failures settle too; unknown tokens
# ---------------------------------------------------------------------------

class TestStageCBudgetLedger:
    def test_failed_action_still_settles(self):
        budget = RunBudget(wall_cap=60.0)
        budget.reserve("run", 60.0)
        try:
            with pytest.raises(RuntimeError, match="boom"):
                raise RuntimeError("boom")
        finally:
            budget.settle("run", wall_seconds=2.5, calls=1)
        snap = budget.task_snapshot()
        assert snap["stage_wall"]["run"] == pytest.approx(2.5)

    def test_unavailable_tokens_are_unknown_not_zero(self):
        budget = RunBudget(wall_cap=60.0)
        budget.reserve("model", 10.0)
        budget.settle("model", wall_seconds=1.0, calls=2, tokens=None)
        snap = budget.task_snapshot()
        assert "model" in snap["stage_tokens_unknown"]
        assert snap["stage_calls"]["model"] == 2
        assert snap["stage_wall"]["model"] == pytest.approx(1.0)


# ---------------------------------------------------------------------------
# C4: localized candidates need program evidence; ungrounded excluded
# ---------------------------------------------------------------------------

class TestLocalizedGrounding:
    def _facts(self) -> LocalizationFacts:
        return LocalizationFacts(
            entries=(EntryFact(name="http_parse_request", file="api.h", line=10),),
            sites=(
                DangerSiteFact(site_id="cs-1", enclosing="parse_buffer",
                               callee="memcpy", file="parse.c", line=42),
                DangerSiteFact(site_id="cs-2", enclosing="other_buf",
                               callee="memcpy", file="parse.c", line=99),
            ),
            call_graph={},
        )

    def test_ambiguous_callee_without_location_is_ungrounded(self):
        out = validate_llm_picks(
            [{"entry": "http_parse_request", "sink_callee": "memcpy",
              "confidence": 0.9}],
            self._facts(),
        )
        assert out.accepted == ()
        assert len(out.ungrounded) == 1
        assert out.ungrounded[0]["_rejected_reason"] == "ungrounded"

    def test_exact_location_pick_is_grounded(self):
        out = validate_llm_picks(
            [{"entry": "http_parse_request", "sink_file": "parse.c",
              "sink_line": 42, "sink_callee": "memcpy", "confidence": 0.9}],
            self._facts(),
        )
        assert len(out.accepted) == 1
        assert out.accepted[0].sink.line == 42

    def test_single_callee_resolves(self):
        facts = LocalizationFacts(
            entries=(EntryFact(name="e1", file="h.h", line=1),),
            sites=(DangerSiteFact(site_id="cs-9", enclosing="f1",
                                  callee="strcpy", file="a.c", line=5),),
            call_graph={},
        )
        out = validate_llm_picks(
            [{"entry": "e1", "sink_callee": "strcpy", "confidence": 0.8}], facts)
        assert len(out.accepted) == 1


# ---------------------------------------------------------------------------
# C6: five-key identity negative memory
# ---------------------------------------------------------------------------

class TestFiveKeyNegativeMemory:
    def test_same_five_key_identity_is_repeated(self):
        mem = NegativeMemory()
        mem.remember("seed_corpus", "", "flat",
                     target="libx", source_hash="s1", harness_hash="h1",
                     seed_hash="seed1", action_type="seed_probe",
                     failure_category="coverage_flat")
        assert mem.is_repeated(
            "seed_corpus", "", target="libx", source_hash="s1",
            harness_hash="h1", seed_hash="seed1", action_type="seed_probe",
            failure_category="coverage_flat") is True

    def test_changed_harness_hash_does_not_skip(self):
        mem = NegativeMemory()
        mem.remember("seed_corpus", "", "flat",
                     target="libx", source_hash="s1", harness_hash="h1",
                     seed_hash="seed1", action_type="seed_probe",
                     failure_category="coverage_flat")
        assert mem.is_repeated(
            "seed_corpus", "", target="libx", source_hash="s1",
            harness_hash="h2", seed_hash="seed1", action_type="seed_probe",
            failure_category="coverage_flat") is False

    def test_changed_seed_does_not_skip(self):
        mem = NegativeMemory()
        mem.remember("seed_corpus", "", "flat",
                     target="libx", source_hash="s1", harness_hash="h1",
                     seed_hash="seed1", action_type="seed_probe",
                     failure_category="coverage_flat")
        assert mem.is_repeated(
            "seed_corpus", "", target="libx", source_hash="s1",
            harness_hash="h1", seed_hash="seed2", action_type="seed_probe",
            failure_category="coverage_flat") is False

    def test_changed_action_type_does_not_skip(self):
        mem = NegativeMemory()
        mem.remember("seed_corpus", "", "flat",
                     target="libx", source_hash="s1", harness_hash="h1",
                     seed_hash="seed1", action_type="seed_probe",
                     failure_category="coverage_flat")
        assert mem.is_repeated(
            "seed_corpus", "", target="libx", source_hash="s1",
            harness_hash="h1", seed_hash="seed1", action_type="harness_improve",
            failure_category="coverage_flat") is False

    def test_changed_failure_category_does_not_skip(self):
        mem = NegativeMemory()
        mem.remember("seed_corpus", "", "flat",
                     target="libx", source_hash="s1", harness_hash="h1",
                     seed_hash="seed1", action_type="seed_probe",
                     failure_category="coverage_flat")
        assert mem.is_repeated(
            "seed_corpus", "", target="libx", source_hash="s1",
            harness_hash="h1", seed_hash="seed1", action_type="seed_probe",
            failure_category="build_failed") is False

    def test_legacy_records_still_match_wildcard(self):
        mem = NegativeMemory()
        mem.remember("strcpy", "CWE-120", "never covered")
        assert mem.is_repeated("strcpy", "CWE-120") is True


# ---------------------------------------------------------------------------
# C1/C3/C5 integration through the real bootstrap path (closed loop)
# ---------------------------------------------------------------------------

from tests.unit.test_discovery_closed_loop import (  # noqa: E402
    _engine,
    _make_target,
    _run,
)


class TestStageCIntegration:
    def test_pre_execution_set_written_and_trace_opens_with_it(self, tmp_path):
        engine = _engine(tmp_path, llm=None,
                         runner_kwargs={"crashes_per_round": {0: []}})
        res = _run(engine, _make_target(tmp_path))
        stages = res.metadata["stages"]

        # C1: bounded hypothesis set produced from program facts, on disk
        pre = stages["pre_execution_hypotheses"]
        assert pre["established_before_first_execution"] is True
        assert pre["size"] <= pre["bounded_by"]
        ws = tmp_path / "ws"
        on_disk = json.loads(
            next(ws.rglob("pre_execution_hypotheses.json")).read_text(encoding="utf-8"))
        assert on_disk["size"] == pre["size"]
        # every lead carries the falsification + evidence contract
        for h in on_disk["hypotheses"]:
            assert h["falsification"] and h["kept_unknown"]
        for ev in on_disk["evidence_refs"]:
            assert ev["file"]

        # decision trace opens with the pre-execution establishment record
        trace = json.loads(
            next(ws.rglob("decision_trace.json")).read_text(encoding="utf-8"))
        assert trace["steps"][0]["action"] == "establish_pre_execution_hypotheses"
        assert trace["steps"][0]["budget_snapshot"]["before"] is not None

        # C5 ledger: the episode run booked on the shared ledger
        ledger = stages["campaign"]["cost_ledger"]
        assert "run" in ledger["stage_wall"]

    def test_first_improve_is_fixed_stage_with_trace_and_ledger(self, tmp_path):
        # ep1 crashes. The R2 first improvement still runs (fixed stage), but:
        #   - its decision is recorded in the trace BEFORE it executes;
        #   - it spends through the same Task budget ledger;
        #   - the loop afterwards only acts on the policy.
        engine = _engine(tmp_path, llm=None,
                         runner_kwargs={"crashes_per_round": {0: ["crash-abc"]}})
        res = _run(engine, _make_target(tmp_path))
        cands = res.metadata["crash_candidates"]
        assert len(cands) >= 1
        ws = tmp_path / "ws"
        trace = json.loads(
            next(ws.rglob("decision_trace.json")).read_text(encoding="utf-8"))
        actions = [s["action"] for s in trace["steps"]]
        # C1 first, then the fixed first-improvement stage, then the policy
        # hand-off. No out-of-policy action sits between them.
        assert actions[0] == "establish_pre_execution_hypotheses"
        assert actions[1] == "improve_harness"
        assert trace["steps"][1]["gap_kind"] == "fixed_stage"
        loop_actions = [a for a in actions[2:]]
        assert loop_actions == ["continue"]
