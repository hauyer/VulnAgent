"""P0-4: structured ExperimentSpec tests."""

from __future__ import annotations

from dataclasses import replace

from vulnagent.research.experiment_spec import (
    ExperimentObservation,
    build_experiment_spec,
    locate_target,
    run_spec,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.call_site import build_call_site_registry
from vulnagent.research.program_model import (
    ProgramMap,
    RepoSnapshot,
    SymbolRef,
)


def _h() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-1",
        cwe="CWE-120",
        target_sink="strcpy",
        reach_chain=("main", "strcpy"),
        falsification="if strcpy uncovered after budget, dies",
    )


class TestExperimentSpec:
    def test_harness_calls_target_is_ready(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=True,
        )
        assert spec.status == "ready"
        assert spec.is_testable is True

    def test_harness_not_calling_target_is_untestable(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=False,
        )
        assert spec.status == "untestable"
        assert spec.is_testable is False
        # Untestable means the run must not be logged as "tested".
        assert spec.expected_observation == ""

    def test_input_strategy_recorded(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=True,
            input_strategy="api_sequence",
        )
        assert spec.input_strategy == "api_sequence"

    def test_evidence_refs_preserved(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=True,
            evidence_refs=("ev-1", "ev-2"),
        )
        assert spec.evidence_refs == ("ev-1", "ev-2")


class TestReadinessGate:
    def test_environment_blocked_state(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=True,
            environment_ready=False,
        )
        assert spec.status == "environment_blocked"
        assert spec.is_testable is False

    def test_target_unlocated_is_unknown(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="", harness_calls_target=True,
            target_located=False,
        )
        assert spec.status == "unknown"
        assert spec.is_testable is False

    def test_non_ready_spec_never_reaches_runner(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=False,
        )
        called = {"n": 0}

        def runner(s):
            called["n"] += 1
            return ExperimentObservation(executed=True)

        obs = run_spec(spec, runner)
        assert called["n"] == 0          # runner never invoked
        assert obs.executed is False
        assert obs.hypothesis_tested is False

    def test_ready_spec_runs(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=True,
        )

        def runner(s):
            return ExperimentObservation(
                executed=True, entry_reached=True, callsite_reached=True,
                condition_met=True, mechanism_matched=False,
            )

        obs = run_spec(spec, runner)
        assert obs.hypothesis_tested is True

    def test_ready_spec_blocked_when_callsite_unresolved(self) -> None:
        # Even a READY spec must not run when its callsite is not actually
        # resolved in the registry.  This closes the silent-promotion gap.
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-drift", harness_calls_target=True,
        )
        called = {"n": 0}

        def runner(s):
            called["n"] += 1
            return ExperimentObservation(executed=True)

        obs = run_spec(
            spec, runner,
            callsite_registry={"cs-drift": "unresolved"},
        )
        assert called["n"] == 0
        assert obs.executed is False

    def test_ready_spec_blocked_when_callsite_id_is_missing(self) -> None:
        # A malformed READY object must not bypass registry enforcement by
        # omitting the ID that the registry is meant to resolve.
        spec = replace(
            build_experiment_spec(
                _h(), target_callsite_id="cs-1", harness_calls_target=True,
            ),
            target_callsite_id="",
        )
        called = {"n": 0}

        def runner(s):
            called["n"] += 1
            return ExperimentObservation(executed=True)

        for registry in (None, {"cs-1": "resolved"}):
            obs = run_spec(spec, runner, callsite_registry=registry)
            assert obs.executed is False
        assert called["n"] == 0

    def test_ready_spec_runs_when_callsite_resolved(self) -> None:
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-1", harness_calls_target=True,
        )

        def runner(s):
            return ExperimentObservation(
                executed=True, callsite_reached=True, mechanism_matched=True,
            )

        obs = run_spec(
            spec, runner,
            callsite_registry={"cs-1": "resolved"},
        )
        assert obs.hypothesis_tested is True


class TestLocateTarget:
    def _pm(self) -> ProgramMap:
        return ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="p", commit="", target_dir="."
            ),
            symbols=(
                SymbolRef(name="parse", qualified_name="parse", kind="function",
                          file="a.c", line_start=1, line_end=10, file_hash="h"),
            ),
        )

    def test_resolve_symbol(self) -> None:
        res = locate_target(self._pm(), symbol="parse")
        assert res["status"] == "resolved"
        assert res["symbol"] == "parse"

    def test_unresolved_unknown_symbol(self) -> None:
        res = locate_target(self._pm(), symbol="nope")
        assert res["status"] == "unresolved"


class TestEntryWiringEndToEnd:
    """Batch-2 acceptance: hypothesis-driven runs carry a resolved entry;
    entryless exploratory runs are tagged and never laundered as tested."""

    def _pm_with_call_fact(self) -> ProgramMap:
        return ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="p", commit="c1", target_dir="."
            ),
            symbols=(
                SymbolRef(name="parse", qualified_name="parse", kind="function",
                          file="a.c", line_start=1, line_end=40, file_hash="hh"),
            ),
            call_facts=({
                "callee": "strcpy", "file": "a.c", "line": 20, "column": 5,
                "qualified_function": "parse", "arguments": ["dst", "src"],
                "file_hash": "hh",
            },),
            entry_points=({"name": "parse"},),
        )

    def test_hypothesis_run_carries_resolved_entry_identity(self) -> None:
        """The task registry resolves the spec against the same source snapshot."""
        pm = self._pm_with_call_fact()
        registry = build_call_site_registry(pm, {"strcpy"})
        loc = locate_target(pm, symbol="strcpy", registry=registry)
        assert loc["status"] == "resolved"
        assert loc["callsite_id"]
        assert loc["file"] == "a.c" and loc["line"] == 20

        spec = build_experiment_spec(
            _h(), target_callsite_id=loc["callsite_id"],
            harness_calls_target=True, target_located=True,
            evidence_refs=(loc["callsite_id"],),
            source_snapshot_id=pm.snapshot.snapshot_id,
        )
        assert spec.status == "ready"

        def runner(s):
            return ExperimentObservation(
                executed=True, entry_reached=True, callsite_reached=True,
                mechanism_matched=True,
            )

        obs = run_spec(
            spec, runner,
            callsite_registry=registry,
        )
        assert obs.hypothesis_tested is True
        assert obs.run_class == "hypothesis_test"

    def test_callsite_registry_rejects_spec_from_another_snapshot(self) -> None:
        pm = self._pm_with_call_fact()
        registry = build_call_site_registry(pm, {"strcpy"})
        loc = locate_target(pm, symbol="strcpy", registry=registry)
        spec = build_experiment_spec(
            _h(), target_callsite_id=loc["callsite_id"],
            harness_calls_target=True, target_located=True,
            source_snapshot_id="different-source-snapshot",
        )
        called = {"n": 0}

        def runner(s):
            called["n"] += 1
            return ExperimentObservation(executed=True)

        obs = run_spec(spec, runner, callsite_registry=registry)
        assert called["n"] == 0
        assert obs.executed is False

    def test_exploratory_run_tagged_and_not_promoted(self) -> None:
        """An entryless exploratory run is tagged run_class='exploratory' and can
        never be reported as hypothesis-tested, even if it executes."""
        spec = build_experiment_spec(
            _h(), target_callsite_id="", harness_calls_target=False,
        )
        # exploratory fuzz is allowed to run (reachability not silently dropped)
        # but is NOT a hypothesis test: the spec itself is untestable, so the
        # runner is not invoked as a hypothesis check.
        called = {"n": 0}

        def runner(s):
            called["n"] += 1
            return ExperimentObservation(executed=True)

        obs = run_spec(spec, runner, run_class="exploratory")
        assert called["n"] == 0
        assert obs.run_class == "exploratory"
        assert obs.hypothesis_tested is False

    def test_exploratory_ready_spec_still_tagged_exploratory(self) -> None:
        """Even when a READY spec runs, an explicitly exploratory run keeps its
        label so it cannot be merged into the confirmed-finding evidence chain."""
        spec = build_experiment_spec(
            _h(), target_callsite_id="cs-x", harness_calls_target=True,
        )

        def runner(s):
            return ExperimentObservation(
                executed=True, callsite_reached=True, mechanism_matched=None,
            )

        obs = run_spec(spec, runner, run_class="exploratory")
        assert obs.run_class == "exploratory"
        # mechanism_matched is None -> not a confirmed hypothesis test.
        assert obs.hypothesis_tested is False

