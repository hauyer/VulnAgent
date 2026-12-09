"""Unit tests for the 4.1 stage-ablation experiment (D-2).

Covers the logic that turns six pipeline runs into an honest attribution table:
fact extraction (identity keys dropped), delta computation, verdict labelling
(including the "unmeasured, not zero" branch), timing attribution, and one real
offline arm so the script's wiring is exercised, not just its helpers.

No Docker, no model, no network.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from experiments import run_discovery_stage_ablation as exp


def _row(arm: str, ablated: str | None, status: str, *,
         stage: str | None = None, facts: dict | None = None,
         numeric: dict | None = None,
         workspace: dict | None = None,
         ablatable: dict | None = None) -> dict:
    observed = stage or ablated
    statuses = dict(ablatable or {})
    if observed:
        statuses.setdefault(observed, status)
    return {
        "arm": arm,
        "ablated_stage": ablated,
        "failed": False,
        "ablatable_status": statuses,
        "facts": facts or {},
        "numeric": numeric or {},
        "_workspace": workspace or {},
    }


def _delta(*, facts: list | None = None, numeric: dict | None = None,
           workspace: list | None = None, timing: dict | None = None) -> dict:
    return {
        "numeric": numeric or {},
        "facts_changed": facts or [],
        "workspace_changed": workspace or [],
        "timing": timing or {"total": 0.0, "per_stage": {}},
    }


# --- fixture and scripted runner -----------------------------------------

def test_fixture_is_reproducible_and_has_the_call_chain(tmp_path: Path) -> None:
    root = exp.write_fixture(tmp_path / "libx")
    body = (root / "src" / "libx.c").read_text(encoding="utf-8")

    assert "x_parse(ctx, data, size)" in body
    assert "memcpy(ctx->buf, data, len)" in body
    assert exp.fixture_digest() == exp.fixture_digest()
    assert exp.fixture_digest({"a": "1"}) != exp.fixture_digest({"a": "2"})


def test_scripted_runner_answers_build_and_round(tmp_path: Path) -> None:
    runner = exp.ScriptedRunner(tmp_path)

    assert runner.run_shell("sh /workspace/harness/build.sh").returncode == 0
    round_result = runner.run_shell(
        "cd /workspace/corpus && /workspace/build/libx_fuzzer -runs=0 "
        "-max_total_time=15 round_0")
    assert "round_0_exit=0" in round_result.stdout
    assert (tmp_path / "rounds" / "round_0.log").is_file()
    assert runner.list_crash_files() == []
    assert runner.checkpoint_identity()["adapter"].endswith("scripted-runner/1")


def test_scripted_runner_surfaces_configured_crashes(tmp_path: Path) -> None:
    runner = exp.ScriptedRunner(tmp_path, crashes_per_round={0: ["crash-abc"]})

    result = runner.run_shell(
        "cd /workspace/corpus && /workspace/build/libx_fuzzer -runs=0 round_0")

    assert "round_0_exit=77" in result.stdout
    assert runner.list_crash_files() == ["crash-abc"]
    assert "heap-buffer-overflow" in runner.read_file("round_0.log")


# --- fact extraction ------------------------------------------------------

def test_stage_facts_drops_identity_but_keeps_decisions() -> None:
    facts = exp.stage_facts({
        "status": "path_found",
        "path_count": 2,
        "index_digest": "deadbeef",
        "snapshot_id": "snap-1",
        "artifact_path": "/tmp/x",
        "kept_unknowns": ["a", "b"],
    })

    assert facts == {"status": "path_found", "path_count": 2, "kept_unknowns": ["a", "b"]}


def test_stage_facts_skips_long_strings_and_nested_objects() -> None:
    facts = exp.stage_facts({
        "status": "ok",
        "huge": "x" * 500,
        "nested": {"a": 1},
    })

    assert facts == {"status": "ok"}


def test_facts_view_marks_unpublished_stage() -> None:
    view = exp.facts_view({"taint": {"status": "ablated"}}, ["taint", "direction_triage"])

    assert view["taint"]["status"] == "ablated"
    assert view["direction_triage"] == {"status": "not_published"}


def test_facts_delta_reports_only_moved_keys() -> None:
    baseline = {"facts": {"reachability": {"status": "unknown", "unknown_count": 32}}}
    row = {"facts": {"reachability": {"status": "ablated", "unknown_count": 32}}}

    changes = exp.facts_delta(baseline, row)

    assert changes == [{"stage": "reachability", "key": "status",
                        "before": "unknown", "after": "ablated"}]


# --- deltas ---------------------------------------------------------------

def test_delta_row_handles_bool_and_missing_numbers() -> None:
    baseline = {"executed": True, "model_calls": 0, "round_coverage": None,
                "facts": {}, "workspace_facts": {}, "wall_seconds": 10.0}
    row = {"executed": False, "model_calls": 0, "round_coverage": 20,
           "facts": {}, "workspace_facts": {}, "wall_seconds": 12.5}

    delta = exp.delta_row(baseline, row)

    assert delta["numeric"]["executed"] == -1
    assert delta["numeric"]["model_calls"] == 0
    assert delta["numeric"]["round_coverage"] is None
    assert delta["timing"]["total"] == pytest.approx(2.5)


def test_workspace_delta_reports_corpus_change() -> None:
    baseline = {"workspace_facts": {"corpus_files": 3}}
    row = {"workspace_facts": {"corpus_files": 1}}

    assert exp.workspace_delta(baseline, row) == [
        {"key": "corpus_files", "before": 3, "after": 1}]


# --- verdict labelling ----------------------------------------------------

def test_stage_absent_in_baseline_is_not_exercised_not_zero() -> None:
    baseline = _row("all_on", None, "not_published", stage="direction_triage", facts={"direction_triage": {"status": "not_published"}})
    row = _row("no_direction_triage", "direction_triage", "ablated",
               facts={"direction_triage": {"status": "not_published"}})

    verdict = exp.classify_marginal(baseline, row, _delta(), mode="docker")

    assert verdict["label"] == "not_exercised_on_target"
    assert verdict["measured"] is False
    assert "not zero" in verdict["detail"]


def test_ablation_that_did_not_apply_is_flagged() -> None:
    baseline = _row("all_on", None, "path_found", stage="taint", facts={"taint": {"status": "path_found"}})
    row = _row("no_taint", "taint", "path_found", facts={"taint": {"status": "path_found"}})

    verdict = exp.classify_marginal(baseline, row, _delta(), mode="offline")

    assert verdict["label"] == "ablation_not_applied"
    assert verdict["measured"] is False


def test_offline_own_facts_only_is_labelling_only() -> None:
    baseline = _row("all_on", None, "unknown", stage="reachability", facts={"reachability": {"status": "unknown"}})
    row = _row("no_reachability", "reachability", "ablated",
               facts={"reachability": {"status": "ablated"}})
    delta = _delta(facts=[{"stage": "reachability", "key": "status",
                           "before": "unknown", "after": "ablated"}])

    verdict = exp.classify_marginal(baseline, row, delta, mode="offline")

    assert verdict["label"] == "labelling_only"
    assert verdict["measured"] is False
    assert "pinned by the scripted runner" in verdict["detail"]


def test_downstream_facts_changed_is_measured() -> None:
    baseline = _row("all_on", None, "path_found", stage="taint",
                    ablatable={"reachability": "unknown", "taint": "path_found"},
                    facts={"taint": {"status": "path_found", "path_count": 3}})
    row = _row("no_reachability", "reachability", "ablated",
               ablatable={"taint": "no_path"},
               facts={"reachability": {"status": "ablated"},
                      "taint": {"status": "no_path", "path_count": 0}})
    delta = _delta(facts=[
        {"stage": "taint", "key": "path_count", "before": 3, "after": 0},
    ])

    verdict = exp.classify_marginal(baseline, row, delta, mode="docker")

    assert verdict["label"] == "downstream_facts_changed"
    assert verdict["measured"] is True
    assert "taint.path_count" in verdict["detail"]


def test_on_disk_outcome_delta_is_measured_even_offline() -> None:
    baseline = _row("all_on", None, "published", stage="seed_corpus", facts={"seed_corpus": {"status": "published"}})
    row = _row("no_seed_corpus", "seed_corpus", "ablated",
               facts={"seed_corpus": {"status": "ablated"}})
    delta = _delta(workspace=[{"key": "seed_files", "before": 4, "after": 0}])

    verdict = exp.classify_marginal(baseline, row, delta, mode="offline")

    assert verdict["label"] == "outcome_delta_observed"
    assert verdict["measured"] is True


def test_docker_marginal_delta_is_measured() -> None:
    baseline = _row("all_on", None, "published", stage="seed_corpus", facts={"seed_corpus": {"status": "published"}})
    row = _row("no_seed_corpus", "seed_corpus", "ablated",
               facts={"seed_corpus": {"status": "ablated"}})

    verdict = exp.classify_marginal(
        baseline, row, _delta(numeric={"round_coverage": -7}), mode="docker")

    assert verdict["label"] == "marginal_delta_observed"
    assert verdict["measured"] is True
    assert "round_coverage=-7" in verdict["detail"]


def test_docker_zero_is_a_measured_zero() -> None:
    baseline = _row("all_on", None, "published", stage="seed_corpus", facts={"seed_corpus": {"status": "published"}})
    row = _row("no_seed_corpus", "seed_corpus", "ablated",
               facts={"seed_corpus": {"status": "ablated"}})

    verdict = exp.classify_marginal(baseline, row, _delta(), mode="docker")

    assert verdict["label"] == "zero_gain_observed"
    assert verdict["measured"] is True


def test_negative_stage_time_alone_is_labelled_as_noise() -> None:
    baseline = _row("all_on", None, "path_found", stage="taint",
                    facts={"taint": {"status": "path_found"}})
    row = _row("no_taint", "taint", "ablated", facts={"taint": {"status": "ablated"}})

    verdict = exp.classify_marginal(
        baseline, row,
        _delta(timing={"total": 0.1, "per_stage": {"taint": -0.02}}),
        mode="docker",
    )

    assert verdict["label"] == "negative_time_only"
    assert "noise" in verdict["detail"]


def test_execution_count_only_is_throughput_noise_not_a_gain() -> None:
    baseline = _row("all_on", None, "published", stage="seed_corpus",
                    facts={"seed_corpus": {"status": "published"}})
    row = _row("no_seed_corpus", "seed_corpus", "ablated",
               facts={"seed_corpus": {"status": "ablated"}})

    verdict = exp.classify_marginal(
        baseline, row, _delta(numeric={"round_executions": 793765}), mode="docker")

    assert verdict["label"] == "throughput_noise_only"
    assert verdict["measured"] is True
    assert "not a mechanism effect" in verdict["detail"]


def test_rebuild_from_results_reproduces_the_table(tmp_path: Path) -> None:
    report = exp.build_report(_synthetic_rows(), mode="offline", image="x",
                              round_seconds=15, budget_seconds=300, seed=7,
                              arms=(("all_on", None), ("no_taint", "taint")))
    results, _summary = exp.write_outputs(report, tmp_path / "run")

    assert exp.rebuild_from_results(results, tmp_path / "rebuilt") == 0

    import json

    rebuilt = json.loads((tmp_path / "rebuilt" / "results.json").read_text(encoding="utf-8"))
    assert [row["arm"] for row in rebuilt["table"]] == ["all_on", "no_taint"]
    assert rebuilt["table"][1]["verdict"]["label"] == "labelling_only"
    assert rebuilt["budget"]["research_random_seed"] == 7


# --- timing and instrumentation ------------------------------------------

def test_evidence_stage_seconds_uses_consecutive_records() -> None:
    start = datetime(2026, 12, 10, tzinfo=timezone.utc)
    evidence = [
        SimpleNamespace(data={"stage": "ingest"}, created_at=start),
        SimpleNamespace(data={"stage": "taint"}, created_at=start + timedelta(seconds=2)),
        SimpleNamespace(data={"stage": "taint"}, created_at=start + timedelta(seconds=3)),
        SimpleNamespace(data={"stage": "build"}, created_at=start + timedelta(seconds=5)),
        SimpleNamespace(data={}, created_at=start + timedelta(seconds=9)),
    ]
    result = SimpleNamespace(evidence=evidence)

    seconds = exp.evidence_stage_seconds(result)

    assert seconds == {"taint": 3.0, "build": 2.0}


def test_publish_probe_restores_the_class_method() -> None:
    from vulnagent.automation.stages.context import DiscoveryContext

    original = DiscoveryContext.publish
    clock = exp.PublishClock()

    with exp._PublishProbe(clock):
        assert DiscoveryContext.publish is not original

    assert DiscoveryContext.publish is original


def test_publish_clock_attributes_consecutive_boundaries() -> None:
    clock = exp.PublishClock()
    clock.marks[:] = [("a", 10.0), ("b", 10.5), ("c", 10.75)]

    assert clock.attribution() == {"b": 0.5, "c": 0.25}


def test_publish_probe_records_real_stage_artifact_status() -> None:
    from vulnagent.automation.stages.context import DiscoveryContext

    clock = exp.PublishClock()
    context = DiscoveryContext(
        request=SimpleNamespace(task_id="t"),
        workspace=Path("."), metadata={}, run_id="r", record=lambda *a, **k: None,
        stages={},
    )

    with exp._PublishProbe(clock):
        context.publish("harness", {"status": "built"}, status="executed")

    assert clock.artifacts["harness"]["status"] == "executed"
    assert clock.artifacts["harness"]["elapsed_seconds"] == 0.0


def test_pruned_work_dirs_are_disclosed() -> None:
    rows = _synthetic_rows()

    pruned = exp.build_report(rows, mode="offline", image="x", round_seconds=15,
                              budget_seconds=300, work_dirs_retained=False,
                              arms=(("all_on", None), ("no_taint", "taint")))
    kept = exp.build_report(rows, mode="offline", image="x", round_seconds=15,
                            budget_seconds=300, work_dirs_retained=True,
                            arms=(("all_on", None), ("no_taint", "taint")))

    assert any("pruned" in note for note in pruned["honesty"])
    assert not any("pruned" in note for note in kept["honesty"])
    assert "work dirs pruned" in exp.render_summary(pruned)
    assert "work dirs kept" in exp.render_summary(kept)


# --- report ---------------------------------------------------------------

def _synthetic_rows() -> list[dict]:
    base = {
        "mode": "offline", "failed": False, "reason": None, "executed": True,
        "crashes": 0, "coverage": None, "candidates": 0, "model_calls": 0,
        "wall_seconds": 3.0, "rounds": 1, "round_executions": 10,
        "round_coverage": 20, "round_features": 60,
        "stage_status": {}, "ablatable_status": {"taint": "path_found"},
        "facts": {"taint": {"status": "path_found"}},
        "workspace_facts": {"corpus_files": 1},
        "stage_elapsed_seconds": {"ingest": 0.5, "taint": 0.2},
        "publish_interval_seconds": {}, "stage_payload_digests": {},
        "artifact_directory": None,
    }
    all_on = {**base, "arm": "all_on", "ablated_stage": None}
    ablated = {
        **base, "arm": "no_taint", "ablated_stage": "taint",
        "ablatable_status": {"taint": "ablated"},
        "facts": {"taint": {"status": "ablated"}},
        "stage_elapsed_seconds": {"ingest": 0.4, "taint": 0.1},
    }
    return [all_on, ablated]


def test_build_report_requires_the_reference_arm() -> None:
    rows = _synthetic_rows()[1:]

    with pytest.raises(ValueError, match="all_on arm missing"):
        exp.build_report(rows, mode="offline", image="x",
                         round_seconds=15, budget_seconds=300)


def test_build_report_and_summary_are_honest() -> None:
    rows = _synthetic_rows()

    report = exp.build_report(rows, mode="offline", image="x",
                              round_seconds=15, budget_seconds=300, seed=12345,
                              arms=(("all_on", None), ("no_taint", "taint")))
    summary = exp.render_summary(report)

    assert report["arms"] == ["all_on", "no_taint"]
    assert report["table"][1]["verdict"]["label"] == "labelling_only"
    assert report["fixture"]["digest"] == exp.fixture_digest()
    assert "| arm | ablated |" in summary
    assert "`no_taint`: **labelling_only**" in summary
    assert "Honesty notes" in summary
    assert "Reproduce: `python -m experiments.run_discovery_stage_ablation --mode offline`" in summary
    assert any("n=1 per arm" in note for note in report["honesty"])


def test_write_outputs_round_trips(tmp_path: Path) -> None:
    report = exp.build_report(_synthetic_rows(), mode="offline", image="x",
                              round_seconds=15, budget_seconds=300, seed=1)

    results, summary = exp.write_outputs(report, tmp_path / "out")

    import json

    payload = json.loads(results.read_text(encoding="utf-8"))
    assert payload["contract"] == exp.CONTRACT
    assert payload["budget"]["research_random_seed"] == 1
    assert summary.read_text(encoding="utf-8").startswith("# Discovery stage ablation")


# --- one real offline arm -------------------------------------------------

def test_offline_arm_runs_the_production_pipeline(tmp_path: Path) -> None:
    fixture = exp.write_fixture(tmp_path / "fixture" / "libx")

    row = exp.run_arm(
        arm="all_on", ablated=None, mode="offline", target=fixture,
        workspace_root=tmp_path / "ws", image="scripted-offline",
        round_seconds=10, budget_seconds=300,
        runner_factory=lambda ws, _image: exp.ScriptedRunner(ws),
        seed=12345,
    )

    assert row["failed"] is False, row.get("reason")
    assert row["executed"] is True
    assert row["rounds"] == 1
    assert row["ablatable_status"]["taint"] == "path_found"
    assert row["ablatable_status"]["reachability"] == "unknown"
    assert row["facts"]["taint"]["path_count"] >= 1
    assert row["workspace_facts"]["corpus_files"] >= 1
    assert row["stage_elapsed_seconds"], "evidence-recorded timing must not be empty"
    assert row["stage_artifact_status"]["harness"]["status"] == "executed"


def test_offline_ablated_arm_marks_only_its_own_stage(tmp_path: Path) -> None:
    fixture = exp.write_fixture(tmp_path / "fixture" / "libx")

    row = exp.run_arm(
        arm="no_taint", ablated="taint", mode="offline", target=fixture,
        workspace_root=tmp_path / "ws", image="scripted-offline",
        round_seconds=10, budget_seconds=300,
        runner_factory=lambda ws, _image: exp.ScriptedRunner(ws),
        seed=12345,
    )

    assert row["failed"] is False, row.get("reason")
    assert row["ablatable_status"]["taint"] == "ablated"
    assert row["ablatable_status"]["reachability"] != "ablated"
    assert row["ablatable_status"]["seed_corpus"] != "ablated"