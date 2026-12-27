from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from experiments.course.score_vulngym_endpoints import (
    ScoreArtifactError,
    _load_evaluator,
    build_report,
)
from vulnagent.benchmark.course_vulngym_localize import (
    model_location_range_diagnostics,
)


ROOT = Path(__file__).resolve().parents[2]
VENDOR = ROOT / "vendor" / "VulnGym"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _write_jsonl(path: Path, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows),
                    encoding="utf-8")


def _fixture_run(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    entries_path = tmp_path / "entries.jsonl"
    entries = [
        {
            "entry_id": "e1", "report_id": "R1",
            "repo_url": "https://example.invalid/repo", "commit": "a" * 40,
            "entry_point": {"file": "src/a.py", "line": 10},
            "critical_operation": {"file": "src/a.py", "line": 20},
        },
        {
            "entry_id": "e2", "report_id": "R1",
            "repo_url": "https://example.invalid/repo", "commit": "a" * 40,
            "entry_point": {"file": "src/b.py", "line": 30},
            "critical_operation": {"file": "src/b.py", "line": 40},
        },
    ]
    _write_jsonl(entries_path, entries)
    findings = [
        {
            "repo_url": "https://example.invalid/repo", "commit": "a" * 40,
            "entry_point": {"file": "src/a.py", "line": 10},
            "critical_operation": {"file": "src/a.py", "line": 20},
        },
        {
            "repo_url": "https://example.invalid/repo", "commit": "a" * 40,
            "entry_point": {"file": "src/b.py", "line": 30},
            "critical_operation": {"file": "src/b.py", "line": 999},
        },
        {
            "repo_url": "https://example.invalid/repo", "commit": "a" * 40,
            "entry_point": {"file": "src/other.py", "line": 999},
            "critical_operation": {"file": "src/b.py", "line": 40},
        },
    ]
    findings_path = run_dir / "findings.jsonl"
    _write_jsonl(findings_path, findings)
    pre_relation_rows = [
        {"run_id": "run-fixture", "entry_id": "e1", "candidate": item}
        for item in findings
    ]
    pre_relation_rows.append({
        "run_id": "run-fixture", "entry_id": "e1", "candidate": {
            "repo_url": "https://example.invalid/repo", "commit": "a" * 40,
            "entry_point": {"file": "src/unrelated.py", "line": 4},
            "critical_operation": {"file": "src/danger.py", "line": 9},
            "origin": "typescript_route_sink_recovery",
        },
    })
    pre_relation_path = run_dir / "endpoint_candidates_pre_relation.jsonl"
    _write_jsonl(pre_relation_path, pre_relation_rows)

    trace_paths = []
    traces = {
        "e1": [{
            "model": {
                "request_attempted": True,
                "provider_response_received": True,
                "provider_final_content_received": True,
                "location_range_parsing": {
                    "status": "available", "range_values_seen": 2,
                    "range_values_scorable": 1,
                },
            },
            "synthesize": {
                "candidates_truncated_by_cap": 1,
                "cap_saturated": True,
                "static_augmentation_limit_reached": True,
                "final_output_cap_saturated": False,
            },
        }],
        "e2": [{
            "model": {
                "request_attempted": False,
                "provider_response_received": False,
                "provider_final_content_received": None,
                "location_range_parsing": {
                    "status": "not_requested", "range_values_seen": 0,
                    "range_values_scorable": 0,
                },
            },
            "synthesize": {
                "candidates_truncated_by_cap": 0,
                "cap_saturated": False,
                "static_augmentation_limit_reached": False,
                "final_output_cap_saturated": False,
            },
        }],
    }
    for entry_id, events in traces.items():
        rel = f"decisions/{entry_id}.json"
        path = run_dir / rel
        _write_json(path, events)
        trace_paths.append({
            "entry_id": entry_id, "path": rel, "sha256": _sha(path),
        })

    evaluator_path = VENDOR / "examples" / "evaluate.py"
    evaluator = _load_evaluator(evaluator_path)
    official = evaluator.evaluate(entries, findings, 5)
    evaluation_rel = "eval/eval_report.run-fixture.json"
    evaluation_path = run_dir / evaluation_rel
    _write_json(evaluation_path, official)

    selection = {
        "schema": "vulngym-case-selection/1", "run_id": "run-fixture",
        "selection_mode": "blind_public", "selected_entry_ids": ["e1", "e2"],
        "selected_report_ids": ["R1"], "prior_used_entry_ids": [],
        "prior_used_report_ids": [],
    }
    selection_path = run_dir / "case_selection.json"
    _write_json(selection_path, selection)

    manifest = {
        "run_id": "run-fixture", "vendor_dir": str(VENDOR),
        "case_selection_path": "case_selection.json",
        "case_selection_sha256": _sha(selection_path),
        "selected_entry_ids": ["e1", "e2"],
        "n_entries_processed": 2, "n_findings": 3,
        "finding_output_sha256": _sha(findings_path),
        "pre_relation_candidates_path": "endpoint_candidates_pre_relation.jsonl",
        "pre_relation_candidates_sha256": _sha(pre_relation_path),
        "n_pre_relation_candidates": len(pre_relation_rows),
        "evaluation_output_path": evaluation_rel,
        "evaluation_output_sha256": _sha(evaluation_path),
        "evaluation_status": "succeeded",
        "evaluation_reads_reference_labels": True,
        "evaluation_identity": {
            "entries_sha256": _sha(entries_path),
            "evaluator_sha256": _sha(evaluator_path),
            "line_tolerance": 5,
        },
        "ground_truth_read": False, "discovery_ground_truth_read": False,
        "selection_mode": "blind_public", "strict_blind": True,
        "manual_report_filter": [], "decision_trace_artifacts": trace_paths,
    }
    manifest_path = run_dir / "manifest.json"
    _write_json(manifest_path, manifest)
    _write_json(run_dir / "run_state.json", {
        "run_id": "run-fixture", "status": "completed",
        "manifest_sha256": _sha(manifest_path),
    })
    return run_dir


def _fixture_course_task(tmp_path: Path) -> tuple[Path, Path]:
    task_id, target_id, run_id = "task-formal-fixture", "target-formal-fixture", "run-formal-fixture"
    run_dir = tmp_path / task_id / "vulngym"
    export_dir = tmp_path / "course-export"
    entries_path = VENDOR / "data" / "entries.jsonl"
    entries = [json.loads(line) for line in entries_path.read_text(
        encoding="utf-8").splitlines() if line]
    target_entry = next(
        item for item in entries
        if item.get("entry_point", {}).get("line")
        and item.get("critical_operation", {}).get("line")
    )
    selected_entries = [item for item in entries if (
        item.get("repo_url") == target_entry.get("repo_url")
        and item.get("commit") == target_entry.get("commit")
    )]
    findings = [{
        "repo_url": target_entry["repo_url"], "commit": target_entry["commit"],
        "entry_point": copy.deepcopy(target_entry["entry_point"]),
        "critical_operation": copy.deepcopy(target_entry["critical_operation"]),
        "finding_id": "formal-hit", "origin": "llm",
    }, {
        "repo_url": target_entry["repo_url"], "commit": target_entry["commit"],
        "entry_point": {"file": "unrelated.py", "line": 1},
        "critical_operation": {"file": "other.py", "line": 2},
        "finding_id": "formal-false-positive", "origin": "static",
    }]
    pre_candidates = findings + [{
        "repo_url": target_entry["repo_url"], "commit": target_entry["commit"],
        "entry_point": {"file": "noise.py", "line": 1},
        "critical_operation": {"file": "noise.py", "line": 2},
        "finding_id": "formal-pre-relation-noise", "origin": "static",
    }]
    findings_path = run_dir / "export" / "findings.jsonl"
    pre_path = run_dir / "discover" / "pre_relation_findings.jsonl"
    eval_path = run_dir / "evaluation" / "official_evaluation.json"
    _write_jsonl(findings_path, findings)
    _write_jsonl(pre_path, pre_candidates)
    evaluator_path = VENDOR / "examples" / "evaluate.py"
    evaluator = _load_evaluator(evaluator_path)
    official_report = evaluator.evaluate(selected_entries, findings, 5)
    evaluation = {
        "schema": "vulngym-task-evaluation/1", "evaluation_state": "scored",
        "target": {"repo_url": target_entry["repo_url"], "commit": target_entry["commit"]},
        "selected_entry_count": len(selected_entries),
        "evaluator": str(evaluator_path), "evaluator_sha256": _sha(evaluator_path),
        "entries": str(entries_path), "entries_sha256": _sha(entries_path),
        "line_tolerance": 5, "ground_truth_read_after_discovery": True,
        "official_report": official_report,
    }
    _write_json(eval_path, evaluation)
    summary_evaluation = {
        "selected_entry_count": len(selected_entries),
        "totals": official_report["totals"],
        "recall": official_report["recall"],
    }
    result_summary = {
        "finding_count": len(findings), "pre_relation_candidate_count": len(pre_candidates),
        "candidate_generation_budget": 3, "route_recovery_budget": 0,
        "discovery_ground_truth_read": False,
        "endpoint_relation": {"source_snapshot_id": "b" * 64},
        "course_task_reservation": {
            "dataset": "vulngym", "run_id": run_id,
            "parent_run_id": "run-prior-fixture",
        },
        "evaluation": summary_evaluation,
    }
    manifest = {
        "run_id": run_id, "repo_url": target_entry["repo_url"],
        "commit": target_entry["commit"], "execution_state": "completed",
        "ground_truth_read": False, "n_findings": len(findings),
        "pre_relation_candidate_count": len(pre_candidates),
        "source_tree_sha256": "b" * 64,
        "code_identity": {"sha256": "a" * 64},
        "course_task_reservation": result_summary["course_task_reservation"],
        "model_provider": "deepseek", "model": "fixture-model",
        "candidate_generation_limit_reached": True,
        "route_recovery_limit_reached": False, "finding_limit_reached": False,
        "model_call_outcome": {"call_status": "valid_with_picks"},
        "endpoint_relation": {
            "status": "available", "resolved_candidate_count": 2,
            "source_snapshot_id": "b" * 64, "source_tree_sha256": "b" * 64,
            "source_commit": target_entry["commit"],
            "project_identity": target_entry["repo_url"],
            "pre_relation_findings_path": str(pre_path.resolve()),
        },
        "endpoint_relation_artifacts": {
            "pre_relation_findings": str(pre_path.resolve()),
        },
    }
    manifest_path = run_dir / "manifest.json"
    _write_json(manifest_path, manifest)
    artifact_paths = {
        "course_run_manifest": manifest_path,
        "localization_candidates": findings_path,
        "pre_relation_candidates": pre_path,
        "official_vulngym_evaluation": eval_path,
    }
    refs = []
    for kind, path in artifact_paths.items():
        refs.append({
            "artifact_id": f"course:{kind}:{_sha(path)[:16]}",
            "sha256": _sha(path), "media_type": "application/json",
            "size_bytes": path.stat().st_size, "path": str(path.resolve()),
            "producer": "course_exam_runner",
        })
    result = {
        "task_id": task_id, "target_id": target_id, "dataset": "vulngym",
        "run_id": run_id, "execution_state": "completed", "evaluation_state": "scored",
        "model_provider": "deepseek", "model": "fixture-model",
        "summary": result_summary, "artifacts": refs,
    }
    task_document = {
        "task_id": task_id, "status": "completed",
        "target": {"target_id": target_id, "metadata": {
            "course_task": {"dataset": "vulngym"},
        }},
    }
    evidence_rows = [{
        "evidence_id": "evidence-formal-fixture", "task_id": task_id,
        "source": "course_task_execution", "data": {"course_task_result": result},
    }]
    task_path = export_dir / "generation" / "task.json"
    evidence_path = export_dir / "generation" / "evidence.json"
    _write_json(task_path, task_document)
    _write_json(evidence_path, evidence_rows)
    export_manifest = {
        "schema": "course-task-export/1",
        "identity": {"task_id": task_id, "target_id": target_id, "run_id": run_id},
        "files": {},
    }
    for name, path in {"task.json": task_path, "evidence.json": evidence_path}.items():
        export_manifest["files"][name] = {
            "path": path.relative_to(export_dir).as_posix(),
            "sha256": _sha(path), "size_bytes": path.stat().st_size,
        }
    _write_json(export_dir / "export_manifest.json", export_manifest)
    return run_dir, export_dir


def test_formal_course_task_export_is_scored_from_sealed_evidence(tmp_path):
    run_dir, export_dir = _fixture_course_task(tmp_path)
    report = build_report(run_dir, course_export_dir=export_dir)

    assert report["execution_route"] == "formal_course_task"
    assert report["case_scope"]["fresh_case_eligible"] is False
    assert report["case_scope"]["repeated_case"] is True
    assert report["endpoint_metrics"]["pair_precision"]["denominator"] == 2
    assert report["same_run_relation_stage_ablation"]["pre_relation_candidate_count"] == 3
    assert report["same_run_relation_stage_ablation"]["post_relation_candidate_count"] == 2
    assert report["identities"]["task_export_evidence_sha256"]


def test_formal_course_task_scoring_rejects_modified_artifact_ref(tmp_path):
    run_dir, export_dir = _fixture_course_task(tmp_path)
    pre_relation = run_dir / "discover" / "pre_relation_findings.jsonl"
    pre_relation.write_text(pre_relation.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    with pytest.raises(ScoreArtifactError, match="pre_relation_candidates.*hash mismatch"):
        build_report(run_dir, course_export_dir=export_dir)


def test_postrun_report_separates_pair_and_single_endpoint_quality(tmp_path):
    run_dir = _fixture_run(tmp_path)
    report = build_report(
        run_dir, entries_path=tmp_path / "entries.jsonl",
    )

    metrics = report["endpoint_metrics"]
    assert report["case_scope"]["fresh_case_eligible"] is True
    assert metrics["pair_precision"] == {
        "numerator": 1, "denominator": 3, "value": pytest.approx(1 / 3),
        "definition": "reported findings matched to at least one selected ground-truth entry",
    }
    assert metrics["entry_point_recall"]["value"] == 1.0
    assert metrics["critical_operation_recall"]["value"] == 1.0
    assert metrics["independent_two_endpoint_hit_recall"]["value"] == 1.0
    assert metrics["same_finding_pair_recall"]["value"] == 0.5

    ops = report["operational_metrics"]
    assert ops["model_provider_response_availability"]["rate"] == 1.0
    assert ops["model_final_content_availability"]["rate"] == 1.0
    assert ops["model_location_range_scorability"]["rate"] == 0.5
    assert ops["candidate_generation"]["candidates_truncated_by_synthesis_cap"] == 1
    assert ops["candidate_generation"]["static_augmentation_cap_rate"] == 0.5
    ablation = report["same_run_relation_stage_ablation"]
    assert ablation["pre_relation_candidate_count"] == 4
    assert ablation["post_relation_candidate_count"] == 3
    assert ablation["pre_relation_metrics"]["pair_precision"]["value"] == 0.25
    assert ablation["post_relation_metrics"]["pair_precision"]["value"] == pytest.approx(1 / 3)
    assert ablation["intervention"] == (
        "endpoint_relation_filter_and_canonicalization_after_candidate_recovery"
    )
    assert ablation["pre_relation_route_recovery_candidate_count"] == 1
    assert ablation["route_recovery_candidate_metrics"]["pair_precision"]["value"] == 0.0
    assert "incremental" in ablation["causal_interpretation"]
    assert ablation["post_minus_pre_rate_delta"]["same_finding_pair_recall"] == 0.0


def test_postrun_report_handles_no_route_recovery_candidates(tmp_path):
    run_dir = _fixture_run(tmp_path)
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    candidates_path = run_dir / manifest["pre_relation_candidates_path"]
    rows = [json.loads(line) for line in candidates_path.read_text(
        encoding="utf-8").splitlines() if line]
    for row in rows:
        row["candidate"].pop("origin", None)
    _write_jsonl(candidates_path, rows)
    manifest["pre_relation_candidates_sha256"] = _sha(candidates_path)
    _write_json(manifest_path, manifest)
    state_path = run_dir / "run_state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["manifest_sha256"] = _sha(manifest_path)
    _write_json(state_path, state)

    report = build_report(run_dir, entries_path=tmp_path / "entries.jsonl")
    recovery = report["same_run_relation_stage_ablation"]
    assert recovery["pre_relation_route_recovery_candidate_count"] == 0
    assert recovery["route_recovery_candidate_metrics"]["pair_precision"][
        "value"
    ] is None


def test_postrun_report_scores_python_route_recovery_separately(tmp_path):
    run_dir = _fixture_run(tmp_path)
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    candidates_path = run_dir / manifest["pre_relation_candidates_path"]
    rows = [json.loads(line) for line in candidates_path.read_text(
        encoding="utf-8").splitlines() if line]
    rows[-1]["candidate"]["origin"] = "python_route_sink_recovery"
    _write_jsonl(candidates_path, rows)
    manifest["pre_relation_candidates_sha256"] = _sha(candidates_path)
    _write_json(manifest_path, manifest)
    state_path = run_dir / "run_state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["manifest_sha256"] = _sha(manifest_path)
    _write_json(state_path, state)

    report = build_report(run_dir, entries_path=tmp_path / "entries.jsonl")
    ablation = report["same_run_relation_stage_ablation"]
    assert ablation["pre_relation_route_recovery_candidate_count"] == 1
    assert ablation["route_recovery_by_origin"]["python_route_sink_recovery"][
        "candidate_count"
    ] == 1
    assert ablation["route_recovery_candidate_metrics"]["pair_precision"][
        "value"
    ] == 0.0


def test_postrun_report_scores_empty_pool_fallback_separately(tmp_path):
    run_dir = _fixture_run(tmp_path)
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    candidates_path = run_dir / manifest["pre_relation_candidates_path"]
    rows = [json.loads(line) for line in candidates_path.read_text(
        encoding="utf-8").splitlines() if line]
    rows[-1]["candidate"]["origin"] = (
        "typescript_route_sink_empty_pool_fallback"
    )
    _write_jsonl(candidates_path, rows)
    manifest["pre_relation_candidates_sha256"] = _sha(candidates_path)
    _write_json(manifest_path, manifest)
    state_path = run_dir / "run_state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["manifest_sha256"] = _sha(manifest_path)
    _write_json(state_path, state)

    report = build_report(run_dir, entries_path=tmp_path / "entries.jsonl")
    ablation = report["same_run_relation_stage_ablation"]
    assert ablation["pre_relation_route_recovery_candidate_count"] == 0
    assert ablation["pre_relation_empty_pool_fallback_candidate_count"] == 1
    assert ablation["empty_pool_fallback_candidate_metrics"][
        "pair_precision"
    ]["value"] == 0.0


def test_postrun_report_rejects_tampered_prediction_artifact(tmp_path):
    run_dir = _fixture_run(tmp_path)
    with (run_dir / "findings.jsonl").open("a", encoding="utf-8") as handle:
        handle.write("{}\n")

    with pytest.raises(ScoreArtifactError, match="findings hash mismatch"):
        build_report(run_dir, entries_path=tmp_path / "entries.jsonl")


def test_postrun_report_marks_reused_sample_as_diagnostic_only(tmp_path):
    run_dir = _fixture_run(tmp_path)
    selection_path = run_dir / "case_selection.json"
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    selection["prior_used_entry_ids"] = ["e1"]
    _write_json(selection_path, selection)
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["case_selection_sha256"] = _sha(selection_path)
    _write_json(manifest_path, manifest)
    _write_json(run_dir / "run_state.json", {
        "run_id": "run-fixture", "status": "completed",
        "manifest_sha256": _sha(manifest_path),
    })

    report = build_report(
        run_dir, entries_path=tmp_path / "entries.jsonl",
    )
    assert report["case_scope"]["fresh_case_eligible"] is False
    assert report["case_scope"]["repeated_entry_ids"] == ["e1"]


def test_postrun_report_refuses_discovery_that_read_labels(tmp_path):
    run_dir = _fixture_run(tmp_path)
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["ground_truth_read"] = True
    _write_json(manifest_path, manifest)
    _write_json(run_dir / "run_state.json", {
        "run_id": "run-fixture", "status": "completed",
        "manifest_sha256": _sha(manifest_path),
    })

    with pytest.raises(ScoreArtifactError, match="used reference labels"):
        build_report(run_dir, entries_path=tmp_path / "entries.jsonl")


def test_model_range_diagnostics_are_count_only_and_reject_reversed_ranges():
    diagnostics = model_location_range_diagnostics(json.dumps({
        "entry_point": [{"file": "a.py", "line": " 150 – 153 "}],
        "critical_operation": [
            {"file": "b.py", "line": "347-348"},
            {"file": "c.py", "line": "90-12"},
        ],
    }))

    assert diagnostics == {
        "status": "available",
        "range_values_seen": 3,
        "range_values_scorable": 2,
    }
    assert "raw" not in json.dumps(diagnostics)
