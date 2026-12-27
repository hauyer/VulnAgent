"""Offline unit tests for the stage-4 cross-model adjudicator experiment."""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "experiments" / "eval_adjudicator_cross_model.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("eval_adjudicator_cross_model", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _synthetic_task() -> dict:
    findings = []
    for i in range(12):
        findings.append({
            "repo_url": "https://github.com/acme/demo",
            "commit": "a" * 40,
            "origin": "bottom_up_sink",
            "entry_point": {"file": f"src/f{i}.py", "line": 10 + i},
            "critical_operation": {"file": f"src/f{i}.py", "line": 50 + i},
            "note": f"heuristic note {i}",
            "confidence": 0.5,
        })
    return {
        "subset": "fresh12",
        "entry_id": "entry-test-1",
        "report_id": "report-test-1",
        "title": "test advisory",
        "category": "path_traversal",
        "findings": findings,
    }


def test_fixed_slate_seed_permutation_is_position_only_and_lossless():
    mod = _load_module()
    task = _synthetic_task()
    task["entry_id"] = "entry-test-1"
    slate = mod.select_slate_indices(task, limit=8)
    assert slate == list(range(8)), "slate must be the first N frozen pre-adjudicator candidates"
    assert mod.select_slate_indices(task, limit=8) == slate
    seeded = {
        seed: mod.permute_slate(slate, seed, task["entry_id"])
        for seed in (101, 202, 303)
    }
    for order in seeded.values():
        assert sorted(order) == slate
        assert len(order) == 8
    assert len({tuple(order) for order in seeded.values()}) > 1
    # Same seed/entry is deterministic; prompt copies omit note and keep helper index.
    assert mod.permute_slate(slate, 202, task["entry_id"]) == seeded[202]
    assert mod.permute_slate(slate, 202, "entry-test-2") != seeded[202]
    prompt_items = mod.slate_prompt_items(task, seeded[101])
    assert len(prompt_items) == 8
    assert all("note" not in item for item in prompt_items)
    assert sorted(int(item["_s4_orig_index"]) for item in prompt_items) == slate
    # Original frozen findings are not mutated.
    assert all("note" in row for row in task["findings"])
    # A smaller task keeps at most its own candidate count.
    small = dict(task)
    small["findings"] = task["findings"][:6]
    assert mod.select_slate_indices(small, limit=8) == list(range(6))


def test_metrics_kendall_mcnemar_and_paired_bootstrap_are_offline():
    mod = _load_module()
    task = _synthetic_task()
    official = {
        "recall": {
            "advisory_level": {"value": 0.5},
            "entry_level": {"value": 0.25},
        },
        "totals": {"findings": 5, "usable_advisories": 2, "usable_entries": 4},
        "findings": [
            {"matched_report_ids": []},
            {"matched_report_ids": ["report-test-1"]},
            {"matched_report_ids": ["report-test-1", "other-report"]},
            {"matched_report_ids": []},
            {"matched_report_ids": ["other-report"]},
        ],
    }
    metrics = mod.task_level_metrics(official, task, 0, 5)
    assert metrics["task_hit_at5"] == 1.0
    assert metrics["task_hit_at10"] == 1.0
    assert metrics["task_precision_at5"] == 0.4
    assert abs(metrics["task_mrr"] - 0.5) < 1e-12
    # No hit for the task's report in top-5/top-10 yet matches a sibling report.
    no_hit = [{"matched_report_ids": ["other-report"]} for _ in range(5)]
    metrics_miss = mod.task_level_metrics({**official, "findings": no_hit}, task, 0, 5)
    assert metrics_miss["task_hit_at5"] == 0.0
    assert metrics_miss["task_precision_at5"] == 0.0
    assert metrics_miss["task_mrr"] == 0.0
    assert mod.kendall_tau([1, 2, 3, 4], [1, 2, 3, 4]) == 1.0
    assert mod.kendall_tau([1, 2, 3, 4], [4, 3, 2, 1]) == -1.0
    assert abs(mod.mcnemar_exact(10, 0) - (2.0 / (2 ** 10))) < 1e-12
    assert mod.mcnemar_exact(0, 0) == 1.0
    assert mod.mcnemar_exact(5, 5) == 1.0
    diffs = [1.0, 0.0, -1.0, 2.0, 0.0, 1.0]
    ci_a = mod.paired_bootstrap_ci(diffs, reps=500, seed=7)
    ci_b = mod.paired_bootstrap_ci(diffs, reps=500, seed=7)
    assert ci_a == ci_b
    assert len(ci_a) == 2 and ci_a[0] <= ci_a[1]
    assert ci_a[0] <= sum(diffs) / len(diffs) <= ci_a[1]