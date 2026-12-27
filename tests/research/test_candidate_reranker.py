"""Stage 3A tests: the learned reranker may only reorder, never invent.

The frozen model is small and its weights are inspected here, so the checks are
mechanical: feature order is stable, a missing feature contributes zero, a
malformed config is refused, and loading an empty path keeps the heuristic.
"""

from __future__ import annotations

import json

import pytest

from vulnagent.research.candidate_reranker import (
    FEATURE_NAMES,
    LinearReranker,
    RerankFeatures,
    features_from_candidate,
    load_reranker,
    sigmoid,
)


def _config(**overrides: object) -> dict:
    config = {
        "schema": "reranker/1",
        "version": "test_v1",
        "feature_names": list(FEATURE_NAMES),
        "weights": {name: 0.0 for name in FEATURE_NAMES},
        "intercept": 0.0,
        "normalization": {
            name: {"mean": 0.0, "std": 1.0} for name in FEATURE_NAMES
        },
    }
    config.update(overrides)
    return config


def test_feature_order_is_frozen():
    assert FEATURE_NAMES == (
        "branch_support", "dual_consensus", "ensemble_consensus", "ast_anchor",
        "graph_mitm", "route_slice_tier", "unguarded_signal", "same_file",
        "snap_distance", "sink_risk", "rrf_score",
    )


def test_missing_features_score_zero_and_are_named():
    features = features_from_candidate({
        "key": ("src/a.py", 10, None),
        "score": 1.0,
        "origin": "dual_consensus",
        "same_file": True,
        "snap_distance": 1,
    })
    assert features.values["dual_consensus"] == 1.0
    assert features.values["sink_risk"] == 0.0
    assert {"branch_support", "rrf_score"} <= set(features.missing)


def test_weights_change_order_when_a_feature_is_present():
    config = _config(
        weights={**{n: 0.0 for n in FEATURE_NAMES}, "dual_consensus": 3.0})
    model = LinearReranker(config)
    high = {"key": ("b.py", 2, None), "score": 1.0, "origin": "dual_consensus"}
    low = {"key": ("a.py", 1, None), "score": 1.0, "origin": "heuristic"}
    ordered = model.rank([low, high])
    assert ordered[0]["key"] == ("b.py", 2, None)


def test_equal_scores_keep_the_incoming_order():
    model = LinearReranker(_config())
    records = [
        {"key": ("a.py", 1, None), "score": 0.9},
        {"key": ("b.py", 2, None), "score": 0.8},
        {"key": ("c.py", 3, None), "score": 0.7},
    ]
    assert [r["key"] for r in model.rank(records)] == [r["key"] for r in records]


def test_malformed_configs_are_rejected():
    with pytest.raises(ValueError):
        LinearReranker(_config(schema="reranker/2"))
    with pytest.raises(ValueError):
        LinearReranker(_config(feature_names=list(FEATURE_NAMES)[:-1]))
    weights = {name: 0.0 for name in FEATURE_NAMES}
    weights.pop("rrf_score")
    with pytest.raises(ValueError):
        LinearReranker(_config(weights=weights))
    with pytest.raises(ValueError):
        LinearReranker(_config(normalization={}))


def test_load_reranker_empty_path_keeps_heuristic(tmp_path):
    assert load_reranker("") is None
    # a path that was asked for but is absent must fail loudly, not silently
    # fall back to the heuristic
    with pytest.raises(FileNotFoundError):
        load_reranker(tmp_path / "absent.json")
    path = tmp_path / "r.json"
    path.write_text(json.dumps(_config()), encoding="utf-8")
    model = load_reranker(path)
    assert isinstance(model, LinearReranker)
    assert model.version == "test_v1"


def test_sigmoid_is_stable_at_extremes():
    assert sigmoid(0.0) == 0.5
    assert sigmoid(-800.0) == pytest.approx(0.0, abs=1e-12)
    assert sigmoid(800.0) == pytest.approx(1.0, abs=1e-12)


# ---------------------------------------------------------------------------
# Offline training data: traced feature vectors must beat the findings fallback
# ---------------------------------------------------------------------------
def _load_trainer():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "experiments" / "train_vulngym_reranker.py"
    spec = importlib.util.spec_from_file_location("_train_vulngym_reranker", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _write_run(tmp_path):
    finding = {
        "origin": "llm",
        "repo_url": "https://github.com/acme/widget",
        "entry_point": {"file": "src/a.c", "line": 10},
        "critical_operation": {"file": "src/a.c", "line": 40},
    }
    other = {
        "origin": "cluster",
        "repo_url": "https://github.com/acme/widget",
        "entry_point": {"file": "src/b.c", "line": 5},
        "critical_operation": {"file": "src/b.c", "line": 60},
    }
    run = tmp_path / "run"
    (run / "evaluate").mkdir(parents=True)
    (run / "decision_traces").mkdir()
    (run / "findings.jsonl").write_text(
        json.dumps(finding) + "\n" + json.dumps(other) + "\n", encoding="utf-8")
    (run / "evaluate" / "eval_report.json").write_text(json.dumps({
        "findings": [
            {"index": 0, "repo_url": "https://github.com/acme/widget",
             "matched_report_ids": ["GHSA-1"]},
            {"index": 1, "repo_url": "https://github.com/acme/widget",
             "matched_report_ids": []},
        ]}), encoding="utf-8")
    (run / "decision_traces" / "acme.json").write_text(json.dumps({
        "candidate_features": [{
            "key": ["src/a.c", 10, "src/a.c", 40],
            "origin": "llm",
            "heuristic_score": 0.5,
            "features": {"snap_distance": 7.0, "sink_risk": 0.9},
            "missing": [],
        }]}), encoding="utf-8")
    return run


def test_traced_vectors_are_used_and_others_fall_back(tmp_path):
    trainer = _load_trainer()
    rows = trainer.load_run(_write_run(tmp_path))
    assert [r["feature_source"] for r in rows] == [
        "decision_trace", "findings_derived"]
    assert rows[0]["features"]["snap_distance"] == 7.0
    assert rows[0]["label"] == 1 and rows[1]["label"] == 0