"""Regression tests for the V3 reranker evaluation denominator and identity."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import numpy as np
import pytest

_ROOT = Path(__file__).resolve().parents[2]


def _module():
    path = _ROOT / "experiments/reranker/train_linear_v3.py"
    spec = importlib.util.spec_from_file_location("train_linear_v3_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_rank_metrics_keeps_empty_positive_groups_in_full_denominator() -> None:
    module = _module()
    rows = [
        {"project_key": "a", "label": 1, "order": 0},
        {"project_key": "a", "label": 0, "order": 1},
        {"project_key": "b", "label": 0, "order": 0},
        {"project_key": "b", "label": 0, "order": 1},
    ]
    result = module.rank_metrics(rows, np.array([2.0, 1.0, 2.0, 1.0]))

    assert result["groups_total"] == 2
    assert result["groups_with_positives"] == 1
    assert result["groups_without_positives"] == 1
    assert result["conditional"]["hit_at_5"] == 1.0
    assert result["all_groups"]["hit_at_5"] == 0.5
    assert result["conditional"]["precision_at_5"] == 0.5
    assert result["all_groups"]["precision_at_5"] == 0.25


def test_project_key_normalises_github_urls() -> None:
    module = _module()
    assert module.project_key("https://github.com/OpenClaw/OpenClaw/") == "openclaw/openclaw"
    assert module.project_key("github.com/openclaw/openclaw") == "openclaw/openclaw"
    assert module.project_key("https://github.com/openclaw/openclaw.git") == "openclaw/openclaw"
    assert module.project_key("OpenClaw/OpenClaw") == "openclaw/openclaw"


def test_eval_file_is_selected_by_manifest_and_digest(tmp_path: Path) -> None:
    module = _module()
    run = tmp_path / "run"
    (run / "evaluate").mkdir(parents=True)
    scoped = run / "evaluate/scoped.json"
    full = run / "evaluate/aaa.full.json"
    scoped.write_text('{"scope": "scoped"}', encoding="utf-8")
    full.write_text('{"scope": "full"}', encoding="utf-8")
    manifest = {
        "evaluation_output_path": "evaluate/scoped.json",
        "evaluation_output_sha256": hashlib.sha256(
            scoped.read_bytes()).hexdigest(),
    }
    assert module._selected_eval_file(run, manifest) == scoped

    manifest["evaluation_output_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="sha256 mismatch"):
        module._selected_eval_file(run, manifest)


def test_eval_file_declared_but_missing_is_an_error(tmp_path: Path) -> None:
    module = _module()
    run = tmp_path / "run"
    (run / "evaluate").mkdir(parents=True)
    with pytest.raises(ValueError, match="missing"):
        module._selected_eval_file(
            run, {"evaluation_output_path": "evaluate/missing.json"})
