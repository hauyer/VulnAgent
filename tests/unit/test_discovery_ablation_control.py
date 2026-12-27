"""Offline ablation control: all-on versus each ablated mechanism (Batch C-1).

Runs the real ``AutomationDiscoveryEngine`` (mock fuzz engine, fake container
runner -- no Docker, no model, no network) once with every stage live and then
once per ablated stage. The checks are deliberately narrow:

* every run completes without a failed stage;
* exactly the requested stage reports ``ablated``, every other stage keeps its
  normal status (an ablation must not leak into its neighbours);
* the run still executes and still produces a result.

It measures wiring and honest labelling, not a coverage delta: that delta
needs a real target and is out of scope for an offline gate.

``direction_triage`` is not in these engine runs: it only applies to a focused
libarchive target, and its ablated branch is covered directly in
``test_discovery_direction_triage_stage.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.test_discovery_closed_loop import _engine, _make_target, _run

ABLATED_MARKERS = ("ablated",)

CASES = ("reachability", "taint", "pre_execution_hypotheses", "seed_corpus")


def _stages(result) -> dict:
    return result.metadata["stages"]


def _run_once(tmp_path: Path, ablated: tuple[str, ...] = ()):
    engine = _engine(tmp_path, None)
    metadata = {"ablated_stages": list(ablated)} if ablated else None
    result = _run(engine, _make_target(tmp_path), metadata, time_budget_seconds=600)
    return result, _stages(result)


def test_all_stages_on_is_the_baseline(tmp_path: Path) -> None:
    result, stages = _run_once(tmp_path)

    assert result.metadata["failed"] is False
    for name in ("reachability", "taint", "pre_execution_hypotheses", "seed_corpus"):
        assert name in stages
        assert stages[name].get("status") != "ablated"
        assert stages[name].get("ablated_by_request") is not True


@pytest.mark.parametrize("stage", CASES)
def test_each_ablation_marks_only_its_own_stage(tmp_path: Path, stage: str) -> None:
    result, stages = _run_once(tmp_path, (stage,))

    assert result.metadata["failed"] is False, result.metadata.get("reason")
    assert stages[stage]["status"] == "ablated"
    assert stages[stage]["ablated_by_request"] is True
    for other in CASES:
        if other == stage:
            continue
        assert stages[other].get("status") != "ablated", (
            f"ablating {stage} must not change {other}")


def test_ablated_reachability_keeps_downstream_honest(tmp_path: Path) -> None:
    _result, stages = _run_once(tmp_path, ("reachability",))

    # The index still exists; only its reachability projection is switched off.
    assert stages["program_index"]["reachability_status"] == "ablated"
    assert stages["pre_execution_hypotheses"].get("status") != "ablated"


def test_ablated_seed_corpus_keeps_bootstrap_seed(tmp_path: Path) -> None:
    result, stages = _run_once(tmp_path, ("seed_corpus",))
    run_dir = Path(result.metadata["artifact_directory"])

    assert stages["seed_corpus"]["bootstrap_seed"] == "/workspace/corpus/bootstrap"
    # The bootstrap seed is written by the harness stage, not by the seed stage,
    # so fuzzing can still start with the seed corpus ablated.
    corpus = run_dir / "workspace" / "corpus"
    assert (corpus / "bootstrap").is_file()
    assert not list(corpus.glob("seed-*"))


def test_two_ablations_at_once_are_both_marked(tmp_path: Path) -> None:
    result, stages = _run_once(tmp_path, ("reachability", "seed_corpus"))

    assert result.metadata["failed"] is False
    assert stages["reachability"]["status"] == "ablated"
    assert stages["seed_corpus"]["status"] == "ablated"
    assert stages["taint"].get("status") != "ablated"