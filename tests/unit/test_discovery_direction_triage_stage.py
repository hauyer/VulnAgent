"""Stage ``pre_execution_direction_triage`` unit tests (Batch C-2).

The extraction must keep four behaviours the campaign relies on:

* only a validated structured ranking can mark ``core_reasoning`` completed;
* ``core_reasoning_required`` without a validated ranking blocks the run
  through ``blocked_reason`` (the caller keeps its own ``finish``);
* a non focused-libarchive target publishes nothing at all;
* ``--ablate direction_triage`` keeps the fixed default order and says so.
"""

from __future__ import annotations

import pytest

from vulnagent.automation.stages import direction_triage as triage_stage
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.direction_triage import (
    DirectionTriagePorts,
    run_direction_triage,
)
from vulnagent.research.direction_selection import DIRECTIONS as AUTONOMOUS_DIRECTIONS

from pathlib import Path
from types import SimpleNamespace


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, Path | None]] = []

    def __call__(self, stage, payload, path=None, **_kwargs):
        self.calls.append((stage, payload, path))
        return SimpleNamespace(evidence_id=f"ev-{len(self.calls)}")


class _Trace:
    def __init__(self) -> None:
        self.records: list[dict] = []

    def record(self, **kwargs):
        self.records.append(kwargs)


def _ctx(tmp_path: Path, *, ablated: frozenset[str] = frozenset(),
         metadata: dict | None = None) -> DiscoveryContext:
    return DiscoveryContext(
        request=SimpleNamespace(task_id="task-triage", target_id="libarchive"),
        workspace=tmp_path / "ws",
        metadata=dict(metadata or {}),
        run_id="run-triage-0001",
        record=_Recorder(),
        stages={},
        spec=SimpleNamespace(name="libarchive", source_snapshot_id="snap-1"),
        src_dir=tmp_path / "src",
        task_budget=SimpleNamespace(available=600.0),
        ablated_stages=ablated,
    )


def _ports(*, trace: _Trace | None = None) -> DirectionTriagePorts:
    client = SimpleNamespace(
        is_available=lambda: (False, "no model"),
        calls=0,
        last_response=None,
        last_provider_attempts=(),
        last_error=None,
    )
    return DirectionTriagePorts(
        client=client,
        primary_model=None,
        model_policy=SimpleNamespace(
            profile=lambda _purpose: {"effort": "low", "max_output_tokens": 256},
        ),
        fact_extractor_llm=None,
        memo_cache=None,
        model_call_recorder=SimpleNamespace(),
        model_gateway=SimpleNamespace(),
        task_data_policy=SimpleNamespace(value="local_only"),
        preparation_remaining_seconds=lambda: 10.0,
        trace=trace or _Trace(),
    )


class _FakeTriage:
    def __init__(self, *, source: str = "deterministic",
                 ranked: list[str] | None = None,
                 selected: str | None = None,
                 model_error: str = "") -> None:
        self.source = source
        self.ranked_directions = [{"direction": d} for d in (ranked or [])]
        self.selected_direction = selected
        self.model_error = model_error

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "ranked_directions": list(self.ranked_directions),
            "selected_direction": self.selected_direction,
            "model_error": self.model_error,
        }


@pytest.fixture()
def _stub_facts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(triage_stage, "build_direction_facts",
                        lambda *_a, **_k: {})


def test_non_focused_target_publishes_nothing(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)

    outcome = run_direction_triage(
        ctx, focused_libarchive=False, src_dir=ctx.src_dir,
        program_index=SimpleNamespace(), focused_seed_counts={},
        preferred_direction_order=("rar5",), observation_target_record=None,
        spec=ctx.spec, run_dir=tmp_path / "run", target_identity={},
        ports=_ports(),
    )

    assert outcome.artifact is None
    assert outcome.stage == {}
    assert "pre_execution_direction_triage" not in ctx.stages
    assert ctx.record.calls == []


def test_ablated_triage_keeps_default_order_and_marks_ablated(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path, ablated=frozenset({"direction_triage"}))
    ctx.workspace.mkdir(parents=True)

    outcome = run_direction_triage(
        ctx, focused_libarchive=True, src_dir=ctx.src_dir,
        program_index=SimpleNamespace(), focused_seed_counts={"rar5": 2},
        preferred_direction_order=("7z", "rar5"), observation_target_record=None,
        spec=ctx.spec, run_dir=tmp_path / "run", target_identity={},
        ports=_ports(),
    )

    assert outcome.preferred_direction_order == tuple(AUTONOMOUS_DIRECTIONS)
    assert outcome.model_call_count == 0
    assert outcome.blocked_reason is None
    assert outcome.stage["status"] == "ablated"
    assert outcome.stage["ablated_by_request"] is True
    assert outcome.stage["selected_direction"] is None
    assert outcome.artifact is not None
    assert outcome.artifact.status == "ablated"
    assert ctx.stages["pre_execution_direction_triage"] is outcome.stage
    # The ablation skips the fact projection entirely.
    assert "facts" not in outcome.stage
    # The artifact of record exists and says the same thing on disk.
    on_disk = (ctx.workspace / "pre_execution_direction_triage.json").read_text(
        "utf-8")
    assert '"status": "ablated"' in on_disk


def test_ranked_directions_reorder_and_degrade_core_reasoning(
    tmp_path: Path, _stub_facts: None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    ctx.workspace.mkdir(parents=True)
    monkeypatch.setattr(
        triage_stage, "triage_directions",
        lambda *_a, **_k: _FakeTriage(ranked=["xz", "7z"], selected="xz"),
    )

    outcome = run_direction_triage(
        ctx, focused_libarchive=True, src_dir=ctx.src_dir,
        program_index=SimpleNamespace(), focused_seed_counts={"xz": 1},
        preferred_direction_order=("rar5",),
        observation_target_record={"applied": True},
        spec=ctx.spec, run_dir=tmp_path / "run", target_identity={},
        ports=_ports(),
    )

    assert outcome.preferred_direction_order == ("xz", "7z")
    assert outcome.stage["source"] == "deterministic"
    assert ctx.stages["pre_execution_direction_triage"] is outcome.stage
    assert ctx.stages["core_reasoning"]["status"] == "degraded"
    assert outcome.blocked_reason is None
    # A static ranking supersedes the observation-target hint, explicitly.
    assert outcome.observation_target_record["applied"] is False
    assert outcome.observation_target_record["override_reason"] == (
        "pre_execution_direction_triage_ranked_directions"
    )
    assert outcome.artifact is not None and outcome.artifact.status == "executed"


def test_required_core_reasoning_without_validated_ranking_blocks(
    tmp_path: Path, _stub_facts: None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path, metadata={
        "core_reasoning_required": True,
        "required_model_provider": "deepseek",
    })
    ctx.workspace.mkdir(parents=True)
    monkeypatch.setattr(
        triage_stage, "triage_directions",
        lambda *_a, **_k: _FakeTriage(model_error="provider_timeout"),
    )

    outcome = run_direction_triage(
        ctx, focused_libarchive=True, src_dir=ctx.src_dir,
        program_index=SimpleNamespace(), focused_seed_counts={},
        preferred_direction_order=("rar5",), observation_target_record=None,
        spec=ctx.spec, run_dir=tmp_path / "run", target_identity={},
        ports=_ports(),
    )

    assert outcome.blocked_reason is not None
    assert "dynamic execution blocked" in outcome.blocked_reason
    assert "provider_timeout" in outcome.blocked_reason
    assert ctx.stages["core_reasoning_gate"]["status"] == "blocked"
    assert ctx.stages["core_reasoning_gate"]["required_provider"] == "deepseek"