"""AUD-18 evidence sample: bounded per tier, self-labelled, fail-closed stage.

The sample is deliberately partial. These tests pin:

1. the per-tier cap and the ``sampled_of_total`` label;
2. the recomputable ``sample_digest`` over the sampled rows;
3. that a sample failure marks ``stages["taint"]`` instead of failing the run.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnagent.automation.stages import static_prep as static_prep_module
from vulnagent.automation.stages.static_prep import record_taint_stage
from vulnagent.research.taint import (
    MAX_TAINT_PATH_SAMPLE_PER_TIER,
    SinkRef,
    TaintPath,
    TaintSource,
    TaintSummary,
    TaintStep,
    build_taint_path_sample,
)


def _path(path_id: str, tier: str) -> TaintPath:
    return TaintPath(
        path_id=path_id,
        source=TaintSource(
            kind="entry_param_buffer", name="a",
            function="format.parse", file="format.c", line=10,
            callsite_id="cs-entry", trust_level="low",
        ),
        sink=SinkRef(
            callsite_id=f"cs-{path_id}", sink_name="array_index_write",
            tier=tier, subtype="array_index_write", cwe="CWE-787",
            file="format.c", line=40, function="format.decode",
        ),
        steps=(
            TaintStep(
                kind="source", function="format.parse", file="format.c",
                line=10, expression="a", via_global=False,
            ),
            TaintStep(
                kind="sink", function="format.decode", file="format.c",
                line=40, expression="buf[i + 3] = a", via_global=False,
            ),
        ),
        path_len=2, confidence="low", control_status="unknown",
    )


def _summary() -> TaintSummary:
    return TaintSummary(
        status="path_found",
        taint_digest="d" * 64,
        index_digest="i" * 64,
        paths=(
            _path("p3", "write"), _path("p1", "write"),
            _path("p2", "write"), _path("r1", "read"),
        ),
    )


def test_sample_is_bounded_per_tier_and_self_labelled() -> None:
    sample = build_taint_path_sample(_summary(), per_tier=2)

    assert sample["per_tier"] == 2
    assert sample["total"] == 4
    assert sample["sampled"] == 3
    assert sample["sampled_of_total"] == "3/4"
    # Deterministic: each tier sorted by path_id, then capped.
    assert [row["path_id"] for row in sample["paths"]] == ["r1", "p1", "p2"]
    row = sample["paths"][-1]
    assert set(row) == {
        "path_id", "source_symbol", "sink_symbol", "sink_name",
        "sink_location", "sink_tier", "path_len", "confidence",
    }
    assert row["sink_location"] == "format.c:40"
    assert row["sink_tier"] == "write"


def test_sample_digest_is_recomputable_and_bound_to_summary() -> None:
    sample = build_taint_path_sample(_summary(), per_tier=2)
    canonical = json.dumps(
        {"taint_digest": "d" * 64, "paths": sample["paths"]},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    assert sample["sample_digest"] == hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def test_default_cap_is_bounded() -> None:
    assert 0 < MAX_TAINT_PATH_SAMPLE_PER_TIER <= 500


def test_sample_failure_marks_stage_without_failing_run(
    tmp_path: Path, monkeypatch,
) -> None:
    def _boom(*args, **kwargs):
        raise OSError("disk is full")

    monkeypatch.setattr(static_prep_module, "build_taint_path_sample", _boom)
    workspace = tmp_path / "sample"
    workspace.mkdir()
    recorded: list[tuple[str, dict, Path | None]] = []

    def _record(stage: str, data: dict, artifact: Path | None = None):
        recorded.append((stage, data, artifact))
        return object()

    stage = record_taint_stage(
        _summary(), workspace=workspace, record=_record,
    ).stage

    assert stage["sample_status"] == "failed"
    assert stage["sample_reason"].startswith("OSError:")
    # The authoritative summary was still written and recorded.
    assert (workspace / "taint_summary.json").exists()
    assert recorded[0][0] == "taint"


def test_sample_written_next_to_summary(tmp_path: Path) -> None:
    workspace = tmp_path / "written"
    workspace.mkdir()

    def _record(stage: str, data: dict, artifact: Path | None = None):
        return object()

    stage = record_taint_stage(
        _summary(), workspace=workspace, record=_record,
    ).stage
    on_disk = json.loads(
        (workspace / "taint_paths_sample.json").read_text(encoding="utf-8")
    )

    assert "sample_status" not in stage
    assert on_disk["sampled_of_total"] == "4/4"
    assert on_disk["sample_digest"] == build_taint_path_sample(
        _summary()
    )["sample_digest"]


def test_lead_view_written_next_to_summary(tmp_path: Path) -> None:
    workspace = tmp_path / "leads"
    workspace.mkdir()

    def _record(stage: str, data: dict, artifact: Path | None = None):
        return object()

    stage = record_taint_stage(
        _summary(), workspace=workspace, record=_record,
    ).stage
    on_disk = json.loads(
        (workspace / "taint_leads.json").read_text(encoding="utf-8")
    )

    assert on_disk["status"] == "triaged"
    assert on_disk["total_paths"] == len(_summary().paths)
    assert on_disk["lead_path_count"] + on_disk["suppressed_path_count"] == on_disk["total_paths"]
    assert stage["lead_view"]["total_paths"] == on_disk["total_paths"]
    assert "lead_status" not in stage


def test_lead_view_failure_marks_stage_without_failing_run(
    tmp_path: Path, monkeypatch,
) -> None:
    def _boom(summary, **kwargs):
        raise ValueError("triage cannot be recomputed")

    monkeypatch.setattr(static_prep_module, "triage_taint_paths", _boom)
    workspace = tmp_path / "leads-failed"
    workspace.mkdir()

    def _record(stage: str, data: dict, artifact: Path | None = None):
        return object()

    stage = record_taint_stage(
        _summary(), workspace=workspace, record=_record,
    ).stage

    assert stage["lead_status"] == "failed"
    assert stage["lead_reason"].startswith("ValueError:")
    assert (workspace / "taint_summary.json").exists()
    assert not (workspace / "taint_leads.json").exists()
