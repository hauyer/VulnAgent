"""Station 4.1 Batch A: the four static-preparation stages stay behavioural.

Each stage must keep writing the same file, recording the same evidence event in
the same position, and reporting an artifact that can be told apart from a
skipped or ablated stage. These tests use real index/taint objects and a fake
recorder, so they exercise the same code path ``_discover`` uses.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.contracts import StageArtifact
from vulnagent.automation.stages.static_prep import (
    build_program_index_stage,
    establish_pre_execution_hypotheses,
    record_reachability_stage,
    record_taint_stage,
)
from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.research.program_facts import build_sync_program_index
from vulnagent.research.program_index import (
    ensure_reachability,
    ensure_taint,
    index_digest,
)

_SOURCE = """\
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

int handle(const char *input, size_t len) {
    char buf[64];
    memcpy(buf, input, len);
    return (int)strlen(buf);
}

int risky(void) {
    char *p = malloc(8);
    free(p);
    free(p);
    return sprintf(0, "%s", "x");
}
"""


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, Path | None]] = []

    def __call__(self, stage: str, data: dict, artifact: Path | None = None) -> Evidence:
        self.calls.append((stage, data, artifact))
        payload = dict(data)
        if artifact is not None:
            payload["artifact_sha256"] = hashlib.sha256(
                Path(artifact).read_bytes()).hexdigest()
        return Evidence(
            evidence_id=f"ev-{stage}", task_id="t-static",
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery", description=stage,
            artifact_path=str(artifact) if artifact is not None else None,
            data={"stage": stage, **payload}, reliability=0.5, created_by="test",
        )


def _ctx(tmp_path: Path, recorder: _Recorder | None = None) -> DiscoveryContext:
    return DiscoveryContext(
        request=type("Req", (), {"task_id": "t-static", "target_id": "target"})(),
        workspace=tmp_path,
        metadata={},
        run_id="run-static",
        record=recorder or _Recorder(),
        stages={},
    )


def _index(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "handle.c").write_text(_SOURCE, encoding="utf-8")
    return build_sync_program_index(
        source_dir=src, ingest_result=None, source_snapshot_id="snap-static",
    )


def test_program_index_stage_records_and_reports_artifact(tmp_path: Path) -> None:
    index = _index(tmp_path)
    recorder = _Recorder()
    ctx = _ctx(tmp_path, recorder)
    spec = type("Spec", (), {"source_snapshot_id": "snap-static"})()

    outcome = build_program_index_stage(
        src_dir=tmp_path / "src", ingest=None,
        spec=spec, metadata={}, ctx=ctx,
    )

    assert outcome.program_index.source_snapshot_id == "snap-static"
    assert recorder.calls and recorder.calls[0][0] == "program_index"
    assert recorder.calls[0][2] == tmp_path / "program_index.json"
    on_disk = json.loads(
        (tmp_path / "program_index.json").read_text(encoding="utf-8"))
    assert on_disk["source_snapshot_id"] == "snap-static"
    assert on_disk["parser"] == outcome.program_index.parser
    # The context owns the single published artifact for this stage.
    assert ctx.stages["program_index"] == outcome.stage
    assert ctx.artifacts["program_index"] is outcome.artifact
    assert outcome.artifact.status == "executed"
    assert index is not None  # sanity: the fixture built a real index


def test_reachability_and_taint_stages_keep_joins(tmp_path: Path) -> None:
    index = ensure_taint(ensure_reachability(_index(tmp_path)))
    recorder = _Recorder()
    ctx = _ctx(tmp_path, recorder)

    reach = record_reachability_stage(index.reachability, ctx=ctx)
    taint = record_taint_stage(index.taint, ctx=ctx, source_dir=tmp_path / "src")

    assert [name for name, _d, _p in recorder.calls] == ["reachability", "taint"]
    assert reach.stage["index_digest"] == index_digest(index)
    assert taint.stage["index_digest"] == index_digest(index)
    assert reach.artifact.output_digest != taint.artifact.output_digest
    # Both projections landed as JSON next to the index.
    assert (tmp_path / "reachability_summary.json").is_file()
    assert (tmp_path / "taint_summary.json").is_file()
    assert set(ctx.stages) == {"reachability", "taint"}


def test_hypotheses_stage_is_a_lead_set_not_a_verdict(tmp_path: Path) -> None:
    index = ensure_taint(ensure_reachability(_index(tmp_path)))
    recorder = _Recorder()
    ctx = _ctx(tmp_path, recorder)

    outcome = establish_pre_execution_hypotheses(
        index, run_id="run-static", ctx=ctx)

    assert recorder.calls[0][0] == "pre_execution_hypotheses"
    assert outcome.stage == outcome.hypotheses.to_dict()
    for lead in outcome.hypotheses.hypotheses:
        # Every lead must stay falsifiable: no verdict field is produced here.
        assert lead.falsification
        assert lead.expected_observation
    assert outcome.artifact.status == "executed"


def test_stage_artifacts_are_distinguishable(tmp_path: Path) -> None:
    index = ensure_taint(ensure_reachability(_index(tmp_path)))
    ctx = _ctx(tmp_path)
    record_reachability_stage(index.reachability, ctx=ctx)
    payload = ctx.artifacts_payload()

    assert set(payload) == {"reachability"}
    art = payload["reachability"]
    assert art["stage_name"] == "reachability"
    assert art["status"] == "executed"
    # Artifacts never collide with an ablated/skipped marker.
    assert StageArtifact(**{
        "stage_name": art["stage_name"], "status": art["status"],
        "elapsed_seconds": art["elapsed_seconds"],
        "input_digest": art["input_digest"],
        "output_digest": art["output_digest"], "payload": art["payload"],
    }).status == "executed"


def test_program_index_stage_without_record_still_writes(tmp_path: Path) -> None:
    """A stage invoked outside a run (unit context) writes no evidence."""
    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "handle.c").write_text(_SOURCE, encoding="utf-8")

    outcome = build_program_index_stage(
        src_dir=src, ingest=None,
        spec=type("Spec", (), {"source_snapshot_id": "snap-x"})(),
        metadata={}, workspace=tmp_path,
    )

    assert outcome.evidence is None
    assert (tmp_path / "program_index.json").is_file()
    assert outcome.artifact.stage_name == "program_index"