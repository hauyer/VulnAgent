"""AUD-15 T7: taint stage/evidence wiring on the main chain.

Hard points:
  * the stage payload has a fixed key set and the artifact digest is recomputed
    from the file bytes, never trusted from memory;
  * ``index_digest`` / ``taint_digest`` join both directions (index -> summary,
    summary -> file -> evidence);
  * ``status`` / ``reason`` are preserved verbatim, so a ``budget_exhausted``
    hit is never folded into ``no_path`` at this layer;
  * a candidate gets ``metadata["taint_context"]`` only when its location can
    be tied to a real sink callsite path.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

from vulnagent.automation import discovery as discovery_module
from vulnagent.automation.discovery import _taint_context_for_location
from vulnagent.automation.stages.static_prep import (
    record_taint_stage as _record_taint_stage,
)
from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.research.program_index import index_digest, index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.taint import TaintCaps, taint_digest_for

_FLOW = """\
#include <string.h>
#include <stdint.h>
void copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void parse(uint8_t *out, const uint8_t *in, size_t n) {
  copy(out, in, n);
}
void entry(uint8_t *out, const uint8_t *in, size_t n) {
  parse(out, in, n);
}
"""

_NO_FLOW = """\
#include <string.h>
#include <stdint.h>
void sink_only(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void entry(uint8_t *out, size_t n) {
  sink_only(0, 0, n);
}
"""


async def _index(tmp_path: Path, source: str, *, name: str, taint_caps=None):
    root = tmp_path / name / "src"
    root.mkdir(parents=True)
    (root / "lib.c").write_text(source, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(root)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    return index_from_ingest_and_map(None, pm, taint_caps=taint_caps)


class _Recorder:
    """Records like the real evidence sink: hashes the artifact bytes."""

    def __init__(self, task_id: str = "t-taint"):
        self.task_id = task_id
        self.calls: list[tuple[str, dict, Path | None]] = []

    def __call__(self, stage: str, data: dict, artifact: Path | None = None) -> Evidence:
        self.calls.append((stage, data, artifact))
        payload = dict(data)
        if artifact is not None:
            payload["artifact_sha256"] = hashlib.sha256(
                Path(artifact).read_bytes()
            ).hexdigest()
        return Evidence(
            evidence_id=f"ev-{stage}", task_id=self.task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery", description=stage,
            artifact_path=str(artifact) if artifact is not None else None,
            data={"stage": stage, **payload}, reliability=0.5,
            created_by="test",
        )


async def test_taint_stage_keys_and_bidirectional_digests(tmp_path: Path) -> None:
    index = await _index(tmp_path, _FLOW, name="flow")
    summary = index.taint
    assert summary is not None
    assert summary.status == "path_found"
    workspace = tmp_path / "flow"
    workspace.mkdir(exist_ok=True)
    recorder = _Recorder()

    outcome = _record_taint_stage(
        summary, workspace=workspace, record=recorder,
    )
    stage, evidence = outcome.stage, outcome.evidence
    assert outcome.artifact.stage_name == "taint"
    assert outcome.artifact.status == "executed"

    # AUD-21 extends the stage with one bounded, read-only lead view; the
    # authoritative keys above and their meanings stay unchanged.
    assert set(stage) == {
        "status", "reason", "truncated", "path_count", "tier_counts",
        "index_digest", "taint_digest", "lead_view",
    }
    assert stage["lead_view"]["total_paths"] == stage["path_count"]
    assert stage["lead_view"]["lead_path_count"] <= stage["path_count"]
    # Bidirectional join: index -> summary, summary -> stage.
    assert stage["index_digest"] == index_digest(index) == summary.index_digest
    assert stage["taint_digest"] == summary.taint_digest == taint_digest_for(index)
    assert stage["path_count"] == len(summary.paths) == summary.counters.get(
        "paths", len(summary.paths),
    )
    assert sum(stage["tier_counts"].values()) == stage["path_count"]
    assert set(stage["tier_counts"]) <= {"write", "exec", "leak", "read"}

    path = workspace / "taint_summary.json"
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["index_digest"] == stage["index_digest"]
    assert on_disk["taint_digest"] == stage["taint_digest"]
    assert on_disk["status"] == summary.status
    assert on_disk["reason"] == summary.reason
    assert on_disk["scope"] == summary.scope
    assert on_disk["counters"] == summary.counters
    assert on_disk["caps"] == summary.caps
    assert on_disk["paths_by_callsite"] == summary.paths_by_callsite

    # Recompute the digest from the file bytes; never trust the in-memory field.
    recomputed = hashlib.sha256(path.read_bytes()).hexdigest()
    assert evidence.data["artifact_sha256"] == recomputed
    assert evidence.data["index_digest"] == on_disk["index_digest"]
    assert evidence.data["taint_digest"] == on_disk["taint_digest"]
    assert evidence.evidence_type is EvidenceType.TOOL_RESULT
    assert evidence.source == "research.discovery"


async def test_budget_reason_is_preserved_and_not_folded_into_no_path(
    tmp_path: Path,
) -> None:
    index = await _index(
        tmp_path, _FLOW, name="budget", taint_caps=TaintCaps(max_functions=1),
    )
    summary = index.taint
    assert summary is not None
    assert summary.status == "budget_exhausted"
    assert summary.reason.startswith("taint_budget_exhausted:")
    workspace = tmp_path / "budget"
    workspace.mkdir(exist_ok=True)

    outcome = _record_taint_stage(
        summary, workspace=workspace, record=_Recorder(),
    )
    stage, evidence = outcome.stage, outcome.evidence

    on_disk = json.loads(
        (workspace / "taint_summary.json").read_text(encoding="utf-8")
    )
    assert stage["status"] == "budget_exhausted" == on_disk["status"]
    assert stage["reason"] == summary.reason == on_disk["reason"]
    # The truncation state must survive both the stage and the evidence payload.
    assert stage["status"] != "no_path"
    assert evidence.data["reason"] == summary.reason
    assert evidence.data["status"] == "budget_exhausted"


async def test_no_path_keeps_empty_reason_and_stays_distinct(tmp_path: Path) -> None:
    index = await _index(tmp_path, _NO_FLOW, name="nopath")
    summary = index.taint
    assert summary is not None
    assert summary.status == "no_path"
    assert summary.reason == ""
    workspace = tmp_path / "nopath"
    workspace.mkdir(exist_ok=True)

    stage = _record_taint_stage(
        summary, workspace=workspace, record=_Recorder(),
    ).stage

    on_disk = json.loads(
        (workspace / "taint_summary.json").read_text(encoding="utf-8")
    )
    assert stage["status"] == "no_path" == on_disk["status"]
    assert stage["reason"] == "" == on_disk["reason"]
    assert on_disk["status"] != "budget_exhausted"


def test_taint_stage_is_recorded_before_hypotheses() -> None:
    """Source-order guard: taint must be frozen before any lead is built."""
    discovery_path = Path(discovery_module.__file__)
    parts_dir = discovery_path.with_name("_discovery_parts")
    # The implementation is split across ordered source parts executed in the
    # discovery module namespace; verify the original source order over the
    # logical concatenation rather than only the loader facade.
    source = "\n".join(
        [
            discovery_path.read_text(encoding="utf-8"),
            *(
                part.read_text(encoding="utf-8")
                for part in sorted(parts_dir.glob("part_*.pyfrag"))
            ),
        ]
    )
    record_reach = source.index("record_reachability_stage(")
    # Batch C-1 replaced the inline ``ensure_taint`` call with the ablation-aware
    # projection helper; the projection still has to be frozen before the lead
    # set is built.
    ensure_taint = source.index("program_index = apply_taint_projection(")
    record_taint = source.index("record_taint_stage(")
    build_hypotheses = source.index("establish_pre_execution_hypotheses(")
    assert record_reach < ensure_taint < record_taint < build_hypotheses


async def test_candidate_context_only_when_a_sink_path_is_linked(
    tmp_path: Path,
) -> None:
    index = await _index(tmp_path, _FLOW, name="ctx")
    summary = index.taint
    assert summary is not None
    write_path = min(
        (path for path in summary.paths if path.sink.tier == "write"),
        key=lambda path: (path.path_len, path.path_id),
    )
    sink = write_path.sink

    context = _taint_context_for_location(
        summary, file=sink.file, line=sink.line,
    )
    assert context is not None
    assert context["taint_status"] == "path_found"
    assert context["path_id"] == write_path.path_id
    assert context["callsite_id"] == sink.callsite_id
    assert context["sink_tier"] == "write"
    assert context["source_kind"] == write_path.source.kind
    assert context["sink_subtype"] == write_path.sink.subtype

    # An off-by-one line is a different location: no fabricated association.
    assert _taint_context_for_location(
        summary, file=sink.file, line=sink.line + 1,
    ) is None
    assert _taint_context_for_location(summary, file="", line=sink.line) is None
    assert _taint_context_for_location(summary, file="other.c", line=sink.line) is None

    budget_index = await _index(
        tmp_path, _FLOW, name="ctx-budget", taint_caps=TaintCaps(max_functions=1),
    )
    assert _taint_context_for_location(
        budget_index.taint, file=sink.file, line=sink.line,
    ) is None
