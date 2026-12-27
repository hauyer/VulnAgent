"""AUD-12 T5.3: reachability stage helper + hypothesis ranking + intersection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnagent.automation.discovery import _reachable_unobserved_sinks
from vulnagent.automation.stages.static_prep import (
    record_reachability_stage as _record_reachability_stage,
)
from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.research.hypothesis_generator import build_pre_execution_hypothesis_set
from vulnagent.research.program_index import (
    build_program_index,
    ensure_reachability,
    index_digest,
)
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.target_ref import TargetRef, stable_callsite_id


def _snapshot() -> RepoSnapshot:  # type: ignore[valid-type]
    return RepoSnapshot(
        snapshot_id="snap-reach", project_identity="libx", commit="abc",
        target_dir=".",
    )


def _symbol(name: str, file: str, line: int = 1) -> SymbolRef:  # type: ignore[valid-type]
    return SymbolRef(
        name=name, qualified_name=name, kind="function", file=file,
        line_start=line, line_end=line, file_hash="h-" + name,
    )


def _program_map() -> ProgramMap:
    return ProgramMap(
        snapshot=_snapshot(),
        symbols=(_symbol("open_input", "src/io.c"), _symbol("read", "src/read.c"),
                 _symbol("release", "src/free.c")),
        call_graph={
            "open_input": ("read", "release"),
            "read": ("strcpy",),
            "release": ("free",),
        },
        entry_points=({"name": "open_input"},),
    )


def _site(*, callee: str, file: str, line: int, enclosing: str,
          path: tuple[str, ...] = (), entry: str = "") -> TargetRef:
    return TargetRef(
        source_location=f"{file}:{line}",
        stable_callsite_id=stable_callsite_id(
            source_snapshot_id="snap-reach", file_path=file, file_hash="h-" + file,
            enclosing_function=enclosing, callee_name=callee,
            line_start=line, line_end=line,
        ),
        enclosing_function=enclosing, callee_name=callee, file=file, line=line,
        column=None, file_hash="h-" + file, source_snapshot_id="snap-reach",
        entry_api=entry, entry_to_callsite_path=path,
        resolution_status="resolved" if path else "unresolved",
    )


def _declared_entry(name: str) -> TargetRef:
    return TargetRef(
        source_location=f"include/libx.h:{name}", stable_callsite_id=stable_callsite_id(
            source_snapshot_id="snap-reach", file_path="include/libx.h",
            file_hash="h-header", enclosing_function="", callee_name=name,
            line_start=0, line_end=0,
        ),
        enclosing_function="", callee_name=name, file="include/libx.h", line=None,
        column=None, file_hash="h-header", source_snapshot_id="snap-reach",
        resolution_status="unresolved",
    )


def _index():
    sites = (
        _site(callee="free", file="src/free.c", line=30, enclosing="release",
              path=("open_input", "release")),
        _site(callee="strcpy", file="src/read.c", line=10, enclosing="read"),
        _site(callee="sprintf", file="include/libx.h", line=20,
              enclosing="open_input", entry="open_input"),
        _site(callee="memcpy", file="src/other.c", line=40, enclosing="other"),
    )
    index = build_program_index(
        source_snapshot_id="snap-reach",
        declared_entries=(_declared_entry("open_input"),),
        call_sites=sites,
        parser="regex",
    )
    return ensure_reachability(index, program_map=_program_map())


class _Recorder:
    def __init__(self, task_id: str = "t-reach"):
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


def test_reachability_stage_uses_one_file_and_hashes_it(tmp_path: Path) -> None:
    index = _index()
    summary = index.reachability
    assert summary is not None
    recorder = _Recorder()

    outcome = _record_reachability_stage(
        summary, workspace=tmp_path, record=recorder,
    )
    stage, evidence = outcome.stage, outcome.evidence
    assert outcome.artifact.stage_name == "reachability"
    assert outcome.artifact.status == "executed"

    assert set(stage) == {
        "status", "reachable_count", "unknown_count", "truncated",
        "unattributed_callsites", "index_digest",
    }
    assert stage["index_digest"] == index_digest(index) == summary.index_digest

    path = tmp_path / "reachability_summary.json"
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["index_digest"] == summary.index_digest
    assert on_disk["status"] == summary.status
    assert on_disk["reachable_sinks"] == list(summary.reachable_sinks)
    assert on_disk["unknown_sinks"] == list(summary.unknown_sinks)
    assert on_disk["scope"] == summary.scope
    assert on_disk["unattributed_callsites"] == summary.unattributed_callsites

    # Hard point E: recompute the digest from the file bytes, never trust the
    # in-memory field alone.
    recomputed = hashlib.sha256(path.read_bytes()).hexdigest()
    assert evidence.data["artifact_sha256"] == recomputed
    assert evidence.data["index_digest"] == on_disk["index_digest"]
    assert evidence.evidence_type is EvidenceType.TOOL_RESULT
    assert evidence.source == "research.discovery"


def test_hypothesis_ranking_puts_reachable_unresolved_before_entry_only() -> None:
    index = _index()
    summary = index.reachability
    assert summary is not None

    hypothesis_set = build_pre_execution_hypothesis_set(
        index, run_id="rank", reachability=summary,
    )
    order = [item.target_sink for item in hypothesis_set.hypotheses]
    status = {item.target_sink: item.reachability_status for item in hypothesis_set.hypotheses}

    assert order == ["free", "strcpy", "sprintf", "memcpy"]
    assert status["free"] == "reachable"
    assert status["strcpy"] == "reachable"
    # Unknown sinks are never claimed as reachable.
    assert status["sprintf"] == "unknown"
    assert status["memcpy"] == "unknown"


def test_reachable_unobserved_intersection_excludes_unknown() -> None:
    index = _index()
    summary = index.reachability
    assert summary is not None
    assert "strcpy" in summary.reachable_sinks
    assert "sprintf" in summary.unknown_sinks

    assert _reachable_unobserved_sinks(
        summary, {"strcpy", "sprintf", "other"},
    ) == ["strcpy"]
    assert _reachable_unobserved_sinks(summary, {"sprintf", "other"}) == []
    assert _reachable_unobserved_sinks(None, {"strcpy"}) == []


def test_hypotheses_without_taint_summary_default_to_unknown_annotation() -> None:
    """AUD-15 T6: absent taint must read as ``unknown``, never ``no_path``."""
    index = _index()

    hypothesis_set = build_pre_execution_hypothesis_set(index, run_id="no-taint")

    assert hypothesis_set.hypotheses
    for item in hypothesis_set.hypotheses:
        assert item.taint_status == "unknown"
        assert item.taint_path == ()
        assert item.taint_reason == ""
        assert item.taint_confidence == "unknown"
        assert item.sink_tier in {"write", "exec", "leak", "read"}
