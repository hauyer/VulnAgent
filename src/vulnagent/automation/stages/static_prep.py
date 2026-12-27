"""Static preparation stages of ``_discover`` (station 4.1, Batch A).

Four stages, in the historical order, each still writing the same files and the
same evidence events:

1. ``program_index``            -- one frozen index over the source snapshot;
2. ``reachability``            -- projection over that index, recorded before
                                  any hypothesis so leads can cite it;
3. ``taint``                   -- second projection, same snapshot;
4. ``pre_execution_hypotheses`` -- bounded lead set built from index facts only.

Nothing here decides a vulnerability. Statuses such as ``budget_exhausted`` or
``unknown`` are copied verbatim, and ``truncated`` is never rewritten.

``--ablate`` support: an ablated projection is not computed at all and the
stage says so (``status="ablated"``, an Evidence payload with
``ablated_by_request``). The substitute summary keeps an ``unknown`` /
``unavailable`` status inside the artifact of record, so downstream readers see
an explicit degradation instead of a fabricated classification.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from vulnagent.automation.stages.ablation import ablated_payload, is_ablated
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.contracts import StageArtifact, digest_payload
from vulnagent.research.hypothesis_generator import (
    PreExecutionHypothesisSet,
    build_pre_execution_hypothesis_set,
)
from vulnagent.research.program_facts import build_sync_program_index
from vulnagent.research.program_index import ensure_reachability, ensure_taint
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.taint import TaintSummary, build_taint_path_sample
from vulnagent.research.taint_triage import triage_taint_paths

__all__ = [
    "HypothesisOutcome",
    "ProgramIndexOutcome",
    "ProjectionOutcome",
    "apply_taint_projection",
    "build_program_index_stage",
    "establish_pre_execution_hypotheses",
    "record_reachability_stage",
    "record_taint_stage",
]

RecordCallable = Callable[..., Any]

STAGE_PROGRAM_INDEX = "program_index"
STAGE_REACHABILITY = "reachability"
STAGE_TAINT = "taint"
STAGE_HYPOTHESES = "pre_execution_hypotheses"


@dataclass(frozen=True, slots=True)
class ProjectionOutcome:
    """One read-only projection over the index, plus its evidence event."""

    stage: dict[str, Any]
    evidence: Any
    artifact: StageArtifact


@dataclass(frozen=True, slots=True)
class ProgramIndexOutcome:
    """The frozen index itself (needed by every later stage)."""

    program_index: Any
    stage: dict[str, Any]
    evidence: Any
    artifact: StageArtifact


@dataclass(frozen=True, slots=True)
class HypothesisOutcome:
    """The bounded pre-execution lead set (a lead set, never a verdict)."""

    hypotheses: Any
    stage: dict[str, Any]
    evidence: Any
    artifact: StageArtifact


def _resolve(
    ctx: DiscoveryContext | None,
    workspace: Path | None,
    record: RecordCallable | None,
) -> tuple[Path, RecordCallable | None]:
    """Resolve the writer target from either a context or explicit arguments."""
    if ctx is not None:
        return ctx.workspace, (record or ctx.record)
    if workspace is None:
        raise ValueError("workspace is required when no DiscoveryContext is given")
    return workspace, record


def _register(ctx: DiscoveryContext | None, artifact: StageArtifact) -> None:
    if ctx is not None:
        ctx.artifacts[artifact.stage_name] = artifact
        ctx.stages[artifact.stage_name] = artifact.payload


def _ablated(ctx: DiscoveryContext | None, stage: str) -> bool:
    if ctx is None:
        return False
    return is_ablated(ctx.ablated_stages, stage)


def _ablated_reachability(index_digest: str) -> ReachabilitySummary:
    """Substitute summary for an ablated reachability projection.

    ``unknown`` -- never ``classified`` and never "no path": nothing was
    computed, so nothing about reachability may be claimed.
    """
    return ReachabilitySummary(
        status="unknown",
        reason=f"ablated_by_request:{STAGE_REACHABILITY}",
        index_digest=index_digest,
    )


def _ablated_taint(index_digest: str) -> TaintSummary:
    """Substitute summary for an ablated taint projection (``unavailable``)."""
    return TaintSummary(
        status="unavailable",
        taint_digest="",
        index_digest=index_digest,
        reason=f"ablated_by_request:{STAGE_TAINT}",
    )


def apply_taint_projection(
    program_index: Any,
    *,
    ctx: DiscoveryContext | None = None,
) -> Any:
    """Attach the taint projection -- or its honest ablated substitute.

    Kept separate from :func:`record_taint_stage` because the projection is what
    downstream hypothesis work reads; when ablated it must be a summary that
    says ``unavailable`` rather than the previous stage's cached result.
    """
    if not _ablated(ctx, STAGE_TAINT):
        return ensure_taint(program_index)
    index_digest = getattr(
        getattr(program_index, "reachability", None), "index_digest", "",
    )
    return replace(program_index, taint=_ablated_taint(index_digest))


def build_program_index_stage(
    *,
    src_dir: Path,
    ingest: Any,
    spec: Any,
    metadata: dict[str, Any],
    ctx: DiscoveryContext | None = None,
    workspace: Path | None = None,
    record: RecordCallable | None = None,
) -> ProgramIndexOutcome:
    """Build the single ``ProgramIndex`` over the immutable source snapshot.

    AUD-18 (c): the entry population comes only from the request metadata
    (``taint_entry_names`` / ``taint_scope_files``). Discovery passes it through
    and consults no second source; absence keeps the historical fallback.
    """
    started = time.monotonic()
    resolved_ws, resolved_record = _resolve(ctx, workspace, record)
    program_index = build_sync_program_index(
        source_dir=src_dir,
        ingest_result=ingest,
        source_snapshot_id=str(spec.source_snapshot_id or "snap-unknown"),
        taint_entry_names=metadata.get("taint_entry_names"),
        taint_scope_files=metadata.get("taint_scope_files"),
    )
    # Q3: use only the frozen projection. A digest mismatch without a usable
    # graph stays explicitly ``unknown``; an older classification is never
    # reused for a different snapshot.
    reachability_ablated = _ablated(ctx, STAGE_REACHABILITY)
    if reachability_ablated:
        cached_digest = getattr(
            getattr(program_index, "reachability", None), "index_digest", "",
        )
        program_index = replace(
            program_index,
            reachability=_ablated_reachability(cached_digest),
        )
    else:
        program_index = ensure_reachability(program_index)
    index_payload = {
        "source_snapshot_id": program_index.source_snapshot_id,
        "declared_entries": len(program_index.declared_entries),
        "call_sites": len(program_index.call_sites),
        "entry_api_names": list(program_index.entry_api_names),
        # AUD-18: the frozen entry basis is the taint digest's identity input.
        "taint_entry_basis": list(program_index.taint_entry_basis),
        "taint_scope_files": list(program_index.taint_scope_files),
        "parser": program_index.parser,
        "limitations": list(program_index.limitations),
    }
    if reachability_ablated:
        # The index itself was built; only its reachability projection was
        # switched off. Say so on the index artifact instead of letting a
        # reader assume a classified projection exists.
        index_payload["reachability_status"] = "ablated"
    path = resolved_ws / "program_index.json"
    path.write_text(
        json.dumps(index_payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    evidence = None
    if resolved_record is not None:
        evidence = resolved_record(STAGE_PROGRAM_INDEX, index_payload, path)
    artifact = StageArtifact(
        stage_name=STAGE_PROGRAM_INDEX,
        status="executed",
        elapsed_seconds=time.monotonic() - started,
        input_digest=digest_payload({
            "source_snapshot_id": str(spec.source_snapshot_id or ""),
            "taint_entry_names": metadata.get("taint_entry_names"),
            "taint_scope_files": metadata.get("taint_scope_files"),
        }),
        output_digest=digest_payload(index_payload),
        payload=index_payload,
    )
    _register(ctx, artifact)
    return ProgramIndexOutcome(
        program_index=program_index, stage=index_payload,
        evidence=evidence, artifact=artifact,
    )


def record_reachability_stage(
    summary: ReachabilitySummary,
    *,
    ctx: DiscoveryContext | None = None,
    workspace: Path | None = None,
    record: RecordCallable | None = None,
) -> ProjectionOutcome:
    """Persist the frozen reachability projection as one tool-result evidence.

    The JSON file is the artifact of record: ``record`` hashes its bytes into
    ``artifact_sha256``, and the same ``index_digest`` is echoed in the stage
    payload so a consumer can join the projection to the exact index snapshot.
    """
    started = time.monotonic()
    resolved_ws, resolved_record = _resolve(ctx, workspace, record)
    data = {
        "index_digest": summary.index_digest,
        "status": summary.status,
        "reachable_sinks": list(summary.reachable_sinks),
        "unknown_sinks": list(summary.unknown_sinks),
        "truncated": summary.truncated,
        "reason": summary.reason,
        "entry_count": summary.entry_count,
        "sink_count": summary.sink_count,
        "unattributed_callsites": summary.unattributed_callsites,
        "scope": summary.scope,
    }
    ablated = _ablated(ctx, STAGE_REACHABILITY)
    if ablated:
        # The artifact of record carries the ablated status itself, so a reader
        # of the JSON cannot mistake this run for a classified projection.
        data["computed_status"] = summary.status
        data["status"] = "ablated"
        data["reason"] = f"ablated_by_request:{STAGE_REACHABILITY}"
        data["ablated_by_request"] = True
    path = resolved_ws / "reachability_summary.json"
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    if ablated:
        # Honest degradation: the run asked for no projection, so the stage is
        # neither ``executed`` nor ``no_path``. Counts stay 0 by construction.
        stage: dict[str, Any] = ablated_payload(
            STAGE_REACHABILITY,
            computed_status=summary.status,
            reachable_count=len(summary.reachable_sinks),
            unknown_count=len(summary.unknown_sinks),
            truncated=summary.truncated,
            index_digest=summary.index_digest,
        )
    else:
        stage = {
            "status": summary.status,
            "reachable_count": len(summary.reachable_sinks),
            "unknown_count": len(summary.unknown_sinks),
            "truncated": summary.truncated,
            "unattributed_callsites": summary.unattributed_callsites,
            "index_digest": summary.index_digest,
        }
    evidence = None
    if resolved_record is not None:
        evidence = resolved_record(STAGE_REACHABILITY, data, path)
    artifact = StageArtifact(
        stage_name=STAGE_REACHABILITY,
        status="ablated" if ablated else "executed",
        elapsed_seconds=time.monotonic() - started,
        input_digest=digest_payload({"index_digest": summary.index_digest}),
        output_digest=digest_payload(data),
        payload=stage,
    )
    _register(ctx, artifact)
    return ProjectionOutcome(stage=stage, evidence=evidence, artifact=artifact)


def record_taint_stage(
    summary: TaintSummary,
    *,
    ctx: DiscoveryContext | None = None,
    workspace: Path | None = None,
    record: RecordCallable | None = None,
    source_dir: Path | None = None,
) -> ProjectionOutcome:
    """Persist the frozen taint projection as one tool-result evidence.

    ``status`` and ``reason`` are copied verbatim (a ``budget_exhausted`` hit is
    never folded into ``no_path`` here); the same ``index_digest`` /
    ``taint_digest`` are echoed in the stage so a consumer can join this
    projection to the exact index snapshot and the same summary bytes.
    """
    started = time.monotonic()
    resolved_ws, resolved_record = _resolve(ctx, workspace, record)
    tier_counts: dict[str, int] = {}
    for taint_path in summary.paths:
        tier_counts[taint_path.sink.tier] = (
            tier_counts.get(taint_path.sink.tier, 0) + 1
        )
    data = {
        "index_digest": summary.index_digest,
        "taint_digest": summary.taint_digest,
        "status": summary.status,
        "reason": summary.reason,
        "truncated": summary.truncated,
        "scope": summary.scope,
        "path_count": len(summary.paths),
        "tier_counts": dict(sorted(tier_counts.items())),
        "counters": dict(summary.counters),
        "caps": dict(summary.caps),
        "paths_by_callsite": dict(summary.paths_by_callsite),
    }
    path = resolved_ws / "taint_summary.json"
    ablated = _ablated(ctx, STAGE_TAINT)
    if ablated:
        data["computed_status"] = summary.status
        data["status"] = "ablated"
        data["reason"] = f"ablated_by_request:{STAGE_TAINT}"
        data["ablated_by_request"] = True
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    if ablated:
        # Nothing was computed: skip the bounded sample export and the lead
        # view entirely (they are part of the mechanism being measured) and
        # record an ``ablated`` stage instead of a fabricated ``no_path``.
        stage: dict[str, Any] = ablated_payload(
            STAGE_TAINT,
            computed_status=summary.status,
            path_count=len(summary.paths),
            index_digest=summary.index_digest,
            taint_digest=summary.taint_digest,
        )
        evidence = None
        if resolved_record is not None:
            evidence = resolved_record(STAGE_TAINT, data, path)
        artifact = StageArtifact(
            stage_name=STAGE_TAINT,
            status="ablated",
            elapsed_seconds=time.monotonic() - started,
            input_digest=digest_payload({
                "index_digest": summary.index_digest,
                "taint_digest": summary.taint_digest,
            }),
            output_digest=digest_payload(data),
            payload=stage,
        )
        _register(ctx, artifact)
        return ProjectionOutcome(stage=stage, evidence=evidence, artifact=artifact)
    stage = {
        "status": summary.status,
        "reason": summary.reason,
        "truncated": summary.truncated,
        "path_count": len(summary.paths),
        "tier_counts": dict(sorted(tier_counts.items())),
        "index_digest": summary.index_digest,
        "taint_digest": summary.taint_digest,
    }
    # AUD-18 evidence sample: bounded (per-tier cap), never the full export.
    # A sample failure is fail-closed in the stage only -- the run itself and
    # the authoritative ``taint_summary.json`` must survive it.
    try:
        sample = build_taint_path_sample(summary)
        (resolved_ws / "taint_paths_sample.json").write_text(
            json.dumps(sample, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8", newline="\n",
        )
    except (OSError, TypeError, ValueError, KeyError) as exc:
        stage["sample_status"] = "failed"
        stage["sample_reason"] = f"{type(exc).__name__}: {exc}"[:200]
    # AUD-21 read-only lead view: the tier ``read`` fan-out is folded to sink
    # locations. It never edits ``summary.paths``; a triage failure is isolated
    # here exactly like the sample failure above.
    # AUD-23 read-only capacity annotation: source-text facts only. The index is
    # optional; without it the lead view stays unannotated and says so.
    capacity_index = None
    if source_dir is not None and summary.paths:
        try:
            from vulnagent.research.capacity_facts import build_capacity_facts

            capacity_index = build_capacity_facts(
                source_dir, {item.sink.file for item in summary.paths},
            )
        except (OSError, TypeError, ValueError, KeyError):
            capacity_index = None
    try:
        triage = triage_taint_paths(summary, capacity_index=capacity_index)
        (resolved_ws / "taint_leads.json").write_text(
            json.dumps(triage.to_dict(), ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8", newline="\n",
        )
        stage["lead_view"] = {
            "status": triage.status,
            "total_paths": triage.total_paths,
            "lead_path_count": triage.lead_path_count,
            "lead_location_count": triage.lead_location_count,
            "demoted_location_count": triage.demoted_location_count,
            "by_reason": dict(triage.by_reason or {}),
            "capacity": dict(triage.capacity or {}),
        }
    except (OSError, TypeError, ValueError, KeyError) as exc:
        stage["lead_status"] = "failed"
        stage["lead_reason"] = f"{type(exc).__name__}: {exc}"[:200]
    evidence = None
    if resolved_record is not None:
        evidence = resolved_record(STAGE_TAINT, data, path)
    artifact = StageArtifact(
        stage_name=STAGE_TAINT,
        status="executed",
        elapsed_seconds=time.monotonic() - started,
        input_digest=digest_payload({
            "index_digest": summary.index_digest,
            "taint_digest": summary.taint_digest,
        }),
        output_digest=digest_payload(data),
        payload=stage,
    )
    _register(ctx, artifact)
    return ProjectionOutcome(stage=stage, evidence=evidence, artifact=artifact)


def establish_pre_execution_hypotheses(
    program_index: Any,
    *,
    run_id: str,
    max_hypotheses: int = 8,
    ctx: DiscoveryContext | None = None,
    workspace: Path | None = None,
    record: RecordCallable | None = None,
) -> HypothesisOutcome:
    """Establish the bounded pre-execution candidate set (Stage C1).

    Built from ``ProgramIndex`` facts only, BEFORE any harness generation,
    build, seed or fuzz action. Each lead carries sink / input-control path /
    preconditions / expected observation / falsification / evidence refs /
    kept_unknown; it is a lead set, never a verdict.
    """
    started = time.monotonic()
    resolved_ws, resolved_record = _resolve(ctx, workspace, record)
    ablated = _ablated(ctx, STAGE_HYPOTHESES)
    if ablated:
        # Skip the mechanism itself: no ranking over call sites, no lead set.
        # The persisted object stays schema-compatible (an empty, explicitly
        # ablated set), so the ledger and decision trace still exist.
        hypothesis_set = PreExecutionHypothesisSet(
            hypotheses=(),
            source_snapshot_id=str(
                getattr(program_index, "source_snapshot_id", "") or ""),
            entries=tuple(getattr(program_index, "entry_api_names", ()) or ()),
            bounded_by=0,
            evidence_refs=(),
            kept_unknowns=(
                f"ablation:{STAGE_HYPOTHESES} was not computed for this run",
            ),
        )
    else:
        hypothesis_set = build_pre_execution_hypothesis_set(
            program_index, run_id=run_id, max_hypotheses=max_hypotheses,
            reachability=program_index.reachability,
        )
    payload = hypothesis_set.to_dict()
    if ablated:
        payload["ablated_by_request"] = True
    path = resolved_ws / "pre_execution_hypotheses.json"
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    stage: dict[str, Any] = (
        ablated_payload(
            STAGE_HYPOTHESES,
            hypothesis_count=0,
            index_digest=getattr(
                program_index.reachability, "index_digest", ""),
        )
        if ablated else payload
    )
    evidence = None
    if resolved_record is not None:
        evidence = resolved_record(STAGE_HYPOTHESES, stage, path)
    artifact = StageArtifact(
        stage_name=STAGE_HYPOTHESES,
        status="ablated" if ablated else "executed",
        elapsed_seconds=time.monotonic() - started,
        input_digest=digest_payload({
            "run_id": run_id,
            "index_digest": getattr(
                program_index.reachability, "index_digest", ""),
            "max_hypotheses": max_hypotheses,
        }),
        output_digest=digest_payload(stage),
        payload=stage,
    )
    _register(ctx, artifact)
    return HypothesisOutcome(
        hypotheses=hypothesis_set, stage=stage,
        evidence=evidence, artifact=artifact,
    )