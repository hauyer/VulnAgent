"""Stage ``ingest``: target ingestion plus immutable source-snapshot identity.

Extracted verbatim from ``DiscoveryAgent._discover`` (station 4.1). The body of
this stage is the code that previously sat between the run-workspace admission
and the ``ProgramIndex`` build, so behaviour is byte-for-byte the same: it
writes ``source_tree_identity.json`` atomically, records the same two evidence
events in the same order, and returns the same objects to the caller.

What changed is only the boundary: the stage now reports a :class:`StageArtifact`
so a caller (and the ablation machinery) can tell an executed ingest from a
skipped or failed one.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vulnagent.automation.stages.contracts import StageArtifact, digest_payload
from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.automation.longhaul_campaign import directory_sha256
from vulnagent.research.run_identity import (
    collect_target_identity,
    collect_vuln_source_snapshot,
)

__all__ = ["IngestOutcome", "prepare_ingest", "STAGE_NAME"]

STAGE_NAME = "ingest"

RecordCallable = Callable[..., Any]


@dataclass(frozen=True, slots=True)
class IngestOutcome:
    """Objects the rest of ``_discover`` consumes after ingestion."""

    ingest: Any
    spec: Any
    src_dir: Path
    source_tree_sha256: str | None
    source_snapshot: dict[str, Any]
    source_tree_identity: dict[str, Any]
    target_identity: dict[str, Any]
    stage_payload: dict[str, Any]
    artifact: StageArtifact


def prepare_ingest(
    *,
    request: Any,
    workspace: Path,
    metadata: dict[str, Any],
    stages: dict[str, Any],
    record: RecordCallable,
) -> IngestOutcome:
    """Ingest the target and freeze its source identity.

    Args:
        request: the ``FuzzRequest`` being executed (only ``target_path`` and
            ``metadata["source_archive"]`` are read).
        workspace: the run workspace (``<run_dir>/workspace``).
        metadata: ``request.metadata`` (kept as a parameter so the stage cannot
            reach back into the request for extra keys).
        stages: the shared ``stages`` mapping written into the run report.
        record: the caller's evidence recorder; called twice, in the historical
            order, so evidence ids and ordering are unchanged.
    """
    started = time.monotonic()
    ingest = TargetIngestor(workspace_root=workspace).ingest(request.target_path)
    spec = ingest.spec
    src_dir = workspace / "src"
    source_tree_sha256 = directory_sha256(src_dir)
    source_snapshot = collect_vuln_source_snapshot(src_dir)
    source_tree_identity = {
        "schema": "source-tree-identity/2",
        "status": "available" if source_tree_sha256 else "unavailable",
        "source_snapshot_id": str(spec.source_snapshot_id or ""),
        "source_tree_sha256": source_tree_sha256 or None,
        # Build-phase vuln-source anchor: per-file sha256, fail-closed.
        "files_status": str(source_snapshot["status"]),
        "files_reason": str(source_snapshot["reason"]),
        "file_count": int(source_snapshot["file_count"]),
        "files_sha256": dict(source_snapshot["files"]),
    }
    source_tree_identity_path = workspace / "source_tree_identity.json"
    source_tree_identity_tmp = source_tree_identity_path.with_name(
        ".source_tree_identity.json.tmp",
    )
    source_tree_identity_tmp.write_text(
        json.dumps(
            source_tree_identity,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    source_tree_identity_tmp.replace(source_tree_identity_path)
    record(
        "source_tree_identity",
        source_tree_identity,
        source_tree_identity_path,
    )
    target_identity = collect_target_identity(
        request.target_path,
        source_archive=metadata.get("source_archive"),
    )
    stage_payload = {
        "ok": True,
        "status": "prepared",
        "name": spec.name,
        "registry_entries": len(ingest.registry),
        "source_snapshot_id": spec.source_snapshot_id,
    }
    stages[STAGE_NAME] = stage_payload
    record(STAGE_NAME, stage_payload)
    artifact = StageArtifact(
        stage_name=STAGE_NAME,
        status="executed",
        elapsed_seconds=time.monotonic() - started,
        input_digest=digest_payload({
            "target_path": str(request.target_path),
            "source_archive": metadata.get("source_archive"),
        }),
        output_digest=digest_payload({
            "source_snapshot_id": source_tree_identity["source_snapshot_id"],
            "source_tree_sha256": source_tree_identity["source_tree_sha256"],
            "file_count": source_tree_identity["file_count"],
        }),
        payload=stage_payload,
    )
    return IngestOutcome(
        ingest=ingest,
        spec=spec,
        src_dir=src_dir,
        source_tree_sha256=source_tree_sha256,
        source_snapshot=source_snapshot,
        source_tree_identity=source_tree_identity,
        target_identity=target_identity,
        stage_payload=stage_payload,
        artifact=artifact,
    )