"""Station 4.1: the extracted ``ingest`` stage keeps its historical contract.

These tests pin three things the strangler refactor must not break:
the stage writes the same identity files, it records the same two evidence
events in the same order, and its :class:`StageArtifact` can never be mistaken
for an executed stage when it is not one.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.stages import ingest as ingest_stage
from vulnagent.automation.stages.contracts import StageArtifact, digest_payload


def test_stage_artifact_rejects_unknown_status() -> None:
    with pytest.raises(ValueError, match="unknown stage status"):
        StageArtifact(
            stage_name="ingest", status="ok", elapsed_seconds=0.0,
            input_digest="a", output_digest="b",
        )
    with pytest.raises(ValueError, match="negative"):
        StageArtifact(
            stage_name="ingest", status="executed", elapsed_seconds=-1.0,
            input_digest="a", output_digest="b",
        )


def test_digest_payload_is_order_insensitive() -> None:
    assert digest_payload({"a": 1, "b": 2}) == digest_payload({"b": 2, "a": 1})
    assert digest_payload({"a": 1}) != digest_payload({"a": 2})


def test_prepare_ingest_records_identity_then_stage(tmp_path: Path, monkeypatch) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "src").mkdir(parents=True)
    events: list[tuple[str, dict, Path | None]] = []

    def record(stage: str, data: dict, path: Path | None = None, **_kwargs) -> None:
        events.append((stage, data, path))

    spec = SimpleNamespace(name="demo-target", source_snapshot_id="snap-1")
    fake_ingest = SimpleNamespace(spec=spec, registry={"a": 1, "b": 2})
    monkeypatch.setattr(
        ingest_stage, "TargetIngestor",
        lambda **_kwargs: SimpleNamespace(ingest=lambda _path: fake_ingest),
    )
    monkeypatch.setattr(ingest_stage, "directory_sha256", lambda _p: "f" * 64)
    monkeypatch.setattr(
        ingest_stage, "collect_vuln_source_snapshot",
        lambda _p: {
            "status": "available", "reason": "", "file_count": 1,
            "files": {"src/a.c": "e" * 64},
        },
    )
    monkeypatch.setattr(
        ingest_stage, "collect_target_identity",
        lambda _p, source_archive=None: {"status": "available", "source_archive": source_archive},
    )

    stages: dict = {}
    outcome = ingest_stage.prepare_ingest(
        request=SimpleNamespace(target_path=str(tmp_path / "target")),
        workspace=workspace,
        metadata={"source_archive": "demo.tar"},
        stages=stages,
        record=record,
    )

    # Evidence order is unchanged: identity first, then the stage event.
    assert [stage for stage, _data, _path in events] == ["source_tree_identity", "ingest"]
    assert events[0][2] == workspace / "source_tree_identity.json"
    assert (workspace / "source_tree_identity.json").is_file()
    assert stages["ingest"]["registry_entries"] == 2
    assert stages["ingest"]["source_snapshot_id"] == "snap-1"
    assert outcome.source_tree_sha256 == "f" * 64
    assert outcome.source_snapshot["file_count"] == 1
    assert outcome.target_identity["source_archive"] == "demo.tar"

    artifact = outcome.artifact
    assert isinstance(artifact, StageArtifact)
    assert artifact.status == "executed"
    assert len(artifact.input_digest) == 64
    assert len(artifact.output_digest) == 64
    # An executed stage carries the same payload it recorded, not a summary.
    assert artifact.payload == stages["ingest"]