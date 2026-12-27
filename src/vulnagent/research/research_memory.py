"""Exact-identity research memory backed by the shared Evidence repository.

Only measured Harness-pair outcomes are eligible for reuse. This module does
not create a second database and does not infer vulnerability absence.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnagent.contracts import Evidence, EvidenceRepository, EvidenceType, TaskRepository


_SCHEMA = "research-memory/1"
_HEX_256 = re.compile(r"^[a-f0-9]{64}$")
_REQUIRED_FIELDS = (
    "target_name",
    "source_tree_sha256",
    "image_digest",
    "build_script_sha256",
    "coverage_build_script_sha256",
    "parent_harness_sha256",
    "candidate_harness_sha256",
    "corpus_sha256",
    "readonly_seed_corpus_sha256",
    "target_callsite_ids",
    "runner_identity",
    "round_seconds",
    "random_seed",
)
_REQUIRED_PRECONDITION_FIELDS = tuple(
    field for field in _REQUIRED_FIELDS
    if field != "candidate_harness_sha256"
)


@dataclass(frozen=True, slots=True)
class ResearchMemoryHit:
    """A prior measured result and the Evidence that supports it."""

    evidence_id: str
    task_id: str
    identity_sha256: str
    measurement: dict[str, Any]
    candidate_harness_source: str | None = None


class ResearchMemoryRepository:
    """Read and write narrow, exact-match memories through shared repositories."""

    def __init__(
        self,
        tasks: TaskRepository,
        evidence: EvidenceRepository,
        *,
        artifact_roots: tuple[Path, ...] = (),
    ) -> None:
        self._tasks = tasks
        self._evidence = evidence
        self._artifact_roots = tuple(Path(root).resolve() for root in artifact_roots)

    def _read_candidate_artifact(
        self,
        evidence: Evidence,
        memory: dict[str, Any],
    ) -> str | None:
        """Read a bounded candidate Harness artifact only from approved roots."""
        path_value = evidence.artifact_path
        identity = memory.get("identity")
        if not isinstance(path_value, str) or not isinstance(identity, dict):
            return None
        expected_hash = identity.get("candidate_harness_sha256")
        artifact = memory.get("candidate_harness_artifact")
        if (
            not isinstance(expected_hash, str)
            or not _HEX_256.fullmatch(expected_hash)
            or not isinstance(artifact, dict)
            or artifact.get("sha256") != expected_hash
            or type(artifact.get("size_bytes")) is not int
            or not 0 < artifact["size_bytes"] <= 256 * 1024
            or not self._artifact_roots
        ):
            return None
        try:
            path = Path(path_value).resolve(strict=True)
            if not any(path.is_relative_to(root) for root in self._artifact_roots):
                return None
            if not path.is_file() or path.stat().st_size != artifact["size_bytes"]:
                return None
            with path.open("rb") as stream:
                content = stream.read(256 * 1024 + 1)
        except (OSError, RuntimeError, ValueError):
            return None
        if (
            len(content) != artifact["size_bytes"]
            or len(content) > 256 * 1024
            or hashlib.sha256(content).hexdigest() != expected_hash
        ):
            return None
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return None

    @staticmethod
    def identity_sha256(identity: dict[str, Any]) -> str | None:
        """Return a stable key only when every reuse-critical identity is known."""
        if not isinstance(identity, dict) or any(
            field not in identity for field in _REQUIRED_FIELDS
        ):
            return None
        for field in (
            "source_tree_sha256", "build_script_sha256",
            "coverage_build_script_sha256", "parent_harness_sha256",
            "candidate_harness_sha256", "corpus_sha256",
            "readonly_seed_corpus_sha256",
        ):
            if not isinstance(identity.get(field), str) or not _HEX_256.fullmatch(
                identity[field]
            ):
                return None
        digest = identity.get("image_digest")
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            return None
        callsites = identity.get("target_callsite_ids")
        if not isinstance(callsites, list) or not callsites or any(
            not isinstance(item, str) or not item.strip() for item in callsites
        ):
            return None
        if not isinstance(identity.get("target_name"), str) or not identity["target_name"].strip():
            return None
        if not isinstance(identity.get("runner_identity"), dict) or not identity["runner_identity"]:
            return None
        for field in ("round_seconds", "random_seed"):
            if isinstance(identity.get(field), bool) or not isinstance(identity.get(field), int):
                return None
        try:
            encoded = json.dumps(
                identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                allow_nan=False,
            )
        except (TypeError, ValueError):
            return None
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @staticmethod
    def precondition_sha256(preconditions: dict[str, Any]) -> str | None:
        """Hash candidate-independent inputs before spending a model call."""
        if not isinstance(preconditions, dict) or any(
            field not in preconditions for field in _REQUIRED_PRECONDITION_FIELDS
        ):
            return None
        for field in (
            "source_tree_sha256", "build_script_sha256",
            "coverage_build_script_sha256", "parent_harness_sha256",
            "corpus_sha256", "readonly_seed_corpus_sha256",
        ):
            if not isinstance(preconditions.get(field), str) or not _HEX_256.fullmatch(
                preconditions[field]
            ):
                return None
        digest = preconditions.get("image_digest")
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            return None
        callsites = preconditions.get("target_callsite_ids")
        if not isinstance(callsites, list) or not callsites or any(
            not isinstance(item, str) or not item.strip() for item in callsites
        ):
            return None
        if not isinstance(preconditions.get("target_name"), str) or not preconditions["target_name"].strip():
            return None
        if not isinstance(preconditions.get("runner_identity"), dict) or not preconditions["runner_identity"]:
            return None
        for field in ("round_seconds", "random_seed"):
            if isinstance(preconditions.get(field), bool) or not isinstance(preconditions.get(field), int):
                return None
        try:
            encoded = json.dumps(
                preconditions, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            )
        except (TypeError, ValueError):
            return None
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @staticmethod
    def _is_measured_no_gain(item: Evidence, memory: Any) -> bool:
        if not isinstance(memory, dict):
            return False
        measurement = memory.get("measurement")
        provenance = memory.get("provenance")
        return bool(
            item.source == "research.memory"
            and item.created_by == "research.memory"
            and memory.get("schema") == _SCHEMA
            and memory.get("kind") == "harness_pair"
            and memory.get("outcome") == "no_net_target_coverage_gain"
            and isinstance(provenance, dict)
            and provenance.get("run_id")
            and isinstance(measurement, dict)
            and measurement.get("gained_functions") == []
            and measurement.get("lost_functions") == []
            and measurement.get("baseline_seconds") == measurement.get("candidate_seconds")
            and isinstance(measurement.get("baseline_seconds"), (int, float))
            and measurement.get("common_static_reachable_count", 0) > 0
            and measurement.get("baseline_crashes") == 0
            and measurement.get("candidate_crashes") == 0
        )

    def find_cached_candidate(
        self,
        preconditions: dict[str, Any],
    ) -> ResearchMemoryHit | None:
        """Reuse a prior no-gain Harness source under identical preconditions."""
        key = self.precondition_sha256(preconditions)
        if key is None:
            return None
        matches: list[Evidence] = []
        for task in self._tasks.list_tasks():
            for item in self._evidence.list_by_task(task.task_id):
                memory = item.data.get("research_memory")
                if not self._is_measured_no_gain(item, memory):
                    continue
                assert isinstance(memory, dict)
                source = memory.get("candidate_harness_source")
                identity = memory.get("identity")
                if (
                    memory.get("precondition_sha256") == key
                    and memory.get("preconditions") == preconditions
                    and isinstance(identity, dict)
                    and (
                        (
                            isinstance(source, str)
                            and source
                            and len(source.encode("utf-8")) <= 256 * 1024
                            and hashlib.sha256(source.encode("utf-8")).hexdigest()
                            == identity.get("candidate_harness_sha256")
                        )
                        or self._read_candidate_artifact(item, memory) is not None
                    )
                ):
                    matches.append(item)
        if not matches:
            return None
        source = max(matches, key=lambda item: (item.created_at, item.evidence_id))
        memory = source.data["research_memory"]
        measurement = memory.get("measurement")
        if not isinstance(measurement, dict):
            return None
        candidate_source = memory.get("candidate_harness_source")
        if not isinstance(candidate_source, str):
            candidate_source = self._read_candidate_artifact(source, memory)
        return ResearchMemoryHit(
            evidence_id=source.evidence_id,
            task_id=source.task_id,
            identity_sha256=str(memory.get("identity_sha256") or ""),
            measurement=dict(measurement),
            candidate_harness_source=candidate_source,
        )

    def find_no_gain(
        self,
        identity: dict[str, Any],
    ) -> ResearchMemoryHit | None:
        """Find an exact-identity no-gain measurement, failing closed on mismatch."""
        key = self.identity_sha256(identity)
        if key is None:
            return None
        matches: list[Evidence] = []
        for task in self._tasks.list_tasks():
            for item in self._evidence.list_by_task(task.task_id):
                memory = item.data.get("research_memory")
                if not self._is_measured_no_gain(item, memory):
                    continue
                assert isinstance(memory, dict)
                measurement = memory.get("measurement")
                if (
                    memory.get("identity_sha256") == key
                    and memory.get("identity") == identity
                    and isinstance(measurement, dict)
                    and measurement.get("baseline_seconds") >= identity["round_seconds"]
                ):
                    matches.append(item)
        if not matches:
            return None
        source = max(matches, key=lambda item: (item.created_at, item.evidence_id))
        memory = source.data["research_memory"]
        measurement = memory.get("measurement")
        if not isinstance(measurement, dict):
            return None
        return ResearchMemoryHit(
            evidence_id=source.evidence_id,
            task_id=source.task_id,
            identity_sha256=key,
            measurement=dict(measurement),
            candidate_harness_source=memory.get("candidate_harness_source"),
        )

    def remember_no_gain(
        self,
        *,
        task_id: str,
        run_id: str,
        target_id: str,
        identity: dict[str, Any],
        measurement: dict[str, Any],
        preconditions: dict[str, Any],
        candidate_harness_path: str | Path,
    ) -> Evidence | None:
        """Persist a measured no-gain result and reference its existing artifact."""
        key = self.identity_sha256(identity)
        precondition_key = self.precondition_sha256(preconditions)
        if (
            key is None
            or precondition_key is None
            or not self._artifact_roots
        ):
            return None
        try:
            artifact_path = Path(candidate_harness_path).resolve(strict=True)
            if not any(
                artifact_path.is_relative_to(root) for root in self._artifact_roots
            ) or not artifact_path.is_file():
                return None
            size_bytes = artifact_path.stat().st_size
            if not 0 < size_bytes <= 256 * 1024:
                return None
            artifact_hash = _sha256_file(artifact_path)
        except (OSError, RuntimeError, ValueError):
            return None
        if artifact_hash != identity.get("candidate_harness_sha256"):
            return None
        payload = {
            "schema": _SCHEMA,
            "kind": "harness_pair",
            "outcome": "no_net_target_coverage_gain",
            "identity_sha256": key,
            "identity": identity,
            "precondition_sha256": precondition_key,
            "preconditions": preconditions,
            "candidate_harness_artifact": {
                "sha256": artifact_hash,
                "size_bytes": size_bytes,
            },
            "measurement": measurement,
            "provenance": {
                "run_id": run_id,
                "target_id": target_id,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            "scope": "measured_harness_coverage_only; not evidence of vulnerability absence",
        }
        evidence = Evidence(
            evidence_id=f"ev-research-memory-{uuid.uuid4().hex}",
            task_id=task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.memory",
            description="Exact-identity Harness pair measured no net target coverage gain",
            artifact_path=str(artifact_path),
            data={"research_memory": payload},
            reliability=0.8,
            created_by="research.memory",
        )
        return self._evidence.save(evidence)


def _sha256_file(path: Path) -> str:
    """Hash an existing artifact with bounded memory use."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


__all__ = ["ResearchMemoryHit", "ResearchMemoryRepository"]
