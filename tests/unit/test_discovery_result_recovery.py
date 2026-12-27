"""Validation of bounded, Evidence-linked Discovery result receipts."""

from __future__ import annotations

import hashlib
import json

import pytest

from vulnagent.agent_runtime.fuzz_recovery import (
    DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA,
    restore_discovery_fuzz_result_checkpoint,
)
from vulnagent.contracts import Evidence, EvidenceType, FuzzResult


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _evidence(task_id: str, *, evidence_id: str = "ev-discovery") -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        task_id=task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="Persisted stage observation",
        data={"stage": "ingest", "status": "prepared"},
        reliability=0.8,
        created_by="research.discovery",
    )


def _receipt(
    result: FuzzResult,
    evidence: list[Evidence],
    *,
    checkpoint_id: str = "ev-checkpoint",
) -> Evidence:
    payload = {
        "schema": DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA,
        "task_id": result.task_id,
        "target_id": result.target_id,
        "run_id": result.metadata["run_id"],
        "result": result.model_dump(mode="json", exclude={"evidence"}),
        "evidence_refs": [
            {
                "evidence_id": item.evidence_id,
                "sha256": hashlib.sha256(_canonical_bytes(
                    item.model_dump(mode="json", exclude={"created_at"}),
                )).hexdigest(),
            }
            for item in evidence
        ],
    }
    return Evidence(
        evidence_id=checkpoint_id,
        task_id=result.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="Bounded completed Discovery result receipt",
        data={
            "schema": DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA,
            "status": "available",
            "stage": "fuzz_result_checkpoint",
            "task_id": result.task_id,
            "target_id": result.target_id,
            "run_id": result.metadata["run_id"],
            "result_sha256": hashlib.sha256(_canonical_bytes(payload)).hexdigest(),
            "result_payload": payload,
        },
        reliability=1.0,
        created_by="research.discovery",
    )


def test_discovery_result_receipt_restores_only_referenced_evidence() -> None:
    previous = _evidence("task-1")
    unrelated = _evidence("task-1", evidence_id="ev-unrelated")
    original = FuzzResult(
        task_id="task-1",
        target_id="target-1",
        executed=False,
        crashes=0,
        evidence=[previous],
        metadata={"run_id": "a" * 20, "reason": "prepared"},
    )
    checkpoint = _receipt(original, [previous])

    restored = restore_discovery_fuzz_result_checkpoint(
        checkpoint,
        task_id="task-1",
        target_id="target-1",
        run_id="a" * 20,
        evidence_by_id={
            previous.evidence_id: previous,
            unrelated.evidence_id: unrelated,
        },
    )

    assert restored.task_id == original.task_id
    assert restored.target_id == original.target_id
    assert restored.metadata == original.metadata
    assert [item.evidence_id for item in restored.evidence] == [
        previous.evidence_id, checkpoint.evidence_id,
    ]


def test_discovery_result_receipt_rejects_payload_tampering() -> None:
    previous = _evidence("task-1")
    original = FuzzResult(
        task_id="task-1", target_id="target-1", evidence=[previous],
        metadata={"run_id": "a" * 20},
    )
    checkpoint = _receipt(original, [previous])
    checkpoint.data["result_payload"]["result"]["crashes"] = 19

    with pytest.raises(ValueError, match="checkpoint_payload_digest_mismatch"):
        restore_discovery_fuzz_result_checkpoint(
            checkpoint,
            task_id="task-1",
            target_id="target-1",
            run_id="a" * 20,
            evidence_by_id={previous.evidence_id: previous},
        )


def test_discovery_result_receipt_rejects_changed_linked_evidence() -> None:
    previous = _evidence("task-1")
    original = FuzzResult(
        task_id="task-1", target_id="target-1", evidence=[previous],
        metadata={"run_id": "a" * 20},
    )
    checkpoint = _receipt(original, [previous])
    changed = previous.model_copy(deep=True)
    changed.data["status"] = "changed"

    with pytest.raises(ValueError, match="referenced_evidence_digest_mismatch"):
        restore_discovery_fuzz_result_checkpoint(
            checkpoint,
            task_id="task-1",
            target_id="target-1",
            run_id="a" * 20,
            evidence_by_id={previous.evidence_id: changed},
        )


def test_discovery_result_receipt_rejects_identity_and_size_mismatch() -> None:
    previous = _evidence("task-1")
    original = FuzzResult(
        task_id="task-1", target_id="target-1", evidence=[previous],
        metadata={"run_id": "a" * 20},
    )
    checkpoint = _receipt(original, [previous])
    with pytest.raises(ValueError, match="checkpoint_identity_mismatch"):
        restore_discovery_fuzz_result_checkpoint(
            checkpoint,
            task_id="task-1",
            target_id="another-target",
            run_id="a" * 20,
            evidence_by_id={previous.evidence_id: previous},
        )

    large = FuzzResult(
        task_id="task-1", target_id="target-1", evidence=[previous],
        metadata={"run_id": "a" * 20, "large": "x" * 1_000_100},
    )
    oversized_receipt = _receipt(large, [previous])
    with pytest.raises(ValueError, match="checkpoint_payload_size_limit"):
        restore_discovery_fuzz_result_checkpoint(
            oversized_receipt,
            task_id="task-1",
            target_id="target-1",
            run_id="a" * 20,
            evidence_by_id={previous.evidence_id: previous},
        )
