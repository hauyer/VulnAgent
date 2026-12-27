"""Single-source Evidence fingerprint tests."""

from __future__ import annotations

import pytest

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.evidence.store import InMemoryEvidenceStore, evidence_fingerprint
from vulnagent.testlab import scan_record


def _evidence(**overrides: object) -> Evidence:
    payload: dict[str, object] = {
        "evidence_id": "ev-1",
        "task_id": "task-1",
        "evidence_type": EvidenceType.TOOL_RESULT,
        "source": "unit",
        "description": "evidence",
        "reliability": 0.5,
        "created_by": "unit",
        "data": {"value": 1},
    }
    payload.update(overrides)
    return Evidence(**payload)


def test_fingerprint_is_stable_and_content_sensitive() -> None:
    first = _evidence()
    second = _evidence(evidence_id="ev-2")
    digest = evidence_fingerprint(first)

    assert isinstance(digest, str) and len(digest) == 64
    assert evidence_fingerprint(first) == digest
    assert evidence_fingerprint(second) == digest

    for changed in (
        _evidence(data={"value": 2}),
        _evidence(artifact_path="artifacts/x.json"),
        _evidence(reliability=0.9),
    ):
        assert evidence_fingerprint(changed) != digest


def test_store_uses_the_same_fingerprint_and_rejects_id_reuse() -> None:
    store = InMemoryEvidenceStore()
    sealed = store.save(_evidence())
    assert store.save(_evidence(evidence_id="ev-3")) == sealed

    with pytest.raises(ValueError):
        store.save(_evidence(data={"value": 2}))


def test_scan_record_reuses_the_public_fingerprint() -> None:
    assert scan_record.evidence_fingerprint is evidence_fingerprint
