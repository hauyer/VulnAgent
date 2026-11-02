"""W2: evidence immutability, ReplayJob identity mismatch classification, and
read-side labeling of legacy records that lack identity hashes.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.evidence.store import InMemoryEvidenceStore
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import ReplayVerifier


def _ev(eid: str, data: dict) -> Evidence:
    return Evidence(
        evidence_id=eid, task_id="t", evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery", description="x", data=data,
        reliability=0.8, created_by="research.discovery",
    )


def test_same_evidence_id_with_different_content_raises():
    store = InMemoryEvidenceStore()
    store.save(_ev("ev-1", {"status": "prepared", "n": 1}))
    with pytest.raises(ValueError, match="immutable"):
        store.save(_ev("ev-1", {"status": "mutated", "n": 2}))


def test_same_evidence_id_same_content_is_idempotent():
    store = InMemoryEvidenceStore()
    first = store.save(_ev("ev-1", {"status": "prepared"}))
    second = store.save(_ev("ev-1", {"status": "prepared"}))
    assert first.evidence_id == second.evidence_id


def test_replay_job_identity_mismatch_is_classified_not_silently_rebuilt(tmp_path: Path):
    # Build a job, then tamper the input bytes on disk; the binding check must
    # refuse (fail-closed) rather than rebuild against swapped bytes.
    src = tmp_path / "libx.c"
    src.write_text("int x_parse(void*c,const void*b,int l){return 0;}\n", encoding="utf-8")
    inp = tmp_path / "crash.bin"
    inp.write_bytes(b"\x00\x11\x22")
    job = build_replay_job(
        discovery_run_id="run1", task_id="t", vulnerability_id="v1", target_id="t",
        vuln_sources=[str(src)], input_path=str(inp),
        expected_signature="heap-buffer-overflow",
    )
    cfg = job.to_replay_context_dict()
    verifier = ReplayVerifier.__new__(ReplayVerifier)  # only the static check
    # Matching -> None.
    assert ReplayVerifier._check_identity_binding(cfg, inp, [src]) is None
    # Tamper the input -> classified mismatch (NOT a silent rebuild).
    inp.write_bytes(b"\x99\x88\x77")
    err = ReplayVerifier._check_identity_binding(cfg, inp, [src])
    assert err is not None
    assert err[0] == "input_identity_mismatch"


def test_legacy_record_without_hashes_is_labeled_provenance_incomplete():
    old_ctx = {"vuln_sources": ["/x/libx.c"], "input_path": "/x/crash.bin",
               "expected_signature": "heap-buffer-overflow"}
    assert ReplayVerifier.classify_legacy_provenance(old_ctx) == "provenance_incomplete"
    # A modern ReplayJob context carries hashes -> identity_bound.
    modern = {"input_sha256": "ab" * 16, "vuln_sources_sha256": {"/x/libx.c": "cd" * 16}}
    assert ReplayVerifier.classify_legacy_provenance(modern) == "identity_bound"
    crash_manifest_context = {
        **modern, "from_crash_manifest": True, "build_id": "",
        "source_snapshot_id": "source-snapshot-1",
    }
    assert ReplayVerifier.classify_legacy_provenance(
        crash_manifest_context,
    ) == "provenance_incomplete"
    assert ReplayVerifier.classify_legacy_provenance({}) == "unknown"


def test_image_digest_probe_is_never_blank_and_never_fabricated():
    from vulnagent.research.run_identity import collect_image_digest
    # A non-existent image must degrade to "unavailable:..." rather than "".
    got = collect_image_digest("vulnagent/nonexistent-image-zzz:nosuchtag")
    assert got, "digest probe must never return an empty string"
    if not got.startswith("sha256:"):
        assert got.startswith("unavailable:"), got
