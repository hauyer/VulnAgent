"""Stage 4: a dynamic CONFIRMED needs an execution certificate recomputed from disk.

Every case here attacks the gate the same way a false positive would: by
claiming a confirmation whose supporting bytes are missing, tampered with, or
too weak (single reproduction). All of them must end in ``UNCERTAIN`` with the
reasons recorded -- never a silent pass.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

import pytest

from vulnagent.contracts import (
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier

ASAN_LOG = """\
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000d0
    #0 0x4f1a23 in tinygltf::TinyGLTF::LoadFromString /src/tinygltf/tiny_gltf.h:7100:17
    #1 0x4f2b11 in LLVMFuzzerTestOneInput /src/fuzz_gltf.cc:42:3
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/tinygltf/tiny_gltf.h:7100:17
"""


class _ConfirmedBase:
    """Stand-in rule layer that always CONFIRMs (the gate must stop it)."""

    async def verify(self, candidate, context):  # noqa: ANN001 - protocol shape
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.CONFIRMED,
            confidence=0.9,
            rationale="rule layer confirmed",
            evidence_ids=["ev-static"],
            metadata={},
        )


class _ConfirmedReplay:
    """Stand-in independent replay that CONFIRMs with the given metadata."""

    def __init__(self, metadata: dict[str, Any]) -> None:
        self._metadata = metadata

    async def verify(self, candidate, context):  # noqa: ANN001 - protocol shape
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.CONFIRMED,
            confidence=0.8,
            rationale="independent replay reproduced the fault",
            evidence_ids=["ev-replay"],
            metadata=dict(self._metadata),
        )


def _candidate(**metadata: Any) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="cand-1",
        task_id="task-1",
        title="heap overflow in LoadFromString",
        vulnerability_type="memory_corruption",
        description="attacker controlled gltf buffer",
        target_id="target-1",
        location=VulnerabilityLocation(file_path="tiny_gltf.h", line_start=7100),
        source_agent="fuzz",
        source_type="dynamic",
        confidence=0.7,
        metadata={
            "replay_context": {"image": "n132/arvo:42123-vul"},
            "root_cause_key": "tinygltf::heap-buffer-overflow::LoadFromString",
            "poc_provenance": "campaign_crash",
            **metadata,
        },
    )


def _context() -> VerificationContext:
    return VerificationContext(task_id="task-1", metadata={})


def _manifest(work: Path, **overrides: Any) -> dict[str, Any]:
    poc = work / "poc.bin"
    poc.write_bytes(b"glTF\x02\x00\x00\x00payload")
    log = work / "reproduce.log"
    log.write_text(ASAN_LOG, encoding="utf-8")
    manifest: dict[str, Any] = {
        "poc_path": str(poc),
        "poc_sha256": hashlib.sha256(poc.read_bytes()).hexdigest(),
        "exit_code": 1,
        "fix_exit_code": 0,
        "judge_exit_code": 0,
        "repro_count": 2,
        "image_identity": {
            "digest": "sha256:" + "a" * 64,
            "fix_digest": "sha256:" + "b" * 64,
        },
    }
    manifest.update(overrides)
    return {
        "sealed_image": manifest,
        "generated_evidence": [
            {
                "evidence_id": "ev-replay",
                "artifact_path": str(log),
                "data": {"sha256": hashlib.sha256(log.read_bytes()).hexdigest()},
            },
        ],
    }


def _run(metadata: dict[str, Any]) -> VerificationResult:
    verifier = ReplayBackedVerifier(
        base=_ConfirmedBase(),
        replay=_ConfirmedReplay(metadata),
        require_execution_certificate=True,
    )
    return asyncio.run(verifier.verify(_candidate(), _context()))


def _assert_downgraded(result: VerificationResult, needle: str) -> None:
    assert result.status == VulnerabilityStatus.UNCERTAIN, result.metadata
    assert result.metadata["certificate_verified"] is False
    assert result.metadata["certificate_downgraded"] is True
    reasons = " | ".join(result.metadata["certificate_reasons"])
    assert needle in reasons, reasons


def test_missing_build_identity_is_uncertain(tmp_path: Path) -> None:
    result = _run(_manifest(tmp_path, image_identity={}))
    _assert_downgraded(result, "vuln_build_sha256")


def test_tampered_poc_is_uncertain(tmp_path: Path) -> None:
    metadata = _manifest(tmp_path)
    # Flip one byte after the manifest captured the bytes.
    (tmp_path / "poc.bin").write_bytes(b"glTF\x02\x00\x00\x00payloaE")
    result = _run(metadata)
    _assert_downgraded(result, "poc_sha256 mismatch")


def test_tampered_sanitizer_log_is_uncertain(tmp_path: Path) -> None:
    metadata = _manifest(tmp_path)
    (tmp_path / "reproduce.log").write_text("nothing to see\n", encoding="utf-8")
    result = _run(metadata)
    _assert_downgraded(result, "sanitizer_report")


def test_single_reproduction_is_uncertain(tmp_path: Path) -> None:
    result = _run(_manifest(tmp_path, repro_count=1))
    _assert_downgraded(result, "repro_count")


def test_dirty_fix_build_is_uncertain(tmp_path: Path) -> None:
    result = _run(_manifest(tmp_path, fix_exit_code=1))
    _assert_downgraded(result, "fix_exit_code")


def test_complete_certificate_keeps_confirmed(tmp_path: Path) -> None:
    result = _run(_manifest(tmp_path))
    assert result.status == VulnerabilityStatus.CONFIRMED, (
        result.metadata.get("certificate_reasons")
    )
    assert result.metadata["certificate_verified"] is True
    assert result.metadata["certificate_schema"] == "execution-certificate/1"
    cert = result.metadata["execution_certificate"]
    assert cert["vuln_build_sha256"] == "a" * 64
    assert cert["repro_count"] == 2


def test_gate_is_off_by_default_so_component_tests_are_unaffected(tmp_path: Path) -> None:
    verifier = ReplayBackedVerifier(
        base=_ConfirmedBase(),
        replay=_ConfirmedReplay({}),
    )
    result = asyncio.run(verifier.verify(_candidate(), _context()))
    assert result.status == VulnerabilityStatus.CONFIRMED
    assert "certificate_verified" not in result.metadata