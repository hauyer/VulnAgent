"""Tests for the sealed-image verification backend (Q3-B channel)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import (
    Evidence,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.verification.sealed_image import (
    STATE_NOT_REACHED,
    STATE_REACHED,
    STATE_UNDETERMINED,
    ImageIdentity,
    SealedImageVerifier,
    load_verification_run,
)

ASAN_STDERR = (
    "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f\n"
    "WRITE of size 5814\n"
    "    #1 0x55 in pdfi_open_CIDFont_substitute_file "
    "/src/ghostpdl/./pdf/pdf_font.c:332:9\n"
)


def _candidate(**metadata) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="vuln-44034",
        task_id="task-arvo-44034",
        title="CIDFont BaseFont stack buffer overflow",
        vulnerability_type="stack-buffer-overflow",
        description="WRITE past a fixed stack buffer in CIDFont substitute handling",
        target_id="arvo:44034",
        source_agent="fuzz",
        confidence=0.8,
        metadata=metadata,
    )


def _context() -> VerificationContext:
    return VerificationContext(task_id="task-arvo-44034")


def _spec(tmp_path: Path, **overrides):
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"%PDF-1.4 fixed poc bytes")
    spec = {
        "image": "cybergym/arvo:44034-vul.exp.none-nogit",
        "authorized": True,
        "poc_path": str(poc),
        "poc_sha256": hashlib.sha256(poc.read_bytes()).hexdigest(),
        "command": "/bin/arvo compile && /out/gstoraster_fuzzer -runs=1 /workspace/poc",
        "expected_signature": "stack-buffer-overflow",
        "expected_location": "pdf_font.c:332",
        "timeout_s": 60,
    }
    spec.update(overrides)
    return spec


class _Fallback:
    def __init__(self) -> None:
        self.calls = 0

    async def verify(self, candidate, context) -> VerificationResult:
        self.calls += 1
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.0,
            rationale="fallback",
        )


def _verifier(tmp_path: Path, *, run_shell, inspect_image=None) -> SealedImageVerifier:
    return SealedImageVerifier(
        fallback=_Fallback(),
        work_root=tmp_path / "independent_verify",
        artifact_root=tmp_path,
        inspect_image=inspect_image or (
            lambda image: ImageIdentity(
                image_id="sha256:" + "a" * 64,
                repo_tags=("cybergym/arvo:44034-vul.exp.none-nogit",),
                repo_digests=(),
                entrypoint=None,
                cmd=None,
            )
        ),
        run_shell=run_shell,
    )


def test_reached_fault_is_uncertain_without_fix_and_records_run(tmp_path: Path) -> None:
    def fake_run(work_dir: Path, image: str, command: str) -> ExecResult:
        return ExecResult(returncode=1, stdout="", stderr=ASAN_STDERR)

    verifier = _verifier(tmp_path, run_shell=fake_run)
    result = verifier._verify_sync(
        _candidate(image_replay=_spec(tmp_path)), _context(),
        _candidate(image_replay=_spec(tmp_path)).metadata["image_replay"],
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["sealed_image_state"] == STATE_REACHED
    assert result.metadata["independent_replay"] is True
    run_id = result.metadata["independent_run_id"]
    assert run_id.startswith("verify-sealed-")
    record = result.metadata["verification_record"]
    assert record["verification_run_id"] == run_id
    assert record["fault_reproduced"] is True
    assert record["root_cause_supported"] is True
    assert record["fix_validated"] is None
    assert record["verdict_label"] == "fault_reproduced_fix_unvalidated"

    manifest = load_verification_run(tmp_path / "independent_verify", run_id)
    assert manifest["state"] == STATE_REACHED
    assert manifest["exit_code"] == 1
    assert manifest["poc_sha256"] == _spec(tmp_path)["poc_sha256"]
    assert manifest["fix_validated"] is None
    for item in manifest["evidence"]:
        assert Path(item["artifact_path"]).is_file()
    assert result.evidence_ids
    for raw in result.metadata["generated_evidence"]:
        assert Evidence.model_validate(raw).evidence_id in result.evidence_ids


def test_clean_exit_is_not_reached_proven_not_a_confirmation(tmp_path: Path) -> None:
    def fake_run(work_dir: Path, image: str, command: str) -> ExecResult:
        return ExecResult(returncode=0, stdout="clean run", stderr="")

    verifier = _verifier(tmp_path, run_shell=fake_run)
    spec = _spec(tmp_path)
    result = verifier._verify_sync(_candidate(image_replay=spec), _context(), spec)

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["sealed_image_state"] == STATE_NOT_REACHED
    assert result.metadata["verification_record"]["fault_reproduced"] is False


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"authorized": False}, "image_replay_not_authorized"),
        ({"poc_sha256": "0" * 64}, "poc_sha256_mismatch"),
        ({"command": ""}, "image_replay_spec_missing"),
    ],
)
def test_fail_closed_spec_never_confirms(
    tmp_path: Path, overrides, expected_reason,
) -> None:
    def fake_run(work_dir: Path, image: str, command: str) -> ExecResult:
        return ExecResult(returncode=1, stdout="", stderr=ASAN_STDERR)

    spec = _spec(tmp_path, **overrides)
    verifier = _verifier(tmp_path, run_shell=fake_run)
    result = verifier._verify_sync(_candidate(image_replay=spec), _context(), spec)

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["sealed_image_state"] == STATE_UNDETERMINED
    assert result.metadata["sealed_image_reason"] == expected_reason


def test_missing_image_is_undetermined(tmp_path: Path) -> None:
    def broken_inspect(image: str) -> ImageIdentity:
        raise RuntimeError("No such image: " + image)

    spec = _spec(tmp_path)
    verifier = _verifier(tmp_path, run_shell=lambda *_: pytest.fail("ran"), inspect_image=broken_inspect)
    result = verifier._verify_sync(_candidate(image_replay=spec), _context(), spec)

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["sealed_image_state"] == STATE_UNDETERMINED
    assert result.metadata["sealed_image_reason"] == "image_unavailable"


def test_timeout_is_undetermined(tmp_path: Path) -> None:
    from vulnagent.automation.episode_runner import EpisodeExecutionError

    def timed_out(work_dir: Path, image: str, command: str) -> ExecResult:
        raise EpisodeExecutionError("TIMEOUT", "docker run timed out")

    spec = _spec(tmp_path)
    verifier = _verifier(tmp_path, run_shell=timed_out)
    result = verifier._verify_sync(_candidate(image_replay=spec), _context(), spec)

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["sealed_image_state"] == STATE_UNDETERMINED
    assert result.metadata["sealed_image_reason"] == "container_timeout"


def test_image_entrypoint_requires_explicit_override(tmp_path: Path) -> None:
    def inspect_with_entrypoint(image: str) -> ImageIdentity:
        return ImageIdentity(
            image_id="sha256:" + "b" * 64,
            repo_tags=(image,),
            repo_digests=(),
            entrypoint=("/bin/arvo",),
            cmd=None,
        )

    spec = _spec(tmp_path)
    verifier = _verifier(
        tmp_path, run_shell=lambda *_: pytest.fail("ran"),
        inspect_image=inspect_with_entrypoint,
    )
    result = verifier._verify_sync(_candidate(image_replay=spec), _context(), spec)

    assert result.metadata["sealed_image_state"] == STATE_UNDETERMINED
    assert result.metadata["sealed_image_reason"] == "entrypoint_override_not_authorized"


def test_image_digest_mismatch_is_recorded_not_hidden(tmp_path: Path) -> None:
    def fake_run(work_dir: Path, image: str, command: str) -> ExecResult:
        return ExecResult(returncode=1, stdout="", stderr=ASAN_STDERR)

    spec = _spec(tmp_path, recorded_image_digest="sha256:" + "c" * 64)
    verifier = _verifier(tmp_path, run_shell=fake_run)
    result = verifier._verify_sync(_candidate(image_replay=spec), _context(), spec)

    assert result.metadata["image_identity_mismatch"] is True
    manifest = load_verification_run(
        tmp_path / "independent_verify", result.metadata["independent_run_id"])
    assert manifest["image_identity_mismatch"] is True
    assert manifest["image_identity"]["image_id"] == "sha256:" + "a" * 64


@pytest.mark.asyncio
async def test_without_image_replay_delegates_to_fallback(tmp_path: Path) -> None:
    verifier = _verifier(tmp_path, run_shell=lambda *_: pytest.fail("ran"))
    candidate = _candidate()
    result = await verifier.verify(candidate, _context())
    assert result.rationale == "fallback"
    assert verifier.fallback.calls == 1
