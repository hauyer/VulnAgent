"""Section 4-A: immutable ReplayJob + auto builder + fail-closed identity
binding tests.

The builder computes every on-disk SHA-256 itself; the ReplayVerifier
re-computes them before rebuilding and refuses (UNCERTAIN, never a verdict)
when the discovery-recorded input or source no longer matches disk.

Failure modes covered here:
  * missing input file on disk -> FileNotFoundError at build time (fail closed);
  * input tampered  -> UNCERTAIN, failure_classification=input_identity_mismatch;
  * source swapped  -> UNCERTAIN, failure_classification=source_identity_mismatch;
plus the builder/ReplayJob shape and a builder-produced happy path that
CONFIRMs (existing replay_verifier tests cover incomplete/env/no-repro modes).
"""

from __future__ import annotations

import asyncio
import dataclasses
from pathlib import Path

import pytest

from vulnagent.contracts import (
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.replay_job import (
    ReplayJob,
    sha256_hex_prefix,
)
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import (
    ReplayVerifier,
    RunOutcome,
)

ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "WRITE of size 1 at 0x6020000000f8 thread T0\n"
    "    #0 0x7ff in strcpy vuln.c:12:5\n"
    "ABORTING\n"
)


def _candidate(vuln_id: str = "cand-h-1") -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=vuln_id,
        task_id="t1",
        title="possible overflow",
        vulnerability_type="CWE-122",
        cwe_id="CWE-122",
        description="hypothesis",
        target_id="c119_strcpy",
        location=VulnerabilityLocation(file_path="vuln.c", function_name="strcpy"),
        source_agent="research.reflexion",
        source_type="research",
        confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=[],
    )


class _Compiles:
    def __init__(self) -> None:
        self.calls: list[list[Path]] = []

    def __call__(self, sources: list[Path], output_path: Path) -> CompileResult:
        self.calls.append(sources)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return CompileResult(compiled=True, binary_path=str(output_path))


class _Runs:
    def __init__(self, outcomes: dict[str, RunOutcome] | None = None) -> None:
        self.outcomes = outcomes or {}

    def __call__(self, binary: Path, input_path: Path, work_dir: Path) -> RunOutcome:
        key = binary.parent.name  # "vuln" | "fixed"
        return self.outcomes.get(key, RunOutcome(False, False, 0, ""))


def _make_target(tmp_path: Path):
    vuln = tmp_path / "vuln.c"
    fix = tmp_path / "fix.c"
    inp = tmp_path / "trigger.bin"
    vuln.write_text("int target(void) { return 0; }", encoding="utf-8")
    fix.write_text("int target(void) { return 42; }", encoding="utf-8")
    inp.write_bytes(b"\x41" * 40)
    return vuln, fix, inp


def _build_job(tmp_path: Path):
    vuln, fix, inp = _make_target(tmp_path)
    job = build_replay_job(
        discovery_run_id="run-discovery-001",
        task_id="t1",
        vulnerability_id="cand-h-1",
        target_id="c119_strcpy",
        vuln_sources=[str(vuln)],
        fixed_sources=[str(fix)],
        fixed_commit="c119-fix (local self-authored course case)",
        input_path=str(inp),
        expected_signature="heap-buffer-overflow",
        expected_location="vuln.c:12",
        expected_access="write",
        discovery_log_path="",
    )
    return job, vuln, fix, inp


# -- builder / ReplayJob shape ----------------------------------------------

class TestReplayJobBuilder:
    def test_fields_and_identity_hashes(self, tmp_path: Path) -> None:
        job, vuln, fix, inp = _build_job(tmp_path)
        assert isinstance(job, ReplayJob)
        assert job.replay_job_id.startswith("replay-job-")
        assert job.discovery_run_id == "run-discovery-001"
        assert job.task_id == "t1"
        assert job.vulnerability_id == "cand-h-1"
        assert job.target_id == "c119_strcpy"
        assert job.fixed_commit.startswith("c119-fix")
        # The builder computed the hashes itself, from disk.
        assert job.input_sha256 == sha256_hex_prefix(inp)
        assert job.vuln_sources_sha256 == {str(vuln): sha256_hex_prefix(vuln)}
        # section 4-D: fixed sources are identity-bound too.
        assert job.fixed_sources_sha256 == {str(fix): sha256_hex_prefix(fix)}
        assert job.expected_location == "vuln.c:12"
        assert job.expected_access == "write"
        assert job.build_flags  # default build identity recorded

    def test_context_dict_has_legacy_keys_and_identity_fields(self, tmp_path: Path) -> None:
        job, _, _, _ = _build_job(tmp_path)
        ctx = job.to_replay_context_dict()
        # legacy ReplayVerifier contract keys
        for key in (
            "vuln_sources", "fixed_sources", "input_path",
            "expected_signature", "fixed_commit",
        ):
            assert key in ctx
        # section 4-A identity fields
        for key in (
            "replay_job_id", "discovery_run_id", "input_sha256",
            "vuln_sources_sha256", "build_flags",
        ):
            assert key in ctx
        # section 4-D identity + root-cause corroboration fields
        for key in ("fixed_sources_sha256", "expected_access"):
            assert key in ctx
        assert ctx["vuln_sources"] == job.vuln_sources
        assert ctx["input_sha256"] == job.input_sha256
        assert ctx["fixed_sources_sha256"] == job.fixed_sources_sha256

    def test_job_is_immutable(self, tmp_path: Path) -> None:
        job, _, _, _ = _build_job(tmp_path)
        with pytest.raises(dataclasses.FrozenInstanceError):
            job.replay_job_id = "replay-job-tampered"  # type: misc

    def test_missing_input_file_fails_closed(self, tmp_path: Path) -> None:
        vuln = tmp_path / "vuln.c"
        vuln.write_text("int x;", encoding="utf-8")
        with pytest.raises(FileNotFoundError):
            build_replay_job(
                discovery_run_id="r1", task_id="t1", vulnerability_id="c1",
                target_id="c119", vuln_sources=[str(vuln)],
                input_path=str(tmp_path / "missing.bin"),
                expected_signature="heap-buffer-overflow",
            )

    def test_missing_vuln_source_fails_closed(self, tmp_path: Path) -> None:
        inp = tmp_path / "trigger.bin"
        inp.write_bytes(b"x")
        with pytest.raises(FileNotFoundError):
            build_replay_job(
                discovery_run_id="r1", task_id="t1", vulnerability_id="c1",
                target_id="c119", vuln_sources=[str(tmp_path / "nope.c")],
                input_path=str(inp),
                expected_signature="heap-buffer-overflow",
            )

    def test_empty_vuln_sources_rejected(self, tmp_path: Path) -> None:
        inp = tmp_path / "trigger.bin"
        inp.write_bytes(b"x")
        with pytest.raises(ValueError):
            build_replay_job(
                discovery_run_id="r1", task_id="t1", vulnerability_id="c1",
                target_id="c119", vuln_sources=[],
                input_path=str(inp), expected_signature="heap-buffer-overflow",
            )


# -- fail-closed identity binding inside ReplayVerifier ----------------------

def _run_verifier(cfg: dict, compiles=None, runs=None) -> VerificationResult:
    cand = _candidate()
    cand.metadata["replay_context"] = cfg
    verifier = ReplayVerifier(
        compile_fn=compiles or _Compiles(),
        run_fn=runs or _Runs(),
        work_root=Path("."),
    )
    context = VerificationContext(task_id="t1")
    return asyncio.run(verifier.verify(cand, context))


class TestIdentityBinding:
    def test_input_tampered_is_uncertain_input_mismatch(self, tmp_path: Path) -> None:
        job, _, _, inp = _build_job(tmp_path)
        # Swap the input AFTER discovery recorded its hash.
        inp.write_bytes(b"tampered-input-bytes")
        result = _run_verifier(job.to_replay_context_dict())
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "input_identity_mismatch"
        assert "input_tampered: recorded sha256 != on-disk sha256" in result.rationale

    def test_source_swapped_is_uncertain_source_mismatch(self, tmp_path: Path) -> None:
        job, vuln, _, _ = _build_job(tmp_path)
        # Swap the vulnerable source AFTER discovery recorded its hash.
        vuln.write_text("int target(void) { return 9; }  /* swapped */", encoding="utf-8")
        result = _run_verifier(job.to_replay_context_dict())
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "source_identity_mismatch"
        assert "source_tampered" in result.rationale

    def test_fixed_source_swapped_is_uncertain_fixed_mismatch(self, tmp_path: Path) -> None:
        """Section 4-D: the fixed tree recorded at discovery must not have
        been swapped before the independent fixed comparison."""
        job, _, fix, _ = _build_job(tmp_path)
        fix.write_text("int target(void) { return 9; }  /* swapped fixed */", encoding="utf-8")
        result = _run_verifier(job.to_replay_context_dict())
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "fixed_source_identity_mismatch"
        assert "fixed_source_tampered" in result.rationale

    def test_identity_mismatch_never_rebuilds(self, tmp_path: Path) -> None:
        """Fail-closed: no compile must happen when identity binding fails."""
        job, vuln, _, _ = _build_job(tmp_path)
        vuln.write_text("/* swapped */", encoding="utf-8")
        compiles = _Compiles()
        _run_verifier(job.to_replay_context_dict(), compiles=compiles)
        assert compiles.calls == []

    def test_builder_context_happy_path_confirms(self, tmp_path: Path) -> None:
        job, _, _, _ = _build_job(tmp_path)
        # R3 / P0-D: a genuine fix must ALSO keep normal functionality.  Inject a
        # hash-bound legal regression sample (the fixed binary still parses it),
        # so the fix-validity gate can credit the fix.
        legal = tmp_path / "legal.bin"
        legal.write_bytes(b"legal regression input")
        job = build_replay_job(
            discovery_run_id=job.discovery_run_id, task_id=job.task_id,
            vulnerability_id=job.vulnerability_id, target_id=job.target_id,
            vuln_sources=list(job.vuln_sources), fixed_sources=list(job.fixed_sources),
            fixed_commit=job.fixed_commit, input_path=job.input_path,
            expected_signature=job.expected_signature,
            expected_location=job.expected_location, expected_access=job.expected_access,
            discovery_log_path=job.discovery_log_path,
            legal_inputs=[str(legal)],
        )
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, "clean"),
        })
        result = _run_verifier(job.to_replay_context_dict(), runs=runs)
        assert result.status is VulnerabilityStatus.CONFIRMED
        assert result.metadata["replay"]["replayed_crash"] is True
        assert result.metadata["replay"]["fix_confirmed"] is True
        # independent run identity is recorded on the verdict.
        assert result.metadata["independent_run_id"]
        assert result.metadata["replay"]["independent_run_id"]

    def test_missing_input_without_recorded_hash_is_incomplete(self, tmp_path: Path) -> None:
        """input_path points at a file that no longer exists (and no recorded
        hash): the pre-existing incomplete gate applies."""
        job, _, _, inp = _build_job(tmp_path)
        inp.unlink()
        result = _run_verifier(job.to_replay_context_dict())
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert "incomplete" in result.rationale
