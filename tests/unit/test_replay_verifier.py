"""P0-3 / section 4-D: independent second-execution verifier tests.

The compile/run backends are injected, so these tests pin the verdict
semantics: reproduction + root-cause corroboration (CWE compatibility AND a
discovery-bound read/write class / callsite frame actually observed) +
fixed-build comparison.  Section 4-D: CONFIRMED requires all of
fault_reproduced / root_cause_supported / fix_validated; a reproduced fault
whose fix is missing / failed / still crashes is UNCERTAIN, never CONFIRMED.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.replay_verifier import (
    ReplayComparison,
    ReplayVerifier,
    RunOutcome,
    _build_crash_lifecycle,
    detect_signature,
)
from vulnagent.verification.verification_record import VerificationRecord


_WORK_ROOT: Path | None = None


@pytest.fixture(autouse=True)
def _isolated_replay_work_root(tmp_path: Path) -> None:
    """Point replay scratch at pytest's out-of-worktree tmp root."""
    global _WORK_ROOT
    _WORK_ROOT = tmp_path


def _candidate(vuln_id: str = "cand-h-1", cwe: str = "CWE-122") -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=vuln_id,
        task_id="t1",
        title="possible overflow",
        vulnerability_type=cwe,
        cwe_id=cwe,
        description="hypothesis",
        target_id="c119_strcpy",
        location=VulnerabilityLocation(file_path="vuln.c", function_name="strcpy"),
        source_agent="research.reflexion",
        source_type="research",
        confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=[],
    )


def _ok_compile(binary: Path) -> CompileResult:
    return CompileResult(compiled=True, binary_path=str(binary))


class _Compiles:
    def __init__(self) -> None:
        self.calls: list[list[Path]] = []

    def __call__(self, sources: list[Path], output_path: Path) -> CompileResult:
        self.calls.append(sources)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return _ok_compile(output_path)


class _CompilesFixedFail:
    """Compiles the vuln target, fails the fixed build."""

    def __init__(self) -> None:
        self.calls: list[list[Path]] = []

    def __call__(self, sources: list[Path], output_path: Path) -> CompileResult:
        self.calls.append(sources)
        if output_path.parent.name == "fixed":
            return CompileResult(compiled=False, reason="fixed sources do not compile")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return _ok_compile(output_path)


class _Runs:
    def __init__(self, outcomes: dict[str, RunOutcome] | None = None) -> None:
        self.outcomes = outcomes or {}
        self.calls: list[Path] = []

    def __call__(self, binary: Path, input_path: Path, work_dir: Path) -> RunOutcome:
        self.calls.append(binary)
        key = binary.parent.name  # "vuln" | "fixed"
        return self.outcomes.get(key, RunOutcome(False, False, 0, ""))


# Symbolicated ASAN crash: WRITE access class + the callsite frame at the
# expected line, mirroring the c119 strcpy teaching case.
ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "WRITE of size 1 at 0x6020000000f8 thread T0\n"
    "    #0 0x7ff in strcpy vuln.c:12:5\n"
    "ABORTING\n"
)
ASAN_UAF = (
    "==ERROR: AddressSanitizer: heap-use-after-free on address 0x...\n"
    "READ of size 1 at 0x...\n"
    "ABORTING\n"
)

# Real libFuzzer+UBSan output (uavs3d): UBSan catches the null deref at
# parser.c:1416 BEFORE the SEGV, and libFuzzer's handler exits with code 1
# (never 139).  There is deliberately NO "SEGV on unknown address" string.
UBSAN_NULL_CRASH = (
    "/workspace/src/source/decoder/parser.c:1416:11: runtime error: "
    "applying zero offset to null pointer\n"
    "    #0 0x6210ec4529dc in lbac_refill2 "
    "/workspace/src/source/decoder/parser.c:1416:11\n"
    "    #1 0x6210ec4529dc in lbac_dec_bin_inline "
    "/workspace/src/source/decoder/parser.c:1460:21\n"
    "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
    "/workspace/src/source/decoder/parser.c:1416:11\n"
)

# A UBSan marker present but with a check phrase we do not explicitly map.
UBSAN_UNKNOWN_CHECK = (
    "/workspace/src/source/decoder/parser.c:1:1: runtime error: "
    "some-unmodeled-ubsan-check: foo bar\n"
    "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
    "/workspace/src/source/decoder/parser.c:1:1\n"
)


def _verify(
    *,
    candidate: VulnerabilityCandidate,
    cfg: dict,
    compiles: _Compiles | None = None,
    runs: _Runs | None = None,
    context: VerificationContext | None = None,
) -> VerificationContext | None:
    if context is None:
        context = VerificationContext(task_id="t1", metadata={"replay_config": cfg})
    verifier = ReplayVerifier(
        compile_fn=compiles or _Compiles(),
        run_fn=runs or _Runs(),
        work_root=_WORK_ROOT,
    )
    return asyncio.run(verifier.verify(candidate, context))


class TestDetectSignatureBasics:
    def test_known_signatures(self) -> None:
        assert detect_signature(ASAN_CRASH)[0] == "heap-buffer-overflow"
        assert detect_signature(ASAN_CRASH)[1] == "CWE-122"
        assert detect_signature(ASAN_UAF)[0] == "heap-use-after-free"
        assert detect_signature("clean stderr") is None


def test_crash_lifecycle_does_not_claim_minimized_sample_replay() -> None:
    candidate = _candidate()
    candidate.metadata = {
        "crash_lifecycle": {
            "schema": "crash-lifecycle/1",
            "stages": {
                "raw_sample": {
                    "status": "sealed",
                    "input_sha256": "a" * 64,
                    "input_evidence_id": "ev-raw",
                },
                "dedup": {"status": "cluster_representative", "key": "crash-root-v1:" + "b" * 64},
                "minimization": {
                    "status": "verified",
                    "minimized_input_sha256": "c" * 64,
                    "evidence_id": "ev-minimized",
                },
            },
        },
        "replay_context": {
            "input_sha256": "a" * 64,
            "replay_job_id": "replay-job-1",
            "fixed_sources": ["fixed.c"],
            "fixed_commit": "fixed-commit",
        },
    }
    record = VerificationRecord(
        candidate_id=candidate.vulnerability_id,
        discovery_run_id="run-discovery",
        verification_run_id="run-verification",
        fault_reproduced=True,
        root_cause_supported=True,
        fix_validated=True,
        input_sha256_match=True,
        source_build_match=True,
        verification_evidence_ids=["ev-verification"],
    )
    replay = ReplayComparison(
        second_execution=True,
        replayed_crash=True,
        signature="heap-buffer-overflow",
        signature_cwe="CWE-122",
        root_cause_matches=True,
        fixed_compared=True,
        fix_confirmed=True,
        fixed_crashed=False,
        fixed_timed_out=False,
        fixed_build_hash="d" * 16,
        fault_reproduced=True,
        root_cause_supported=True,
        fix_validated=True,
    )

    lifecycle = _build_crash_lifecycle(
        candidate, record, replay, independent_run_id="run-verification",
    )

    assert lifecycle["completion_status"] == "incomplete"
    assert lifecycle["stages"]["independent_replay"]["input_role"] == "raw_sample"
    assert "independent_minimized_replay" in lifecycle["missing_stages"]
    assert "fixed_comparison_on_minimized_poc" in lifecycle["missing_stages"]


def test_verified_minimized_sample_is_used_for_both_independent_runs(
    tmp_path: Path,
) -> None:
    candidate = _candidate()
    vulnerable = tmp_path / "vuln.c"
    fixed = tmp_path / "fix.c"
    raw_input = tmp_path / "raw.bin"
    minimized = tmp_path / "minimized.bin"
    vulnerable.write_text("vuln", encoding="utf-8")
    fixed.write_text("fixed", encoding="utf-8")
    raw_input.write_bytes(b"raw-crash-sample")
    minimized.write_bytes(b"minimized-crash-sample")
    raw_sha256 = hashlib.sha256(raw_input.read_bytes()).hexdigest()
    minimized_sha256 = hashlib.sha256(minimized.read_bytes()).hexdigest()
    evidence = Evidence(
        evidence_id="ev-minimized",
        task_id="t1",
        evidence_type=EvidenceType.FUZZ_INPUT,
        source="research.discovery",
        description="Verified minimized crash input",
        artifact_path=str(minimized),
        data={
            "artifact_sha256": minimized_sha256,
            "source_input_sha256": raw_sha256,
            "minimized_input_sha256": minimized_sha256,
        },
        reliability=0.9,
        created_by="research.discovery",
    )
    candidate.evidence_ids = [evidence.evidence_id]
    candidate.metadata.update({
        "minimized_poc": {
            "identity_status": "verified",
            "artifact_sha256": minimized_sha256,
            "source_input_sha256": raw_sha256,
            "evidence_id": evidence.evidence_id,
        },
        "replay_context": {
            "vuln_sources": [str(vulnerable)],
            "fixed_sources": [str(fixed)],
            "input_path": str(raw_input),
            "input_sha256": raw_sha256,
            "replay_input_path": str(minimized),
            "replay_input_sha256": minimized_sha256,
            "replay_input_evidence_id": evidence.evidence_id,
            "replay_input_source_sha256": raw_sha256,
            "expected_signature": "heap-buffer-overflow",
            "expected_location": "vuln.c:12",
            "expected_access": "write",
            "fixed_commit": "fixed-v1",
            "harness_validity": {
                "build_valid": True,
                "preconditions_ok": True,
                "input_reached_entry": True,
                "smoke": "smoke_ok",
            },
        },
    })
    executed_inputs: list[Path] = []

    def run(binary: Path, input_path: Path, work_dir: Path) -> RunOutcome:
        executed_inputs.append(input_path)
        stderr = ASAN_CRASH if binary.parent.name == "vuln" else "clean"
        return RunOutcome(True, False, 1 if binary.parent.name == "vuln" else 0, stderr)

    context = VerificationContext(task_id="t1", evidence=[evidence])
    result = _verify(
        candidate=candidate,
        cfg=candidate.metadata["replay_context"],
        context=context,
        runs=run,
    )

    assert result is not None
    assert executed_inputs == [minimized, minimized]
    lifecycle = result.metadata["crash_lifecycle"]
    assert lifecycle["stages"]["independent_replay"]["input_role"] == "minimized_poc"
    assert lifecycle["stages"]["fixed_comparison"]["input_role"] == "minimized_poc"


def test_minimized_replay_without_sealed_evidence_fails_before_compile(
    tmp_path: Path,
) -> None:
    candidate = _candidate()
    vulnerable = tmp_path / "vuln.c"
    raw_input = tmp_path / "raw.bin"
    minimized = tmp_path / "minimized.bin"
    vulnerable.write_text("vuln", encoding="utf-8")
    raw_input.write_bytes(b"raw-crash-sample")
    minimized.write_bytes(b"minimized-crash-sample")
    raw_sha256 = hashlib.sha256(raw_input.read_bytes()).hexdigest()
    minimized_sha256 = hashlib.sha256(minimized.read_bytes()).hexdigest()
    candidate.evidence_ids = ["ev-minimized"]
    candidate.metadata["minimized_poc"] = {
        "identity_status": "verified",
        "artifact_sha256": minimized_sha256,
        "source_input_sha256": raw_sha256,
        "evidence_id": "ev-minimized",
    }
    cfg = {
        "vuln_sources": [str(vulnerable)],
        "fixed_sources": [],
        "input_path": str(raw_input),
        "input_sha256": raw_sha256,
        "replay_input_path": str(minimized),
        "replay_input_sha256": minimized_sha256,
        "replay_input_evidence_id": "ev-minimized",
        "replay_input_source_sha256": raw_sha256,
        "expected_signature": "heap-buffer-overflow",
    }
    candidate.metadata["replay_context"] = cfg
    compiles = _Compiles()

    result = _verify(
        candidate=candidate,
        cfg=cfg,
        context=VerificationContext(task_id="t1", evidence=[]),
        compiles=compiles,
    )

    assert result is not None
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == (
        "minimized_replay_evidence_missing"
    )
    assert compiles.calls == []

class TestDetectSignature:
    def test_ubsan_null_pointer_maps_to_cwe476(self) -> None:
        sig = detect_signature(UBSAN_NULL_CRASH)
        assert sig is not None
        assert sig[0] == "ubsan-null-pointer"
        assert sig[1] == "CWE-476"

    def test_ubsan_generic_marker_has_no_cwe(self) -> None:
        sig = detect_signature(UBSAN_UNKNOWN_CHECK)
        assert sig is not None
        assert sig[0] == "ubsan-undefined-behavior"
        assert sig[1] is None

    def test_ubsan_specific_checks(self) -> None:
        assert detect_signature(
            "x.c:1:1: runtime error: signed integer overflow: 1 + 2"
        ) == ("ubsan-signed-integer-overflow", "CWE-190")
        assert detect_signature(
            "x.c:1:1: runtime error: division by zero"
        ) == ("ubsan-divison-by-zero", "CWE-369")

    def test_asan_signature_still_wins_over_ubsan_marker(self) -> None:
        # When both sanitizers run, ASan's fatal report is richer and wins.
        combined = ASAN_CRASH + "\nSUMMARY: UndefinedBehaviorSanitizer: x\n"
        assert detect_signature(combined)[0] == "heap-buffer-overflow"


class TestReplayVerifier:
    CFG = {
        "vuln_sources": ["vuln.c"],
        "fixed_sources": ["fix.c"],
        "input_path": "trigger.bin",
        "expected_signature": "heap-buffer-overflow",
        # section 4-D: discovery-bound location/mechanism signals the observed
        # sanitizer output must corroborate.
        "expected_access": "write",
        "expected_location": "vuln.c:12",
        "fixed_commit": "c119-fix",
        # Stage D: a sourced VALID harness and a declared behavior oracle are
        # prerequisites for CONFIRMED; the oracle judges the FIXED build only.
        "harness_validity": {
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": True,
            "smoke": "smoke_ok",
        },
        "behavior_oracles": [
            {"oracle_type": "exit_code", "allowed_codes": [0]},
        ],
    }

    def test_zero_verification_budget_does_not_build_or_run(self, tmp_path: Path) -> None:
        calls = {"compile": 0, "run": 0}

        def compile_target(sources, output_path, *, timeout_s=None):
            calls["compile"] += 1
            return CompileResult(compiled=False, reason="must not be called")

        def run_target(binary, input_path, work_dir, *, timeout_s=None):
            calls["run"] += 1
            return RunOutcome(True, False, 0, "")

        verifier = ReplayVerifier(
            compile_fn=compile_target, run_fn=run_target, work_root=tmp_path,
        )
        result = asyncio.run(verifier.verify(
            _candidate(),
            VerificationContext(
                task_id="t1", metadata={"verification_reserve_ms": 0},
            ),
        ))

        assert calls == {"compile": 0, "run": 0}
        assert result.metadata["verification_budget_remaining_ms"] == 0
        assert result.metadata["verification_deferred"] is True

    def test_subsecond_budget_is_passed_as_finite_compile_and_run_timeout(
        self, tmp_path: Path,
    ) -> None:
        source = tmp_path / "vuln.c"
        input_path = tmp_path / "trigger.bin"
        source.write_text("fixture", encoding="utf-8")
        input_path.write_bytes(b"trigger")
        timeouts = {"compile": [], "run": []}

        def compile_target(sources, output_path, *, timeout_s=None):
            timeouts["compile"].append(timeout_s)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(b"fake binary")
            return CompileResult(compiled=True, binary_path=str(output_path))

        def run_target(binary, input_path, work_dir, *, timeout_s=None):
            timeouts["run"].append(timeout_s)
            return RunOutcome(True, False, 0, "clean")

        cfg = {
            **self.CFG,
            "vuln_sources": [str(source)],
            "fixed_sources": [],
            "input_path": str(input_path),
        }
        verifier = ReplayVerifier(
            compile_fn=compile_target, run_fn=run_target, work_root=tmp_path,
        )
        result = asyncio.run(verifier.verify(
            _candidate(),
            VerificationContext(
                task_id="t1",
                metadata={"replay_config": cfg, "verification_reserve_ms": 500},
            ),
        ))

        assert len(timeouts["compile"]) == 1
        assert 0 < timeouts["compile"][0] <= 0.5
        assert len(timeouts["run"]) == 1
        assert 0 < timeouts["run"][0] <= 0.5
        assert 0 <= result.metadata["verification_budget_remaining_ms"] <= 500

    def test_second_execution_confirms_with_fix_comparison(self, tmp_path: Path) -> None:
        """Acceptance ⑥: full happy path -- reproduced + location corroboration
        (write class + vuln.c:12 frame) + fixed build exits normally -> CONFIRMED,
        course_judge_status stays not_judged."""
        cand = _candidate()
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("vuln", encoding="utf-8")
        fix.write_text("fix", encoding="utf-8")
        inp.write_bytes(b"\x41" * 40)
        cfg = {**self.CFG,
               "vuln_sources": [str(vuln)], "fixed_sources": [str(fix)],
               "input_path": str(inp)}

        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, "clean"),
        })
        # R3 / P0-D: a genuine fix must ALSO keep normal functionality -- supply
        # a legal regression sample that exits cleanly with real output.
        legal = tmp_path / "legal.bin"
        legal.write_bytes(b"legal-input")
        cfg = {**cfg, "legal_inputs": [str(legal)]}
        compiles = _Compiles()
        result = _verify(candidate=cand, cfg=cfg, compiles=compiles, runs=runs)

        assert result is not None
        assert result.status is VulnerabilityStatus.CONFIRMED
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is True
        assert rec["course_judge_status"] == "not_judged"
        assert rec["verdict_label"] == "reproduced_and_fixed"
        replay = result.metadata["replay"]
        assert replay["replayed_crash"] is True
        assert replay["signature"] == "heap-buffer-overflow"
        assert replay["root_cause_matches"] is True
        assert replay["fix_confirmed"] is True
        assert replay["fixed_crashed"] is False
        assert replay["observed_access"] == "write"
        # Second-execution raw output exists and is traceable.
        out = Path(replay["replay_output_path"])
        assert out.is_file()
        assert "heap-buffer-overflow" in out.read_text(encoding="utf-8")
        assert len(compiles.calls) == 2  # vuln + fixed builds, both clean dir

    def test_c119_family_cwe_still_confirms_with_location_binding(
        self, tmp_path: Path
    ) -> None:
        """Acceptance ⑥: c119 teaching case -- candidate CWE-119, observed
        heap-buffer-overflow -> CWE-122.  Exact CWE equality is NOT required;
        the family-compatible fault must confirm BECAUSE the discovery job
        bound the access class + callsite, which the observed output matches."""
        cand = _candidate(cwe="CWE-119")
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("vuln", encoding="utf-8")
        fix.write_text("fix", encoding="utf-8")
        inp.write_bytes(b"\x41" * 40)
        cfg = {**self.CFG,
               "vuln_sources": [str(vuln)], "fixed_sources": [str(fix)],
               "input_path": str(inp)}
        legal = tmp_path / "legal.bin"
        legal.write_bytes(b"legal-input")
        cfg = {**cfg, "legal_inputs": [str(legal)]}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, "clean"),
        })
        result = _verify(candidate=cand, cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.CONFIRMED, result.rationale
        rec = result.metadata["verification_record"]
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is True
        assert rec["course_judge_status"] == "not_judged"

    def test_no_replay_config_is_uncertain(self, tmp_path: Path) -> None:
        cand = _candidate()
        context = VerificationContext(task_id="t1")
        verifier = ReplayVerifier(work_root=tmp_path)
        result = asyncio.run(verifier.verify(cand, context))
        assert result.status is VulnerabilityStatus.UNCERTAIN

    def test_crash_not_reproduced_is_rejected(self, tmp_path: Path) -> None:
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp)}
        runs = _Runs({"vuln": RunOutcome(True, False, 0, "clean")})
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.REJECTED
        assert "NOT reproduced" in result.rationale

    @pytest.mark.parametrize("rc,stderr,terminal", [
        (137, "Killed", "unknown_signature"),
        (3, "target returned an unexpected error", "unknown_signature"),
        (134, "assertion failed", "assert_or_abnormal_exit"),
        (127, "could not load shared library", "load_error"),
    ])
    def test_vulnerable_abnormal_without_signature_is_uncertain(
        self, tmp_path: Path, rc: int, stderr: str, terminal: str,
    ) -> None:
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("fixture", encoding="utf-8")
        inp.write_bytes(b"input")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp)}
        result = _verify(
            candidate=_candidate(), cfg=cfg,
            runs=_Runs({"vuln": RunOutcome(True, False, rc, stderr)}),
        )
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "env_or_abnormal"
        assert result.metadata["verification_record"]["fault_reproduced"] is None
        assert terminal in result.rationale
        assert f"rc={rc}" in result.rationale

    def test_signature_contradicts_cwe_is_rejected(self, tmp_path: Path) -> None:
        """A UAF signature must not confirm a buffer-overflow candidate:
        incompatible CWE family is a root-cause contradiction -> REJECTED."""
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp)}
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_UAF)})
        result = _verify(candidate=_candidate(cwe="CWE-120"), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.REJECTED
        assert result.metadata["verification_record"]["root_cause_supported"] is False
        assert "contradicts claimed root cause" in result.rationale

    def test_family_match_without_location_corroboration_is_uncertain(
        self, tmp_path: Path
    ) -> None:
        """Acceptance ④: same CWE family but the discovery job bound NO
        read/write class or callsite expectation -> root_cause_supported=False,
        the verdict is UNCERTAIN and can NEVER be CONFIRMED."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp),
               # deliberately drop the location/access bindings
               "expected_access": "", "expected_location": ""}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, "clean"),
        })
        result = _verify(candidate=_candidate(cwe="CWE-119"), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is False
        # fix actually passed here, but root cause is uncorroborated:
        # still must not CONFIRM.
        assert rec["verdict_label"] == "root_cause_unconfirmed"

    def test_access_class_contradiction_is_rejected(self, tmp_path: Path) -> None:
        """Expected write overflow but the observed fault is a READ -> active
        mechanism contradiction -> REJECTED, not uncorroborated."""
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp)}
        read_crash = ASAN_CRASH.replace("WRITE of size 1", "READ of size 1")
        runs = _Runs({"vuln": RunOutcome(True, False, 1, read_crash)})
        result = _verify(candidate=_candidate(cwe="CWE-119"), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.REJECTED
        assert "access" in result.rationale

    def test_vuln_build_failure_is_uncertain(self, tmp_path: Path) -> None:
        inp = tmp_path / "trigger.bin"
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
               "input_path": str(inp)}

        def bad_compile(sources: list[Path], output_path: Path) -> CompileResult:
            return CompileResult(compiled=False, reason="clang missing")

        result = _verify(
            candidate=_candidate(), cfg=cfg, compiles=bad_compile,  # type: ignore[arg-type]
        )
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert "environment failure" in result.rationale

    def test_second_execution_timeout_is_uncertain(self, tmp_path: Path) -> None:
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp)}
        runs = _Runs({"vuln": RunOutcome(True, True, 0, "")})
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN

    def test_fixed_timeout_is_not_a_successful_fix(self, tmp_path: Path) -> None:
        """Environment failure / early exit of the fixed build must not be
        counted as a confirmed fix."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp)}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, True, 0, ""),  # timeout
        })
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        # section 4-D: vuln reproduces but fix timed out -> NOT CONFIRMED.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["verdict_label"] == \
            "fault_reproduced_fix_unvalidated"
        assert result.metadata["replay"]["fix_confirmed"] is False
        assert result.metadata["replay"]["fixed_timed_out"] is True

    def test_fixed_still_crashes_is_not_confirmed(self, tmp_path: Path) -> None:
        """Acceptance ①: vuln reproduces with corroborated root cause but the
        fixed build still crashes -> UNCERTAIN with the 故障重现、修复未验证
        marker, NEVER CONFIRMED."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp)}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 1, ASAN_CRASH),
        })
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert "故障重现、修复未验证" in result.rationale
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is False
        assert rec["verdict_label"] == "fault_reproduced_fix_unvalidated"
        assert result.metadata["replay"]["fix_confirmed"] is False
        assert result.metadata["replay"]["fixed_crashed"] is True

    def test_no_fixed_sources_is_uncertain_with_none_fix_validated(
        self, tmp_path: Path
    ) -> None:
        """Acceptance ②: no fixed_sources provided -> fix_validated=None
        (never-tried, distinct from tried-and-failed) and UNCERTAIN."""
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp)}
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert "故障重现、修复未验证" in result.rationale
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is None
        assert result.metadata["replay"]["fix_confirmed"] is None
        handoff = result.metadata["crash_lifecycle"]["stages"]["handoff"]
        assert handoff["status"] == "awaiting_fixed_sources"
        assert handoff["candidate_status"] == "fault_reproduced_fix_unvalidated"
        assert handoff["next_action"] == "provide_identity_bound_fixed_sources"
        assert handoff["terminal_for_verification_attempt"] is True

    def test_fixed_build_compile_failure_is_uncertain(self, tmp_path: Path) -> None:
        """Acceptance ③: fixed sources fail to compile -> fix not validated ->
        UNCERTAIN, never CONFIRMED."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp)}
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        result = _verify(
            candidate=_candidate(), cfg=cfg,
            compiles=_CompilesFixedFail(), runs=runs,
        )
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert "故障重现、修复未验证" in result.rationale
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is False
        assert result.metadata["replay"]["fix_confirmed"] is False

    def test_fixed_nonzero_no_signature_is_abnormal_exit_failure(
        self, tmp_path: Path
    ) -> None:
        """WP0 regression: a fixed build that exits nonzero WITHOUT a recognized
        sanitizer signature is an abnormal exit -> fix_confirmed=False
        (section 4-D: abnormal exit counts as a failed fix attempt)."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp)}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 7, "some weird failure"),
        })
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["verdict_label"] == \
            "fault_reproduced_fix_unvalidated"
        assert result.metadata["replay"]["fix_confirmed"] is False
        assert result.metadata["replay"]["fixed_crashed"] is True
        assert result.metadata["replay"]["fixed_terminal_state"] == "unknown_signature"

    def test_fixed_assert_abort_is_not_a_successful_fix(
        self, tmp_path: Path
    ) -> None:
        """WP0: an assertion abort on the fixed build is an abnormal exit,
        not a verified fix (fix_confirmed=False under section 4-D)."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp)}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 134,
                                "Assertion failed: !(c & 0xF0)\n"),
        })
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["replay"]["fix_confirmed"] is False
        assert result.metadata["replay"]["fixed_terminal_state"] == "assert_or_abnormal_exit"

    def test_report_traces_back_to_input_and_fixed_commit(self, tmp_path: Path) -> None:
        vuln = tmp_path / "vuln.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [], "input_path": str(inp),
               "fixed_commit": "abc123"}
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        result = _verify(candidate=_candidate(), cfg=cfg, runs=runs)
        assert result is not None
        # section 4-D: no fixed comparison configured -> fix_validated=None
        # (never-tried) -> UNCERTAIN.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["fix_validated"] is None
        replay = result.metadata["replay"]
        assert Path(replay["replay_output_path"]).is_file()
        assert replay["vuln_build_hash"]  # build identity bound

    @pytest.mark.parametrize(
        ("discovery_binary", "expected_status"),
        [(b"MZ", "matched"), (b"different discovery artifact", "different")],
    )
    def test_rebuild_binary_comparison_is_observational_only(
        self, tmp_path: Path, discovery_binary: bytes, expected_status: str,
    ) -> None:
        vuln = tmp_path / "vuln.c"
        fixed = tmp_path / "fixed.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fixed.write_text("f", encoding="utf-8")
        inp.write_bytes(b"x")
        cfg = {
            **self.CFG,
            "vuln_sources": [str(vuln)],
            "fixed_sources": [str(fixed)],
            "input_path": str(inp),
            "build_material": {
                "binary_sha256": hashlib.sha256(discovery_binary).hexdigest(),
            },
        }
        result = _verify(
            candidate=_candidate(),
            cfg=cfg,
            runs=_Runs({
                "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
                "fixed": RunOutcome(True, False, 0, ""),
            }),
        )

        assert result is not None
        assert result.metadata["replay"]["binary_reproducibility_status"] == expected_status
        assert result.metadata["replay"]["vuln_binary_sha256"] == hashlib.sha256(b"MZ").hexdigest()
        # This fixture has no legal regression input, so both digest outcomes
        # remain UNCERTAIN for the same independent reason; mismatch itself is
        # descriptive and must not change the four-tuple.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["fix_validated"] is None
        assert result.metadata["crash_lifecycle"]["stages"][
            "build_reproducibility"
        ]["changes_verdict"] is False
        runtime_evidence = result.metadata["generated_evidence"][0]
        assert runtime_evidence["data"]["independent_binary_sha256"] == hashlib.sha256(b"MZ").hexdigest()
        assert runtime_evidence["data"]["binary_reproducibility"]["status"] == expected_status


class TestUbsanReplay:
    """libFuzzer+UBSan exits with code 1 (not a signal).  The independent
    replay must classify such a run as a reproduced fault, cross-check the
    UBSan null-pointer check against a CWE-476 candidate at the bound
    callsite, and -- when the fixed build exits normally -- CONFIRM."""

    def _setup(self, tmp_path: Path, *, expected_access: str = "",
               expected_location: str = "parser.c:1416",
               cwe: str = "CWE-476"):
        vuln = tmp_path / "parser.c"
        fix = tmp_path / "parser-fixed.c"
        inp = tmp_path / "trigger.bin"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"\x41" * 64)
        cfg = {
            "vuln_sources": [str(vuln)],
            "fixed_sources": [str(fix)],
            "input_path": str(inp),
            # discovery bound a SEGV expectation; the actual UBSan report
            # must still be recognized and mapped to CWE-476.
            "expected_signature": "SEGV on unknown address",
            "expected_access": expected_access,
            "expected_location": expected_location,
            "fixed_commit": "uavs3d-fix",
            # Stage D: valid harness + declared exit-code oracle on the fix.
            "harness_validity": {
                "build_valid": True,
                "preconditions_ok": True,
                "input_reached_entry": True,
                "smoke": "smoke_ok",
            },
            "behavior_oracles": [
                {"oracle_type": "exit_code", "allowed_codes": [0]},
            ],
        }
        cand = _candidate(cwe=cwe)
        return cand, cfg

    def test_ubsan_null_pointer_confirms_with_fixed_build(self, tmp_path: Path) -> None:
        cand, cfg = self._setup(tmp_path)
        legal = tmp_path / "legal.bin"
        legal.write_bytes(b"legal-input")
        cfg = {**cfg, "legal_inputs": [str(legal)]}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, UBSAN_NULL_CRASH),
            "fixed": RunOutcome(True, False, 0, "clean"),
        })
        result = _verify(candidate=cand, cfg=cfg, runs=runs)
        assert result is not None
        assert result.status is VulnerabilityStatus.CONFIRMED, result.rationale
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is True
        replay = result.metadata["replay"]
        assert replay["replayed_crash"] is True
        assert replay["signature"] == "ubsan-null-pointer"
        assert replay["signature_cwe"] == "CWE-476"
        assert replay["vuln_terminal_state"] == "target_fault_reproduced"
        assert "failure_classification" not in result.metadata

    def test_rc0_with_runtime_error_text_is_not_a_crash(self, tmp_path: Path) -> None:
        # UBSan text on an rc=0 run must NOT be misjudged as a reproduced
        # fault (e.g. halt_on_error=0 merely prints).
        cand, cfg = self._setup(tmp_path)
        runs = _Runs({"vuln": RunOutcome(True, False, 0, UBSAN_NULL_CRASH)})
        result = _verify(candidate=cand, cfg=cfg, runs=runs)
        assert result is not None
        # rc=0 -> crash not reproduced -> REJECTED (not UNCERTAIN, not CONFIRMED).
        assert result.status is VulnerabilityStatus.REJECTED
        assert "NOT reproduced" in result.rationale

    def test_generic_ubsan_marker_is_reproduced_but_uncorroborated(
        self, tmp_path: Path
    ) -> None:
        # Only the generic UBSan marker (unknown check): replayed=True, but
        # with cwe=None root cause cannot be corroborated -> UNCERTAIN, and
        # no fabricated CWE contradiction is raised.
        cand, cfg = self._setup(tmp_path)
        runs = _Runs({"vuln": RunOutcome(True, False, 1, UBSAN_UNKNOWN_CHECK)})
        result = _verify(candidate=cand, cfg=cfg, runs=runs)
        assert result is not None
        # fault reproduced, but no CWE to cross-check -> root uncorroborated.
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is False
        assert result.status is VulnerabilityStatus.UNCERTAIN

    def test_ubsan_top_frame_parses_location(self) -> None:
        from vulnagent.verification.replay_verifier import parse_top_frame
        fn, f, line = parse_top_frame(UBSAN_NULL_CRASH)
        assert fn == "lbac_refill2"
        assert f is not None and f.endswith("parser.c")
        assert line == 1416


class TestReferencedEvidenceIdentity:
    """Acceptance ⑤: referenced discovery evidence artifacts must still
    resolve to the sealed bytes; a tampered file or a repointed path fails
    closed with UNCERTAIN."""

    CFG = TestReplayVerifier.CFG

    def _ev(self, tmp_path: Path, *, tamper: str, record_hash: bool):
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        ev_file = tmp_path / "crash.log"
        vuln.write_text("v", encoding="utf-8")
        fix.write_text("f", encoding="utf-8")
        inp.write_bytes(b"\x41" * 40)
        ev_file.write_text("discovery crash log\n", encoding="utf-8")
        recorded = hashlib.sha256(
            ev_file.read_bytes()
        ).hexdigest() if record_hash else ""
        if tamper == "content":
            # swap the evidence bytes after the evidence was sealed
            ev_file.write_text("SWAPPED benign log\n", encoding="utf-8")
        path = str(ev_file)
        if tamper == "repoint":
            path = str(tmp_path / "nonexistent.log")
        ev = Evidence(
            evidence_id="ev-demo-crash",
            task_id="t1",
            evidence_type="crash_log",
            source="research.reflexion",
            description="discovery crash log",
            artifact_path=path,
            data={"artifact_sha256": recorded} if record_hash else {},
            reliability=0.9,
            created_by="research.reflexion",
        )
        cand = VulnerabilityCandidate(
            vulnerability_id="cand-ev-1", task_id="t1",
            title="possible overflow", vulnerability_type="CWE-122",
            cwe_id="CWE-122", description="hypothesis",
            target_id="c119_strcpy",
            location=VulnerabilityLocation(file_path="vuln.c", function_name="strcpy"),
            source_agent="research.reflexion", source_type="research",
            confidence=0.5, status=VulnerabilityStatus.CANDIDATE,
            evidence_ids=["ev-demo-crash"],
        )
        cfg = {**self.CFG, "vuln_sources": [str(vuln)],
               "fixed_sources": [str(fix)], "input_path": str(inp)}
        context = VerificationContext(
            task_id="t1", evidence=[ev], metadata={"replay_config": cfg},
        )
        return cand, cfg, context

    def test_evidence_content_tampered_is_uncertain(self, tmp_path: Path) -> None:
        cand, cfg, context = self._ev(tmp_path, tamper="content", record_hash=True)
        result = _verify(candidate=cand, cfg=cfg, context=context)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "evidence_artifact_tampered"

    def test_evidence_path_repointed_is_uncertain(self, tmp_path: Path) -> None:
        cand, cfg, context = self._ev(tmp_path, tamper="repoint", record_hash=False)
        result = _verify(candidate=cand, cfg=cfg, context=context)
        assert result is not None
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "evidence_artifact_missing"
