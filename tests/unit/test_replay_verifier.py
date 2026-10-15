"""P0-3: independent second-execution verifier tests.

The compile/run backends are injected, so these tests pin the verdict
semantics: reproduction + signature/root-cause cross-check + fixed-build
comparison, with environment failures never treated as verdicts or fixes.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnagent.contracts import (
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.replay_verifier import (
    ReplayVerifier,
    RunOutcome,
    detect_signature,
)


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


class _Runs:
    def __init__(self, outcomes: dict[str, RunOutcome] | None = None) -> None:
        self.outcomes = outcomes or {}
        self.calls: list[Path] = []

    def __call__(self, binary: Path, input_path: Path, work_dir: Path) -> RunOutcome:
        self.calls.append(binary)
        key = binary.parent.name  # "vuln" | "fixed"
        return self.outcomes.get(key, RunOutcome(False, False, 0, ""))


ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "#0 0x7ff in strcpy ...\n"
    "ABORTING\n"
)
ASAN_UAF = "==ERROR: AddressSanitizer: heap-use-after-free ...\nABORTING\n"


def _verify(
    *,
    candidate: VulnerabilityCandidate,
    cfg: dict,
    compiles: _Compiles | None = None,
    runs: _Runs | None = None,
) -> VerificationContext | None:
    context = VerificationContext(task_id="t1", metadata={"replay_config": cfg})
    verifier = ReplayVerifier(
        compile_fn=compiles or _Compiles(),
        run_fn=runs or _Runs(),
        work_root=Path("."),
    )
    return asyncio.run(verifier.verify(candidate, context))


class TestDetectSignature:
    def test_known_signatures(self) -> None:
        assert detect_signature(ASAN_CRASH)[0] == "heap-buffer-overflow"
        assert detect_signature(ASAN_CRASH)[1] == "CWE-122"
        assert detect_signature(ASAN_UAF)[0] == "heap-use-after-free"
        assert detect_signature("clean stderr") is None


class TestReplayVerifier:
    CFG = {
        "vuln_sources": ["vuln.c"],
        "fixed_sources": ["fix.c"],
        "input_path": "trigger.bin",
        "expected_signature": "heap-buffer-overflow",
        "fixed_commit": "c119-fix",
    }

    def test_second_execution_confirms_with_fix_comparison(self, tmp_path: Path) -> None:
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
        compiles = _Compiles()
        result = _verify(candidate=cand, cfg=cfg, compiles=compiles, runs=runs)

        assert result is not None
        assert result.status is VulnerabilityStatus.CONFIRMED
        assert result.metadata["replay"]["replayed_crash"] is True
        assert result.metadata["replay"]["signature"] == "heap-buffer-overflow"
        assert result.metadata["replay"]["root_cause_matches"] is True
        assert result.metadata["replay"]["fix_confirmed"] is True
        assert result.metadata["replay"]["fixed_crashed"] is False
        # Second-execution raw output exists and is traceable.
        out = Path(result.metadata["replay"]["replay_output_path"])
        assert out.is_file()
        assert "heap-buffer-overflow" in out.read_text(encoding="utf-8")
        assert len(compiles.calls) == 2  # vuln + fixed builds, both clean dir

    def test_no_replay_config_is_uncertain(self, tmp_path: Path) -> None:
        cand = _candidate()
        context = VerificationContext(task_id="t1")
        verifier = ReplayVerifier(work_root=Path("."))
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

    def test_signature_contradicts_cwe_is_rejected(self, tmp_path: Path) -> None:
        """A UAF signature must not confirm a buffer-overflow candidate."""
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
        assert "does NOT exactly match" in result.rationale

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
        assert any("NOT confirmed" in n for n in result.metadata["replay"]["notes"])

    def test_fixed_still_crashes_is_not_confirmed(self, tmp_path: Path) -> None:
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
        # section 4-D: fault reproduced but fixed build still crashes -> UNCERTAIN.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["verdict_label"] == \
            "fault_reproduced_fix_unvalidated"
        assert result.metadata["replay"]["fix_confirmed"] is False
        assert result.metadata["replay"]["fixed_crashed"] is True

    def test_fixed_nonzero_no_signature_is_not_a_successful_fix(
        self, tmp_path: Path
    ) -> None:
        """WP0 regression: a fixed build that exits nonzero WITHOUT a
        recognized sanitizer signature must NOT be marked fix_confirmed.
        It is an unknown abnormal exit -> needs_review (fix_confirmed None)."""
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
        # section 4-D: abnormal exit on fixed build -> NOT CONFIRMED.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["verdict_label"] == \
            "fault_reproduced_fix_unvalidated"
        assert result.metadata["replay"]["fix_confirmed"] is None
        assert result.metadata["replay"]["fixed_crashed"] is True
        assert result.metadata["replay"]["fixed_terminal_state"] == "unknown_signature"
        assert any("needs_review" in n for n in result.metadata["replay"]["notes"])

    def test_fixed_assert_abort_is_not_a_successful_fix(
        self, tmp_path: Path
    ) -> None:
        """WP0: an assertion abort on the fixed build is an abnormal exit,
        not a verified fix."""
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
        assert result.metadata["replay"]["fix_confirmed"] is None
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
        # section 4-D: no fixed comparison configured -> fix NOT validated -> UNCERTAIN.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["verification_record"]["fix_validated"] is False
        replay = result.metadata["replay"]
        assert Path(replay["replay_output_path"]).is_file()
        assert replay["vuln_build_hash"]  # build identity bound
