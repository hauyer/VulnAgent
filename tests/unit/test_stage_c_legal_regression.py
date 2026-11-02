"""Stage C: legal behavioral-regression gate + verification budget.

These tests prove the guide 3.C completion criteria using an injected
substitute compile/run backend (no real target, container, model or external
tool).  A fixed PoV (crash reproduction) alone never credits a fix; every
REQUIRED legal regression sample must complete AND pass on the fixed build.

Scenarios (guide 4, "合法 Oracle 有缺失/失败样例" + "验证预算耗尽"):
  (1) all required legal samples pass      -> CONFIRMED, fix credited, evidence referenced.
  (2) one required legal sample fails     -> fix NOT credited (UNCERTAIN).
  (3) a required sample is missing on disk-> unknown, not masked by other passes.
  (4) a sample's oracle is misconfigured   -> unknown, fix not credited.
  (5) only the PoV passes, no legal samples-> fix NOT credited (UNCERTAIN).
  (6) zero verification budget reserved    -> deferred CANDIDATE, runner never runs.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from vulnagent.contracts import (
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome

ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "WRITE of size 1 at 0x6020000000f8 thread T0\n"
    "    #0 0x7ff in strcpy vuln.c:12:5\n"
    "ABORTING\n"
)

BASE_CFG = {
    "vuln_sources": ["vuln.c"],
    "fixed_sources": ["fix.c"],
    "input_path": "trigger.bin",
    "expected_signature": "heap-buffer-overflow",
    "expected_access": "write",
    "expected_location": "vuln.c:12",
    "fixed_commit": "c119-fix",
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


class _Compiles:
    def __init__(self) -> None:
        self.calls: int = 0

    def __call__(self, sources: list[Path], output_path: Path) -> CompileResult:
        self.calls += 1
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return CompileResult(compiled=True, binary_path=str(output_path))


class _StageCRunner:
    """Scripted run backend that distinguishes PoV vs legal samples by input.

    Records every call (with the resolved per-run timeout) so the budget and
    "runner never invoked" properties can be asserted.
    """

    def __init__(self, *, trigger_path: Path, fixed_pov_rc: int = 0,
                 fixed_pov_stderr: str = "clean", legal_outcomes: dict[str, RunOutcome] | None = None):
        self.trigger_path = Path(trigger_path).resolve()
        self.fixed_pov_rc = fixed_pov_rc
        self.fixed_pov_stderr = fixed_pov_stderr
        self.legal_outcomes = legal_outcomes or {}
        self.calls: list[tuple[str, str, float | None]] = []

    def __call__(self, binary: Path, input_path: Path, work_dir: Path,
                 timeout_s: float | None = None) -> RunOutcome:
        self.calls.append((str(binary), str(input_path), timeout_s))
        ip = Path(input_path).resolve()
        if ip == self.trigger_path:
            if binary.parent.name == "vuln":
                return RunOutcome(True, False, 1, ASAN_CRASH)
            return RunOutcome(True, False, self.fixed_pov_rc, self.fixed_pov_stderr)
        # legal regression run on the fixed build
        key = str(input_path)
        return self.legal_outcomes.get(
            key, RunOutcome(True, False, 0, "legal ok", "parsed legal input ok"))


def _candidate() -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="v1", task_id="t1", title="overflow",
        vulnerability_type="fuzz_crash", cwe_id="CWE-122", description="",
        target_id="tgt", location=VulnerabilityLocation(file_path="vuln.c", line_start=12),
        source_agent="research.reflexion", confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE, evidence_ids=[],
    )


def _run_verify(*, cfg: dict, runner: _StageCRunner, compiles: _Compiles,
                reserve_ms: int | None = None, work_root: Path):
    metadata: dict = {"replay_config": cfg}
    if reserve_ms is not None:
        metadata["verification_reserve_ms"] = reserve_ms
    context = VerificationContext(task_id="t1", metadata=metadata)
    verifier = ReplayVerifier(
        compile_fn=compiles, run_fn=runner, work_root=work_root)
    return asyncio.run(verifier.verify(_candidate(), context))


def _seed_inputs(tmp_path: Path, *, legal_payloads: list[bytes]) -> tuple[Path, list[Path]]:
    vuln = tmp_path / "vuln.c"
    fix = tmp_path / "fix.c"
    inp = tmp_path / "trigger.bin"
    vuln.write_text("vuln", encoding="utf-8")
    fix.write_text("fix", encoding="utf-8")
    inp.write_bytes(b"\x41" * 40)
    legal_paths: list[Path] = []
    for i, payload in enumerate(legal_payloads):
        lp = tmp_path / f"legal-{i}.bin"
        lp.write_bytes(payload)
        legal_paths.append(lp)
    return inp, legal_paths


def test_1_all_required_legal_pass_confirms_with_evidence(tmp_path: Path) -> None:
    """(1) all required legal samples pass -> CONFIRMED, fix credited,
    the result references independent-review Evidence and a fresh run_id."""
    inp, legal = _seed_inputs(tmp_path, legal_payloads=[b"legal one", b"legal two"])
    runner = _StageCRunner(
        trigger_path=inp,
        legal_outcomes={
            str(legal[0]): RunOutcome(True, False, 0, "", "parsed legal one ok"),
            str(legal[1]): RunOutcome(True, False, 0, "", "parsed legal two ok"),
        },
    )
    cfg = {**BASE_CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
           "fixed_sources": [str(tmp_path / "fix.c")], "input_path": str(inp),
           "legal_inputs": [str(p) for p in legal]}
    result = _run_verify(cfg=cfg, runner=runner, compiles=_Compiles(),
                         work_root=tmp_path / "ind")
    assert result.status is VulnerabilityStatus.CONFIRMED, result.rationale
    rec = result.metadata["verification_record"]
    assert rec["fix_validated"] is True
    w6 = result.metadata["w6_review"]
    lr = w6["legal_regression"]
    assert lr["declared"] is True
    assert lr["all_required_passed"] is True
    assert [s["status"] for s in lr["samples"]] == ["pass", "pass"]
    # independent review produced traceable evidence and its own run_id
    assert result.evidence_ids, "success must reference independent-review evidence"
    assert result.metadata["independent_run_id"]


def test_2_one_required_legal_sample_fails_blocks_fix(tmp_path: Path) -> None:
    """(2) a required legal sample really regressed -> fix NOT credited."""
    inp, legal = _seed_inputs(tmp_path, legal_payloads=[b"legal one", b"bad two"])
    runner = _StageCRunner(
        trigger_path=inp,
        legal_outcomes={
            str(legal[0]): RunOutcome(True, False, 0, "", "parsed ok"),
            str(legal[1]): RunOutcome(True, False, 1, "crashed parsing legal two"),
        },
    )
    cfg = {**BASE_CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
           "fixed_sources": [str(tmp_path / "fix.c")], "input_path": str(inp),
           "legal_inputs": [str(p) for p in legal]}
    result = _run_verify(cfg=cfg, runner=runner, compiles=_Compiles(),
                         work_root=tmp_path / "ind")
    assert result.status is not VulnerabilityStatus.CONFIRMED
    rec = result.metadata["verification_record"]
    assert rec["fix_validated"] is not True
    w6 = result.metadata["w6_review"]
    lr = w6["legal_regression"]
    assert lr["any_required_failed"] is True
    assert lr["all_required_passed"] is False
    statuses = {s["index"]: s["status"] for s in lr["samples"]}
    assert statuses[0] == "pass" and statuses[1] == "fail"


def test_3_missing_sample_is_unknown_not_masked(tmp_path: Path) -> None:
    """(3) a required sample missing on disk -> unknown; the other passing
    sample must NOT mask it."""
    inp, legal = _seed_inputs(tmp_path, legal_payloads=[b"legal one"])
    missing = tmp_path / "does-not-exist.bin"  # declared but never written
    runner = _StageCRunner(
        trigger_path=inp,
        legal_outcomes={str(legal[0]): RunOutcome(True, False, 0, "", "ok")},
    )
    cfg = {**BASE_CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
           "fixed_sources": [str(tmp_path / "fix.c")], "input_path": str(inp),
           "legal_inputs": [str(legal[0]), str(missing)]}
    result = _run_verify(cfg=cfg, runner=runner, compiles=_Compiles(),
                         work_root=tmp_path / "ind")
    assert result.status is not VulnerabilityStatus.CONFIRMED
    w6 = result.metadata["w6_review"]
    lr = w6["legal_regression"]
    assert lr["any_required_unknown"] is True
    assert lr["all_required_passed"] is False
    by_path = {Path(s["path"]).name: s["status"] for s in lr["samples"]}
    assert by_path["legal-0.bin"] == "pass"
    assert by_path["does-not-exist.bin"] == "unknown"


def test_4_misconfigured_oracle_is_unknown(tmp_path: Path) -> None:
    """(4) a legal sample runs cleanly but its oracle is misconfigured
    (exit_code without allowed_codes) -> unknown, fix not credited."""
    inp, legal = _seed_inputs(tmp_path, legal_payloads=[b"legal one"])
    runner = _StageCRunner(
        trigger_path=inp,
        legal_outcomes={str(legal[0]): RunOutcome(True, False, 0, "", "ok")},
    )
    cfg = {**BASE_CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
           "fixed_sources": [str(tmp_path / "fix.c")], "input_path": str(inp),
           "legal_inputs": [str(p) for p in legal],
           # oracle declared but missing its required allowed_codes -> error/unknown
           "behavior_oracles": [{"oracle_type": "exit_code"}]}
    result = _run_verify(cfg=cfg, runner=runner, compiles=_Compiles(),
                         work_root=tmp_path / "ind")
    assert result.status is not VulnerabilityStatus.CONFIRMED
    w6 = result.metadata["w6_review"]
    lr = w6["legal_regression"]
    assert lr["any_required_unknown"] is True
    assert lr["all_required_passed"] is False


def test_5_pov_only_without_legal_samples_not_fixed(tmp_path: Path) -> None:
    """(5) the fixed PoV exits cleanly but NO required legal sample exists ->
    functional behaviour UNMEASURED, fix NOT credited."""
    inp, _ = _seed_inputs(tmp_path, legal_payloads=[])
    runner = _StageCRunner(trigger_path=inp)
    cfg = {**BASE_CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
           "fixed_sources": [str(tmp_path / "fix.c")], "input_path": str(inp)}
    result = _run_verify(cfg=cfg, runner=runner, compiles=_Compiles(),
                         work_root=tmp_path / "ind")
    assert result.status is not VulnerabilityStatus.CONFIRMED
    rec = result.metadata["verification_record"]
    assert rec["fix_validated"] is not True


def test_6_zero_budget_defers_and_never_runs(tmp_path: Path) -> None:
    """(6) zero reserved verification budget -> candidate stays CANDIDATE,
    deferred reason recorded, the runner is never invoked, no crash."""
    inp, legal = _seed_inputs(tmp_path, legal_payloads=[b"legal one"])
    runner = _StageCRunner(
        trigger_path=inp,
        legal_outcomes={str(legal[0]): RunOutcome(True, False, 0, "", "ok")},
    )
    compiles = _Compiles()
    cfg = {**BASE_CFG, "vuln_sources": [str(tmp_path / "vuln.c")],
           "fixed_sources": [str(tmp_path / "fix.c")], "input_path": str(inp),
           "legal_inputs": [str(p) for p in legal]}
    result = _run_verify(cfg=cfg, runner=runner, compiles=compiles,
                         reserve_ms=0, work_root=tmp_path / "ind")
    assert result.status is VulnerabilityStatus.CANDIDATE
    assert result.metadata.get("verification_deferred") is True
    assert "deferred_reason" in result.metadata
    assert runner.calls == [], "zero budget must not invoke the run backend"
    assert compiles.calls == 0, "zero budget must not build anything"

