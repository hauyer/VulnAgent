"""Small-scale REAL closed-loop acceptance (acceptance report 2026-10-14 §7).

Verifies the five gate cases against the real reflexion/evidence pipeline on
an authorized self-authored teaching target
(``benchmarks/course_cases/c119_strcpy``, CWE-119 heap strcpy overflow):

  1. positive_fault      - REAL sandbox compile (clang + ASan) + REAL run of
                           trigger.bin -> confirmed_candidate with hash-bound
                           raw evidence; independent verifier re-check passes.
  2. no_observation      - sink not covered -> not_observed, no candidate.
  3. environment_failure - runner raises -> environment_blocked, no candidate.
  4. target_api_not_called - harness does not call the target API ->
                           untestable, not logged as tested.
  5. tampered_evidence   - wrong declared hash -> artifact refused (fail
                           closed); independent verifier re-check fails closed.

Writes a JSON trace to ``docs/05_development/_research/16_closed_loop_verify_2026-10-14.json``
and prints a summary. Read-only with respect to business code; the only
processes started are the authorized local teaching target inside the sandbox.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.contracts import EvidenceType  # noqa: E402
from vulnagent.execution.controlled_executor import ControlledExecutor  # noqa: E402
from vulnagent.research.experiment_spec import build_experiment_spec  # noqa: E402
from vulnagent.research.hypothesis import Hypothesis  # noqa: E402
from vulnagent.research.loop_executor import run_research_loop  # noqa: E402
from vulnagent.research.reflexion_loop import FuzzOutcome, run_reflexion  # noqa: E402
from vulnagent.research.verifier_checker import EvidenceRef, verify_evidence_refs  # noqa: E402
from vulnagent.sandbox import SandboxManager, SandboxPolicy, compile_libfuzzer_target  # noqa: E402

CASE_DIR = REPO_ROOT / "benchmarks" / "course_cases" / "c119_strcpy"
VULN_C = CASE_DIR / "vuln.c"
TRIGGER = CASE_DIR / "trigger.bin"
OUT_DIR = REPO_ROOT / "artifacts" / "closed_loop_verify"
TRACE_JSON = REPO_ROOT / "docs" / "05_development" / "_research" / "16_closed_loop_verify_2026-10-14.json"


def _sha256_16(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _hyp() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-c119",
        cwe="CWE-119",
        target_sink="strcpy",
        reach_chain=("LLVMFuzzerTestOneInput", "strcpy"),
        falsification="if strcpy is reached with >16 bytes and no fault is observed, hypothesis is wrong",
    )


def _confirmed_runner(artifacts: tuple[dict, ...]):
    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(
            True, True, source="real",
            harness_calls_target=True, fault_consistent=True,
            artifacts=artifacts,
        )

    return runner


def case_positive_fault(work: Path) -> dict:
    """REAL compile + REAL run of the authorized teaching target."""
    build_dir = work / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    result = compile_libfuzzer_target(VULN_C, build_dir)
    if not result.compiled:
        return {
            "case": "positive_fault",
            "verdict": "env_unavailable",
            "ok": False,
            "reason": f"clang build failed: {result.reason} {result.stderr[:300]}",
        }

    # libFuzzer single-input run: `target.exe <input-file>`.
    binary = Path(result.binary_path)
    sandbox = SandboxManager(policy=SandboxPolicy(timeout_ms=30_000, collect_runtime_trace=True))
    run_result = sandbox.execute(
        command=[str(binary), str(TRIGGER)],
        work_dir=build_dir,
    )
    log_file = work / "run.log"
    log_file.write_text(
        f"command: {run_result.command}\n"
        f"return_code: {run_result.return_code}\n"
        f"timed_out: {run_result.timed_out}\n"
        f"stderr:\n{run_result.stderr[:8192]}",
        encoding="utf-8",
    )
    crash_observed = (
        run_result.executed and not run_result.timed_out
        and run_result.return_code != 0
        and "AddressSanitizer" in run_result.stderr
    )
    if not crash_observed:
        return {
            "case": "positive_fault",
            "verdict": "no_fault_observed",
            "ok": False,
            "reason": (
                f"run rc={run_result.return_code} timed_out={run_result.timed_out} "
                f"executed={run_result.executed}; stderr head: "
                f"{run_result.stderr[:300]!r}"
            ),
        }

    input_copy = work / "trigger.bin"
    input_copy.write_bytes(TRIGGER.read_bytes())
    artifacts = (
        {"kind": "input", "path": str(input_copy), "hash": _sha256_16(input_copy)},
        {"kind": "sanitizer", "path": str(log_file), "hash": _sha256_16(log_file)},
        {"kind": "log", "path": str(log_file), "hash": _sha256_16(log_file)},
    )
    evidence_dir = work / "evidence"
    out = run_research_loop(
        [_hyp()], _confirmed_runner(artifacts),
        task_id="verify-c119", target_id="c119_strcpy",
        max_rounds=1, evidence_dir=evidence_dir,
    )
    if not out.candidates:
        return {
            "case": "positive_fault", "verdict": "no_candidate", "ok": False,
            "reason": "real crash observed but loop produced no candidate",
        }

    cand = out.candidates[0]
    crash_log = [e for e in out.evidence if e.evidence_type == EvidenceType.CRASH_LOG][0]
    refs = crash_log.data["artifact_refs"]
    if len(refs) != 3:
        return {
            "case": "positive_fault", "verdict": "refs_incomplete", "ok": False,
            "reason": f"expected 3 artifact refs, got {len(refs)}",
        }

    # Independent re-check on disk (verifier, not the loop).
    log_ref = [r for r in refs if r["kind"] == "log"][0]
    vcheck = verify_evidence_refs(
        [EvidenceRef(file=log_ref["path"], line=1, source_hash=log_ref["hash"])],
        root=evidence_dir,
    )
    input_ref = [r for r in refs if r["kind"] == "input"][0]
    saved_input = evidence_dir / input_ref["path"]
    input_ok = saved_input.is_file() and _sha256_16(saved_input) == input_ref["hash"]

    # P0-3: INDEPENDENT SECOND EXECUTION + fixed-build comparison, in a
    # clean run directory, via the real sandbox backends. The candidate is
    # promoted through the Verification boundary only when the second run
    # reproduces the same signature and the fixed build completes normally.
    # Section 4-A: the replay_context is NO LONGER hand-written -- the builder
    # computes input/vuln-source SHA-256 identity itself off disk and emits
    # the frozen ReplayJob dict with fail-closed identity fields.
    from vulnagent.verification.replay_job_builder import build_replay_job  # noqa: E402

    replay_job = build_replay_job(
        experiment_spec=None,
        discovery_run_id=f"closed-loop-verify::{task_id}",
        task_id=task_id,
        vulnerability_id=cand.vulnerability_id,
        target_id="c119_strcpy",
        vuln_sources=[str(VULN_C)],
        fixed_sources=[str(CASE_DIR / "fix.c")],
        fixed_commit="c119-fix (local self-authored course case)",
        input_path=str(input_copy),
        expected_signature="heap-buffer-overflow",
        expected_location="vuln.c:13",
        discovery_log_path=str(log_file),
    )
    cand.metadata["replay_context"] = replay_job.to_replay_context_dict()
    from vulnagent.contracts import VerificationContext  # noqa: E402
    from vulnagent.verification.replay_verifier import ReplayVerifier  # noqa: E402

    verifier = ReplayVerifier(
        work_root=REPO_ROOT / "artifacts" / "closed_loop_verify" / "replay",
    )
    verdict = asyncio.run(verifier.verify(
        cand, VerificationContext(task_id="verify-c119", metadata={}),
    ))
    replay_info = verdict.metadata.get("replay", {})
    indep_ok = (
        verdict.status.value == "confirmed"
        and replay_info.get("replayed_crash") is True
        and replay_info.get("fix_confirmed") is True
        and Path(replay_info.get("replay_output_path", "")).is_file()
    )

    return {
        "case": "positive_fault",
        "verdict": "confirmed_with_real_evidence" if vcheck.ok and input_ok else "evidence_verification_failed",
        "ok": bool(vcheck.ok and input_ok and indep_ok),
        "compile": {"compiled": True, "engine": result.engine_version, "hash": result.compile_command_hash},
        "run": {"return_code": run_result.return_code, "timed_out": run_result.timed_out},
        "candidate_id": cand.vulnerability_id,
        "evidence_ids": cand.evidence_ids,
        "evidence_types": sorted(e.evidence_type.value for e in out.evidence),
        "artifact_refs": refs,
        "verifier_recheck": {"ok": vcheck.ok, "failures": list(vcheck.failures)},
        "input_integrity_ok": input_ok,
        "independent_verification": {
            "status": verdict.status.value,
            "confidence": verdict.confidence,
            "rationale": verdict.rationale,
            "replay": replay_info,
            "ok": indep_ok,
        },
    }


def case_no_observation() -> dict:
    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(False, False, source="real", harness_calls_target=True)

    result = run_reflexion(_hyp(), runner)
    ok = result.status == "not_observed"
    return {
        "case": "no_observation",
        "verdict": result.status,
        "ok": ok,
        "reason": result.reason,
    }


def case_environment_failure() -> dict:
    def runner(seed: str) -> FuzzOutcome:
        raise RuntimeError("container launch failed: docker daemon unreachable")

    result = run_reflexion(_hyp(), runner)
    ok = result.status == "environment_blocked"
    return {
        "case": "environment_failure",
        "verdict": result.status,
        "ok": ok,
        "reason": result.reason,
    }


def case_target_api_not_called() -> dict:
    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(True, True, source="real", harness_calls_target=False)

    result = run_reflexion(_hyp(), runner)
    spec = build_experiment_spec(
        _hyp(), target_callsite_id="cs-1", harness_calls_target=False,
    )
    ok = result.status == "untestable" and spec.status == "untestable"
    return {
        "case": "target_api_not_called",
        "verdict": result.status,
        "ok": ok,
        "reason": result.reason,
        "experiment_spec_status": spec.status,
    }


def case_tampered_evidence(work: Path) -> dict:
    evidence_dir = work / "evidence-tamper"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    trigger_copy = evidence_dir / "source-input.bin"
    trigger_copy.write_bytes(TRIGGER.read_bytes())
    # Declared hash intentionally wrong -> fail closed.
    artifacts = ({"kind": "input", "path": str(trigger_copy), "hash": "deadbeef"},)
    out = run_research_loop(
        [_hyp()], _confirmed_runner(artifacts),
        task_id="verify-c119-tamper", target_id="c119_strcpy",
        max_rounds=1, evidence_dir=evidence_dir,
    )
    # P0-2: a confirmed claim whose only artifact is tampered yields NO
    # candidate and NO CRASH_LOG; the lead is kept as insufficient_evidence.
    no_candidate = out.candidates == ()
    no_evidence = out.evidence == ()
    lead_kept = "h-c119" in out.insufficient_evidence
    # Independent verifier re-check also fails closed on a wrong hash.
    vcheck = verify_evidence_refs(
        [EvidenceRef(file="source-input.bin", line=1, source_hash="deadbeef")],
        root=evidence_dir,
    )
    ok = no_candidate and no_evidence and lead_kept and not vcheck.ok
    return {
        "case": "tampered_evidence",
        "verdict": "refused_fail_closed" if ok else "NOT_fail_closed",
        "ok": ok,
        "no_candidate": no_candidate,
        "no_evidence": no_evidence,
        "lead_kept_in_insufficient_evidence": lead_kept,
        "verifier_recheck": {"ok": vcheck.ok, "failures": list(vcheck.failures)},
    }


def main() -> int:
    work = OUT_DIR / "work"
    work.mkdir(parents=True, exist_ok=True)
    cases = [
        case_positive_fault(work),
        case_no_observation(),
        case_environment_failure(),
        case_target_api_not_called(),
        case_tampered_evidence(work),
    ]
    trace = {
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "target": str(CASE_DIR),
        "authorization": "local self-authored teaching target; authorized dynamic analysis",
        "cases": cases,
        "all_ok": all(c["ok"] for c in cases),
        "note": (
            "positive_fault uses the real sandbox compiler + real target run; "
            "the other cases exercise the real reflexion/evidence gates."
        ),
    }
    TRACE_JSON.write_text(
        json.dumps(trace, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(trace, ensure_ascii=False, indent=2))
    return 0 if trace["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
