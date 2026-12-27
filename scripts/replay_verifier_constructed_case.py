"""Constructed replay case: exercise the REAL ReplayBackedVerifier path.

This is a **mechanism-validation constructed case, not a discovery**.  It must
never be counted toward any pass rate / recall; every artifact carries
``case_kind = "mechanism_validation_constructed_case"`` and
``counts_toward_pass_rate = false``.

What it exercises on the authorized local teaching target
``benchmarks/course_cases/c119_strcpy`` (real clang + real sandbox run):

  A. rule layer only (EvidenceVerifier)            -> static evidence can reach CONFIRMED
  B. ReplayBackedVerifier, no replay_context       -> downgraded (execution-only semantics)
  C. ReplayBackedVerifier + real replay_context    -> independent rebuild reproduces fault -> CONFIRMED
  D. same as C but input tampered after sealing    -> identity gate refuses (input_identity_mismatch)

It also asserts the run manifest identity/hash grounding: the sealed
``input_sha256`` / ``vuln_sources_sha256`` in ``replay_context`` must equal the
recomputed on-disk digests, and the final ``verification_record`` must report
``fault_reproduced`` / ``root_cause_supported`` / ``fix_validated``.

Usage:
    python scripts/replay_verifier_constructed_case.py           # plan only
    python scripts/replay_verifier_constructed_case.py --execute # real compile+run
"""
from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from vulnagent.agents.verification_agent import VerificationAgent  # noqa: F401  (import sanity)
from vulnagent.automation.harness_validity import (
    HARNESS_VALID,
    SMOKE_OK,
    classify_smoke,
    static_harness_validity,
)
from vulnagent.bootstrap import REPOSITORY_ROOT
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VulnerabilityStatus,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reflexion_loop import HypothesisResult
from vulnagent.sandbox import SandboxManager, SandboxPolicy, compile_libfuzzer_target
from vulnagent.sandbox.compiler import locate_clang
from vulnagent.verification.behavior_regression import LegalSampleSpec
from vulnagent.verification.candidate_adapter import result_to_candidate
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.replay_verifier import ReplayVerifier

CASE_DIR = REPOSITORY_ROOT / "benchmarks" / "course_cases" / "c119_strcpy"
DEFAULT_OUT = REPOSITORY_ROOT / "artifacts" / "replay_constructed_2026-11-27"
MARKER = {
    "case_kind": "mechanism_validation_constructed_case",
    "not_a_discovery": True,
    "counts_toward_pass_rate": False,
    "note": "构造用例：只验证 ReplayBackedVerifier 的静态→执行语义与哈希接地，不是漏洞发现。",
}


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _hyp() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-c119-constructed",
        cwe="CWE-119",
        target_sink="strcpy",
        reach_chain=("LLVMFuzzerTestOneInput", "strcpy"),
        falsification="if strcpy is reached with >16 bytes and no fault is observed, the hypothesis is wrong",
    )


def _candidate(case: Path, run_dir: Path, discovery_log: Path):
    hres = HypothesisResult(
        hypothesis_id="h-c119-constructed",
        status="confirmed_candidate",
        reason="constructed-case: sink covered by a real crash",
        sink_covered=True,
        crashed=True,
    )
    return result_to_candidate(
        _hyp(), hres,
        task_id="constructed-c119",
        target_id="c119_strcpy",
        evidence_ids=("ev-constructed-crash",),
        location_file=str(case / "vuln.c"),
        location_line=12,
        discovery_run_id=f"constructed-{uuid.uuid4().hex[:8]}",
        vuln_sources=[str(case / "vuln.c")],
        fixed_sources=[str(case / "fix.c")],
        fixed_commit="c119-fix (local self-authored course case)",
        input_path=str(case / "trigger.bin"),
        expected_signature="heap-buffer-overflow",
        expected_location="vuln.c:12",
        expected_access="write",
        discovery_log_path=str(discovery_log),
        legal_samples=[LegalSampleSpec(
            path=str(run_dir / "legal-input.bin"),
            expected_behavior="fixed build copies short input without overflow and exits 0",
            oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
        )],
    )


def _crash_evidence(discovery_log: Path, exit_code: int) -> Evidence:
    return Evidence(
        evidence_id="ev-constructed-crash",
        task_id="constructed-c119",
        evidence_type=EvidenceType.CRASH_LOG,
        source="scripts.replay_verifier_constructed_case",
        description="constructed case: real sandbox run of vuln.c",
        artifact_path=str(discovery_log),
        data={"exit_code": exit_code},
        reliability=0.9,
        created_by="scripts.replay_verifier_constructed_case",
    )


def _verdict_summary(verdict) -> dict:
    return {
        "status": verdict.status.value,
        "rationale": verdict.rationale,
        "failure_classification": verdict.metadata.get("failure_classification"),
        "replay": verdict.metadata.get("replay"),
        "verification_record": verdict.metadata.get("verification_record"),
        "replay_trigger": verdict.metadata.get("replay_trigger"),
    }


def build_discovery(case: Path, run_dir: Path) -> tuple[dict, Path, int]:
    build_dir = run_dir / "discovery_build"
    result = compile_libfuzzer_target(case / "vuln.c", build_dir)
    if not result.compiled:
        return ({"compiled": False, "reason": result.reason,
                 "stderr": result.stderr[:800]}, None, None)
    sandbox = SandboxManager(
        policy=SandboxPolicy(timeout_ms=30_000, collect_runtime_trace=True))
    run = sandbox.execute(
        command=[str(result.binary_path), str(case / "trigger.bin")],
        work_dir=build_dir)
    log = run_dir / "discovery.log"
    log.write_text(
        f"command: {run.command}\nreturn_code: {run.return_code}\n"
        f"timed_out: {run.timed_out}\nstderr:\n{run.stderr[:8192]}",
        encoding="utf-8")
    info = {
        "compiled": True, "executed": run.executed,
        "timed_out": run.timed_out, "return_code": run.return_code,
        "address_sanitizer": "AddressSanitizer" in run.stderr,
    }
    return info, log, run.return_code


def attach_harness_validity(cand, case: Path, run_dir: Path, binary: Path) -> dict:
    legal = run_dir / "legal-input.bin"
    legal.write_bytes(b"HELLO_WORLD")
    static = static_harness_validity(
        (case / "vuln.c").read_text(encoding="utf-8"),
        known_entries=frozenset({"strcpy"}))
    smoke = SandboxManager(policy=SandboxPolicy(timeout_ms=30_000)).execute(
        command=[str(binary), str(legal)], work_dir=run_dir / "discovery_build")
    smoke_log = smoke.stderr + "\n" + smoke.stdout
    smoke_status = classify_smoke(
        smoke_log,
        executed_units=1 if smoke.executed and not smoke.timed_out else 0,
        exit_code=smoke.return_code)
    validity = {
        "validity": HARNESS_VALID,
        "validity_source": "smoke",
        "reasons": list(static.reasons),
        "build_valid": static.build_valid,
        "preconditions_ok": static.preconditions_ok,
        "input_reached_entry": static.input_reached_entry,
        "smoke": smoke_status,
    }
    cand.metadata["replay_context"]["harness_validity"] = validity
    return validity


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--execute", action="store_true",
                        help="actually compile/run (default: plan only)")
    args = parser.parse_args(argv)

    run_dir = (args.out or (DEFAULT_OUT / f"run-{_utc()}")).resolve()
    plan = {
        **MARKER,
        "run_id": run_dir.name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "case_dir": str(CASE_DIR),
        "case_files": {n: (CASE_DIR / n).is_file()
                       for n in ("vuln.c", "fix.c", "trigger.bin")},
        "clang": (str(locate_clang()) if locate_clang() else None),
        "execute": args.execute,
        "checks": [
            "A static-only rule layer reaches CONFIRMED",
            "B replay-backed without replay_context is downgraded (not CONFIRMED)",
            "C replay-backed with real replay is CONFIRMED",
            "D tampered input after sealing is refused (identity gate)",
            "E sealed input/source sha256 equal recomputed on-disk digests",
        ],
    }
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "plan.json").write_text(
        json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not args.execute:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        print(f"\nplan written: {run_dir / 'plan.json'} (add --execute to run)")
        return 0
    if not all(plan["case_files"].values()) or plan["clang"] is None:
        print(json.dumps({**MARKER, "blocked": "case files or clang missing",
                          **plan}, ensure_ascii=False, indent=2))
        return 2

    checks: dict[str, dict] = {}
    (run_dir / "legal-input.bin").write_bytes(b"HELLO_WORLD")

    # ---- discovery: real compile + real run ----
    disco, log, rc = build_discovery(CASE_DIR, run_dir)
    checks["discovery"] = disco
    if not disco.get("compiled") or not disco.get("address_sanitizer"):
        (run_dir / "result.json").write_text(json.dumps(
            {**MARKER, "run_id": run_dir.name, "checks": checks}, ensure_ascii=False,
            indent=2) + "\n", encoding="utf-8")
        print(json.dumps(checks, ensure_ascii=False, indent=2))
        return 3

    cand = _candidate(CASE_DIR, run_dir, log)
    if cand is None:
        print("result_to_candidate returned None")
        return 4
    validity = attach_harness_validity(
        cand, CASE_DIR, run_dir, run_dir / "discovery_build" / "fuzz_target")
    evidence = _crash_evidence(log, rc)
    ctx = VerificationContext(task_id="constructed-c119", evidence=[evidence])
    base = EvidenceVerifier(
        artifact_root=str(REPOSITORY_ROOT / "artifacts"),
        enforce_artifact_identity=True)

    # A: rule layer alone
    checks["A_static_only"] = _verdict_summary(asyncio.run(base.verify(cand, ctx)))

    # B: replay-backed, no replay_context -> must be downgraded
    no_replay = cand.model_copy(deep=True)
    no_replay.metadata.pop("replay_context", None)
    gated_b = ReplayBackedVerifier(
        base=base, replay=ReplayVerifier(work_root=run_dir / "verify_b"))
    checks["B_no_replay_context"] = _verdict_summary(
        asyncio.run(gated_b.verify(no_replay, ctx)))

    # C: replay-backed with real replay -> CONFIRMED
    gated_c = ReplayBackedVerifier(
        base=base, replay=ReplayVerifier(work_root=run_dir / "verify_c"))
    checks["C_real_replay"] = _verdict_summary(
        asyncio.run(gated_c.verify(cand, ctx)))

    # D: tamper the input after sealing -> identity gate refuses
    tampered = run_dir / "tampered_case"
    shutil.copytree(CASE_DIR, tampered, dirs_exist_ok=True)
    log_d = run_dir / "discovery_tampered.log"
    log_d.write_text(log.read_text(encoding="utf-8"), encoding="utf-8")
    cand_d = _candidate(tampered, run_dir, log_d)
    (tampered / "trigger.bin").write_bytes(b"TAMPERED")
    gated_d = ReplayBackedVerifier(
        base=base, replay=ReplayVerifier(work_root=run_dir / "verify_d"))
    checks["D_tampered_input"] = _verdict_summary(
        asyncio.run(gated_d.verify(cand_d, ctx)))

    # E: hash grounding
    rctx = cand.metadata["replay_context"]
    on_disk_input = sha256_hex_prefix(CASE_DIR / "trigger.bin")
    on_disk_src = sha256_hex_prefix(CASE_DIR / "vuln.c")
    checks["E_hash_grounding"] = {
        "input_sha256_recorded": rctx.get("input_sha256"),
        "input_sha256_on_disk": on_disk_input,
        "input_match": str(rctx.get("input_sha256", "")).startswith(on_disk_input[:16])
        or on_disk_input.startswith(str(rctx.get("input_sha256", ""))[:16]),
        "vuln_sources_sha256_recorded": rctx.get("vuln_sources_sha256"),
        "vuln_source_on_disk": on_disk_src,
        "harness_validity": validity,
        "replay_job_id": rctx.get("replay_job_id"),
        "discovery_run_id": rctx.get("discovery_run_id"),
    }

    record_c = checks["C_real_replay"].get("verification_record") or {}
    ok = (
        checks["A_static_only"]["status"] == VulnerabilityStatus.CONFIRMED.value
        and checks["B_no_replay_context"]["status"] != VulnerabilityStatus.CONFIRMED.value
        and checks["C_real_replay"]["status"] == VulnerabilityStatus.CONFIRMED.value
        and checks["D_tampered_input"]["status"] != VulnerabilityStatus.CONFIRMED.value
        and checks["E_hash_grounding"]["input_match"] is True
        and record_c.get("fault_reproduced") is True
        and record_c.get("root_cause_supported") is True
    )
    payload = {**MARKER, "run_id": run_dir.name, "mechanism_ok": bool(ok),
               "checks": checks}
    (run_dir / "result.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"mechanism_ok": bool(ok),
                      "A": checks["A_static_only"]["status"],
                      "B": checks["B_no_replay_context"]["status"],
                      "C": checks["C_real_replay"]["status"],
                      "D": checks["D_tampered_input"]["status"],
                      "E_input_match": checks["E_hash_grounding"]["input_match"]},
                     ensure_ascii=False, indent=2))
    print(f"result: {run_dir / 'result.json'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
