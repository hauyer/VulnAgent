"""Section 4-A formal-path e2e: auto ReplayJob closed loop on c119.

Runs the REAL formal verification path on the authorized self-authored
teaching target ``benchmarks/course_cases/c119_strcpy`` (CWE-119 heap strcpy
overflow):

  discovery side (real compile + real sandbox run of trigger.bin)
    -> candidate promoted through result_to_candidate WITH the auto-built
       immutable ReplayJob attached on metadata["replay_context"]
    -> real ReplayBackedVerifier (rule layer EvidenceVerifier with
       artifact-identity enforcement) gates the verdict
    -> real ReplayVerifier independently rebuilds vuln.c + fix.c in a fresh
       uuid-tagged clean workdir, re-runs the same input, cross-checks the
       sanitizer signature, and writes the raw replay log outside the workdir
    -> VerificationAgent records an independent VERIFICATION_RESULT Evidence
       whose data carries independent_run_id + replay_output_path.

No ``_gated_replay.py`` ConfirmingReplayVerifier stub anywhere in this path.
Skips when the local clang toolchain is unavailable (the only supported
builds are the authorized local teaching target and its fixed comparison).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path

import pytest

from vulnagent.agents.verification_agent import VerificationAgent
from vulnagent.bootstrap import REPOSITORY_ROOT
from vulnagent.automation.harness_validity import (
    HARNESS_VALID,
    SMOKE_OK,
    classify_smoke,
    static_harness_validity,
)
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    TaskStatus,
    VerificationContext,
    VulnerabilityStatus,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reflexion_loop import HypothesisResult
from vulnagent.sandbox import (
    SandboxManager,
    SandboxPolicy,
    compile_libfuzzer_target,
)
from vulnagent.sandbox.compiler import locate_clang
from vulnagent.verification.candidate_adapter import result_to_candidate
from vulnagent.verification.behavior_regression import LegalSampleSpec
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.replay_verifier import ReplayVerifier

CASE_DIR = REPOSITORY_ROOT / "benchmarks" / "course_cases" / "c119_strcpy"
ARTIFACT_DIR = REPOSITORY_ROOT / "artifacts" / "replay_job_e2e_2026-10-15"

pytestmark = pytest.mark.skipif(
    locate_clang() is None,
    reason="clang toolchain unavailable; set VULNAGENT_CLANG or install LLVM",
)


def _hyp() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-c119-e2e",
        cwe="CWE-119",
        target_sink="strcpy",
        reach_chain=("LLVMFuzzerTestOneInput", "strcpy"),
        falsification="if strcpy is reached with >16 bytes and no fault is observed, the hypothesis is wrong",
    )


def test_formal_auto_replay_job_closed_loop_on_c119() -> None:
    run_dir = ARTIFACT_DIR / f"run-{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # -- discovery side: REAL compile + REAL run of the authorized target ----
    discovery_build = run_dir / "discovery_build"
    result = compile_libfuzzer_target(CASE_DIR / "vuln.c", discovery_build)
    assert result.compiled, f"discovery build failed: {result.reason} {result.stderr[:300]}"
    sandbox = SandboxManager(
        policy=SandboxPolicy(timeout_ms=30_000, collect_runtime_trace=True)
    )
    discovery_run = sandbox.execute(
        command=[str(result.binary_path), str(CASE_DIR / "trigger.bin")],
        work_dir=discovery_build,
    )
    assert (
        discovery_run.executed
        and not discovery_run.timed_out
        and discovery_run.return_code != 0
        and "AddressSanitizer" in discovery_run.stderr
    ), f"discovery run did not crash as expected: {discovery_run.stderr[:300]!r}"
    discovery_log = run_dir / "discovery.log"
    discovery_log.write_text(
        f"command: {discovery_run.command}\n"
        f"return_code: {discovery_run.return_code}\n"
        f"timed_out: {discovery_run.timed_out}\n"
        f"stderr:\n{discovery_run.stderr[:8192]}",
        encoding="utf-8",
    )

    # -- R3 / P0-D: a real legal regression input.  The fixed build bounds the
    # copy to min(size,15); a short (<=15 byte) well-formed input is copied into
    # the 16-byte buffer WITHOUT overflow and the fuzzer returns rc=0 (the
    # libFuzzer banner on stderr proves the entry was actually reached and the
    # target ran).  It is far below the 16-byte threshold that triggers the
    # heap-buffer-overflow, so it exercises normal functionality rather than
    # suppressing the crash.  Kept in the run dir, NOT in the case directory.
    legal_input = run_dir / "legal-input.bin"
    legal_input.write_bytes(b"HELLO_WORLD")

    # Stage-D confirmation requires sourced harness-validity evidence.  The
    # source is the fuzz entry itself, so check that fuzz data flows to the
    # claimed target call and run a benign seed through the built harness.
    static_validity = static_harness_validity(
        (CASE_DIR / "vuln.c").read_text(encoding="utf-8"),
        known_entries=frozenset({"strcpy"}),
    )
    smoke_run = sandbox.execute(
        command=[str(result.binary_path), str(legal_input)],
        work_dir=discovery_build,
    )
    smoke_log = smoke_run.stderr + "\n" + smoke_run.stdout
    smoke_status = classify_smoke(
        smoke_log,
        executed_units=1 if smoke_run.executed and not smoke_run.timed_out else 0,
        exit_code=smoke_run.return_code,
    )
    assert static_validity.build_valid
    assert static_validity.preconditions_ok
    assert static_validity.input_reached_entry
    assert smoke_run.executed and not smoke_run.timed_out
    assert smoke_run.return_code == 0 and smoke_status == SMOKE_OK

    # -- discovery side auto-promotes the candidate WITH the auto-built job --
    hres = HypothesisResult(
        hypothesis_id="h-c119-e2e",
        status="confirmed_candidate",
        reason="sink covered and causally-consistent crash; hand to Verification",
        sink_covered=True,
        crashed=True,
    )
    cand = result_to_candidate(
        _hyp(), hres,
        task_id="t-c119-e2e",
        target_id="c119_strcpy",
        evidence_ids=("ev-demo-crash",),
        discovery_run_id="run-c119-e2e-001",
        vuln_sources=[str(CASE_DIR / "vuln.c")],
        fixed_sources=[str(CASE_DIR / "fix.c")],
        fixed_commit="c119-fix (local self-authored course case)",
        input_path=str(CASE_DIR / "trigger.bin"),
        expected_signature="heap-buffer-overflow",
        expected_location="vuln.c:12",
        expected_access="write",
        discovery_log_path=str(discovery_log),
        legal_samples=[LegalSampleSpec(
            path=str(legal_input),
            expected_behavior=(
                "fixed build copies short input within 16-byte buffer, "
                "returns cleanly and reports no memory fault"
            ),
            oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
        )],
    )
    assert cand is not None
    rctx = cand.metadata.get("replay_context")
    assert isinstance(rctx, dict), "discovery side must auto-attach replay_context"
    rctx["harness_validity"] = {
        "validity": HARNESS_VALID,
        "validity_source": "smoke",
        "reasons": list(static_validity.reasons),
        "build_valid": static_validity.build_valid,
        "preconditions_ok": static_validity.preconditions_ok,
        "input_reached_entry": static_validity.input_reached_entry,
        "smoke": smoke_status,
    }
    assert rctx["replay_job_id"].startswith("replay-job-")
    assert rctx["discovery_run_id"]
    assert rctx["input_sha256"] == sha256_hex_prefix(CASE_DIR / "trigger.bin")
    assert rctx["vuln_sources_sha256"][str(CASE_DIR / "vuln.c")]
    assert rctx["fixed_sources_sha256"][str(CASE_DIR / "fix.c")]
    assert rctx["expected_signature"] == "heap-buffer-overflow"
    assert rctx["expected_access"] == "write"

    crash_ev = Evidence(
        evidence_id="ev-demo-crash",
        task_id="t-c119-e2e",
        evidence_type=EvidenceType.CRASH_LOG,
        source="research.reflexion",
        description="discovery crash log (real sandbox run of c119 vuln.c)",
        artifact_path=str(discovery_log),
        data={"exit_code": discovery_run.return_code},
        reliability=0.9,
        created_by="research.reflexion",
    )

    # -- formal gated verifier: rule layer + REAL independent replay ---------
    gated = ReplayBackedVerifier(
        base=EvidenceVerifier(
            artifact_root=str(REPOSITORY_ROOT / "artifacts"),
            enforce_artifact_identity=True,
        ),
        replay=ReplayVerifier(work_root=run_dir / "independent_verify"),
    )
    verdict = asyncio.run(
        gated.verify(cand, VerificationContext(
            task_id="t-c119-e2e", evidence=[crash_ev],
        ))
    )

    # happy path assertions
    assert verdict.status is VulnerabilityStatus.CONFIRMED, verdict.rationale
    replay = verdict.metadata["replay"]
    assert replay["replayed_crash"] is True
    assert replay["signature"] == "heap-buffer-overflow"
    assert replay["fix_confirmed"] is True
    # section 4-D four-tuple surfaced as separate fields on the final verdict.
    rec = verdict.metadata["verification_record"]
    assert rec["fault_reproduced"] is True
    assert rec["root_cause_supported"] is True
    assert rec["fix_validated"] is True
    # course judge status is NEVER auto-set to passed by the replay system.
    assert rec["course_judge_status"] == "not_judged"
    replay_log = Path(replay["replay_output_path"])
    assert replay_log.is_file()
    assert "heap-buffer-overflow" in replay_log.read_text(encoding="utf-8", errors="replace")
    assert verdict.metadata["independent_run_id"]
    assert verdict.metadata["failure_classification"] == "target_fault"

    # -- formal VerificationAgent: independent VERIFICATION_RESULT evidence ---
    agent = VerificationAgent(gated)
    task = Task(
        task_id="t-c119-e2e",
        target=Target(
            target_id="c119_strcpy", path=str(CASE_DIR),
            target_type=TargetType.SOURCE,
        ),
        status=TaskStatus.ANALYZING,
    )
    agent_result = asyncio.run(
        agent.run(task, AnalysisContext(
            task=task, findings=[cand], evidence=[crash_ev],
        ))
    )
    agent_verdict = agent_result.verifications[0]
    assert agent_verdict.status is VulnerabilityStatus.CONFIRMED
    v_evs = [
        e for e in agent_result.evidence
        if e.evidence_type == EvidenceType.VERIFICATION_RESULT
    ]
    assert len(v_evs) == 1
    # the report can walk from this evidence back to the independent run log.
    assert v_evs[0].data["independent_run_id"]
    agent_replay_log = Path(v_evs[0].data["replay_output_path"])
    assert agent_replay_log.is_file()

    summary = {
        "date": "2026-10-15",
        "target": "c119_strcpy (authorized self-authored teaching case)",
        "authorization": "local self-authored teaching target; authorized dynamic analysis",
        "replay_job_id": rctx["replay_job_id"],
        "discovery_run_id": rctx["discovery_run_id"],
        "verdict": verdict.status.value,
        "signature": replay["signature"],
        "fix_confirmed": replay["fix_confirmed"],
        "independent_run_id": verdict.metadata["independent_run_id"],
        "replay_output_path": str(replay_log),
        "verification_evidence_data": v_evs[0].data,
    }
    (run_dir / "e2e_result.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8",
    )
