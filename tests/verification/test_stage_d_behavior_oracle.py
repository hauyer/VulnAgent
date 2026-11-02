"""Stage D acceptance: BehaviorOracle + fail-closed verification state table.

Table-driven coverage of the seven mandated situations:

  1. target fault, valid harness, oracle-passing fix  -> CONFIRMED / fix_verified
  2. proven harness misuse (NULL handle)               -> REJECTED (harness_invalid)
  3. missing input / replay config incomplete          -> UNCERTAIN
  4. fixed build still crashes the same input         -> UNCERTAIN
  5. fixed build clean AND oracle-passing              -> CONFIRMED / fix_verified
  6. no executable BehaviorOracle declared            -> UNCERTAIN (fix unknown)
  7. identity mismatch (input sha)                    -> UNCERTAIN
     (input_identity_mismatch, stage-A four-identity gate)

Plus two stage-D rules pinned separately:
  * a well-formed harness that died on the bootstrap seed is NOT proven harness
    misuse -> UNCERTAIN (never auto-REJECTED, never CONFIRMED);
  * "exit code 0 with a banner on stdout" is not a functional pass.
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
)

ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "WRITE of size 16 at 0x...\n"
    "#0 0x7ff in vulnerable_func [vuln.c:42]\n"
    "ABORTING\n"
)

CLEAN = "clean run\n"

#: A discovery-valid harness snapshot: built, object preconditions hold, input
#: reaches a public entry, benign seed survived.
VALID_HARNESS = {
    "build_valid": True,
    "preconditions_ok": True,
    "input_reached_entry": True,
    "smoke": "smoke_ok",
}

INVALID_HARNESS = {
    "build_valid": True,
    "preconditions_ok": False,
    "input_reached_entry": True,
    "smoke": "smoke_ok",
}

#: Well-formed harness that died on the bootstrap seed: NOT proven misuse.
BOOTSTRAP_SEED_HARNESS = {
    "build_valid": True,
    "preconditions_ok": True,
    "input_reached_entry": True,
    "smoke": "harness_crash_on_seed",
}

EXIT_CODE_ORACLE = [{"oracle_type": "exit_code", "allowed_codes": [0]}]


class _Compiles:
    def __init__(self) -> None:
        self.calls: list[list[Path]] = []

    def __call__(self, sources, output_path):
        self.calls.append(list(sources))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return CompileResult(compiled=True, binary_path=str(output_path))


class _Runs:
    """Routes each run by the binary parent dir name (vuln / fixed)."""

    def __init__(self, outcomes: dict[str, RunOutcome]) -> None:
        self.outcomes = outcomes

    def __call__(self, binary, input_path, work_dir):
        return self.outcomes.get(
            binary.parent.name, RunOutcome(False, False, 0, "")
        )


def _candidate() -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="cand-d-1",
        task_id="t-stage-d",
        title="heap overflow",
        vulnerability_type="CWE-122",
        cwe_id="CWE-122",
        description="hypothesis",
        target_id="internal-demo",
        location=VulnerabilityLocation(
            file_path="vuln.c", function_name="vulnerable_func", line_start=42,
        ),
        source_agent="research.reflexion",
        source_type="research",
        confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=["ev-d-1"],
    )


def _cfg(tmp_path: Path, **overrides) -> dict:
    vuln = tmp_path / "vuln.c"
    fix = tmp_path / "fix.c"
    inp = tmp_path / "trigger.bin"
    vuln.write_text("vuln-source", encoding="utf-8")
    fix.write_text("fixed-source", encoding="utf-8")
    inp.write_bytes(b"\x41" * 32)
    cfg = {
        "vuln_sources": [str(vuln)],
        "fixed_sources": [str(fix)],
        "input_path": str(inp),
        "expected_signature": "heap-buffer-overflow",
        "discovery_run_id": "discovery-run-stage-d",
        "expected_access": "write",
        "expected_location": "vuln.c:42:vulnerable_func",
        "harness_validity": dict(VALID_HARNESS),
    }
    cfg.update(overrides)
    return cfg


def _verify(cfg: dict, runs: _Runs) -> object:
    context = VerificationContext(
        task_id="t-stage-d", metadata={"replay_config": cfg}
    )
    verifier = ReplayVerifier(
        compile_fn=_Compiles(), run_fn=runs, work_root=None,
    )
    return asyncio.run(verifier.verify(_candidate(), context))


# --------------------------------------------------------------------------- #
# table: scenario -> expected final status / reason code / four-tuple
# --------------------------------------------------------------------------- #
def test_scenario_1_target_fault_without_fixed_sources_is_uncertain(tmp_path):
    """Valid harness, fault reproduced, no fixed comparison -> fault supported
    but fix UNKNOWN -> UNCERTAIN (existing four-tuple behavior preserved)."""
    cfg = _cfg(tmp_path, fixed_sources=[])
    runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    rec = res.metadata["verification_record"]
    assert rec["fault_reproduced"] is True
    assert rec["root_cause_supported"] is True
    assert rec["fix_validated"] is None  # never attempted -> unknown
    assert rec["verdict_label"] == "fault_reproduced_fix_unvalidated"


def test_scenario_2_proven_harness_misuse_rejects_candidate(tmp_path):
    """NULL-handle harness: crash proven to be harness misuse -> REJECTED,
    target-side clues preserved in metadata (not 'target has no bug')."""
    cfg = _cfg(tmp_path, harness_validity=dict(INVALID_HARNESS))
    runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.REJECTED
    assert res.metadata["failure_classification"] == "harness_invalid"
    assessment = res.metadata["harness_validity_assessment"]
    assert assessment["state"] == "invalid"


def test_scenario_3_missing_input_is_uncertain(tmp_path):
    """No input_path on the replay job -> incomplete config -> UNCERTAIN."""
    cfg = _cfg(tmp_path)
    cfg.pop("input_path")
    runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN


def test_scenario_4_fixed_build_still_crashes_is_uncertain(tmp_path):
    cfg = _cfg(
        tmp_path,
        behavior_oracles=[dict(o) for o in EXIT_CODE_ORACLE],
    )
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 1, ASAN_CRASH),
    })
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    rec = res.metadata["verification_record"]
    assert rec["fault_reproduced"] is True
    assert rec["fix_validated"] is False
    assert rec["verdict_label"] == "fault_reproduced_fix_unvalidated"


def test_scenario_5_fixed_clean_and_oracle_passes_confirms(tmp_path):
    """Fixed build exits 0 on the same input AND the declared BehaviorOracle
    suite passes -> CONFIRMED / fix_verified."""
    legal = tmp_path / "legal.bin"
    legal.write_bytes(b"legal regression input")
    cfg = _cfg(
        tmp_path,
        legal_inputs=[str(legal)],
        behavior_oracles=[dict(o) for o in EXIT_CODE_ORACLE],
    )
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, CLEAN),
    })
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.CONFIRMED, res.rationale
    rec = res.metadata["verification_record"]
    assert rec["fault_reproduced"] is True
    assert rec["root_cause_supported"] is True
    assert rec["fix_validated"] is True
    assert rec["verdict_label"] == "reproduced_and_fixed"
    w6 = res.metadata["w6_review"]
    assert w6["behavior_oracle"]["status"] == "pass"
    # Stream identities were sealed for both builds.
    vuln_ev = [
        e for e in res.evidence_ids
        if "vuln" in e
    ]
    assert vuln_ev, "vulnerable-build replay log evidence must be referenced"


def test_scenario_6_no_declared_oracle_is_uncertain(tmp_path):
    """Fixed build exits 0 but NO executable behavior oracle declared -> the
    fix stays UNKNOWN; never a default pass (the old banner-in-output bug)."""
    legal = tmp_path / "legal.bin"
    legal.write_bytes(b"legal regression input")
    cfg = _cfg(tmp_path, legal_inputs=[str(legal)])  # NO behavior_oracles
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, CLEAN),
    })
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    rec = res.metadata["verification_record"]
    assert rec["fix_validated"] is None
    w6 = res.metadata["w6_review"]
    assert w6["behavior_oracle"]["status"] == "unknown"
    assert w6["behavior_oracle"]["declared"] is False


def test_scenario_7_input_identity_mismatch_is_uncertain(tmp_path):
    """Stage-A four-identity gate: recorded input sha != on-disk -> UNCERTAIN
    before any rebuild."""
    cfg = _cfg(tmp_path, input_sha256="0" * 16)
    runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    assert res.metadata["failure_classification"] == "input_identity_mismatch"


# --------------------------------------------------------------------------- #
# extra stage-D rules
# --------------------------------------------------------------------------- #
def test_bootstrap_seed_crash_is_not_auto_rejected_nor_confirmed(tmp_path):
    """A bootstrap crash keeps validity unknown but records the actual replay."""
    cfg = _cfg(tmp_path, harness_validity=dict(BOOTSTRAP_SEED_HARNESS))
    runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    assert res.metadata["failure_classification"] == "harness_validity_unknown"
    record = res.metadata["verification_record"]
    assert record["fault_reproduced"] is True
    assert record["root_cause_supported"] is True
    assert record["fix_validated"] is None
    assert (
        res.metadata["crash_lifecycle"]["stages"]["independent_replay"]["status"]
        == "reproduced"
    )


def test_harness_validity_not_wired_blocks_confirmation(tmp_path):
    """No harness-validity evidence at all -> cannot CONFIRM."""
    cfg = _cfg(tmp_path)
    cfg.pop("harness_validity")
    cfg["behavior_oracles"] = [dict(o) for o in EXIT_CODE_ORACLE]
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, CLEAN),
    })
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    assert res.metadata["failure_classification"] == "harness_validity_unknown"


def test_json_output_oracle_gates_fix(tmp_path):
    """A JSON-field oracle that FAILS on the fixed build blocks the fix even
    though exit code is 0 (banner alone is not functional correctness).
    P1: the oracle suite evaluates DECLARED legal samples -- the PoV run on the
    fixed build is a crash-repro check and never enters the oracle observations.
    """
    legal = tmp_path / "legal.bin"
    legal.write_bytes(b"legal-input")
    cfg = _cfg(tmp_path, behavior_oracles=[
        {"oracle_type": "json_output", "required_fields": ["version", "ok"]},
    ], legal_inputs=[str(legal)])
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        # both the fixed PoV run and the legal sample emit the banner-only
        # output -> the JSON oracle fails on the legal sample.
        "fixed": RunOutcome(True, False, 0, "", "fuzzer-banner-only output"),
    })
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    w6 = res.metadata["w6_review"]
    assert w6["behavior_oracle"]["status"] == "fail"
    rec = res.metadata["verification_record"]
    assert rec["fix_validated"] is False


def test_json_output_oracle_pass_confirms(tmp_path):
    """Oracle PASS on a legal sample + genuine legitimacy -> CONFIRMED.
    P1: the oracle suite no longer counts the fixed-PoV run as a functional
    sample -- a real legal regression sample is required."""
    legal = tmp_path / "legal.bin"
    legal.write_bytes(b"legal-input")
    cfg = _cfg(tmp_path, behavior_oracles=[
        {"oracle_type": "json_output", "required_fields": ["version", "ok"]},
    ], legal_inputs=[str(legal)])
    fixed_outcome = RunOutcome(
        True, False, 0, "", '{"version": "1.2.3", "ok": true}\n'
    )
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": fixed_outcome,
    })
    res = _verify(cfg, runs)
    assert res.status is VulnerabilityStatus.CONFIRMED, res.rationale
    w6 = res.metadata["w6_review"]
    assert w6["behavior_oracle"]["status"] == "pass"
