"""W6: trustworthiness, severity and case-independence tests.

Covers the plan W6 acceptance: illegal harness, empty/pseudo fix, reject-all
input, different source, swapped input, root-cause contradiction, unknown
exit signal, repeated runs not adding cases, severity-unknown NOT promoted to
HIGH, and pseudo-fix rejection.

Compile/run backends are injected (no docker, no real model).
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
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome
from vulnagent.verification.crash_feasibility import (
    classify_crash_feasibility,
    FEASIBILITY_FEASIBLE,
    FEASIBILITY_HARNESS_INDUCED,
    FEASIBILITY_NON_FAULT_EXIT,
)
from vulnagent.verification.adversarial import run_adversarial_review, JUDGE_CONTRADICTED, JUDGE_SUPPORTED, JUDGE_INCONCLUSIVE
from vulnagent.verification.severity_assessment import (
    AttackerControl, assess_severity, SEVERITY_UNKNOWN,
)
from vulnagent.verification.dedup import RootCauseIdentity, same_root_cause, root_cause_key
from vulnagent.verification.pseudo_fix import (
    evaluate_fix_legitimacy, FIX_GENUINE, FIX_PSEUDO_REJECT_ALL,
    FIX_PSEUDO_ENTRY_BAIL, FIX_CANNOT_TELL,
)
from vulnagent.cases.case_ledger import CaseEntry, CaseLedger


ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "WRITE of size 1 at 0x6020000000f8 thread T0\n"
    "    #0 0x7ff in strcpy vuln.c:12:5\n"
    "ABORTING\n"
)


def _candidate(cwe="CWE-122"):
    return VulnerabilityCandidate(
        vulnerability_id="cand-w6", task_id="t1", title="ov",
        vulnerability_type=cwe, cwe_id=cwe, description="h",
        target_id="t", location=VulnerabilityLocation(
            file_path="vuln.c", function_name="strcpy"),
        source_agent="x", confidence=0.5,
    )


class _Compiles:
    def __init__(self):
        self.calls = []

    def __call__(self, sources, output_path):
        self.calls.append(sources)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return CompileResult(compiled=True, binary_path=str(output_path))


class _Runs:
    def __init__(self, outcomes):
        self.outcomes = outcomes
        self.calls = []

    def __call__(self, binary, input_path, work_dir):
        self.calls.append((binary, input_path))
        return self.outcomes.get(binary.parent.name,
                                 RunOutcome(True, False, 0, "clean"))


def _base_cfg(tmp_path, **extra):
    vuln = tmp_path / "vuln.c"; vuln.write_text("v")
    fix = tmp_path / "fix.c"; fix.write_text("f")
    inp = tmp_path / "trig.bin"; inp.write_bytes(b"\x41" * 8)
    cfg = {
        "vuln_sources": [str(vuln)], "fixed_sources": [str(fix)],
        "input_path": str(inp), "expected_signature": "heap-buffer-overflow",
        "expected_access": "write", "expected_location": "vuln.c:12",
        # Stage D: valid sourced harness + declared behavior oracle on fix.
        "harness_validity": {
            "build_valid": True, "preconditions_ok": True,
            "input_reached_entry": True, "smoke": "smoke_ok",
        },
        "behavior_oracles": [
            {"oracle_type": "exit_code", "allowed_codes": [0]},
        ],
    }
    cfg.update(extra)
    return cfg


_WORK_ROOT: Path | None = None


@pytest.fixture(autouse=True)
def _isolated_replay_work_root(tmp_path: Path) -> None:
    """Point replay scratch at pytest's out-of-worktree tmp root."""
    global _WORK_ROOT
    _WORK_ROOT = tmp_path


def _verify(cand, cfg, runs, compiles=None):
    ctx = VerificationContext(task_id="t1", metadata={"replay_config": cfg})
    v = ReplayVerifier(compile_fn=compiles or _Compiles(), run_fn=runs,
                       work_root=_WORK_ROOT)
    return asyncio.run(v.verify(cand, ctx))


# --------------------------------------------------------------------------- #
# Feasibility (M3)
# --------------------------------------------------------------------------- #
class TestFeasibility:
    def test_feasible_from_public_entry(self):
        r = classify_crash_feasibility(
            stderr=ASAN_CRASH, return_code=1, timed_out=False,
            harness_validity={"preconditions_ok": True,
                              "input_reached_entry": True, "build_valid": True},
            target_effectively_tested=True)
        assert r.feasibility == FEASIBILITY_FEASIBLE
        assert r.can_support_finding is True

    def test_harness_induced_when_preconditions_fail(self):
        r = classify_crash_feasibility(
            stderr=ASAN_CRASH, return_code=1, timed_out=False,
            harness_validity={"preconditions_ok": False,
                              "input_reached_entry": True, "build_valid": True},
            target_effectively_tested=True)
        assert r.feasibility == FEASIBILITY_HARNESS_INDUCED
        assert r.can_support_finding is False

    def test_non_fault_abnormal_exit(self):
        r = classify_crash_feasibility(
            stderr="assertion failed\n", return_code=1, timed_out=False,
            harness_validity=None, target_effectively_tested=None)
        assert r.feasibility == FEASIBILITY_NON_FAULT_EXIT
        assert r.can_support_finding is False

    def test_timeout_is_resource_kill(self):
        r = classify_crash_feasibility(
            stderr=ASAN_CRASH, return_code=0, timed_out=True,
            harness_validity=None, target_effectively_tested=None)
        assert r.feasibility == "resource_or_timeout"
        assert r.can_support_finding is False


# --------------------------------------------------------------------------- #
# Adversarial (M10)
# --------------------------------------------------------------------------- #
class TestAdversarial:
    def test_supported_when_prosecution_corroborated_no_defense(self):
        r = run_adversarial_review(
            root_cause_supported=True, root_cause_contradiction=None,
            harness_valid=True, target_effectively_tested=True,
            observed_access="write", expected_access="write",
            observed_top_frame_fn="strcpy", expected_location="vuln.c:12:strcpy")
        assert r.judge_verdict == JUDGE_SUPPORTED

    def test_contradicted_when_harness_invalid(self):
        r = run_adversarial_review(
            root_cause_supported=True, root_cause_contradiction=None,
            harness_valid=False, target_effectively_tested=None,
            observed_access=None, expected_access="write",
            observed_top_frame_fn=None, expected_location="vuln.c:12")
        assert r.judge_verdict == JUDGE_CONTRADICTED

    def test_inconclusive_when_root_uncorroborated(self):
        r = run_adversarial_review(
            root_cause_supported=False, root_cause_contradiction=None,
            harness_valid=True, target_effectively_tested=None,
            observed_access=None, expected_access="write",
            observed_top_frame_fn=None, expected_location="vuln.c:12")
        assert r.judge_verdict == JUDGE_INCONCLUSIVE


# --------------------------------------------------------------------------- #
# Severity (unknown never -> HIGH)
# --------------------------------------------------------------------------- #
class TestSeverity:
    def test_crash_only_stays_unknown_even_memory_safety_cwe(self):
        # CWE-122 heap overflow but only a crash evidenced -> unknown, NOT high.
        sev = assess_severity(cwe_id="CWE-122",
                              control=AttackerControl(impact_evidence="crash_only"))
        assert sev == SEVERITY_UNKNOWN

    def test_no_impact_stays_unknown(self):
        sev = assess_severity(cwe_id=None, control=AttackerControl())
        assert sev == SEVERITY_UNKNOWN

    def test_info_leak_network_is_medium(self):
        sev = assess_severity(
            cwe_id="CWE-126",
            control=AttackerControl(impact_evidence="information_leak",
                                    reachability="network"))
        assert sev == "medium"

    def test_code_exec_undefined_reachability_not_critical(self):
        sev = assess_severity(
            cwe_id="CWE-787",
            control=AttackerControl(impact_evidence="arbitrary_code_execution",
                                    reachability="unknown"))
        # unknown reachability -> bounded medium, not critical/high
        assert sev == "medium"


# --------------------------------------------------------------------------- #
# Dedup (M7): repeated runs do not add cases
# --------------------------------------------------------------------------- #
class TestDedup:
    def test_stack_hash_different_same_root_cause(self):
        a = RootCauseIdentity("libpng", "1.6.0", "pngrutil.c", "png_read_row",
                              "read", "CWE-125")
        b = RootCauseIdentity("libpng", "1.6.0", "pngrutil.c", "png_read_row",
                              "read", "CWE-125")
        assert same_root_cause(a, b)

    def test_different_snapshot_never_fused(self):
        a = RootCauseIdentity("libpng", "1.6.0", "pngrutil.c", "x", "read", "CWE-125")
        b = RootCauseIdentity("libpng", "1.6.9", "pngrutil.c", "x", "read", "CWE-125")
        assert not same_root_cause(a, b)

    def test_repeated_runs_collapse_in_ledger(self):
        # 去重测试：同根因的两次运行/两个输入应折叠为 1 个独立案例。
        # 按阶段 E 新口径，counts_as_independent=True 需真过逐例门槛（fault reproduced、
        # review confirmed、高危且有依据、可回查 sha256 输入）；此处补齐全门槛证据，
        # 不削弱 validate()。两条 entry 都带独立验证 run、输入 sha256 与已核验原始产物，
        # 属真实绑定证据，报告证据链按 AUD-07 口径登记为 complete。
        e1 = CaseEntry(case_id="a1", project="p", commit="c",
                       root_cause_key=root_cause_key(
                           project="p", commit="c", location_file="f.c",
                           location_function="fn", access_class="write",
                           cwe_family="CWE-122"),
                       cwe="CWE-122", severity="high",
                       source="agent_autonomous",
                       discovery_run_id="run-d1", verification_run_id="run-v1",
                       counts_as_independent=True, raw_artifacts_verified=True,
                       input_sha256="a" * 64,
                       fault_status="reproduced", review_status="confirmed",
                       severity_basis="remote input controls heap write under ASan",
                       harm_statement="heap overflow DoS",
                       course_eligibility="eligible",
                       evidence_grade="complete",
                       root_cause_independence="independent")
        # same root cause, second run/log -- must NOT add a second case
        e2 = CaseEntry(case_id="a2", project="p", commit="c",
                       root_cause_key=e1.root_cause_key,
                       cwe="CWE-122", severity="high",
                       source="agent_autonomous",
                       discovery_run_id="run-d2", verification_run_id="run-v2",
                       counts_as_independent=True, raw_artifacts_verified=True,
                       input_sha256="b" * 64,
                       fault_status="reproduced", review_status="confirmed",
                       severity_basis="remote input controls heap write under ASan",
                       harm_statement="heap overflow DoS",
                       course_eligibility="eligible",
                       evidence_grade="complete",
                       root_cause_independence="independent")
        ledger = CaseLedger([e1, e2])
        ledger.validate()
        assert ledger.count_independent() == 1  # repeated run does not add


# --------------------------------------------------------------------------- #
# Pseudo-fix (M8)
# --------------------------------------------------------------------------- #
class TestPseudoFix:
    def test_genuine_when_legal_inputs_still_parse(self):
        r = evaluate_fix_legitimacy(
            pov_fixed_return_code=0, pov_fixed_terminal="normal_exit",
            legal_runs=[{"return_code": 0, "stdout": "parsed ok", "stderr": ""},
                        {"return_code": 0, "stdout": "parsed ok", "stderr": ""}])
        assert r.kind == FIX_GENUINE and r.fix_validated

    def test_reject_all_when_legal_input_fail(self):
        r = evaluate_fix_legitimacy(
            pov_fixed_return_code=0, pov_fixed_terminal="normal_exit",
            legal_runs=[{"return_code": 0, "stdout": "parsed", "stderr": ""},
                        {"return_code": 1, "stdout": "", "stderr": "bail"}])
        assert r.kind == FIX_PSEUDO_REJECT_ALL and not r.fix_validated

    def test_entry_bail_when_legal_inputs_produce_no_output(self):
        r = evaluate_fix_legitimacy(
            pov_fixed_return_code=0, pov_fixed_terminal="normal_exit",
            legal_runs=[{"return_code": 0, "stdout": "", "stderr": ""}])
        assert r.kind == FIX_PSEUDO_ENTRY_BAIL and not r.fix_validated

    def test_cannot_tell_without_legal_inputs(self):
        r = evaluate_fix_legitimacy(
            pov_fixed_return_code=0, pov_fixed_terminal="normal_exit",
            legal_runs=None)
        assert r.kind == FIX_CANNOT_TELL and not r.fix_validated


# --------------------------------------------------------------------------- #
# ReplayVerifier integration combos
# --------------------------------------------------------------------------- #
class TestReplayW6Combos:
    def test_illegal_harness_rejected(self, tmp_path):
        cfg = _base_cfg(tmp_path, harness_validity={
            "preconditions_ok": False, "input_reached_entry": True,
            "build_valid": True})
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        res = _verify(_candidate(), cfg, runs)
        assert res.status == VulnerabilityStatus.REJECTED
        assert res.metadata.get("failure_classification") == "harness_invalid"

    def test_swapped_input_rejected_identity(self, tmp_path):
        cfg = _base_cfg(tmp_path, input_sha256="deadbeef")  # recorded != on disk
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH),
                      "fixed": RunOutcome(True, False, 0, "clean")})
        res = _verify(_candidate(), cfg, runs)
        assert res.status == VulnerabilityStatus.UNCERTAIN
        assert res.metadata.get("failure_classification") == "input_identity_mismatch"

    def test_different_source_rejected_identity(self, tmp_path):
        vuln = tmp_path / "vuln.c"; vuln.write_text("real")
        cfg = _base_cfg(tmp_path, vuln_sources=[str(vuln)],
                        vuln_sources_sha256={str(vuln): "deadbeef"})
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        res = _verify(_candidate(), cfg, runs)
        assert res.status == VulnerabilityStatus.UNCERTAIN
        assert res.metadata.get("failure_classification") == "source_identity_mismatch"

    def test_root_cause_contradiction_rejected(self, tmp_path):
        # observed write but candidate expects read -> contradiction
        cfg = _base_cfg(tmp_path, expected_access="read", expected_location="other.c:1")
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        res = _verify(_candidate(), cfg, runs)
        assert res.status == VulnerabilityStatus.REJECTED

    def test_unknown_exit_signal_uncertain(self, tmp_path):
        runs = _Runs({"vuln": RunOutcome(True, False, 1, "assertion failed\n")})
        res = _verify(_candidate(), _base_cfg(tmp_path), runs)
        # nonzero exit, no recognized signature -> abnormal -> UNCERTAIN
        assert res.status == VulnerabilityStatus.UNCERTAIN

    def test_pseudo_fix_rejected_uncertain(self, tmp_path):
        # fixed build exits clean on PoV, but legal input also bails
        legal = tmp_path / "legal.bin"; legal.write_bytes(b"ok")
        cfg = _base_cfg(tmp_path, legal_inputs=[str(legal)])

        class _RunsLegal(_Runs):
            def __call__(self, binary, input_path, work_dir):
                if binary.parent.name == "vuln":
                    return RunOutcome(True, False, 1, ASAN_CRASH)
                # fixed: PoV clean, legal input -> rc=1 reject-all
                if input_path == Path(cfg["legal_inputs"][0]):
                    return RunOutcome(True, False, 1, "rejected input\n")
                return RunOutcome(True, False, 0, "clean")

        res = _verify(_candidate(), cfg, _RunsLegal({}))
        assert res.status == VulnerabilityStatus.UNCERTAIN
        rec = res.metadata["verification_record"]
        assert rec["fix_validated"] is False
        assert res.metadata["w6_review"]["fix_legitimacy"]["kind"].startswith("pseudo")

