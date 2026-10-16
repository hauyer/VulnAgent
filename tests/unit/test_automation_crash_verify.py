"""Unit tests for vulnagent.automation.crash_verify. No docker/ollama."""
from __future__ import annotations

from vulnagent.automation.crash_verify import CrashRecord, CrashVerifier, decide_verdict
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import VulnerabilityStatus


class FakeRunner:
    def __init__(self, vuln_fault: bool, fixed_fault: bool):
        self._v = vuln_fault
        self._f = fixed_fault
        self.commands: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        self.commands.append(inner_cmd)
        if "_fixed" in inner_cmd:
            out = "ERROR: AddressSanitizer: heap-buffer-overflow\n#0 in x.c\n" if self._f else "DONE\n"
        else:
            out = "ERROR: AddressSanitizer: heap-buffer-overflow\n#0 in x.c:42\n" if self._v else "DONE\n"
        return ExecResult(0, out, "")

    def list_crash_files(self):
        return ["crash-abc"]

    def read_file(self, p: str):
        return ""


def test_decide_verdict_matrix():
    assert decide_verdict(False, False)[0] == VulnerabilityStatus.REJECTED
    assert decide_verdict(True, False)[0] == VulnerabilityStatus.CONFIRMED
    assert decide_verdict(True, True)[0] == VulnerabilityStatus.UNCERTAIN


def _crashes():
    return [CrashRecord(input_name="crash-abc", round_index=0,
                        fault_kind="heap-buffer-overflow",
                        root_cause_key="heap-buffer-overflow | x_parse ; x_open")]


def test_verifier_emits_contract_verification_result():
    rep = CrashVerifier(FakeRunner(vuln_fault=True, fixed_fault=False), "libx_fuzzer").verify(_crashes())
    assert rep.confirmed == 1
    v = rep.results[0].verification
    assert v.status == VulnerabilityStatus.CONFIRMED
    # four-tuple recorded in rationale
    for part in ("fault=", "root_cause=", "fix=", "course_judge="):
        assert part in v.rationale
    # ReplayJob bound to the input bytes (hash obtained inside container).
    assert rep.results[0].replay_job.input_path.endswith("crash-abc")
    # evidence ledger entries exist
    assert len(rep.evidence) >= 2


def test_verifier_rejects_unreproducible_and_uncertain_when_fixed_still_faults():
    rep = CrashVerifier(FakeRunner(vuln_fault=False, fixed_fault=False), "libx_fuzzer").verify(_crashes())
    assert rep.rejected == 1

    rep2 = CrashVerifier(FakeRunner(vuln_fault=True, fixed_fault=True), "libx_fuzzer").verify(_crashes())
    assert rep2.uncertain == 1
    assert rep2.results[0].verification.status == VulnerabilityStatus.UNCERTAIN
