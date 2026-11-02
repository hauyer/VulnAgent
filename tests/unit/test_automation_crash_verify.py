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

    def list_crash_files(self, timeout_s: float = 60):
        return ["crash-abc"]

    def read_file(self, p: str, timeout_s: float = 60):
        return ""


def test_decide_verdict_matrix():
    # Two flags contain no source/input identity or corroborated root cause.
    assert decide_verdict(False, False)[0] == VulnerabilityStatus.UNCERTAIN
    assert decide_verdict(True, False)[0] == VulnerabilityStatus.UNCERTAIN
    assert decide_verdict(True, True)[0] == VulnerabilityStatus.UNCERTAIN


def _crashes():
    return [CrashRecord(input_name="crash-abc", round_index=0,
                        fault_kind="heap-buffer-overflow",
                        root_cause_key="heap-buffer-overflow | x_parse ; x_open")]


def test_verifier_emits_contract_verification_result():
    runner = FakeRunner(vuln_fault=True, fixed_fault=False)
    rep = CrashVerifier(runner, "libx_fuzzer").verify(_crashes())
    assert rep.uncertain == 1
    v = rep.results[0].verification
    assert v.status == VulnerabilityStatus.UNCERTAIN
    # four-tuple recorded in rationale
    for part in ("fault=", "root_cause=", "fix=", "course_judge="):
        assert part in v.rationale
    # The compatibility envelope is explicitly unverified/non-executable.
    assert rep.results[0].replay_job.input_path.endswith("crash-abc")
    assert not rep.results[0].replay_job.input_sha256
    assert v.metadata["verification_deferred"] is True
    assert rep.evidence == ()
    assert runner.commands == []


def test_identity_free_records_never_receive_a_terminal_verdict():
    rep = CrashVerifier(FakeRunner(vuln_fault=False, fixed_fault=False), "libx_fuzzer").verify(_crashes())
    assert rep.uncertain == 1

    rep2 = CrashVerifier(FakeRunner(vuln_fault=True, fixed_fault=True), "libx_fuzzer").verify(_crashes())
    assert rep2.uncertain == 1
    assert rep2.results[0].verification.status == VulnerabilityStatus.UNCERTAIN
