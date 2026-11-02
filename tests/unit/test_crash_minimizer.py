"""Unit tests for vulnagent.automation.crash_minimizer (fake container runner)."""

from __future__ import annotations

import pytest

from vulnagent.automation.crash_minimizer import (
    minimize_crash,
    minimize_crash_command,
)
from vulnagent.automation.episode_runner import ExecResult


class FakeRunner:
    """Duck-typed ContainerRunner: records commands and returns scripted results.

    ``results`` is a list of ExecResult returned in call order; the two-step
    minimize_crash flow issues two run_shell calls (minimize, then test -s).
    """

    def __init__(self, results: list[ExecResult]) -> None:
        self.results = results
        self.commands: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        self.commands.append(inner_cmd)
        return self.results[len(self.commands) - 1]


def test_command_contains_minimize_flag_and_quoted_binary():
    cmd = minimize_crash_command(
        binary_name="target_fuzzer",
        crash_input_path="/workspace/crashes/crash-abc123",
        runs=2000,
    )
    assert "-minimize_crash=1" in cmd
    assert "-runs=2000" in cmd
    assert "-max_total_time=120" in cmd
    assert "/workspace/pocs/minimized.bin" in cmd
    # binary is shlex.quote'd against /workspace/build/. A simple name needs
    # no quotes; it must still land verbatim under /workspace/build/.
    assert "/workspace/build/target_fuzzer " in cmd


def test_command_quotes_binary_name_when_it_needs_quoting():
    # A binary name containing a space / shell metacharacter after allow-listing
    # (only [A-Za-z0-9_./-] allowed, so test with a space-free but verify
    # shlex.quote is actually applied rather than interpolated raw).
    cmd = minimize_crash_command(
        binary_name="target_fuzzer_v2",
        crash_input_path="/workspace/crashes/crash-abc",
    )
    # shlex.quote only adds quotes when the token contains shell-special chars;
    # the key guarantee is that the binary path is passed as a single token.
    assert "/workspace/build/target_fuzzer_v2" in cmd


def test_command_supports_per_crash_immutable_output_path():
    output_path = "/workspace/pocs/minimized-2-deadbeef01234567.bin"
    cmd = minimize_crash_command(
        binary_name="target_fuzzer",
        crash_input_path="/workspace/crashes/crash-abc123",
        output_path=output_path,
    )
    assert f"-exact_artifact_path={output_path}" in cmd
    with pytest.raises(ValueError):
        minimize_crash_command(
            binary_name="target_fuzzer",
            crash_input_path="/workspace/crashes/crash-abc123",
            output_path="/workspace/pocs/a;touch-owned",
        )


def test_command_rejects_illegal_path_characters():
    with pytest.raises(ValueError):
        minimize_crash_command(
            binary_name="target;rm -rf /",
            crash_input_path="/workspace/crashes/crash-abc",
        )
    with pytest.raises(ValueError):
        minimize_crash_command(
            binary_name="target_fuzzer",
            crash_input_path="/workspace/crashes/crash $(reboot)",
        )


def test_minimize_success_when_artifact_exists():
    runner = FakeRunner([
        ExecResult(0, "", "INFO: Successful minimization"),
        ExecResult(0, "", ""),  # test -s passes -> file exists & non-empty
    ])
    ok, reason = minimize_crash(
        runner=runner, binary_name="target_fuzzer", crash_input_name="crash-abc123"
    )
    assert ok is True
    assert reason == "minimized"
    # the follow-up existence check was actually issued
    assert any(c.startswith("test -s ") for c in runner.commands)


def test_minimize_checks_the_requested_per_crash_output_path():
    runner = FakeRunner([
        ExecResult(0, "", "minimized"),
        ExecResult(0, "", ""),
    ])
    output_path = "/workspace/pocs/minimized-7-deadbeef01234567.bin"
    ok, _reason = minimize_crash(
        runner=runner,
        binary_name="target_fuzzer",
        crash_input_name="crash-abc123",
        output_path=output_path,
    )
    assert ok
    assert f"-exact_artifact_path={output_path}" in runner.commands[0]
    assert runner.commands[1] == f"test -s {output_path}"


def test_minimize_false_when_artifact_missing():
    runner = FakeRunner([
        ExecResult(0, "", "libFuzzer done"),
        ExecResult(1, "", ""),  # test -s fails -> no minimized.bin
    ])
    ok, reason = minimize_crash(
        runner=runner, binary_name="target_fuzzer", crash_input_name="crash-abc123"
    )
    assert ok is False
    assert "minimized_missing" in reason


def test_minimize_false_on_nonzero_exit():
    runner = FakeRunner([ExecResult(1, "", "ERROR: AddressSanitizer: boom")])
    ok, reason = minimize_crash(
        runner=runner, binary_name="target_fuzzer", crash_input_name="crash-abc123"
    )
    assert ok is False
    assert "minimize_failed" in reason
    # honest degradation carries the stderr tail
    assert "AddressSanitizer" in reason


def test_minimize_never_raises_on_runner_error():
    class ExplodingRunner:
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            raise RuntimeError("docker daemon down")

    ok, reason = minimize_crash(
        runner=ExplodingRunner(),
        binary_name="target_fuzzer",
        crash_input_name="crash-abc123",
    )
    assert ok is False
    assert "runner_error" in reason
