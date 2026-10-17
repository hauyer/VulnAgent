"""P0: ExitKind classifier and fault-gated clustering.

Covers the §2.1 test matrix: clean exit, explicit exit 1, JS syntax error,
wasm controlled trap, target assertion, Windows 0xC0000005, Windows ASan
failfast, Linux signal, sanitizer report, timeout, memory limit, and target
hash mismatch.  Asserts ``exit_kind`` and that only reviewable faults enter
candidate clustering / crash counting.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.benchmark.discovery_ports import (
    ExecutionObservation,
    ExitKind,
    ObservationTriage,
    classify_observation,
)


def _classify(
    exit_code: int | None,
    stderr: str = "",
    *,
    timed_out: bool = False,
    resource_limit_hit: bool = False,
    backend_error: str | None = None,
) -> ExitKind:
    return classify_observation(
        exit_code,
        stderr,
        timed_out=timed_out,
        resource_limit_hit=resource_limit_hit,
        backend_error=backend_error,
    )


# --- §2.1 test matrix: exit_kind -------------------------------------------


def test_clean_exit_is_clean() -> None:
    assert _classify(0) is ExitKind.CLEAN


def test_explicit_exit_one_is_expected_error() -> None:
    assert _classify(1) is ExitKind.EXPECTED_ERROR


def test_js_syntax_error_is_expected_error() -> None:
    assert (
        _classify(1, "SyntaxError: unexpected token at qjs:1:5")
        is ExitKind.EXPECTED_ERROR
    )


def test_wasm_controlled_trap_is_expected_error() -> None:
    assert (
        _classify(1, "wasm3: wasm trap: unreachable executed")
        is ExitKind.EXPECTED_ERROR
    )


def test_target_assertion_is_target_assertion() -> None:
    assert (
        _classify(1, "quickjs: Assertion failed: p->tag >= 0 at quickjs.c:123")
        is ExitKind.TARGET_ASSERTION
    )


def test_windows_access_violation_is_memory_fault() -> None:
    assert _classify(0xC0000005) is ExitKind.MEMORY_FAULT


def test_windows_asan_failfast_is_memory_fault() -> None:
    assert _classify(0xC0000409) is ExitKind.MEMORY_FAULT


def test_linux_sigsegv_is_memory_fault() -> None:
    assert _classify(-11) is ExitKind.MEMORY_FAULT


def test_sanitizer_report_is_memory_fault() -> None:
    assert (
        _classify(
            1,
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address",
        )
        is ExitKind.MEMORY_FAULT
    )


def test_timeout_is_timeout() -> None:
    assert _classify(None, timed_out=True) is ExitKind.TIMEOUT


def test_memory_limit_is_resource_limit() -> None:
    assert (
        _classify(None, resource_limit_hit=True) is ExitKind.RESOURCE_LIMIT
    )


def test_target_hash_mismatch_is_executor_error() -> None:
    assert (
        _classify(None, backend_error="target hash mismatch; execution blocked")
        is ExitKind.EXECUTOR_ERROR
    )


def test_executor_error_takes_priority_over_timeout() -> None:
    # P0: executor/hash errors are excluded before timeouts.
    assert (
        _classify(
            None,
            timed_out=True,
            backend_error="target hash mismatch; execution blocked",
        )
        is ExitKind.EXECUTOR_ERROR
    )


def test_unknown_nonzero_exit_never_defaults_to_crash() -> None:
    # A nonzero exit with no sanitizer / trusted OS exception / assertion must
    # be EXPECTED_ERROR, never a memory fault.
    assert _classify(2, "generic error message") is ExitKind.EXPECTED_ERROR
    assert _classify(-2, "some failure") is ExitKind.EXPECTED_ERROR


# --- cluster only reviews faults (FP gating) -------------------------------


def _obs(
    exit_code: int | None,
    *,
    crashed: bool,
    stderr: str = "",
    exit_kind: ExitKind | None = None,
    frame: str | None = None,
) -> ExecutionObservation:
    return ExecutionObservation(
        input_sha256="a" * 64,
        target_sha256="b" * 64,
        exit_code=exit_code,
        timed_out=False,
        crashed=crashed,
        sanitizer_kind=None,
        stack_frames=(frame,) if frame else (),
        stderr_artifact=None,
        isolation_capabilities=frozenset(),
        stderr_head=stderr,
        exit_kind=exit_kind,
    )


def test_cluster_drops_expected_error_even_if_crashed_flag_set() -> None:
    # Regression for the P0 bug: an abnormal exit with crashed=True and
    # exit_kind=expected_error must NOT become a candidate/FP.
    fault = _obs(0xC0000005, crashed=True, exit_kind=ExitKind.MEMORY_FAULT, frame="q.c:10")
    expected = _obs(1, crashed=True, exit_kind=ExitKind.EXPECTED_ERROR, stderr="SyntaxError")
    clusters = ObservationTriage.cluster([fault, expected], run_id="t")
    assert len(clusters) == 1
    assert clusters[0].top_frame == "q.c:10"


def test_cluster_keeps_target_assertion_for_review() -> None:
    # TARGET_ASSERTION is worth investigating but not a security bug; it
    # clusters separately so it stays reviewable without being auto-confirmed.
    assertion = _obs(
        1, crashed=True, exit_kind=ExitKind.TARGET_ASSERTION, stderr="Assertion failed"
    )
    clusters = ObservationTriage.cluster([assertion], run_id="t")
    assert len(clusters) == 1
    assert clusters[0].key.startswith("no_crash|")


def test_cluster_backward_compatible_without_exit_kind() -> None:
    # Legacy callers that construct observations without exit_kind keep the
    # old crashed-flag behavior.
    legacy = _obs(0xC0000005, crashed=True, exit_kind=None, frame="q.c:10")
    clusters = ObservationTriage.cluster([legacy], run_id="t")
    assert len(clusters) == 1


# --- runner: crash counting and candidate convergence (P0) -----------------


class _FakeExecutor:
    """Deterministic executor keyed on the input payload prefix."""

    def capabilities(self) -> frozenset[str]:
        return frozenset({"cpu_time_limits"})

    def execute(self, spec, input_path: Path) -> ExecutionObservation:
        payload = input_path.read_bytes()
        if payload.startswith(b"FAULT"):
            return _obs(
                0xC0000005,
                crashed=True,
                exit_kind=ExitKind.MEMORY_FAULT,
                frame="quickjs.c:10",
            )
        if payload.startswith(b"ERR"):
            # Abnormal exit that used to inflate FP under the crashed flag.
            return _obs(
                1,
                crashed=True,
                exit_kind=ExitKind.EXPECTED_ERROR,
                stderr="SyntaxError: unexpected token",
            )
        return _obs(0, crashed=False, exit_kind=ExitKind.CLEAN)


def test_runner_counts_only_faults_and_emits_one_candidate(tmp_path: Path) -> None:
    from vulnagent.benchmark.discovery_ports import AgentTargetSpec
    from vulnagent.benchmark.runner import BlindDiscoveryRunner

    spec = AgentTargetSpec(
        opaque_case_id="opaque-t",
        target_path=tmp_path / "qjs_asan.exe",
        target_sha256=None,
        seed_dir=tmp_path / "seeds",
        time_budget_seconds=60,
        max_executions=10,
    )
    (tmp_path / "seeds").mkdir()
    runner = BlindDiscoveryRunner(workdir=tmp_path / "run")
    outcome = runner.run(
        spec=spec,
        executor=_FakeExecutor(),
        seed=7,
        extra_seed_inputs=[b"FAULT1", b"ERR1", b"ERR2", b"OK"],
    )
    # P0: only the single memory fault counts as a crash/candidate; the two
    # ordinary errors stay in execution statistics but never become findings.
    assert outcome.executions == 4
    assert outcome.crashes == 1
    assert len(outcome.clusters) == 1
    assert len(outcome.candidates) == 1

