"""PoC executor tests."""

from __future__ import annotations

from vulnagent.execution.controlled_executor import ExecutionResult
from vulnagent.verification.poc_executor import PoCExecutor


class TestPoCExecutorMock:
    """Default mock mode: results are tagged simulated."""

    def test_crash_detection_is_simulated(self) -> None:
        ex = PoCExecutor()
        r = ex.execute("/bin/fuzz", b"malicious input", crashes=True, sanitizer_output="WRITE of size 8")
        assert r.crashed is True
        assert r.simulated is True
        assert "SIMULATED" in r.note
        assert len(r.evidence_ids) >= 2

    def test_no_crash_is_simulated(self) -> None:
        ex = PoCExecutor()
        r = ex.execute("/bin/fuzz", b"valid input", crashes=False)
        assert r.crashed is False
        assert r.exit_code == 0
        assert r.simulated is True


class TestPoCExecutorReal:
    """Real mode: outcomes are classified, never inferred from exit code alone."""

    def test_real_mode_missing_binary(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex.execute("/nonexistent/fuzz", b"input")
        assert r.crashed is False
        assert r.simulated is False
        assert r.outcome == "unavailable"
        assert "unavailable" in r.note

    def test_clean_exit_is_no_crash(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex._classify(ExecutionResult(
            returncode=0, timed_out=False, crashed=False, elapsed_ms=10.0,
            stdout=b"", stderr=b"", signature="s", runtime_trace=[],
            executed=True,
        ))
        assert r.crashed is False
        assert r.outcome == "no_crash"

    def test_sanitizer_report_is_target_fault(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex._classify(ExecutionResult(
            returncode=1, timed_out=False, crashed=True, elapsed_ms=10.0,
            stdout=b"", stderr=b"==ERROR: AddressSanitizer: heap-buffer-overflow\nWRITE of size 8",
            signature="s", runtime_trace=[], executed=True,
        ))
        assert r.crashed is True
        assert r.outcome == "crash"
        assert "AddressSanitizer" in r.sanitizer_report

    def test_plain_nonzero_is_error_not_fault(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex._classify(ExecutionResult(
            returncode=3, timed_out=False, crashed=True, elapsed_ms=10.0,
            stdout=b"", stderr=b"usage error", signature="s", runtime_trace=[],
            executed=True,
        ))
        assert r.crashed is False
        assert r.outcome == "error"
        assert "not treated as a confirmed fault" in r.note

    def test_timeout_is_not_fault(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex._classify(ExecutionResult(
            returncode=None, timed_out=True, crashed=False, elapsed_ms=10_000.0,
            stdout=b"", stderr=b"", signature="timeout", runtime_trace=[],
            executed=True,
        ))
        assert r.crashed is False
        assert r.outcome == "timeout"

    def test_rejection_exit_is_not_fault(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex._classify(ExecutionResult(
            returncode=77, timed_out=False, crashed=True, elapsed_ms=10.0,
            stdout=b"", stderr=b"", signature="s", runtime_trace=[],
            executed=True,
        ))
        assert r.crashed is False
        assert r.outcome == "rejected"

    def test_launch_failure_is_unavailable(self) -> None:
        ex = PoCExecutor(mock=False)
        r = ex._classify(ExecutionResult(
            returncode=None, timed_out=False, crashed=False, elapsed_ms=0.0,
            stdout=b"", stderr=b"", signature="", runtime_trace=[],
            executed=False, error="command not found",
        ))
        assert r.outcome == "unavailable"
