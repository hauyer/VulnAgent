"""F03.5-style watchdog: stall detection must use monotonic time only.

Regression basis (2026-11-04): libFuzzer's wall-clock ``-timeout`` printed
``timeout after -2 seconds`` and exit 70 after a WSL2 clock jump; 7/8 workers
died after 31 minutes, the journal logged ``Clock change detected`` 199 times,
and three processes wrote timeout files within 3 ms of one second.
"""

from __future__ import annotations

import inspect
import json

import pytest

from vulnagent.fuzz import watchdog as watchdog_module
from vulnagent.fuzz.watchdog import (
    DEFAULT_STALL_SECONDS,
    HangEvent,
    ProgressWatchdog,
    run_with_watchdog,
    write_hang_evidence,
)
from vulnagent.sandbox.native_toolchain import (
    CommandResult,
    streaming_subprocess_runner,
)


class FakeClock:
    """Deterministic monotonic clock: one value per call."""

    def __init__(self, values) -> None:
        self._values = list(values)
        self.calls = 0

    def __call__(self) -> float:
        self.calls += 1
        return self._values.pop(0)


def _fake_runner(samples):
    def run(argv, timeout, report):
        killed = False
        for runs, coverage in samples:
            if report(runs, coverage):
                killed = True
                break
        stdout = "\n".join(f"#{runs} cov: {coverage}" for runs, coverage in samples)
        return CommandResult(returncode=-9 if killed else 0, stdout=stdout, stderr="")

    return run


def test_default_stall_is_120_seconds():
    assert DEFAULT_STALL_SECONDS == 120.0


def test_growing_progress_never_triggers():
    watchdog = ProgressWatchdog(120.0, clock=FakeClock([0.0, 0.5, 1.0, 1.5]))
    result, event = run_with_watchdog(
        _fake_runner([(1, 1), (2, 2), (3, 3)]),
        ["fuzz"],
        60.0,
        watchdog=watchdog,
    )

    assert result.returncode == 0
    assert event is None


def test_stalled_progress_triggers_hang_detected(tmp_path):
    watchdog = ProgressWatchdog(120.0, clock=FakeClock([0.0, 0.0, 130.0, 131.0]))
    result, event = run_with_watchdog(
        _fake_runner([(5, 3), (5, 3), (5, 3)]),
        ["fuzz"],
        60.0,
        watchdog=watchdog,
    )

    assert result.returncode == -9
    assert event is not None
    assert event.stalled_seconds >= 120.0
    assert event.runs == 5
    assert event.coverage == 3
    evidence = write_hang_evidence(
        event, tmp_path / "hang_detected_w0.json", worker_id=0, argv=["fuzz"]
    )
    document = json.loads(evidence.read_text(encoding="utf-8"))
    assert document["schema"] == "vulnagent.fuzz.hang_detected"
    assert document["decision"] == "stop_only"
    assert document["writes_finding"] is False
    assert "severity" not in document
    assert "status" not in document


def test_watchdog_source_uses_monotonic_only():
    source = inspect.getsource(watchdog_module)

    assert "time.time(" not in source
    assert "datetime.now" not in source
    assert "datetime.utcnow" not in source
    assert "time.monotonic" in source


def test_streaming_runner_source_uses_monotonic_only():
    # The literal source scan is the only honest guard for "no wall clock":
    # neither function ever receives a wall clock to be fooled by.
    source = inspect.getsource(streaming_subprocess_runner)

    assert "time.time(" not in source
    assert "datetime" not in source


@pytest.mark.parametrize("stall", [0, -1, 0.0])
def test_invalid_stall_rejected(stall):
    with pytest.raises(ValueError):
        ProgressWatchdog(stall, clock=FakeClock([0.0]))


def test_hang_event_is_pure_data():
    event = HangEvent(
        stalled_seconds=121.0,
        stall_limit_seconds=120.0,
        runs=7,
        coverage=2,
        last_change_monotonic=10.0,
        detected_monotonic=131.0,
        output_tail="#7 cov: 2",
    )
    assert event.runs == 7
