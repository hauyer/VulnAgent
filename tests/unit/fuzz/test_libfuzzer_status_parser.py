"""Parser and watchdog verified against the real 2026-11-04 hunt logs.

The logs are read in place from ``artifacts/`` (read-only, never copied into
tests). They are untracked run outputs, so the tests skip when the artifact
directory is absent; when present they assert the concrete numbers below.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.fuzz.watchdog import ProgressWatchdog, run_with_watchdog
from vulnagent.sandbox.native_toolchain import CommandResult, parse_status

ROOT = Path(__file__).resolve().parents[3]
HUNT = ROOT / "artifacts" / "libarchive_linux_hunt_2026-11-04"
SEVEN_Z_LOG = HUNT / "7z_l1" / "run.log"
RAR5_LOG = HUNT / "rar5_l1" / "run.log"

pytestmark = pytest.mark.skipif(
    not SEVEN_Z_LOG.is_file() or not RAR5_LOG.is_file(),
    reason="real hunt logs are untracked artifacts and not present",
)


def _head_pulses(log: Path, lines: int):
    text = "\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[:lines])
    return parse_status(text)


class FakeClock:
    def __init__(self, values) -> None:
        self._values = list(values)

    def __call__(self) -> float:
        return float(self._values.pop(0))


def _replay_runner(pulses):
    def run(argv, timeout, report):
        killed = False
        for pulse in pulses:
            if report(pulse.runs, pulse.coverage):
                killed = True
                break
        return CommandResult(returncode=-9 if killed else 0, stdout="replay", stderr="")

    return run


@pytest.mark.parametrize(
    ("log", "expected"),
    [
        (SEVEN_Z_LOG, (1081091, 6131, 24560)),
        (RAR5_LOG, (1177086, 6225, 20286)),
    ],
)
def test_parser_extracts_real_log_values(log, expected):
    pulses = parse_status(log.read_text(encoding="utf-8", errors="replace"))

    assert len(pulses) > 100
    last = pulses[-1]
    assert (last.runs, last.coverage, last.features) == expected


def test_replay_of_growing_log_head_does_not_trigger():
    pulses = _head_pulses(SEVEN_Z_LOG, 200)
    assert len(pulses) >= 50
    watchdog = ProgressWatchdog(120.0, clock=FakeClock(range(1, len(pulses) + 2)))

    result, event = run_with_watchdog(
        _replay_runner(pulses), ["fuzz"], 60.0, watchdog=watchdog
    )

    assert result.returncode == 0
    assert event is None


def test_replay_of_identical_line_200_times_triggers():
    frozen = _head_pulses(SEVEN_Z_LOG, 200)[-1]
    pulses = [frozen] * 200
    watchdog = ProgressWatchdog(120.0, clock=FakeClock(range(201)))

    result, event = run_with_watchdog(
        _replay_runner(pulses), ["fuzz"], 60.0, watchdog=watchdog
    )

    assert result.returncode == -9
    assert event is not None
    assert event.stalled_seconds >= 120.0
    assert (event.runs, event.coverage) == (frozen.runs, frozen.coverage)
