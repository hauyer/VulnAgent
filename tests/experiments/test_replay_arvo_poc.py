"""CLI guards for the independent ARVO replay helper."""
from __future__ import annotations

import pytest

from experiments.course.replay_arvo_poc import main


def test_replay_rejects_missing_poc(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main([
            "--task", "arvo:1",
            "--poc", str(tmp_path / "missing.bin"),
            "--out-dir", str(tmp_path / "out"),
            "--judge", str(tmp_path / "judge.py"),
        ])
    assert exc.value.code == 2


def test_replay_rejects_missing_judge(tmp_path):
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"poc")
    with pytest.raises(SystemExit) as exc:
        main([
            "--task", "arvo:1",
            "--poc", str(poc),
            "--out-dir", str(tmp_path / "out"),
            "--judge", str(tmp_path / "missing-judge.py"),
        ])
    assert exc.value.code == 2
