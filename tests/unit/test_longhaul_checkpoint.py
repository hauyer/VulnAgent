"""Long-haul checkpoint tests."""

from __future__ import annotations

from vulnagent.fuzz.longhaul_checkpoint import LonghaulCheckpoint, RuntimeState


class TestLonghaulCheckpoint:
    def test_save_and_load(self, tmp_path) -> None:
        cp = LonghaulCheckpoint()
        state = RuntimeState(run_id="run-1", corpus=["seed-a"], coverage={"parse"}, round_id=5)
        path = str(tmp_path / "ckpt.json")
        cp.save(state, path)
        loaded = cp.load(path, expected_run_id="run-1")
        assert loaded is not None
        assert loaded.round_id == 5
        assert "seed-a" in loaded.corpus
        assert "parse" in loaded.coverage

    def test_identity_mismatch_rejected(self, tmp_path) -> None:
        cp = LonghaulCheckpoint()
        cp.save(RuntimeState(run_id="run-1", corpus=[]), str(tmp_path / "ckpt.json"))
        result = cp.load(str(tmp_path / "ckpt.json"), expected_run_id="run-2")
        assert result is None

    def test_missing_file_returns_none(self, tmp_path) -> None:
        cp = LonghaulCheckpoint()
        assert cp.load(str(tmp_path / "nonexistent.json"), "run-1") is None
