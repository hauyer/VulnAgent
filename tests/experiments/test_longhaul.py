"""Long-haul research runner orchestration tests (M4).

The container RUN step is dependency-injected, so these tests exercise
the orchestration logic: multi-episode loop, checkpoint saves, crash
stop + evidence packaging, and budget/exhaustion closure — without
Docker or a network.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))

from run_longhaul import _coverage_stalled, run_longhaul_episodes  # noqa: E402

TARGET_CFG = {
    "version": "9.9.9",
    "harness": "experiments/research/harness/fuzz_cjson.c",
    "seed_dir": "experiments/research/seeds/json",
    "fuzz_max_len": 65536,
    "compiler": "clang-18 -g -O1 -fsanitize=address,undefined",
}


def _mock_fuzz(unique_crashes: int, base: Path | None = None):
    def fn(target_key: str, seconds: int, ep_workdir: str,
           extra_seeds=None) -> dict:
        if unique_crashes and base is not None:
            # Materialize a crash artifact in THIS run's isolated directory
            # (runs/<run_id>/ep-runs/epN), matching the new run isolation.
            parts = ep_workdir.replace("\\", "/").split("/")
            run_id = parts[parts.index("runs") + 1] if "runs" in parts else None
            if run_id:
                crash = base / target_key / "runs" / run_id / "ep-runs" / "ep1"
            else:  # legacy layout fallback (kept for older callers)
                crash = base / target_key / "ep-runs" / "ep1"
            crash.mkdir(parents=True, exist_ok=True)
            (crash / "artifacts-crash-0").write_bytes(b"x")
        return {
            "target": target_key,
            "unique_crashes": unique_crashes,
            "fuzz": {"runs": 1234, "exit_code": 0},
            "crash_artifacts": unique_crashes,
            "guided_seeds": [s.name for s in (extra_seeds or [])] if extra_seeds
                            else [],
        }
    return fn


class TestLonghaul:
    def test_zero_crash_runs_all_episodes(self, tmp_path: Path) -> None:
        manifest = asyncio.run(run_longhaul_episodes(
            target_key="cjson-1.7.18", cfg=TARGET_CFG,
            total_seconds=60, episode_seconds=20, max_episodes=3,
            work_root=tmp_path,
            run_fuzz_fn=_mock_fuzz(0),
            checkpoint_dir=tmp_path / "ckpt",
        ))
        assert manifest["episodes_run"] == 3
        assert manifest["unique_crashes"] == 0
        assert manifest["final_state"] == "done"
        # checkpoints were saved per episode
        assert (tmp_path / "ckpt" / ".research" / "checkpoint.json").is_file()
        # evidence package is empty
        assert manifest["evidence_package"]["count"] == 0
        assert (tmp_path / "cjson-1.7.18" / "longhaul_manifest.json").is_file()

    def test_crash_stops_early_with_evidence(self, tmp_path: Path) -> None:
        # Pure orchestration test with an injected mock crash. Use a harness
        # path that does not resolve so the entry map is unavailable
        # (information insufficient, not untestable): the runner executes,
        # and the crash closes the loop after one episode.
        cfg = dict(TARGET_CFG)
        cfg["harness"] = "experiments/research/harness/does_not_exist.c"
        manifest = asyncio.run(run_longhaul_episodes(
            target_key="cjson-1.7.18", cfg=cfg,
            total_seconds=300, episode_seconds=30, max_episodes=5,
            work_root=tmp_path,
            run_fuzz_fn=_mock_fuzz(1, tmp_path),  # crash on the first episode
            checkpoint_dir=tmp_path / "ckpt",
        ))
        assert manifest["episodes_run"] == 1  # stopped at first crash
        assert manifest["unique_crashes"] == 1
        assert manifest["evidence_package"]["count"] == 1

    def test_budget_exhaustion_closes(self, tmp_path: Path) -> None:
        manifest = asyncio.run(run_longhaul_episodes(
            target_key="cjson-1.7.18", cfg=TARGET_CFG,
            total_seconds=10, episode_seconds=90, max_episodes=10,
            work_root=tmp_path,
            run_fuzz_fn=_mock_fuzz(0),
            checkpoint_dir=tmp_path / "ckpt",
        ))
        # wall-clock budget forces closure before 10 episodes
        assert manifest["episodes_run"] < 10
        assert manifest["final_state"] == "done"
        assert manifest["unique_crashes"] == 0

    def test_budget_exhausted_mid_episode_closes_cleanly(self, tmp_path: Path) -> None:
        # Regression (round-2 longhaul): with a tight budget, the next
        # episode's hypothesize/build steps drive the deterministic close-out
        # (BLOCKED_BUDGET -> EVIDENCE_PACKAGE -> DONE) BEFORE the fuzz runs,
        # and the fuzz still executes. The runner must NOT unconditionally
        # transition to OBSERVE afterwards (that raised
        # "illegal transition done -> observe") and must still write a final
        # manifest and return exit 0.
        manifest = asyncio.run(run_longhaul_episodes(
            target_key="cjson-1.7.18", cfg=TARGET_CFG,
            total_seconds=0, episode_seconds=200, max_episodes=4,
            work_root=tmp_path,
            run_fuzz_fn=_mock_fuzz(0),
            checkpoint_dir=tmp_path / "ckpt",
        ))
        assert manifest["episodes_run"] < 4
        assert manifest["final_state"] == "done"
        assert manifest["unique_crashes"] == 0
        assert (tmp_path / "cjson-1.7.18" / "longhaul_manifest.json").is_file()


class TestCoverageStall:
    def test_growth_is_not_stall(self) -> None:
        assert _coverage_stalled([100, 101, 102]) is False
        assert _coverage_stalled([100, 101]) is False

    def test_two_flat_episodes_is_stall(self) -> None:
        assert _coverage_stalled([100, 101, 101, 101]) is True
        assert _coverage_stalled([100, 100, 100]) is True

    def test_missing_ft_never_stalls(self) -> None:
        # No ft signal (mock fuzz / parse failure) must never cut the loop.
        assert _coverage_stalled([None, None, None, None]) is False
        assert _coverage_stalled([100, None, None, None]) is False
