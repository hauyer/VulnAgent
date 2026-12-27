"""Deterministic tests for fuzz/longhaul.py (no docker, no network)."""

from __future__ import annotations

import pytest

from vulnagent.fuzz.longhaul_checkpoint import LonghaulCheckpoint
from vulnagent.fuzz.longhaul import (
    DECISION_CONTINUE,
    DECISION_MERGE,
    DECISION_STOP_BUDGET,
    DECISION_STOP_NO_PROGRESS,
    ChunkOutcome,
    LonghaulPlan,
    build_libfuzzer_cmd,
    build_merge_cmd,
    build_minimize_crash_cmd,
    checkpoint_state,
    list_crash_files,
    parse_final_stats,
    plan_after_chunk,
    plan_chunks,
    resume_plan,
)


def _plan(**kw) -> LonghaulPlan:
    base = dict(total_seconds=86400, chunk_seconds=1800)
    base.update(kw)
    return LonghaulPlan(**base)


# ---------------------------------------------------------------------------
# Command construction
# ---------------------------------------------------------------------------


class TestLibfuzzerCmd:
    def test_dual_corpus_order_working_first(self) -> None:
        plan = _plan()
        cmd = build_libfuzzer_cmd(
            plan,
            binary="/workspace/build/target_fuzzer",
            seed_corpus_dir="/workspace/seeds",
            working_corpus_dir="/workspace/corpus",
            crash_dir="/workspace/crashes",
        )
        # Working corpus (writable) BEFORE seed corpus (read-only).
        wi = cmd.index("/workspace/corpus/")
        si = cmd.index("/workspace/seeds/")
        assert wi < si, cmd

    def test_resume_working_first_no_seed_dir(self) -> None:
        plan = _plan()
        cmd = build_libfuzzer_cmd(
            plan,
            binary="/workspace/build/target_fuzzer",
            seed_corpus_dir="/workspace/seeds",
            working_corpus_dir="/workspace/corpus",
            crash_dir="/workspace/crashes",
            resume=True,
        )
        # On resume the persisted working dir is the only corpus arg.
        assert cmd.index("/workspace/corpus/") == cmd.index("/workspace/build/target_fuzzer") + len("/workspace/build/target_fuzzer") + 1
        assert "/workspace/seeds/" not in cmd

    def test_value_profile_on_by_default(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(),
            binary="/b/f",
            seed_corpus_dir="/s",
            working_corpus_dir="/w",
            crash_dir="/c",
        )
        assert "-use_value_profile=1" in cmd

    def test_value_profile_can_disable(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(use_value_profile=False),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        assert "-use_value_profile=1" not in cmd

    def test_fork_flag_from_jobs(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(jobs=4),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        assert "-fork=4" in cmd

    def test_artifact_prefix_ends_with_separator(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        # shlex.quote only quotes when needed; /c/ needs no quotes. The key
        # invariant is the trailing path separator.
        assert "-artifact_prefix=/c/" in cmd

    def test_entropic_opt_in(self) -> None:
        on = build_libfuzzer_cmd(
            _plan(entropic=True),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        assert "-entropic=1" in on
        assert "-entropic_power_schedule=1" in on

    def test_entropic_default_off_is_degradation_path(self) -> None:
        # Default plan has no entropic flags: this IS the clang-reject fallback
        # the integration layer selects when the target libFuzzer rejects them.
        cmd = build_libfuzzer_cmd(
            _plan(entropic=False),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        assert "-entropic=1" not in cmd
        assert "-entropic_power_schedule=1" not in cmd

    def test_dict_and_max_len_passthrough(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(dict_path="/workspace/harness/dict.dict", max_len=4096),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        assert "-dict=/workspace/harness/dict.dict" in cmd
        assert "-max_len=4096" in cmd

    def test_spaced_paths_are_quoted(self) -> None:
        # Paths with spaces MUST be shell-quoted so the inner sh still parses.
        cmd = build_libfuzzer_cmd(
            _plan(dict_path="/workspace/my harness/dict.dict"),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c dir",
        )
        assert "-dict='/workspace/my harness/dict.dict'" in cmd
        assert "-artifact_prefix='/c dir/'" in cmd

    def test_signal_handlers_and_no_leak(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
        )
        for flag in ("-handle_segv=1", "-handle_abrt=1", "-handle_bus=1", "-detect_leaks=0"):
            assert flag in cmd
        assert "-handle_abort=1" not in cmd

    def test_chunk_time_used(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(chunk_seconds=1800),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
            chunk_seconds=1800,
        )
        assert "-max_total_time=1800" in cmd

    def test_explicit_chunk_seed_is_forwarded(self) -> None:
        cmd = build_libfuzzer_cmd(
            _plan(random_seed=123),
            binary="/b/f", seed_corpus_dir="/s", working_corpus_dir="/w", crash_dir="/c",
            seed=456,
        )
        assert "-seed=456" in cmd

    @pytest.mark.parametrize("seed", [True, -1, 0x80000000, 1.5])
    def test_invalid_seed_is_rejected(self, seed) -> None:
        with pytest.raises(ValueError, match="seed"):
            build_libfuzzer_cmd(
                _plan(), binary="/b/f", seed_corpus_dir="/s",
                working_corpus_dir="/w", crash_dir="/c", seed=seed,
            )


class TestMergeMinimize:
    def test_merge_cmd_working_first_seed_second(self) -> None:
        cmd = build_merge_cmd("/b/f", "/workspace/corpus", "/workspace/seeds")
        assert "-merge=1" in cmd
        # result corpus first, seed read-only second.
        assert cmd.index("/workspace/corpus/") < cmd.index("/workspace/seeds/")

    def test_minimize_crash_uses_single_file_not_corpus_dirs(self) -> None:
        cmd = build_minimize_crash_cmd(
            "/b/f", "/workspace/crashes/crash-abc", crash_out_dir="/workspace/pocs/min",
        )
        assert "-minimize_crash=1" in cmd
        assert "/workspace/crashes/crash-abc" in cmd
        # minimize must NOT carry a -merge flag.
        assert "-merge" not in cmd


# ---------------------------------------------------------------------------
# Chunk splitting
# ---------------------------------------------------------------------------


class TestPlanChunks:
    def test_86400_1800_split(self) -> None:
        chunks = plan_chunks(86400, 1800, merge_every=3)
        assert len(chunks) == 48
        assert chunks[0].index == 0
        assert chunks[0].start_seconds == 0
        assert chunks[0].end_seconds == 1800
        assert chunks[-1].end_seconds == 86400
        # every chunk checkpoints; merge on schedule + always on last.
        assert all(c.do_checkpoint for c in chunks)
        assert chunks[-1].do_merge is True
        # chunk index 2 (3rd block) is a scheduled merge point.
        assert chunks[2].do_merge is True

    def test_large_budget_not_capped(self) -> None:
        # 7 days, far beyond the old 3600s CLI smoke limit.
        chunks = plan_chunks(7 * 86400, 1800)
        assert len(chunks) == 7 * 48

    @pytest.mark.parametrize("total,chunk", [(0, 100), (-10, 100), (100, 0), (100, -5), (100, 200)])
    def test_illegal_budgets_raise(self, total, chunk) -> None:
        with pytest.raises(ValueError):
            plan_chunks(total, chunk)

    def test_plan_validation_rejects_chunk_gt_total(self) -> None:
        with pytest.raises(ValueError):
            LonghaulPlan(total_seconds=100, chunk_seconds=200)

    @pytest.mark.parametrize("seed", [True, -1, 0x80000000, 1.5])
    def test_plan_validation_rejects_invalid_seed(self, seed) -> None:
        with pytest.raises(ValueError, match="random_seed"):
            LonghaulPlan(total_seconds=100, chunk_seconds=100, random_seed=seed)


# ---------------------------------------------------------------------------
# Final stats / crash enumeration
# ---------------------------------------------------------------------------


class TestStats:
    def test_parse_final_stats(self) -> None:
        text = (
            "#1024 DONE cov: 120 ft: 45 corp: 6/1200b exec/s: 980 rss: 50Mb\n"
            "stat::number_of_executed_units: 1024\n"
            "stat::executed_per_sec: 980\n"
            "stat::corpus_size: 6\n"
        )
        s = parse_final_stats(text)
        assert s.executed_units == 1024
        assert s.execs_per_sec == 980
        assert s.corpus_entries == 6
        assert s.corpus_bytes == 1200
        assert s.edges == 120
        assert s.features == 45
        assert s.executed_units_source == "final_stats"
        assert s.executed_units_complete is True

    def test_progress_counter_is_preserved_but_marked_incomplete(self) -> None:
        s = parse_final_stats(
            "#12345: cov: 98 ft: 245 corp: 11/1200b exec/s: 44 rss: 8Mb\n"
        )
        assert s.executed_units == 12345
        assert s.executed_units_source == "progress_counter"
        assert s.executed_units_complete is False

    def test_done_marker_is_an_exact_unit_count(self) -> None:
        s = parse_final_stats("#54321 DONE cov: 98 ft: 245\n")
        assert s.executed_units == 54321
        assert s.executed_units_source == "done_marker"
        assert s.executed_units_complete is True

    def test_missing_stats_degrade_to_none(self) -> None:
        s = parse_final_stats("")
        assert s.executed_units is None
        assert s.execs_per_sec is None

    def test_list_crash_files(self, tmp_path) -> None:
        (tmp_path / "crash-2026-01-01").write_bytes(b"x")
        (tmp_path / "crash-2026-01-02").write_bytes(b"y")
        (tmp_path / "notacrash").write_bytes(b"z")
        names = list_crash_files(tmp_path)
        assert names == ["crash-2026-01-01", "crash-2026-01-02"]


# ---------------------------------------------------------------------------
# Checkpoint / resume
# ---------------------------------------------------------------------------


class TestCheckpointResume:
    def test_save_resume_roundtrip(self, tmp_path) -> None:
        ckpt = LonghaulCheckpoint()
        work = tmp_path / "corpus"
        work.mkdir()
        (work / "seed-a").write_bytes(b"hello")
        crashes = tmp_path / "crashes"
        crashes.mkdir()
        (crashes / "crash-1").write_bytes(b"bad")
        path = str(tmp_path / "ckpt.json")

        checkpoint_state(
            ckpt, run_id="run-X", checkpoint_path=path,
            working_corpus_dir=work, crash_dir=crashes,
            spent_seconds=3600, coverage_count=120, chunk_index=1,
            new_crashes=["crash-1"],
        )
        res = resume_plan(
            ckpt, run_id="run-X", checkpoint_path=path,
            total_seconds=86400, chunk_seconds=1800,
        )
        assert res is not None
        assert res.spent_seconds == 3600
        assert res.remaining_seconds == 86400 - 3600
        assert res.coverage_count == 120
        assert res.needs_merge is True
        assert res.remaining_chunks[0].start_seconds == 0
        # 82800s / 1800 = 46 remaining chunks.
        assert len(res.remaining_chunks) == 46
        assert any("seed-a" in f for f in res.corpus_files)
        assert "crash-1" in res.crash_files

    def test_identity_mismatch_rejected(self, tmp_path) -> None:
        ckpt = LonghaulCheckpoint()
        work = tmp_path / "corpus"
        work.mkdir()
        crashes = tmp_path / "crashes"
        crashes.mkdir()
        path = str(tmp_path / "ckpt.json")
        checkpoint_state(
            ckpt, run_id="run-A", checkpoint_path=path,
            working_corpus_dir=work, crash_dir=crashes,
            spent_seconds=100, coverage_count=1, chunk_index=0,
        )
        # Source/harness/build changed -> a DIFFERENT run_id must be refused.
        assert resume_plan(
            ckpt, run_id="run-B", checkpoint_path=path,
            total_seconds=86400, chunk_seconds=1800,
        ) is None

    def test_missing_checkpoint_returns_none(self, tmp_path) -> None:
        ckpt = LonghaulCheckpoint()
        assert resume_plan(
            ckpt, run_id="run-X", checkpoint_path=str(tmp_path / "nope.json"),
            total_seconds=86400, chunk_seconds=1800,
        ) is None


# ---------------------------------------------------------------------------
# Post-chunk decisions
# ---------------------------------------------------------------------------


class TestChunkDecision:
    def test_budget_exhausted(self) -> None:
        plan = _plan(total_seconds=1800, chunk_seconds=1800)
        outcome = ChunkOutcome(index=0, spent_seconds=1800, coverage_before=10, coverage_after=20)
        d = plan_after_chunk(outcome, plan)
        assert d.kind == DECISION_STOP_BUDGET

    def test_progress_continues(self) -> None:
        plan = _plan(total_seconds=86400, chunk_seconds=1800, merge_every_chunks=3)
        outcome = ChunkOutcome(
            index=0, spent_seconds=1800, coverage_before=10, coverage_after=25,
            new_crashes=1,
        )
        d = plan_after_chunk(outcome, plan)
        assert d.kind == DECISION_CONTINUE
        assert d.consecutive_flat == 0

    def test_scheduled_merge(self) -> None:
        plan = _plan(total_seconds=86400, chunk_seconds=1800, merge_every_chunks=3)
        # chunk index 2 = 3rd block, still progressing coverage.
        outcome = ChunkOutcome(
            index=2, spent_seconds=5400, coverage_before=30, coverage_after=31,
        )
        d = plan_after_chunk(outcome, plan)
        assert d.kind == DECISION_MERGE

    def test_no_progress_stops_after_stall(self) -> None:
        plan = _plan(total_seconds=86400, chunk_seconds=1800, stall_chunks=3)
        # Three flat chunks in a row, no coverage movement, no crash, no units.
        outcome = ChunkOutcome(
            index=3, spent_seconds=7200, coverage_before=40, coverage_after=40,
            new_crashes=0, new_corpus_units=0,
        )
        d = plan_after_chunk(outcome, plan, consecutive_flat=2)
        assert d.kind == DECISION_STOP_NO_PROGRESS
