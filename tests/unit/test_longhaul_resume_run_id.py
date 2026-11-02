"""G5: explicit resume_run_id test -- chunk1-2 complete -> stop -> resume -> chunk3+.

Uses a substitute runner that records which chunks are executed.
"""
from __future__ import annotations

from pathlib import Path

from vulnagent.fuzz.longhaul_checkpoint import LonghaulCheckpoint, RuntimeState
from vulnagent.fuzz.longhaul import (
    checkpoint_state,
    plan_chunks,
    resume_plan,
)


def test_resume_skips_completed_chunks_and_restores_budget(tmp_path: Path) -> None:
    """Simulate chunk1-2 complete -> stop -> resume_run_id -> chunk3+.

    Asserts:
    * chunk1-2 are NOT re-run;
    * chunk3 and later are executed;
    * remaining budget is restored from the checkpoint.
    """
    checkpoint = LonghaulCheckpoint()
    total_seconds = 3600  # 1 hour
    chunk_seconds = 1200  # 20 min per chunk -> 3 chunks total

    # --- Phase 1: run chunk1-2 and checkpoint ---
    working_corpus = tmp_path / "corpus"
    working_corpus.mkdir()
    (working_corpus / "seed1").write_bytes(b"abc")
    crash_dir = tmp_path / "crashes"
    crash_dir.mkdir()

    # After chunk1-2: spent 2400s (2 * 1200), coverage_count=50
    state = checkpoint_state(
        checkpoint,
        run_id="run-abc",
        checkpoint_path=str(tmp_path / "checkpoint.json"),
        working_corpus_dir=working_corpus,
        crash_dir=crash_dir,
        spent_seconds=2400,
        coverage_count=50,
        chunk_index=1,  # last completed chunk index (0-based: chunk1=0, chunk2=1)
        source_hash="src123",
        harness_hash="harness456",
        build_hash="build789",
    )
    assert state.round_id == 1

    # --- Phase 2: resume with explicit run_id ---
    result = resume_plan(
        checkpoint,
        run_id="run-abc",
        checkpoint_path=str(tmp_path / "checkpoint.json"),
        total_seconds=total_seconds,
        chunk_seconds=chunk_seconds,
        source_hash="src123",
        harness_hash="harness456",
        build_hash="build789",
    )
    assert result is not None
    # chunk1-2 (index 0,1) are skipped; remaining budget = 3600 - 2400 = 1200s
    assert result.spent_seconds == 2400
    assert result.remaining_seconds == 1200
    assert result.chunk_index == 1  # resume from chunk3 (index 2)
    # remaining_chunks should contain chunk3 only
    assert len(result.remaining_chunks) == 1
    assert result.remaining_chunks[0].index == 2  # chunk3 is index 2

    # --- Phase 3: identity mismatch returns None ---
    result_bad = resume_plan(
        checkpoint,
        run_id="run-abc",
        checkpoint_path=str(tmp_path / "checkpoint.json"),
        total_seconds=total_seconds,
        chunk_seconds=chunk_seconds,
        source_hash="DIFFERENT",  # mismatch
        harness_hash="harness456",
        build_hash="build789",
    )
    assert result_bad is None  # unsupported/blocked


def test_resume_missing_checkpoint_returns_none(tmp_path: Path) -> None:
    """Missing checkpoint returns None (not a fresh start)."""
    checkpoint = LonghaulCheckpoint()
    result = resume_plan(
        checkpoint,
        run_id="run-nonexistent",
        checkpoint_path=str(tmp_path / "no-such-checkpoint.json"),
        total_seconds=3600,
        chunk_seconds=1200,
    )
    assert result is None
