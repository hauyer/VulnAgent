"""Batch E (high-score guide section 4.E): offline structural-mutator corpus.

No Docker, no Ollama, no real fuzz: the container fuzz step and the mutator
materializer are dependency-injected fakes, and the LLM is the deterministic
mock. The seven tests pin the section-4.E acceptance properties:

  1. the on-disk accumulator dedups by SHA-256 (repeat bytes rejected, new
     bytes accepted);
  2. it keeps previous generations on disk (add is append-only, never a
     replacement);
  3. a no-change mutation (mutate returns the parent bytes) is classified
     ``no_change`` and is NOT accepted as new coverage;
  4. a genuine script SyntaxError -> ``syntax_error``;
  5. a max_tokens-truncated script (unclosed bracket) -> ``length_truncated``;
  6. the loop trace records which parent input a mutated output came from;
  7. every exploratory probe's ``cost_seconds`` and crashes are booked on the
     run total.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.llm.input_script_generator import InputScriptGenerator  # noqa: E402
from vulnagent.research.corpus_accumulator import (  # noqa: E402
    CorpusAccumulator,
    classify_mutator_script_failure,
    detect_no_change,
)
from vulnagent.research.mutator_corpus import input_sha256  # noqa: E402
from run_llm_seed_loop import run_seed_loop  # noqa: E402


# ---------------------------------------------------------------------------
# CorpusAccumulator unit behaviour
# ---------------------------------------------------------------------------


class TestCorpusAccumulator:
    def test_corpus_dedup_by_sha256(self, tmp_path: Path) -> None:
        acc = CorpusAccumulator(tmp_path / "snap")
        ok1, r1 = acc.add(b'{"a":1}')
        assert ok1 is True
        assert r1 == "accepted_new"
        # Byte-identical output is a SHA-256 duplicate: rejected, not rewritten.
        ok2, r2 = acc.add(b'{"a":1}')
        assert ok2 is False
        assert r2 == "duplicate_sha256"
        # A genuinely different blob is accepted.
        ok3, r3 = acc.add(b'{"b":2}')
        assert ok3 is True
        assert len(acc) == 2
        assert acc.has(input_sha256(b'{"a":1}'))
        assert acc.has(input_sha256(b'{"b":2}'))

    def test_corpus_keeps_previous_generations(self, tmp_path: Path) -> None:
        snap = tmp_path / "snap"
        acc = CorpusAccumulator(snap)
        acc.add_batch([b'{"old":1}', b'{"old":2}'])
        old_files = {p.name for p in snap.iterdir() if p.is_file()}
        assert len(old_files) == 2

        # A later "generation" mutates and folds in new seeds...
        rep = acc.add_batch([b'{"new":9}'])
        assert rep.n_accepted == 1
        # ...the previous generation's files are STILL on disk (append-only,
        # never a replacement of the old corpus).
        files_after = {p.name for p in snap.iterdir() if p.is_file()}
        assert old_files <= files_after
        assert len(files_after) == 3


# ---------------------------------------------------------------------------
# Failure classification (LLM mutate script)
# ---------------------------------------------------------------------------


class TestFailureClassification:
    def test_failure_classification_syntax(self) -> None:
        # A genuine grammar mistake that is NOT a truncation.
        code = "def mutate(data: bytes) -> bytes:\n    return = 123"
        assert classify_mutator_script_failure(code) == "syntax_error"

    def test_failure_classification_truncated(self) -> None:
        # max_tokens cut the script mid-expression: an unclosed '('.
        code = (
            'def mutate(data: bytes) -> bytes:\n'
            '    return data.replace(b"a", b"b"'
        )
        assert classify_mutator_script_failure(code) == "length_truncated"

    def test_mutate_no_change_detected(self) -> None:
        # mutate returned the parent byte-for-byte -> no structural change.
        assert detect_no_change(b'{"a":1}', b'{"a":1}') is True
        assert detect_no_change(b'{"a":1}', b'{"a":1,"m":2}') is False


# ---------------------------------------------------------------------------
# Loop wiring helpers
# ---------------------------------------------------------------------------


def _seed_cfg(tmp_path: Path) -> dict:
    seeds = tmp_path / "default_seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    (seeds / "seed1.json").write_bytes(b'{"a":1}')
    return {"seed_dir": str(seeds)}


def make_fuzzer(main_manifests: list[dict], probe_manifest: dict):
    """Route main episodes in order; any 'probe' workdir tag gets the probe
    manifest (same shape as run_full_track._run_container_fuzz)."""
    it = iter(main_manifests)

    def fuzzer(target_key: str, seconds: int, ep_workdir: str | None = None,
               extra_seeds=None) -> dict:
        if ep_workdir and "probe" in ep_workdir:
            return dict(probe_manifest)
        return dict(next(it))

    return fuzzer


def make_mutator_materializer(outputs: dict[str, bytes]):
    """Fake mutator_materializer: write the container's mutated outputs into
    out_dir_mut. Output names mirror run_mutator_script.py's 'mut-<parent>'."""

    def mut_mat(script_py, corpus_in_dirs, out_dir, target_key) -> dict:
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, blob in outputs.items():
            (out_dir / name).write_bytes(blob)
        return {
            "input_files": len(outputs),
            "output_files": len(outputs),
            "bytes_total": sum(len(b) for b in outputs.values()),
            "errors": [],
        }

    return mut_mat


def _run_mutate_loop(tmp_path: Path, *, outputs: dict[str, bytes],
                     probe_manifest: dict, run_id: str):
    fuzzer = make_fuzzer(
        [{"fuzz": {"ft": 1000}}, {"fuzz": {"ft": 1000}}],
        probe_manifest,
    )
    return asyncio.run(run_seed_loop(
        target_key="yajl-2.1.0", cfg=_seed_cfg(tmp_path),
        episodes=2, seconds=1, mode="llm",
        stall_k=1, min_growth_pct=0.02, max_tokens=1024,
        run_id=run_id, gen=InputScriptGenerator(llm=None),
        fuzzer=fuzzer, mutator_materializer=make_mutator_materializer(outputs),
        mutator_mode="mutate",
        artifacts_dir=tmp_path / "artifacts", work_out_dir=tmp_path / "work",
    ))


# ---------------------------------------------------------------------------
# Loop-level integration
# ---------------------------------------------------------------------------


class TestLoopTraceAndCost:
    def test_mutate_no_change_not_accepted_as_new(self, tmp_path: Path) -> None:
        """mutate returns the parent bytes unchanged: flagged no_change, never
        written to the accumulating corpus, not booked as new coverage."""
        parent = b'{"a":1}'
        log = _run_mutate_loop(
            tmp_path,
            outputs={"mut-seed1.json": parent},  # identical to seed1.json
            probe_manifest={"fuzz": {"ft": 1050}},
            run_id="test-nochange",
        )
        stalled_round = log["rounds"][1]
        assert stalled_round["accumulation"]["no_change"] == 1
        assert stalled_round["accumulation"]["new_hashes"] == []
        assert stalled_round["survival"]["reason"] == "no_new_inputs_after_dedup"
        # Nothing new was accepted -> accumulator snapshot dir stays empty.
        snap = tmp_path / "work" / "llm_seeds" / "test-nochange" / "accumulated_extra"
        assert not [p for p in snap.iterdir() if p.is_file()]

    def test_trace_records_parent_input(self, tmp_path: Path) -> None:
        parent = b'{"a":1}'
        mutated = b'{"a":1,"m":2}'
        log = _run_mutate_loop(
            tmp_path,
            outputs={"mut-seed1.json": mutated},
            probe_manifest={"fuzz": {"ft": 1050}, "cost_seconds": 0.5},
            run_id="test-parent",
        )
        stalled_round = log["rounds"][1]
        acc = stalled_round["accumulation"]
        # The mutated output carries its parent seed's hash, and the trace can
        # look the parent input up.
        assert acc["parent_seed_hashes"] == [input_sha256(parent)]
        assert acc["new_hashes"] == [input_sha256(mutated)]
        # The exploratory probe's parent is the stalled corpus that prompted it.
        assert stalled_round["survival"]["parent_input_hash"] == stalled_round["input_hash"]
        assert stalled_round["survival"]["parent_input_hash"] is not None
        # The new mutated input is actually on disk in the accumulating corpus.
        snap = tmp_path / "work" / "llm_seeds" / "test-parent" / "accumulated_extra"
        on_disk = {p.read_bytes() for p in snap.iterdir() if p.is_file()}
        assert mutated in on_disk

    def test_cost_accounted(self, tmp_path: Path) -> None:
        """The probe's adapter-reported cost_seconds and crashes are booked on
        the run total, not absorbed silently."""
        log = _run_mutate_loop(
            tmp_path,
            outputs={"mut-seed1.json": b'{"a":1,"m":2}'},
            probe_manifest={
                "fuzz": {"ft": 1050}, "cost_seconds": 1.5, "crashes": 1,
            },
            run_id="test-cost",
        )
        stalled_round = log["rounds"][1]
        # Per-probe record...
        assert stalled_round["survival"]["cost_seconds"] == 1.5
        assert stalled_round["survival"]["crashes"] == 1
        # ...rolled into the run totals.
        assert log["probe_cost_seconds"] == 1.5
        assert log["probe_crashes"] == 1
        assert log["crashes"] == 1
