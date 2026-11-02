"""Stage-3b integration: prove the formal discovery campaign CONSUMES the four
new pure modules (seed harvester, longhaul planner, custom mutator) end-to-end
with a fake runner/LLM -- not just unit-testing them in isolation.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.unit.test_discovery_closed_loop import (
    FakeLLM, FakeRunner, _engine, _run,
)


def _wav_target(tmp_path: Path, *, with_seeds: bool = False) -> Path:
    proj = tmp_path / "wavparse"
    (proj / "include").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "include" / "wav.h").write_text(
        "int wav_open(const uint8_t *d, size_t s);\n", encoding="utf-8")
    (proj / "src" / "wav.c").write_text(
        "int wav_open(void *c,const void *b,int l){return 0;}\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(wavparse C)\n", encoding="utf-8")
    if with_seeds:
        # Real on-disk samples the harvester should discover under tests/data.
        td = proj / "tests" / "data"
        td.mkdir(parents=True)
        (td / "sample1.wav").write_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt ")
        (td / "sample2.txt").write_text("plain regression note\n", encoding="utf-8")
    return proj


def test_seed_harvest_wired_into_formal_campaign(tmp_path):
    engine = _engine(tmp_path, FakeLLM(),
                     runner_kwargs={"crashes_per_round": {0: []}})
    res = _run(engine, _wav_target(tmp_path, with_seeds=True))
    assert res.executed is True
    sc = res.metadata["stages"]["seed_corpus"]
    # Independent read-only seed corpus dir, NOT the working /workspace/corpus.
    assert sc["seed_corpus_dir"] == "/workspace/seed_corpus"
    # The harvested samples + a bundled wav fallback survived dedup.
    assert sc["harvested_total"] >= 1, sc
    prov = sc["harvested_by_provenance"]
    assert any(k.startswith("harvested:") for k in prov), prov
    assert "bundled" in prov
    # The independent seed_corpus directory on disk holds real sample files.
    ws = tmp_path / "ws"
    seed_dir = next(ws.glob("*/workspace/seed_corpus"))
    files = list(seed_dir.iterdir())
    assert files, "seed_corpus dir must be populated on disk"


def test_longhaul_plan_wired_when_time_budget_large(tmp_path):
    class MaterializingFakeRunner(FakeRunner):
        """Model the host-visible build artifact created inside Docker."""

        def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
            result = super().run_shell(inner_cmd, timeout_s)
            artifact = re.search(r"/workspace/build/([A-Za-z0-9_.+-]+)", inner_cmd)
            if result.returncode == 0 and artifact:
                build_dir = self.ws / "build"
                build_dir.mkdir(parents=True, exist_ok=True)
                binary = build_dir / artifact.group(1)
                if not binary.exists():
                    binary.write_bytes(b"synthetic-fuzzer-binary")
            return result

    engine = _engine(
        tmp_path,
        FakeLLM(),
        runner_cls=MaterializingFakeRunner,
        runner_kwargs={"crashes_per_round": {0: []}},
    )
    task_run_id = "a" * 20
    task_started_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    task_deadline_at = task_started_at + timedelta(seconds=7200)
    task_execution = {
        "schema": "task-execution/2",
        "task_id": "t-closed",
        "run_id": task_run_id,
        "budget_source": "time_budget_seconds",
        "requested_budget_seconds": 7200,
        "started_at": task_started_at.isoformat(),
        "deadline_at": task_deadline_at.isoformat(),
    }
    res = _run(
        engine, _wav_target(tmp_path),
        extra_metadata={"time_budget_seconds": 7200, "longhaul_threshold": 100,
                        "chunk_seconds": 1800, "fork_jobs": 2,
                        "entropic": False, "longhaul_resume": False,
                        "task_run_id": task_run_id,
                        "task_execution": task_execution,
                        "task_budget": {
                            "task_id": "t-closed", "run_id": task_run_id,
                            "deadline_at": task_deadline_at.isoformat(),
                            "requested_budget_seconds": 7200,
                            "allocated_fuzz_budget_seconds": 7200,
                        }},
        time_budget_seconds=7200)
    lh = res.metadata["stages"]["longhaul"]
    # Stage B2: the long-haul plan is no longer just "planned" -- it is actually
    # EXECUTED as resumable chunks (7200s / 1800s). The fake runner produces no
    # coverage signal, so the no-progress stall may stop early; what matters is
    # that the budget was split into <=3600s chunks, never one 24h round.
    assert lh["status"] == "executed"
    assert 0 < lh["total_seconds"] <= 7200
    assert lh["chunk_seconds"] == 1800
    chunks = lh["chunks"]
    assert len(chunks) >= 2, chunks
    assert all(c["spent_seconds"] <= 3600 for c in chunks)
    # Each chunk got a unique episode_id (stage A identity, no fixed ep1).
    episode_ids = {c["episode_id"] for c in chunks}
    assert len(episode_ids) == len(chunks)
    cmd = lh["dual_dir_command"]
    # writable working corpus first, read-only seed corpus second.
    assert cmd.index("/workspace/corpus/") < cmd.index("/workspace/seed_corpus/")
    assert "-use_value_profile=1" in cmd
    assert "-fork=2" in cmd
    assert "-detect_leaks=0" in cmd
    assert "-artifact_prefix=/workspace/crashes/" in cmd
    # A longhaul checkpoint was written (identity + chunks) for resume.
    ws = tmp_path / "ws"
    ckpt = next(ws.glob("*/longhaul/longhaul_checkpoint.json"))
    assert ckpt.is_file()
    saved = json.loads(ckpt.read_text(encoding="utf-8"))
    assert saved["schema"] == "stage-b3/12"
    assert saved["identity"]["image_digest"]
    assert all(
        len(saved["identity"][field]) == 64
        and all(character in "0123456789abcdef"
                for character in saved["identity"][field])
        for field in ("build_tree_sha256", "seed_corpus_hash")
    )
    assert saved["identity"]["task_id"] == "t-closed"
    assert saved["identity"]["task_execution_started_at"] == task_started_at.isoformat()
    assert saved["identity"]["task_deadline_at"] == task_deadline_at.isoformat()
    assert saved["identity"]["requested_task_budget_seconds"] == 7200
    assert saved["crash_baseline"] == []
    assert saved["crash_baseline_hashes"] == {}
    assert len(saved["execution_config_sha256"]) == 64
    assert all(c in "0123456789abcdef"
               for c in saved["execution_config_sha256"])
    assert saved["execution_config"]["schema"] == "libfuzzer-longhaul-config/1"
    assert saved["execution_config"]["binary_name"]
    assert saved["execution_config"]["plan"]["jobs"] == 2


def test_short_rounds_path_has_no_longhaul_plan(tmp_path):
    engine = _engine(tmp_path, FakeLLM(),
                     runner_kwargs={"crashes_per_round": {0: []}})
    res = _run(engine, _wav_target(tmp_path))
    # Default small smoke budget (< threshold) -> no longhaul plan, unchanged.
    assert "longhaul" not in res.metadata["stages"], res.metadata["stages"].get("longhaul")


def test_custom_mutator_emitted_for_structured_binary_format(tmp_path):
    engine = _engine(tmp_path, FakeLLM(),
                     runner_kwargs={"crashes_per_round": {0: []}})
    res = _run(engine, _wav_target(tmp_path))
    sc = res.metadata["stages"]["seed_corpus"]
    # wav is a structured binary-magic format -> custom_mutator.c was written.
    assert sc["custom_mutator"] == "custom_mutator.c", sc
    ws = tmp_path / "ws"
    mut = next(ws.glob("*/workspace/harness/custom_mutator.c"))
    text = mut.read_text(encoding="utf-8")
    assert "LLVMFuzzerCustomMutator" in text
    assert "LLVMFuzzerCustomCrossOver" in text


def test_no_custom_mutator_for_grammar_format(tmp_path):
    # Target name containing "json" -> grammar-covered format -> no C mutator.
    proj = tmp_path / "jsonparse"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "j.c").write_text("int j(void*c,const void*b,int l){return 0;}\n",
                                       encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(jsonparse C)\n", encoding="utf-8")
    engine = _engine(tmp_path, FakeLLM(),
                     runner_kwargs={"crashes_per_round": {0: []}})
    res = _run(engine, proj)
    sc = res.metadata["stages"]["seed_corpus"]
    assert sc["custom_mutator"] == "none", sc
