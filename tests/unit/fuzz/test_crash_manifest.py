"""F01.2: per-worker crash dirs, shared-corpus refusal and sha256 dedup.

Root-cause grouping stays in ``verification.crash_signature.crash_root_cause_key``;
this module only isolates directories and collapses byte-identical artifacts.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vulnagent.fuzz.engines.native_campaign import (
    WorkerLayout,
    WorkerPlanError,
    assert_distinct_worker_dirs,
    build_crash_manifest,
    plan_worker_layout,
)


def _sha(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def test_worker_crash_paths_are_distinct(tmp_path):
    layout = plan_worker_layout(8, tmp_path)

    assert [worker.worker_id for worker in layout] == list(range(8))
    assert [worker.crash_dir for worker in layout] == [
        tmp_path / "crashes" / f"w{index}" for index in range(8)
    ]
    assert len({worker.crash_dir for worker in layout}) == 8
    assert layout[0].crash_dir != layout[1].crash_dir


def test_single_worker_keeps_legacy_paths(tmp_path):
    layout = plan_worker_layout(1, tmp_path)

    assert layout == (WorkerLayout(0, tmp_path / "corpus", tmp_path / "crashes"),)


def test_shared_corpus_dir_is_rejected(tmp_path):
    shared_corpus = tmp_path / "corpus" / "shared"
    layout = (
        WorkerLayout(0, shared_corpus, tmp_path / "crashes" / "w0"),
        WorkerLayout(1, shared_corpus, tmp_path / "crashes" / "w1"),
    )

    with pytest.raises(WorkerPlanError) as excinfo:
        assert_distinct_worker_dirs(layout)

    assert excinfo.value.code == "worker_corpus_dir_shared"
    assert str(shared_corpus) in excinfo.value.detail


def test_shared_crash_dir_is_rejected(tmp_path):
    shared_crashes = tmp_path / "crashes" / "shared"
    layout = (
        WorkerLayout(0, tmp_path / "corpus" / "w0", shared_crashes),
        WorkerLayout(1, tmp_path / "corpus" / "w1", shared_crashes),
    )

    with pytest.raises(WorkerPlanError) as excinfo:
        assert_distinct_worker_dirs(layout)

    assert excinfo.value.code == "worker_crash_dir_shared"


def test_same_sha_across_workers_collapses_to_one_entry(tmp_path):
    run_root = tmp_path / "run"
    (run_root / "crashes" / "w0").mkdir(parents=True)
    (run_root / "crashes" / "w1").mkdir(parents=True)
    payload = b"same crash bytes\n"
    (run_root / "crashes" / "w0" / "crash-aaa").write_bytes(payload)
    (run_root / "crashes" / "w1" / "crash-bbb").write_bytes(payload)

    document = build_crash_manifest(run_root, plan_worker_layout(2, run_root))

    assert document["schema"] == "vulnagent.fuzz.crash_manifest"
    assert document["version"] == "1.0"
    assert document["workers"] == 2
    assert document["unique_crashes"] == 1
    entry = document["entries"][0]
    assert entry["sha256"] == _sha(payload)
    assert entry["bytes"] == len(payload)
    assert entry["first_seen_worker"] == 0
    assert entry["files"] == ["w0/crash-aaa", "w1/crash-bbb"]

    manifest_path = run_root / "crashes" / "crash_manifest.json"
    assert manifest_path.is_file()
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == document

    # Re-scanning must not count the manifest itself as a crash artifact.
    assert build_crash_manifest(run_root, plan_worker_layout(2, run_root)) == document


def test_distinct_sha_from_two_workers_are_both_kept(tmp_path):
    run_root = tmp_path / "run"
    (run_root / "crashes" / "w0").mkdir(parents=True)
    (run_root / "crashes" / "w1").mkdir(parents=True)
    # Same libFuzzer-style file name, different bytes: grouping is by content
    # sha256, never by file name.
    (run_root / "crashes" / "w0" / "crash-deadbeef").write_bytes(b"worker zero\n")
    (run_root / "crashes" / "w1" / "crash-deadbeef").write_bytes(b"worker one\n")
    # A crash dumped at the shared artifact prefix has no worker subdir: the
    # attribution is unknown and must stay -1 instead of being guessed.
    (run_root / "crashes" / "crash-root").write_bytes(b"root level\n")

    document = build_crash_manifest(run_root, plan_worker_layout(2, run_root))

    assert document["unique_crashes"] == 3
    attribution = {
        entry["sha256"]: entry["first_seen_worker"] for entry in document["entries"]
    }
    assert attribution == {
        _sha(b"worker zero\n"): 0,
        _sha(b"worker one\n"): 1,
        _sha(b"root level\n"): -1,
    }
