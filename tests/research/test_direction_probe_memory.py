from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnagent.research.direction_probe_memory import (
    direction_probe_memo_key,
    find_legacy_direction_probe,
    restore_direction_probe,
    store_direction_probe,
)
from vulnagent.research.direction_selection import DirectionProbeObservation


def _identity(**changes):
    identity = {
        "target_name": "libarchive",
        "target_tree_hash": "a" * 64,
        "image_digest": "sha256:" + "b" * 64,
        "binary_sha256": "c" * 64,
        "harness_sha256": "d" * 64,
        "seed_corpus_sha256": "e" * 64,
        "direction": "rar5",
        "seed_count": 2,
        "runner_identity": {"adapter": "docker", "image": "libarchive-test"},
        "runs": 256,
        "max_total_time_seconds": 12,
        "max_len": 1_048_576,
    }
    identity.update(changes)
    return identity


def test_direction_probe_key_binds_all_probe_inputs():
    first = direction_probe_memo_key(**_identity())
    assert first is not None
    assert direction_probe_memo_key(**_identity(binary_sha256="f" * 64)) != first
    assert direction_probe_memo_key(**_identity(seed_count=3)) != first
    assert direction_probe_memo_key(**_identity(image_digest="unavailable")) is None


def test_cached_crash_input_is_hash_checked_and_rebound(tmp_path):
    artifacts = tmp_path / "artifacts"
    source_run = artifacts / "research_runs" / "one" / "runs" / "run-1"
    crash_dir = source_run / "workspace" / "direction_probe" / "rar5" / "crashes"
    crash_dir.mkdir(parents=True)
    crash_bytes = b"small prior crash input"
    source = crash_dir / "crash-old"
    source.write_bytes(crash_bytes)
    observation = DirectionProbeObservation(
        format="rar5", seed_count=2, status="crash_signal",
        crash_count=1, exit_code=0,
    )
    payload = store_direction_probe(
        observation, source_run_id="run-1", source_run_directory=source_run,
    )
    assert payload is not None

    restored, staged = restore_direction_probe(
        payload, direction="rar5", seed_count=2,
        destination_crash_dir=tmp_path / "current" / "crashes",
        artifacts_root=artifacts, max_len=1024,
    )
    assert restored == observation
    assert len(staged) == 1
    assert hashlib.sha256(staged[0].read_bytes()).hexdigest() == hashlib.sha256(crash_bytes).hexdigest()

    payload["crash_artifacts"][0]["sha256"] = "0" * 64
    assert restore_direction_probe(
        payload, direction="rar5", seed_count=2,
        destination_crash_dir=tmp_path / "reject" / "crashes",
        artifacts_root=artifacts, max_len=1024,
    ) is None


def test_legacy_pilot_import_requires_same_target_binary_seed_and_budget(tmp_path):
    artifacts = tmp_path / "artifacts"
    run = artifacts / "research_runs" / "sample" / "runs" / "run-1"
    workspace = run / "workspace"
    seed_dir = workspace / "seed_corpus" / "by_format" / "rar5"
    seed_dir.mkdir(parents=True)
    (seed_dir / "seed-a.bin").write_bytes(b"Rar!sample")
    build_dir = workspace / "build-v0"
    build_dir.mkdir(parents=True)
    binary = build_dir / "vulnagent-libarchive_fuzzer"
    binary.write_bytes(b"fake-fuzzer-binary")
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    (workspace / "autonomous_direction.json").write_text(json.dumps({
        "probe_budget": {
            "max_runs_per_format": 256,
            "max_total_time_seconds_per_format": 12,
        },
        "observations": [{
            "format": "rar5", "seed_count": 1, "status": "completed",
            "executed_units": 256, "coverage_edges": 10,
            "coverage_features": 20, "crash_count": 0,
            "elapsed_seconds": 2.0, "exit_code": 0, "error": "",
            "coverage_edges_gain": 4, "coverage_features_gain": 8,
            "fuzzer_elapsed_seconds": None,
            "coverage_features_gain_per_second": 4.0,
            "executed_units_per_second": 128.0,
        }],
    }), encoding="utf-8")
    (run / "run_identity.json").write_text(json.dumps({
        "target_name": "libarchive",
        "target_tree_hash": "a" * 64,
        "image_digest": "sha256:" + "b" * 64,
        "harness_hash": "d" * 64,
        "build_config": "harness-v0",
        "run_id": "run-1",
    }), encoding="utf-8")

    payload = find_legacy_direction_probe(
        artifacts_root=artifacts, target_name="libarchive",
        target_tree_hash="a" * 64, image_digest="sha256:" + "b" * 64,
        binary_sha256=binary_hash, harness_sha256="d" * 64,
        seed_directory=seed_dir, direction="rar5", seed_count=1,
        runs=256, max_total_time_seconds=12, max_len=1_048_576,
    )
    assert payload is not None
    assert payload["source"] == "legacy_historical_observation"
    assert payload["reproducibility"] == "legacy_probe_parameters_partially_recorded"
    assert direction_probe_memo_key(**_identity()) is not None

    assert find_legacy_direction_probe(
        artifacts_root=artifacts, target_name="libarchive",
        target_tree_hash="f" * 64, image_digest="sha256:" + "b" * 64,
        binary_sha256=binary_hash, harness_sha256="d" * 64,
        seed_directory=seed_dir, direction="rar5", seed_count=1,
        runs=256, max_total_time_seconds=12, max_len=1_048_576,
    ) is None
