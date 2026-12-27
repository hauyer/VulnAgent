from __future__ import annotations

import json
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Callable

import pytest

from vulnagent.llm.observability import (
    ModelCallRecorder,
    seal_context_manifest,
    sha256_text,
)


def _record_call_in_process(
    workspace: str, record: dict[str, object],
) -> tuple[int, str]:
    reference = ModelCallRecorder().record_call(Path(workspace), record)
    return int(reference["line"]), str(reference["record_sha256"])


def _exit_after_call_artifact_write(
    workspace: str, record: dict[str, object],
) -> None:
    import os

    import vulnagent.llm.observability as observability

    write_artifact = observability._atomic_write_bytes

    def write_then_exit(path: Path, data: bytes) -> None:
        write_artifact(path, data)
        os._exit(81)

    observability._atomic_write_bytes = write_then_exit
    ModelCallRecorder().record_call(Path(workspace), record)


def _exit_after_call_index_fsync(
    workspace: str, record: dict[str, object],
) -> None:
    import os

    import vulnagent.llm.observability as observability

    sync = observability.os.fsync
    sync_count = 0
    exit_after = 3 if os.name == "nt" else 2

    def sync_then_exit(fd: int) -> None:
        nonlocal sync_count
        sync(fd)
        sync_count += 1
        if sync_count == exit_after:
            os._exit(82)

    observability.os.fsync = sync_then_exit
    ModelCallRecorder().record_call(Path(workspace), record)


def test_context_manifest_is_stable_and_written_without_source_text(
    tmp_path: Path,
) -> None:
    recorder = ModelCallRecorder()
    manifest = seal_context_manifest({
        "purpose": "action_select",
        "input_sha256": sha256_text('{"coverage_state":"unknown"}'),
        "sources": [{
            "file": "src/parser.c",
            "sha256": "a" * 64,
            "start_line": 8,
            "end_line": 21,
            "callsite_id": "site-1",
        }],
    })

    first = recorder.write_context_manifest(tmp_path, manifest)
    second = recorder.write_context_manifest(tmp_path, manifest)

    assert first == second
    saved = json.loads((tmp_path / first["path"]).read_text(encoding="utf-8"))
    assert saved == manifest
    assert "excerpt" not in json.dumps(saved)


def test_call_records_are_append_only_and_link_to_context_manifest(
    tmp_path: Path,
) -> None:
    recorder = ModelCallRecorder()
    manifest = seal_context_manifest({"purpose": "action_select"})
    recorder.write_context_manifest(tmp_path, manifest)

    common = {
        "task_id": "task-1",
        "run_id": "run-1",
        "purpose": "action_select",
        "provider": "deepseek",
        "model": "deepseek-flash",
        "started_at": "2026-10-26T12:00:00+00:00",
        "input_sha256": "b" * 64,
        "context_manifest_id": manifest["context_manifest_id"],
        "provider_fingerprint": "deepseek-backend-2026-10-a1b2",
        "usage_status": "unknown",
        "usage": None,
    }
    first = recorder.record_call(tmp_path, {
        **common, "call_id": "call-1", "attempt": 1,
        "status": "invalid_structured_output",
    })
    second = recorder.record_call(tmp_path, {
        **common, "call_id": "call-2", "attempt": 2,
        "status": "success", "output_sha256": "c" * 64,
        "output_chars": 24,
    })

    path = tmp_path / "model_calls.jsonl"
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [item["call_id"] for item in records] == ["call-1", "call-2"]
    assert [first["line"], second["line"]] == [1, 2]
    assert all(item["context_manifest_id"] == manifest["context_manifest_id"]
               for item in records)
    assert records[0]["usage_status"] == "unknown"
    assert records[0]["provider_fingerprint"] == "deepseek-backend-2026-10-a1b2"
    assert "prompt" not in records[0]
    assert all(item["record_sha256"] for item in records)
    for call_ref in (first, second):
        artifact = tmp_path / call_ref["artifact_path"]
        assert artifact.is_file()
        artifact_record = json.loads(artifact.read_text(encoding="utf-8"))
        assert artifact_record["call_id"] == call_ref["call_id"]
        assert call_ref["artifact_sha256"]


def test_call_record_commit_is_idempotent_across_interrupted_write_windows(
    tmp_path: Path,
) -> None:
    recorder = ModelCallRecorder()
    record = {
        "call_id": "call-recovery", "task_id": "task-1", "run_id": "run-1",
        "purpose": "action_select", "provider": "deepseek",
        "model": "deepseek-flash", "attempt": 1, "status": "success",
        "started_at": "2026-10-26T12:00:00+00:00",
        "input_sha256": "a" * 64,
    }

    first = recorder.record_call(tmp_path, record)
    repeated = recorder.record_call(tmp_path, record)
    assert repeated == first

    index_path = tmp_path / "model_calls.jsonl"
    index_path.unlink()
    recovered_index = recorder.record_call(tmp_path, record)
    assert recovered_index["line"] == 1
    assert len(index_path.read_text(encoding="utf-8").splitlines()) == 1

    Path(tmp_path / first["artifact_path"]).unlink()
    recovered_artifact = recorder.record_call(tmp_path, record)
    assert recovered_artifact["line"] == 1
    assert Path(tmp_path / first["artifact_path"]).is_file()

    conflicting = {**record, "status": "failed"}
    with pytest.raises(ValueError, match="collision"):
        recorder.record_call(tmp_path, conflicting)


def test_call_record_commit_is_serialized_across_processes(tmp_path: Path) -> None:
    record = {
        "call_id": "call-concurrent", "task_id": "task-1", "run_id": "run-1",
        "purpose": "action_select", "provider": "deepseek",
        "model": "deepseek-flash", "attempt": 1, "status": "success",
        "started_at": "2026-10-26T12:00:00+00:00",
        "input_sha256": "b" * 64,
    }
    with ProcessPoolExecutor(
        max_workers=4,
        mp_context=multiprocessing.get_context("spawn"),
    ) as pool:
        references = list(pool.map(
            _record_call_in_process,
            [str(tmp_path)] * 4,
            [record] * 4,
        ))

    assert references == [(1, references[0][1])] * 4
    records = [json.loads(line) for line in
               (tmp_path / "model_calls.jsonl").read_text(
                   encoding="utf-8").splitlines()]
    assert [item["call_id"] for item in records] == ["call-concurrent"]


@pytest.mark.parametrize(
    ("crash_worker", "expected_exit", "expected_index_entries"),
    [
        (_exit_after_call_artifact_write, 81, 1),
        (_exit_after_call_index_fsync, 82, 1),
    ],
)
def test_call_record_commit_recovers_after_actual_process_exit(
    tmp_path: Path,
    crash_worker: Callable[[str, dict[str, object]], None],
    expected_exit: int,
    expected_index_entries: int,
) -> None:
    record = {
        "call_id": f"call-crash-{expected_exit}", "task_id": "task-1",
        "run_id": "run-1", "purpose": "action_select",
        "provider": "deepseek", "model": "deepseek-flash",
        "attempt": 1, "status": "success",
        "started_at": "2026-10-26T12:00:00+00:00",
        "input_sha256": "c" * 64,
    }
    process = multiprocessing.get_context("spawn").Process(
        target=crash_worker, args=(str(tmp_path), record),
    )
    process.start()
    process.join(timeout=20)
    if process.is_alive():
        process.terminate()
        process.join(timeout=5)
        pytest.fail("crash-injection writer process did not exit")
    assert process.exitcode == expected_exit

    recovered = ModelCallRecorder().record_call(tmp_path, record)
    assert recovered["line"] == 1
    index_path = tmp_path / "model_calls.jsonl"
    entries = [json.loads(line) for line in
               index_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == expected_index_entries
    assert entries[0]["call_id"] == record["call_id"]


def test_call_recorder_rejects_raw_prompt_or_private_reasoning(
    tmp_path: Path,
) -> None:
    recorder = ModelCallRecorder()
    with pytest.raises(ValueError, match="forbidden field"):
        recorder.record_call(tmp_path, {
            "call_id": "call-1", "run_id": "run-1",
            "purpose": "action_select", "provider": "test", "model": "test",
            "attempt": 1, "status": "success",
            "started_at": "2026-10-26T12:00:00+00:00",
            "input_sha256": "a" * 64,
            "private_reasoning": "must not be persisted",
        })
