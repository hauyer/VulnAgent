"""Tests for the explicit model input/output audit writer."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.llm import model_io_audit
from vulnagent.llm.model_io_audit import (
    MAX_AUDIT_TEXT_CHARS,
    audit_text,
    write_model_io,
)


@pytest.fixture(autouse=True)
def _enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        model_io_audit,
        "get_settings",
        lambda: SimpleNamespace(model_io_audit_enabled=True),
    )


def _record(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "call_id": "call-1",
        "task_id": "task-1",
        "run_id": "run-1",
        "purpose": "harness_generation",
        "downstream_consumer": "HarnessGenerator.generate",
        "provider": "deepseek",
        "model": "deepseek-chat",
        "route_fallback_status": "none",
        "status": "response_returned",
        "validation_status": "accepted",
        "fallback_action": None,
        "decision_source": "model",
        "prompt": audit_text("target api surface"),
        "response": audit_text("int LLVMFuzzerTestOneInput(...) { ... }"),
        "started_at": "2026-11-08T09:22:54+00:00",
        "ended_at": "2026-11-08T09:22:58+00:00",
        "duration_ms": 4050,
    }
    record.update(overrides)
    return record


def test_writes_artifact_and_index(tmp_path: Path) -> None:
    ref = write_model_io(tmp_path, _record())

    assert ref is not None
    artifact = tmp_path / "model_io" / "call-1.json"
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["schema"] == "model_io_audit/1"
    assert payload["decision_source"] == "model"
    assert payload["prompt"]["text"] == "target api surface"
    assert payload["response"]["text"].startswith("int LLVMFuzzerTestOneInput")
    assert payload["duration_ms"] == 4050
    assert payload["record_sha256"] == ref["record_sha256"]

    index_lines = (tmp_path / "model_io_index.jsonl").read_text(
        encoding="utf-8",
    ).splitlines()
    assert len(index_lines) == 1
    entry = json.loads(index_lines[0])
    assert entry["call_id"] == "call-1"
    assert entry["decision_source"] == "model"
    assert entry["artifact_path"] == "model_io/call-1.json"


def test_fallback_decision_is_labelled(tmp_path: Path) -> None:
    write_model_io(tmp_path, _record(
        decision_source="deterministic_fallback",
        fallback_action="consumer_rejected_model_output",
        validation_status="invalid",
        response=None,
    ))

    payload = json.loads(
        (tmp_path / "model_io" / "call-1.json").read_text(encoding="utf-8"),
    )
    assert payload["decision_source"] == "deterministic_fallback"
    assert payload["fallback_action"] == "consumer_rejected_model_output"
    assert payload["response"] is None


def test_disabled_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        model_io_audit,
        "get_settings",
        lambda: SimpleNamespace(model_io_audit_enabled=False),
    )

    assert write_model_io(tmp_path, _record()) is None
    assert not (tmp_path / "model_io").exists()
    assert not (tmp_path / "model_io_index.jsonl").exists()


def test_large_text_is_truncated_and_still_hashed() -> None:
    text = "x" * (MAX_AUDIT_TEXT_CHARS + 1000)

    field = audit_text(text)

    assert field is not None
    assert len(field["text"]) == MAX_AUDIT_TEXT_CHARS
    assert field["chars"] == MAX_AUDIT_TEXT_CHARS + 1000
    assert field["truncated"] is True
    assert len(field["sha256"]) == 64


def test_write_failure_is_advisory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _explode(path: Path, data: bytes) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(model_io_audit, "_atomic_write", _explode)

    assert write_model_io(tmp_path, _record()) is None
    assert list(tmp_path.glob("model_io/*.json")) == []


def test_unknown_fields_are_not_persisted(tmp_path: Path) -> None:
    record = _record()
    record["api_key"] = "sk-should-not-be-written"
    record["authorization"] = "Bearer should-not-be-written"

    write_model_io(tmp_path, record)

    payload = json.loads(
        (tmp_path / "model_io" / "call-1.json").read_text(encoding="utf-8"),
    )
    assert "api_key" not in payload
    assert "authorization" not in payload
    assert "should-not-be-written" not in json.dumps(payload)


def test_invalid_decision_source_is_rejected(tmp_path: Path) -> None:
    assert write_model_io(tmp_path, _record(decision_source="guess")) is None
    assert not (tmp_path / "model_io").exists()


def test_same_record_is_idempotent(tmp_path: Path) -> None:
    first = write_model_io(tmp_path, _record())
    second = write_model_io(tmp_path, _record())

    assert first is not None and second is not None
    assert first["record_sha256"] == second["record_sha256"]
