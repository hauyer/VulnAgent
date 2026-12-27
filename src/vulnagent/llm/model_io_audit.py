"""Explicit local audit of the actual model inputs and outputs.

``ModelCallRecorder`` deliberately keeps a metadata-only security invariant:
prompt bodies, responses and private reasoning never enter its records. Unattended
acceptance runs still need to show what the model received and answered, so this
writer keeps a separate, opt-in audit trail.

This module never participates in business decisions. Every persistence failure
is logged and swallowed so the formal task path and the model call result stay
unchanged.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import uuid
from pathlib import Path
from typing import Any

from vulnagent.settings import get_settings

logger = logging.getLogger(__name__)

MAX_AUDIT_TEXT_CHARS = 64 * 1024
_DECISION_SOURCES = frozenset({"model", "deterministic_fallback"})
_TEXT_FIELDS = ("prompt", "system_prompt", "response")
_METADATA_FIELDS = (
    "task_id", "run_id", "purpose", "downstream_consumer", "provider", "model",
    "route_role", "route_fallback_status", "route_degradation", "status",
    "validation_status", "fallback_action", "consumer_status", "started_at",
    "ended_at", "duration_ms",
)
_lock = threading.Lock()


def model_io_audit_enabled() -> bool:
    """Return whether explicit prompt/response audit artifacts are enabled."""

    try:
        return bool(get_settings().model_io_audit_enabled)
    except Exception:
        logger.warning("model IO audit setting unavailable; audit disabled")
        return False


def audit_text(value: str | None) -> dict[str, Any] | None:
    """Project one prompt/response body into a bounded, hashed record."""

    if value is None:
        return None
    text = str(value)
    return {
        "text": text[:MAX_AUDIT_TEXT_CHARS],
        "chars": len(text),
        "sha256": hashlib.sha256(
            text.encode("utf-8", errors="replace"),
        ).hexdigest(),
        "truncated": len(text) > MAX_AUDIT_TEXT_CHARS,
    }


def write_model_io(
    workspace: Path,
    record: dict[str, Any],
) -> dict[str, str] | None:
    """Write one decision point's input/output artifact plus an index line.

    Returns ``None`` when auditing is disabled or persistence fails. Callers
    must treat that as "audit unavailable", never as a decision result.
    """

    if not model_io_audit_enabled():
        return None
    try:
        payload = _project(record)
        body_sha = _stable_json_sha256(payload)
        payload["record_sha256"] = body_sha
        encoded = (
            json.dumps(
                payload, ensure_ascii=False, sort_keys=True, indent=2,
            ) + "\n"
        ).encode("utf-8")
        call_id = str(payload["call_id"])
        directory = Path(workspace) / "model_io"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{call_id}.json"
        if path.exists():
            if path.read_bytes() != encoded:
                raise ValueError("model IO audit artifact ID collision")
        else:
            _atomic_write(path, encoded)
        artifact_sha = hashlib.sha256(encoded).hexdigest()
        index_entry = {
            "call_id": call_id,
            "purpose": payload.get("purpose"),
            "downstream_consumer": payload.get("downstream_consumer"),
            "decision_source": payload.get("decision_source"),
            "validation_status": payload.get("validation_status"),
            "fallback_action": payload.get("fallback_action"),
            "provider": payload.get("provider"),
            "model": payload.get("model"),
            "record_sha256": body_sha,
            "artifact_path": f"model_io/{call_id}.json",
            "artifact_sha256": artifact_sha,
        }
        with _lock:
            with (Path(workspace) / "model_io_index.jsonl").open(
                "a", encoding="utf-8", newline="\n",
            ) as stream:
                stream.write(json.dumps(
                    index_entry,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ) + "\n")
        return {
            "call_id": call_id,
            "artifact_path": index_entry["artifact_path"],
            "record_sha256": body_sha,
            "artifact_sha256": artifact_sha,
        }
    except Exception as exc:
        logger.warning(
            "model IO audit write failed (%s); formal task path unchanged",
            type(exc).__name__,
        )
        return None


def _project(record: dict[str, Any]) -> dict[str, Any]:
    """Copy only audited fields so no credential or unknown key is persisted."""

    if not isinstance(record, dict):
        raise ValueError("model IO audit record must be an object")
    call_id = record.get("call_id")
    if not isinstance(call_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,128}", call_id):
        raise ValueError("model IO audit call ID is invalid")
    decision_source = record.get("decision_source")
    if decision_source not in _DECISION_SOURCES:
        raise ValueError("model IO audit decision source is invalid")
    purpose = record.get("purpose")
    if not isinstance(purpose, str) or not purpose:
        raise ValueError("model IO audit purpose is required")

    payload: dict[str, Any] = {
        "schema": "model_io_audit/1",
        "call_id": call_id,
        "purpose": purpose,
        "decision_source": decision_source,
    }
    for key in _METADATA_FIELDS:
        value = record.get(key)
        if value is None:
            payload[key] = None
        elif isinstance(value, bool) or type(value) in {int, float}:
            payload[key] = value
        else:
            payload[key] = str(value)[:512]
    for key in _TEXT_FIELDS:
        value = record.get(key)
        if value is None:
            payload[key] = None
            continue
        if not isinstance(value, dict) or not isinstance(
                value.get("text"), str):
            raise ValueError(f"model IO audit {key} field is invalid")
        payload[key] = {
            "text": value["text"][:MAX_AUDIT_TEXT_CHARS],
            "chars": int(value.get("chars", len(value["text"]))),
            "sha256": str(value.get("sha256") or ""),
            "truncated": bool(value.get("truncated")),
        }
    return payload


def _stable_json_sha256(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            logger.warning("unable to remove temporary audit artifact %s", temporary)


__all__ = [
    "MAX_AUDIT_TEXT_CHARS",
    "audit_text",
    "model_io_audit_enabled",
    "write_model_io",
]
