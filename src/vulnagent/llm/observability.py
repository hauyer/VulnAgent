"""Small, provider-neutral artifacts for model-call observability.

The recorder stores hashes and operational metadata only. Prompt bodies,
responses, credentials, and private model reasoning are deliberately excluded.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


_CALL_FIELDS = frozenset({
    "schema_version", "call_id", "task_id", "run_id", "entry_id",
    "purpose", "provider", "model", "attempt", "status", "started_at",
    "ended_at", "duration_ms", "input_sha256", "input_chars",
    "output_sha256", "output_chars", "reasoning_effort",
    "max_output_tokens", "temperature", "response_format",
    "validation_status", "fallback_action", "downstream_consumer",
    "provider_attempts",
    "route_role", "route_fallback_status", "route_degradation",
    "route_timeout_seconds", "route_data_policy",
    "route_cpu_threads", "route_gpu_layers",
    "route_evidence_uncertainty", "route_required",
    "content_is_final",
    "provider_fingerprint",
    "provider_response_received",
    "usage_status", "usage", "error_category", "context_manifest_id",
    "request_id", "finish_reason",
})
_FORBIDDEN_KEYS = frozenset({
    "prompt", "prompt_text", "raw_prompt", "response", "response_text",
    "raw_response", "chain_of_thought", "private_reasoning", "api_key",
    "authorization",
})


def sha256_text(value: str) -> str:
    """Return a SHA-256 digest for UTF-8 text without retaining the text."""

    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def stable_json_sha256(value: Any) -> str:
    """Hash a JSON-compatible value using a stable canonical encoding."""

    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def new_model_call_id() -> str:
    """Create an opaque ID for one provider request attempt."""

    return uuid.uuid4().hex


def utc_now_iso() -> str:
    """Return the current UTC time in an ISO-8601 representation."""

    return datetime.now(timezone.utc).isoformat()


def seal_context_manifest(payload: dict[str, Any]) -> dict[str, Any]:
    """Add a stable identity to a metadata-only context manifest."""

    if "context_manifest_id" in payload:
        raise ValueError("context manifest is already sealed")
    manifest = dict(payload)
    manifest.setdefault("schema_version", 1)
    manifest["context_manifest_id"] = stable_json_sha256(manifest)
    return manifest


class ModelCallRecorder:
    """Persist context manifests and append-only, redacted call records.

    A recorder is shared by the formal application graph, while each caller
    supplies its run workspace. This avoids a second task store or lifecycle.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def write_context_manifest(
        self, workspace: Path, manifest: dict[str, Any],
    ) -> dict[str, str]:
        """Write a sealed metadata-only context manifest idempotently."""

        context_id = manifest.get("context_manifest_id")
        body = {key: value for key, value in manifest.items()
                if key != "context_manifest_id"}
        if not isinstance(context_id, str) or stable_json_sha256(body) != context_id:
            raise ValueError("context manifest identity is invalid")
        directory = Path(workspace) / "context_manifests"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{context_id}.json"
        data = (json.dumps(
            manifest, ensure_ascii=False, sort_keys=True, indent=2,
        ) + "\n").encode("utf-8")
        with self._lock:
            if path.exists():
                existing = path.read_bytes()
                if existing != data:
                    raise ValueError("context manifest ID collision")
            else:
                _atomic_write_bytes(path, data)
        return {
            "context_manifest_id": context_id,
            "path": path.relative_to(Path(workspace)).as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def record_call(
        self, workspace: Path, record: dict[str, Any],
    ) -> dict[str, Any]:
        """Append one metadata-only call attempt and return its artifact ref."""

        forbidden = _find_forbidden_key(record)
        if forbidden:
            raise ValueError(f"model trace contains forbidden field: {forbidden}")
        missing = {"call_id", "run_id", "purpose", "provider", "model",
                   "attempt", "status", "started_at", "input_sha256"} - set(record)
        if missing:
            raise ValueError(f"model trace missing fields: {sorted(missing)}")
        safe_record = {
            key: value for key, value in record.items() if key in _CALL_FIELDS
        }
        call_id = safe_record.get("call_id")
        if not isinstance(call_id, str) or not re.fullmatch(
                r"[A-Za-z0-9_-]{1,128}", call_id):
            raise ValueError("model trace call ID is invalid")
        safe_record.setdefault("schema_version", 1)
        context_id = safe_record.get("context_manifest_id")
        if context_id is not None and (
                not isinstance(context_id, str)
                or len(context_id) != 64
                or any(char not in "0123456789abcdef" for char in context_id)):
            raise ValueError("model trace context manifest ID is invalid")
        safe_record["record_sha256"] = stable_json_sha256(safe_record)
        encoded = (json.dumps(
            safe_record, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ) + "\n").encode("utf-8")
        call_artifact_dir = Path(workspace) / "model_calls"
        call_artifact_dir.mkdir(parents=True, exist_ok=True)
        call_artifact_path = call_artifact_dir / f"{call_id}.json"
        call_artifact_bytes = (json.dumps(
            safe_record, ensure_ascii=False, sort_keys=True, indent=2,
        ) + "\n").encode("utf-8")
        path = Path(workspace) / "model_calls.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = Path(workspace) / ".model_calls.lock"
        with self._lock, _exclusive_file_lock(lock_path):
            existing_line: int | None = None
            line_count = 0
            if path.exists():
                with path.open("rb") as stream:
                    for line_count, raw_line in enumerate(stream, start=1):
                        try:
                            existing = json.loads(raw_line)
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise ValueError(
                                "model call index contains an invalid JSON line"
                            ) from exc
                        if not isinstance(existing, dict):
                            raise ValueError(
                                "model call index contains a non-object record"
                            )
                        if existing.get("call_id") != call_id:
                            continue
                        if existing_line is not None:
                            raise ValueError(
                                "model call index contains duplicate call IDs"
                            )
                        existing_hash = existing.get("record_sha256")
                        existing_body = {
                            key: value for key, value in existing.items()
                            if key != "record_sha256"
                        }
                        if (
                            existing_hash != safe_record["record_sha256"]
                            or stable_json_sha256(existing_body)
                            != safe_record["record_sha256"]
                        ):
                            raise ValueError("model call ID collision")
                        existing_line = line_count

            if call_artifact_path.exists():
                if call_artifact_path.read_bytes() != call_artifact_bytes:
                    raise ValueError("model call ID collision")
            else:
                _atomic_write_bytes(call_artifact_path, call_artifact_bytes)
            if existing_line is None:
                with path.open("ab") as stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                line_no = line_count + 1
            else:
                line_no = existing_line
        return {
            "call_id": safe_record["call_id"],
            "record_sha256": safe_record["record_sha256"],
            "path": path.relative_to(Path(workspace)).as_posix(),
            "line": line_no,
            "artifact_path": call_artifact_path.relative_to(
                Path(workspace)
            ).as_posix(),
            "artifact_sha256": hashlib.sha256(call_artifact_bytes).hexdigest(),
        }


def _find_forbidden_key(value: Any, prefix: str = "") -> str | None:
    if isinstance(value, dict):
        for key, nested in value.items():
            normalized = str(key).casefold()
            if normalized in _FORBIDDEN_KEYS:
                return f"{prefix}{key}"
            found = _find_forbidden_key(nested, f"{prefix}{key}.")
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for index, nested in enumerate(value):
            found = _find_forbidden_key(nested, f"{prefix}{index}.")
            if found:
                return found
    return None


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@contextmanager
def _exclusive_file_lock(path: Path) -> Iterator[None]:
    """Hold an OS-level lock for a small workspace metadata transaction.

    The application usually isolates each run in its own workspace, but a
    resumed Task can be opened by another process. The lock makes call-index
    deduplication safe across those processes as well as threads.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0, os.SEEK_END)
            if stream.tell() == 0:
                stream.write(b"\0")
                stream.flush()
                os.fsync(stream.fileno())
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


__all__ = [
    "ModelCallRecorder", "new_model_call_id", "seal_context_manifest",
    "sha256_text", "stable_json_sha256", "utc_now_iso",
]
