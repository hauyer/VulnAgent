"""Stage 7 / Phase 5: Long-haul checkpoint + resume with integrity & runner binding.

Serialize the full runtime state (corpus, coverage, candidates, budget, runner
identity) to a crash-safe atomic checkpoint (unique temp file + ``fsync`` +
``os.replace`` + canonical ``checkpoint_sha256``).  On resume, verify payload
integrity and identity fingerprints; fail closed on corruption, tampering, or
identity mismatch.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from uuid import uuid4

__all__ = ["RuntimeState", "LonghaulCheckpoint", "validate_runner_identity"]

_SECRET_KEY_FRAGMENTS = (
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "access_token",
    "auth_token",
)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _contains_secret_key(obj: Any) -> str | None:
    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key_low = str(raw_key).strip().lower()
            if any(frag in key_low for frag in _SECRET_KEY_FRAGMENTS):
                return str(raw_key)
            nested = _contains_secret_key(val)
            if nested is not None:
                return nested
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            nested = _contains_secret_key(item)
            if nested is not None:
                return nested
    return None


def validate_runner_identity(identity: Any) -> dict[str, Any]:
    """Validate that a runner checkpoint identity is secret-free & canonical JSON.

    Per AGENTS.md §8: missing/unserializable/secret-bearing runner identity must
    fail BEFORE any checkpoint or runner I/O.
    """
    if not isinstance(identity, Mapping):
        raise ValueError("runner_identity must be a mapping")
    bad_key = _contains_secret_key(identity)
    if bad_key is not None:
        raise ValueError(f"runner_identity contains secret-like key: {bad_key!r}")
    try:
        canonical = _canonical_json(dict(identity))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"runner_identity is not canonically JSON-serializable: {exc}") from exc
    return json.loads(canonical)


def _payload_checksum(payload: Mapping[str, Any]) -> str:
    clean = {k: v for k, v in payload.items() if k != "checkpoint_sha256"}
    return hashlib.sha256(_canonical_json(clean).encode("utf-8")).hexdigest()


_SCHEMA = "longhaul-checkpoint/2"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate checkpoint field")
    return result


def _valid_payload(data: dict[str, Any]) -> bool:
    """Validate even legacy records before constructing sets or resuming."""
    def strings(value: Any) -> bool:
        return isinstance(value, list) and all(isinstance(x, str) for x in value)

    if data.get("schema") == _SCHEMA and not {
        "coverage", "corpus", "candidates", "round_id", "budget_used",
        "source_hash", "harness_hash", "build_hash",
    }.issubset(data):
        return False
    budget = data.get("budget_used", {})
    candidates = data.get("candidates", [])
    round_id = data.get("round_id", 0)
    return (
        isinstance(data.get("run_id"), str) and bool(data["run_id"].strip())
        and all(isinstance(data.get(k, ""), str)
                for k in ("source_hash", "harness_hash", "build_hash"))
        and type(round_id) is int and round_id >= 0
        and strings(data.get("corpus", [])) and strings(data.get("coverage", []))
        and isinstance(candidates, list) and all(isinstance(c, dict) for c in candidates)
        and isinstance(budget, dict)
        and all(isinstance(k, str) and (
            (type(v) is int and v >= 0)
            or (type(v) is float and math.isfinite(v) and v >= 0)
        ) for k, v in budget.items())
    )


@dataclass
class RuntimeState:
    run_id: str
    corpus: list[str] = field(default_factory=list)
    coverage: set[str] = field(default_factory=set)
    candidates: list[dict] = field(default_factory=list)
    budget_used: dict = field(default_factory=dict)
    round_id: int = 0
    #: G5: identity fingerprints for resume validation.  When the caller
    #: supplies these at save time, resume() rejects a checkpoint whose
    #: source/harness/build fingerprint differs from the requested run.
    source_hash: str = ""
    harness_hash: str = ""
    build_hash: str = ""
    #: AGENTS.md §8: stable, secret-free runner configuration identity.
    runner_identity: dict[str, Any] = field(default_factory=dict)


class LonghaulCheckpoint:
    """Crash-safe atomic checkpoint save/load with integrity & identity verification."""

    def save(
        self,
        state: RuntimeState,
        path: str,
        *,
        require_runner_identity: bool = False,
    ) -> None:
        """Atomically write the runtime state to disk (unique tmp + fsync + replace)."""
        validated_runner: dict[str, Any] = {}
        if state.runner_identity or require_runner_identity:
            validated_runner = validate_runner_identity(state.runner_identity)
            if require_runner_identity and not validated_runner:
                raise ValueError("runner_identity must be non-empty when required")

        data: dict[str, Any] = {
            "schema": _SCHEMA,
            "run_id": state.run_id,
            "corpus": list(state.corpus),
            "coverage": sorted(state.coverage),
            "candidates": list(state.candidates),
            "budget_used": dict(state.budget_used),
            "round_id": state.round_id,
            "source_hash": state.source_hash,
            "harness_hash": state.harness_hash,
            "build_hash": state.build_hash,
        }
        if validated_runner:
            data["runner_identity"] = validated_runner
        if not _valid_payload(data):
            raise ValueError("malformed checkpoint payload")
        data["checkpoint_sha256"] = _payload_checksum(data)

        encoded = json.dumps(data, indent=2, sort_keys=True, allow_nan=False)

        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.parent / f".{p.name}.{uuid4().hex}.tmp"
        try:
            with tmp.open("w", encoding="utf-8") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, p)
        except BaseException:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
            raise

    def load_with_diagnostics(
        self,
        path: str,
        expected_run_id: str,
        *,
        expected_source_hash: str = "",
        expected_harness_hash: str = "",
        expected_build_hash: str = "",
        expected_runner_identity: Mapping[str, Any] | None = None,
    ) -> tuple[RuntimeState | None, str]:
        """Load checkpoint fail-closed and return ``(state_or_None, reason)``.

        Validates ``expected_runner_identity`` BEFORE any disk I/O so bad
        caller configuration fails immediately.
        """
        norm_expected_runner: dict[str, Any] | None = None
        if expected_runner_identity is not None:
            norm_expected_runner = validate_runner_identity(expected_runner_identity)
            if not norm_expected_runner:
                raise ValueError("expected_runner_identity must be non-empty when provided")

        p = Path(path)
        if not p.is_file():
            return None, "missing"
        try:
            raw_text = p.read_text(encoding="utf-8")
            data = json.loads(raw_text, object_pairs_hook=_unique_object)
        except (OSError, ValueError, RecursionError):
            return None, "corrupted_json"

        if not isinstance(data, dict):
            return None, "malformed_payload"

        if "schema" in data and data["schema"] != _SCHEMA:
            return None, "unsupported_schema"
        try:
            # Canonicalization also rejects nested NaN/Inf in legacy files.
            checksum = _payload_checksum(data)
        except (ValueError, TypeError, RecursionError, OverflowError):
            return None, "malformed_payload"
        if "checkpoint_sha256" in data or data.get("schema") == _SCHEMA:
            if data.get("checkpoint_sha256") != checksum:
                return None, "checksum_mismatch"
        if not _valid_payload(data):
            return None, "malformed_payload"

        if data.get("run_id") != expected_run_id:
            return None, "run_id_mismatch"
        if expected_source_hash and data.get("source_hash", "") != expected_source_hash:
            return None, "source_hash_mismatch"
        if expected_harness_hash and data.get("harness_hash", "") != expected_harness_hash:
            return None, "harness_hash_mismatch"
        if expected_build_hash and data.get("build_hash", "") != expected_build_hash:
            return None, "build_hash_mismatch"

        stored_runner = data.get("runner_identity")
        if "runner_identity" in data:
            try:
                stored_runner = validate_runner_identity(stored_runner)
            except (ValueError, RecursionError):
                return None, "runner_identity_invalid"
        if norm_expected_runner is not None:
            if not stored_runner:
                return None, "runner_identity_missing"
            if _canonical_json(stored_runner) != _canonical_json(norm_expected_runner):
                return None, "runner_identity_mismatch"

        corpus = data.get("corpus", [])
        coverage = data.get("coverage", [])
        candidates = data.get("candidates", [])
        budget_used = data.get("budget_used", {})
        return (
            RuntimeState(
                run_id=data["run_id"],
                corpus=corpus,
                coverage=set(coverage),
                candidates=candidates,
                budget_used=budget_used,
                round_id=data.get("round_id", 0),
                source_hash=str(data.get("source_hash", "")),
                harness_hash=str(data.get("harness_hash", "")),
                build_hash=str(data.get("build_hash", "")),
                runner_identity=dict(stored_runner) if isinstance(stored_runner, Mapping) else {},
            ),
            "ok",
        )

    def load(
        self,
        path: str,
        expected_run_id: str,
        *,
        expected_source_hash: str = "",
        expected_harness_hash: str = "",
        expected_build_hash: str = "",
        expected_runner_identity: Mapping[str, Any] | None = None,
    ) -> RuntimeState | None:
        """Load checkpoint; return None if missing, corrupted, tampered, or mismatched."""
        state, _reason = self.load_with_diagnostics(
            path,
            expected_run_id,
            expected_source_hash=expected_source_hash,
            expected_harness_hash=expected_harness_hash,
            expected_build_hash=expected_build_hash,
            expected_runner_identity=expected_runner_identity,
        )
        return state
