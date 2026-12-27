"""Bounded outcome memos for already measured autonomous direction pilots."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import fields
from pathlib import Path
from typing import Any

from vulnagent.research.direction_selection import DirectionProbeObservation


_SCHEMA = "direction-probe-memo/1"
_IMAGE_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")


def direction_probe_memo_key(
    *,
    target_name: str,
    target_tree_hash: str,
    image_digest: str,
    binary_sha256: str,
    harness_sha256: str,
    seed_corpus_sha256: str,
    direction: str,
    seed_count: int,
    runner_identity: dict[str, Any],
    runs: int,
    max_total_time_seconds: int,
    max_len: int,
) -> str | None:
    """Hash every input that defines the same bounded direction pilot."""
    if (
        not isinstance(target_name, str) or not target_name.strip()
        or not _SHA256.fullmatch(target_tree_hash or "")
        or not _IMAGE_DIGEST.fullmatch(image_digest or "")
        or not _SHA256.fullmatch(binary_sha256 or "")
        or not _SHA256.fullmatch(harness_sha256 or "")
        or not _SHA256.fullmatch(seed_corpus_sha256 or "")
        or direction not in {"rar5", "7z", "xz"}
        or seed_count <= 0
        or not runner_identity
        or runs <= 0 or max_total_time_seconds <= 0 or max_len <= 0
    ):
        return None
    identity = {
        "schema": _SCHEMA,
        "target_name": target_name,
        "target_tree_hash": target_tree_hash,
        "image_digest": image_digest,
        "binary_sha256": binary_sha256,
        "harness_sha256": harness_sha256,
        "seed_corpus_sha256": seed_corpus_sha256,
        "direction": direction,
        "seed_count": seed_count,
        "runner_identity": runner_identity,
        "runs": runs,
        "max_total_time_seconds": max_total_time_seconds,
        "max_len": max_len,
        "command_profile": "libfuzzer-default-seed/1",
    }
    try:
        encoded = json.dumps(
            identity, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        )
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def store_direction_probe(
    observation: DirectionProbeObservation,
    *,
    source_run_id: str,
    source_run_directory: Path,
    source: str = "current_run",
) -> dict[str, Any] | None:
    """Keep compact metrics plus verifiable paths for any crash input bytes."""
    if observation.status not in {"completed", "crash_signal"}:
        return None
    crash_root = Path(source_run_directory) / "workspace" / "direction_probe" / observation.format / "crashes"
    crash_artifacts: list[dict[str, Any]] = []
    if crash_root.is_dir():
        for path in sorted(crash_root.glob("crash-*")):
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
                if size <= 0:
                    continue
                crash_artifacts.append({
                    "path": str(path.resolve()),
                    "sha256": _file_sha256(path),
                    "size_bytes": size,
                })
            except OSError:
                continue
    if observation.status == "crash_signal" and not crash_artifacts:
        # A sanitizer log without a preserved input cannot safely be replayed
        # in a later Task, so leave it as an uncached observation.
        return None
    if len(crash_artifacts) > 32:
        # Preserve the complete crash set in the run artifacts; avoid silently
        # truncating replay inputs just to fit a memo entry.
        return None
    return {
        "schema": _SCHEMA,
        "source": source,
        "source_run_id": source_run_id,
        "source_run_directory": str(Path(source_run_directory).resolve()),
        "observation": observation.to_dict(),
        "crash_artifacts": crash_artifacts,
        "scope": "pilot_prioritization_only; not a vulnerability verdict",
    }


def restore_direction_probe(
    payload: dict[str, Any],
    *,
    direction: str,
    seed_count: int,
    destination_crash_dir: Path,
    artifacts_root: Path | tuple[Path, ...],
    max_len: int,
) -> tuple[DirectionProbeObservation, list[Path]] | None:
    """Validate a memo and stage referenced crash bytes into the current run."""
    if not isinstance(payload, dict) or payload.get("schema") != _SCHEMA:
        return None
    raw_observation = payload.get("observation")
    if not isinstance(raw_observation, dict):
        return None
    allowed_fields = {item.name for item in fields(DirectionProbeObservation)}
    if set(raw_observation) - allowed_fields:
        return None
    try:
        observation = DirectionProbeObservation(**raw_observation)
    except (TypeError, ValueError):
        return None
    if (
        observation.format != direction
        or observation.seed_count != seed_count
        or observation.status not in {"completed", "crash_signal"}
    ):
        return None
    raw_crashes = payload.get("crash_artifacts", [])
    if not isinstance(raw_crashes, list):
        return None
    source_roots = tuple(
        Path(root).resolve()
        for root in (artifacts_root if isinstance(artifacts_root, tuple) else (artifacts_root,))
    )
    staged: list[Path] = []
    if observation.status == "crash_signal" and not raw_crashes:
        return None
    validated: list[tuple[Path, str, int]] = []
    for item in raw_crashes:
        if not isinstance(item, dict):
            return None
        raw_path = item.get("path")
        digest = item.get("sha256")
        size = item.get("size_bytes")
        if (
            not isinstance(raw_path, str)
            or not isinstance(digest, str) or not _SHA256.fullmatch(digest)
            or type(size) is not int or size <= 0 or size > max_len
        ):
            return None
        try:
            source = Path(raw_path).resolve()
            if not any(source.is_relative_to(root) for root in source_roots) or not source.is_file():
                return None
            if source.stat().st_size != size or _file_sha256(source) != digest:
                return None
            validated.append((source, digest, size))
        except OSError:
            return None
    if observation.status == "crash_signal" and len(validated) != observation.crash_count:
        return None
    destination = Path(destination_crash_dir)
    try:
        destination.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    created: list[Path] = []
    staged: list[Path] = []
    try:
        for source, digest, _size in validated:
            target = destination / f"crash-{digest}"
            if not target.is_file():
                shutil.copyfile(source, target)
                created.append(target)
            if _file_sha256(target) != digest:
                for path in created:
                    path.unlink(missing_ok=True)
                return None
            staged.append(target)
    except OSError:
        for path in created:
            path.unlink(missing_ok=True)
        return None
    if observation.status == "crash_signal" and not staged:
        return None
    return observation, staged


def find_legacy_direction_probe(
    *,
    artifacts_root: Path,
    target_name: str,
    target_tree_hash: str,
    image_digest: str,
    binary_sha256: str,
    harness_sha256: str,
    seed_directory: Path,
    direction: str,
    seed_count: int,
    runs: int,
    max_total_time_seconds: int,
    max_len: int,
    limit: int = 128,
) -> dict[str, Any] | None:
    """Migrate a prior pilot observation when source, binary, seeds and budget match."""
    root = Path(artifacts_root).resolve()
    run_root = root / "research_runs"
    current_seed_hash = directory_sha256(Path(seed_directory))
    if not run_root.is_dir() or not current_seed_hash:
        return None
    try:
        identities = list(run_root.glob("*/runs/*/run_identity.json"))
        identities.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for identity_path in identities[:max(1, limit)]:
        try:
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            if not isinstance(identity, dict) or not (
                identity.get("target_name") == target_name
                and identity.get("target_tree_hash") == target_tree_hash
                and identity.get("image_digest") == image_digest
                and identity.get("harness_hash") == harness_sha256
            ):
                continue
            workspace = identity_path.parent / "workspace"
            direction_file = workspace / "autonomous_direction.json"
            if not direction_file.is_file():
                continue
            direction_payload = json.loads(direction_file.read_text(encoding="utf-8"))
            if not isinstance(direction_payload, dict):
                continue
            budget = direction_payload.get("probe_budget")
            observations = direction_payload.get("observations")
            if not isinstance(budget, dict) or not isinstance(observations, list):
                continue
            if (
                budget.get("max_runs_per_format") != runs
                or budget.get("max_total_time_seconds_per_format")
                != max_total_time_seconds
            ):
                continue
            row = next((
                item for item in observations
                if isinstance(item, dict) and item.get("format") == direction
            ), None)
            if not isinstance(row, dict) or row.get("status") not in {"completed", "crash_signal"}:
                continue
            if row.get("seed_count") != seed_count:
                continue
            old_seed_dir = workspace / "seed_corpus" / "by_format" / direction
            if directory_sha256(old_seed_dir) != current_seed_hash:
                continue
            version = str(identity.get("build_config") or "harness-v0").removeprefix("harness-v")
            build_dir = workspace / f"build-v{version}"
            binary = _resolve_matching_binary(
                build_dir,
                binary_sha256,
                declared_name=str(identity.get("binary_name") or identity.get("fuzzer_binary") or ""),
            )
            if binary is None:
                continue
            prior_probe_budget = direction_payload.get("probe_budget", {})
            if not isinstance(prior_probe_budget, dict) or max_len <= 0:
                continue
            observation = DirectionProbeObservation(**{
                key: value for key, value in row.items()
                if key in {item.name for item in fields(DirectionProbeObservation)}
            })
            payload = store_direction_probe(
                observation,
                source_run_id=str(identity.get("run_id") or identity.get("episode_id") or "prior-run"),
                source_run_directory=identity_path.parent,
                source="legacy_historical_observation",
            )
            if payload is None:
                continue
            # Legacy artifacts did not record max_len or a random seed. They
            # remain planning observations under a short TTL, never proof that
            # a current pilot or vulnerability replay occurred.
            payload["reproducibility"] = "legacy_probe_parameters_partially_recorded"
            return payload
        except (OSError, TypeError, ValueError):
            continue
    return None


def directory_sha256(root: Path) -> str:
    """Hash every file by relative path and content; empty or unreadable is unknown."""
    root = Path(root)
    if not root.is_dir():
        return ""
    digest = hashlib.sha256()
    count = 0
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        try:
            relative = path.relative_to(root).as_posix()
            content_hash = _file_sha256(path)
        except (OSError, ValueError):
            return ""
        digest.update(relative.encode("utf-8", errors="replace"))
        digest.update(b"\0")
        digest.update(bytes.fromhex(content_hash))
        digest.update(b"\n")
        count += 1
    return digest.hexdigest() if count else ""


def _resolve_matching_binary(
    build_dir: Path,
    binary_sha256: str,
    *,
    declared_name: str = "",
) -> Path | None:
    """Locate a built binary in ``build_dir`` matching ``binary_sha256``."""
    if not build_dir.is_dir():
        return None
    if declared_name and "/" not in declared_name and "\\" not in declared_name:
        candidate = build_dir / declared_name
        if candidate.is_file() and _file_sha256(candidate) == binary_sha256:
            return candidate
    for entry in sorted(build_dir.iterdir()):
        if entry.is_file() and _file_sha256(entry) == binary_sha256:
            return entry
    return None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


__all__ = [
    "direction_probe_memo_key",
    "directory_sha256",
    "find_legacy_direction_probe",
    "restore_direction_probe",
    "store_direction_probe",
]
