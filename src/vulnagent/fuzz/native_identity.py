"""Content-addressed run identity for native campaigns.

The native backend only promises identity reproducibility plus crash replay
(same binary + same input). A time-bounded campaign explicitly records that
its execution sequence is not reproducible per input. Two fingerprints keep the
promise testable:

* ``config_fingerprint`` covers the toolchain / build / campaign inputs only, so
  a resumed checkpoint cannot be invalidated by "we found more crashes".
* ``result_fingerprint`` covers the observed result and inputs only.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from vulnagent.sandbox.native_toolchain import ASAN_DLL_NAME, NativeToolchainStatus

from .native_builder import NativeBuildResult
from .native_spec import NativeCampaignSpec, SourceSnapshot

RUN_IDENTITY_SCHEMA = "native-run-identity/1"
RUN_IDENTITY_FILENAME = "native_run_identity.json"
NATIVE_BACKEND = "native-host/1"


def build_run_identity(
    *,
    run_id: str,
    task_id: str,
    target_id: str,
    spec: NativeCampaignSpec,
    snapshot: SourceSnapshot,
    build: NativeBuildResult,
    toolchain: NativeToolchainStatus,
    executions: int,
    coverage: int,
    execs_per_sec: int,
    crashes: int,
    crash_input_sha256: str | None,
    corpus_dir: Path | None,
    campaign_log_sha256: str,
    smoke_log_sha256: str,
    gate_verdict: str,
    interrupted: bool = False,
    crash_input_path: str | None = None,
    features: int | None = None,
    initial_features: int | None = None,
    metrics_complete: bool = True,
    image_specified: bool = False,
) -> dict[str, object]:
    """Return the JSON-safe identity block written beside every campaign."""

    binary_path = Path(build.binary_path)
    binary_sha = _file_sha256(binary_path) if binary_path.is_file() else None
    staged_asan = binary_path.parent / ASAN_DLL_NAME
    per_input = spec.mode == "fixed_runs"
    note = (
        "fixed_runs mode replays the same input against the same binary"
        if per_input
        else "time_bounded mode is not per-input reproducible; only identity "
        "and single-crash replay are promised"
    )

    limitations: list[str] = []
    if spec.source_commit is None:
        limitations.append("source_commit_missing")
    if image_specified:
        limitations.append("image_not_applicable")
    if not metrics_complete:
        limitations.append("metrics_incomplete")

    inputs: list[dict[str, object]] = []
    if crash_input_sha256:
        inputs.append({
            "path": crash_input_path or "",
            "sha256": crash_input_sha256,
            "size": (
                Path(crash_input_path).stat().st_size
                if crash_input_path and Path(crash_input_path).is_file()
                else None
            ),
        })

    config: dict[str, object] = {
        "backend": NATIVE_BACKEND,
        "toolchain": {
            "clang_path": toolchain.clang_path,
            "clang_version": toolchain.clang_version,
            "target_triple": toolchain.target_triple,
            "clang_sha256": toolchain.clang_sha256,
            "sdk_root": toolchain.sdk_root,
            "sdk_version": toolchain.sdk_version,
            "msvc_toolset": toolchain.msvc_toolset,
            "unicode_path_supported": toolchain.unicode_path_supported,
        },
        "asan": {
            "runtime_dir": toolchain.asan_runtime_dir,
            "dll_path": toolchain.asan_dll_path,
            "dll_sha256": toolchain.asan_dll_sha256,
            "staged_path": str(staged_asan) if staged_asan.is_file() else None,
            "probe_passed": toolchain.probe_passed,
            "probe_log_sha256": toolchain.probe_log_sha256,
        },
        "libfuzzer": {
            "support": toolchain.libfuzzer_supported,
            "driver_flag_present": True,
        },
        "source": {
            "source_root": str(spec.source_root),
            "source_snapshot_id": snapshot.snapshot_id,
            "source_commit": spec.source_commit,
            "source_file_count": snapshot.file_count,
            "source_manifest_sha256": snapshot.manifest_sha256,
            "config_header_sha256": spec.config_header_sha256,
            "fixed_commit": spec.fixed_commit,
        },
        "build": {
            "plan_fingerprint": build.build_command_sha256,
            # Optimisation level is part of the identity: two builds that differ
            # only in ``-O0``/``-O1`` must not share a config fingerprint.
            "optimization_level": build.optimization_level,
            "forced_flags": build.forced_flags,
            "extra_flags": list(spec.compiler_flags),
            "defs": dict(spec.defines),
            "binary_sha256": binary_sha,
            "lib_sha256": None,
            "log_sha256": build.build_log_sha256,
            "commands_sha256": build.build_command_sha256,
            "compiled_units": build.compiled_units,
            "reused_prebuilt": build.reused_prebuilt,
            "toolchain_fingerprint": toolchain.fingerprint,
        },
        "campaign": {
            "format": spec.format,
            "mode": spec.mode,
            "runs": spec.runs,
            "max_total_time_s": spec.max_total_time_s,
            "seed": spec.seed,
            "max_len": spec.max_len,
            "workers": spec.workers,
            "seed_corpus_sha256": _directory_sha256(corpus_dir) if corpus_dir else None,
            # The runner has no env channel, so the child inherits ours: record
            # what was actually in effect rather than claim an enforced value.
            "asan_options": os.environ.get("ASAN_OPTIONS") or "inherit",
        },
    }
    result: dict[str, object] = {
        "execs": executions,
        "execs_per_sec": execs_per_sec,
        "cov": coverage,
        "ft": features,
        "initial_ft": initial_features,
        "stats_complete": metrics_complete,
        "crash_count": crashes,
        "gate_verdict": gate_verdict,
        "interrupted": interrupted,
        "smoke_log_sha256": smoke_log_sha256,
        "campaign_log_sha256": campaign_log_sha256,
    }
    return {
        "schema": RUN_IDENTITY_SCHEMA,
        "run_id": run_id,
        "task_id": task_id,
        "target_id": target_id,
        **config,
        "result": result,
        "inputs": inputs,
        "limitations": limitations,
        "reproducibility": {
            "identity": "content-addressed",
            "crash_replay": "same binary and same input",
            "per_input_sequence_reproducible": per_input,
            "note": note,
        },
        "config_fingerprint": fingerprint(config),
        "result_fingerprint": fingerprint({"result": result, "inputs": inputs}),
    }


def checkpoint_identity(identity: dict[str, object]) -> dict[str, object]:
    """Return the config-only checkpoint identity (result fields excluded)."""

    return {
        "config": {key: identity[key] for key in _CONFIG_KEYS if key in identity},
        "config_fingerprint": identity.get("config_fingerprint"),
    }


_CONFIG_KEYS = (
    "run_id",
    "task_id",
    "target_id",
    "backend",
    "toolchain",
    "asan",
    "libfuzzer",
    "source",
    "build",
    "campaign",
)


def fingerprint(value: object) -> str:
    """Canonical SHA-256 of a JSON-safe identity subset."""

    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def write_run_identity(run_root: Path, identity: dict[str, object]) -> Path:
    """Persist the identity as canonical JSON inside the run root."""

    path = Path(run_root) / RUN_IDENTITY_FILENAME
    path.write_text(
        json.dumps(identity, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    return path


def _directory_sha256(directory: Path) -> str | None:
    if not directory.is_dir():
        return None
    digest = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(directory).as_posix().encode("utf-8"))
            digest.update(b"\x00")
            digest.update(_read_sha(path).encode("ascii"))
            digest.update(b"\n")
    return digest.hexdigest()


def _read_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _file_sha256(path: Path) -> str:
    return _read_sha(path)
