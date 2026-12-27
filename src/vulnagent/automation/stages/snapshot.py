"""Immutable harness snapshot helpers (station 4.1, Batch B).

Moved verbatim out of ``discovery.py`` so the harness stage can freeze its
snapshot without importing the 16k-line module. Evidence and ReplayJob bind
these immutable paths, so a later repair/improvement writes a NEW version
instead of mutating bytes an earlier Evidence already hashed (W2 / P0-2).
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

__all__ = [
    "_materialize_container_harness",
    "_write_harness_manifest",
    "_write_harness_snapshot",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_harness_snapshot(workspace: Path, version: int, files: dict[str, str]) -> tuple[Path, dict[str, str]]:
    """Write an IMMUTABLE ``harness-v{N}/`` snapshot; never overwritten.

    Returns the snapshot dir and per-file sha256.  Evidence and ReplayJob bind
    these immutable paths, so a later repair/improvement produces a new version
    instead of mutating bytes an earlier Evidence already hashed (W2 / P0-2).
    """
    vdir = workspace / f"harness-v{version}"
    vdir.mkdir(parents=True, exist_ok=False)
    hashes: dict[str, str] = {}
    for name, content in files.items():
        p = vdir / name
        p.write_text(content, encoding="utf-8", newline="\n")
        hashes[name] = _sha256_file(p)
    return vdir, hashes


def _materialize_container_harness(workspace: Path, vdir: Path) -> Path:
    """Copy the ACTIVE immutable snapshot into the container-facing harness/.

    The container builds ``/workspace/harness/build.sh``; this staging dir is a
    promoted view.  No Evidence references it directly -- they reference the
    immutable ``harness-v{N}/`` snapshot, so re-materialization cannot drift a
    sealed evidence hash.
    """
    target = workspace / "harness"
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(vdir, target)
    return target


def _write_harness_manifest(workspace: Path, active_version: int,
                            versions: dict[int, dict]) -> Path:
    """Text pointer listing every immutable harness version + active one."""
    manifest = {
        "active_version": active_version,
        "versions": {str(k): {"dir": v["dir"], "harness_sha256": v["harness_sha256"]}
                     for k, v in sorted(versions.items())},
    }
    p = workspace / "harness_manifest.json"
    p.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
                 encoding="utf-8", newline="\n")
    return p
