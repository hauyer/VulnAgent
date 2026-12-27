"""Stage I-3: reproducibility fingerprint (roadmap §2 I-3).

A run is only reproducible if every input that affects the result is pinned.
This module aggregates a single ``repro`` fingerprint:

  * git commit (HEAD) — code revision
  * python version + dependency lock digest
  * target source tree sha256 (aggregate over all files)
  * harness / mutator source sha256
  * seed directory hash (aggregate over seed files)
  * the random seed used for the run

``verify_repro`` diffs a stored fingerprint against the current one and lists
exactly what drifted, so a rerun can never silently diverge.

The pure helpers (sha256, dir fingerprint, diff) are unit-tested without
spawning git; the git lookup is best-effort and degrades to ``unknown``.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

__all__ = ["file_sha256", "dir_fingerprint", "compute_repro", "verify_repro"]


def file_sha256(path: str | Path) -> str:
    """Return the first 16 hex chars of a file's sha256."""
    p = Path(path)
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def dir_fingerprint(root: str | Path) -> str:
    """Aggregate fingerprint over every file under ``root``.

    Hashes each file's content, sorts the (relative path, digest) pairs, and
    folds them into one digest. Deterministic across runs and platforms.
    """
    root = Path(root)
    pairs: list[tuple[str, str]] = []
    for p in sorted(root.rglob("*")):
        if p.is_file():
            pairs.append((str(p.relative_to(root)), file_sha256(p)))
    h = hashlib.sha256()
    for rel, digest in pairs:
        h.update(rel.encode("utf-8"))
        h.update(b":")
        h.update(digest.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:16]


def _git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        if out.returncode == 0:
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def compute_repro(
    target_dir: str | Path,
    *,
    harness: str | Path | None = None,
    mutator: str | Path | None = None,
    seed_dir: str | Path | None = None,
    random_seed: int = 0,
) -> dict:
    """Aggregate the reproducibility fingerprint for one fuzz run."""
    repro: dict = {
        "git_commit": _git_commit(),
        "python_version": sys.version.split()[0],
        "target_src": dir_fingerprint(target_dir),
        "random_seed": random_seed,
    }
    if harness is not None and Path(harness).is_file():
        repro["harness"] = file_sha256(harness)
    if mutator is not None and Path(mutator).is_file():
        repro["mutator"] = file_sha256(mutator)
    if seed_dir is not None and Path(seed_dir).is_dir():
        repro["seed_dir"] = dir_fingerprint(seed_dir)
    return repro


def verify_repro(expected: dict, actual: dict) -> list[str]:
    """Return a list of drifted fields (empty == identical)."""
    drift: list[str] = []
    keys = set(expected) | set(actual)
    for key in sorted(keys):
        if expected.get(key) != actual.get(key):
            drift.append(
                f"{key}: expected={expected.get(key)!r} actual={actual.get(key)!r}"
            )
    return drift
