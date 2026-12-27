"""R9: complete content manifest that includes UNTRACKED files.

Problem this module solves (course_high_score_guide_2026-10-17, R9.1 / P1-F):
``code_tree_hash`` previously came from ``git diff HEAD``, which only covers
*tracked* working-tree changes. A new untracked source file (e.g. a freshly
added harness adapter) left NO fingerprint in the run identity, so a second
person could not rebuild the exact code that produced a run.

A manifest here is the full tree identity:

* every allowed file under ``root`` -> ``{path, sha256, size}``,
* each file classified as ``tracked`` / ``untracked`` / ``unknown`` (when git
  is unavailable), and large/generated directories recorded as IGNORED rules
  rather than silently walked,
* ``tree_hash`` = sha256 over the canonical (path, size, sha256) list, so any
  content change (tracked or not) changes the fingerprint.

This module is pure: no business imports, no network, no state.  Secrets are
not parsed -- file contents are hashed, never stored.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from vulnagent.utils.digest import sha256_file as _digest_sha256_file

__all__ = [
    "DEFAULT_IGNORE_DIRS",
    "DEFAULT_IGNORE_ROOT_PREFIXES",
    "DEFAULT_IGNORE_SUFFIXES",
    "build_content_manifest",
    "write_content_manifest",
    "verify_content_manifest",
    "git_diff_head_changed_paths",
    "sha256_file",
]

logger = logging.getLogger(__name__)

#: Directories that carry no reproducible-source identity and are skipped.
#: The names are RECORDED in the manifest's ``ignore_rules`` -- skipping a
#: directory silently would itself be an unverifiable claim.
DEFAULT_IGNORE_DIRS: tuple[str, ...] = (
    ".git",
    ".venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    "__pycache__",
    "artifacts",
    "build",
    "dist",
    "htmlcov",
    ".coverage_tmp",
    ".sessions",
    "_shots",
    ".preview",
    "third_party",
)

# Root-only generated directories named by prefix in the repository's
# .gitignore. They are run/test scratch, not source inputs; recording this
# rule avoids hashing thousands of temporary files into every run identity.
DEFAULT_IGNORE_ROOT_PREFIXES: tuple[str, ...] = (
    ".pytest-tmp-",
    "verify-",
)

#: File suffixes skipped as generated/ephemeral.
DEFAULT_IGNORE_SUFFIXES: tuple[str, ...] = (
    ".pyc",
    ".pyo",
    ".log",
)


def sha256_file(path: Path, *, chunk_size: int = 1 << 20) -> str:
    """Streaming sha256 hex digest of a file (binary-safe).

    Kept as a public name because several modules import it from here; the
    implementation lives in :mod:`vulnagent.utils.digest` so there is one
    digest routine in the tree.
    """
    return _digest_sha256_file(path, chunk_size=chunk_size)


def _run_git(root: Path, args: list[str], *, stdin: str | None = None) -> tuple[bool, str]:
    """Best-effort git invocation. Returns (ok, stdout). Never raises."""
    try:
        res = subprocess.run(
            ["git", *args],
            cwd=str(root),
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.info("git %s unavailable: %s", args[0], exc)
        return False, ""
    if res.returncode != 0:
        return False, ""
    return True, res.stdout


def git_diff_head_changed_paths(root: str | Path) -> set[str]:
    """Tracked working-tree changes vs HEAD (the OLD, incomplete identity).

    This is the deliberately narrow view: ``git diff HEAD --name-only`` lists
    only files git already tracks.  It is kept so tests (and reports) can show
    that it MISSES untracked files, which is exactly what
    :func:`build_content_manifest` closes.
    """
    ok, out = _run_git(Path(root), ["diff", "HEAD", "--name-only"])
    if not ok:
        return set()
    return {line.strip().replace("\\", "/") for line in out.splitlines() if line.strip()}


def _git_tracked_and_untracked(root: Path) -> tuple[set[str], set[str], bool]:
    """Return (tracked_paths, untracked_paths, git_ok) with posix relpaths.

    When git is not installed / not a repo, callers get ``git_ok=False`` and
    every file is classified ``unknown`` -- the manifest itself is still a
    complete tree identity.
    """
    ok_ls, ls_out = _run_git(root, ["ls-files"])
    ok_st, st_out = _run_git(root, ["status", "--porcelain"])
    if not ok_ls:
        return set(), set(), False
    tracked = {line.strip().replace("\\", "/") for line in ls_out.splitlines() if line.strip()}
    untracked: set[str] = set()
    if ok_st:
        for line in st_out.splitlines():
            if line.startswith("?? "):
                untracked.add(line[3:].strip().replace("\\", "/"))
    return tracked, untracked, True


def _git_ignored_root_dirs(root: Path) -> frozenset[str]:
    """Root-level directories that git itself ignores.

    The hardcoded ``DEFAULT_IGNORE_DIRS`` list goes stale: a new gitignored
    vendor/scratch tree (7 GB, 200k files) is otherwise walked and hashed into
    every run's code identity, which can take tens of minutes per process.
    Asking git once keeps the skip list aligned with ``.gitignore``.
    """
    try:
        names = sorted(p.name for p in root.iterdir() if p.is_dir())
    except OSError:
        return frozenset()
    if not names:
        return frozenset()
    # Only meaningful when ``root`` IS the repository top level: for a nested
    # tree inside a larger checkout, git resolves these names against the
    # outer repo and can report unrelated matches.
    ok_top, top = _run_git(root, ["rev-parse", "--show-toplevel"])
    if not ok_top or not top.strip():
        return frozenset()
    try:
        if Path(top.strip()).resolve() != root.resolve():
            return frozenset()
    except OSError:
        return frozenset()
    try:
        res = subprocess.run(
            ["git", "check-ignore", "--", *names],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.info("git check-ignore unavailable: %s", exc)
        return frozenset()
    # Exit code 1 means "nothing ignored", which is a valid answer.
    if res.returncode not in (0, 1):
        return frozenset()
    return frozenset(line.strip().replace("\\", "/") for line in res.stdout.splitlines() if line.strip())


def _iter_allowed_files(
    root: Path,
    ignore_dirs: set[str],
    ignore_suffixes: tuple[str, ...],
    git_ignored_root_dirs: frozenset[str] = frozenset(),
) -> Iterable[Path]:
    # Prune ignored directories before descent.  Filtering a sorted rglob
    # result after enumeration skips hashing, but still walks every file in
    # large trees such as .venv, node_modules, and artifacts; that made a
    # repository identity scan spend minutes enumerating data it must ignore.
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        is_root = current_path == root
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in ignore_dirs
            and not (is_root and name in git_ignored_root_dirs)
            and not (
                is_root
                and any(name.startswith(prefix)
                        for prefix in DEFAULT_IGNORE_ROOT_PREFIXES)
            )
        )
        for name in sorted(filenames):
            if name.endswith(ignore_suffixes):
                continue
            path = current_path / name
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            yield path


def build_content_manifest(
    root: str | Path,
    *,
    extra_ignore_rules: list[str] | None = None,
    ignore_dirs: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Build the complete content manifest for ``root``.

    Returns a JSON-serializable dict::

        {
          "root": "<absolute path>",
          "generated_at": "<ISO-8601 UTC>",
          "git_available": bool,
          "ignore_rules": {"dirs": [...], "suffixes": [...], "extra": [...]},
          "files": [{"path": "src/x.py", "sha256": "...", "size": 1234,
                     "status": "tracked" | "untracked" | "unknown"}, ...],
          "counts": {"tracked": n, "untracked": n, "unknown": n, "total": n},
          "tree_hash": "<sha256 over canonical file list>",
        }

    ``ignore_dirs`` overrides the directory exclusions when an exact target
    tree needs a different generated-directory policy. The effective list is
    recorded in ``ignore_rules`` and must be reused during verification.

    When git is unavailable (not a repo / no binary) every file gets status
    ``unknown`` and ``git_available=False`` -- the manifest itself is still a
    complete, reproducible tree identity.
    """
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"content manifest root is not a directory: {root_path}")

    effective_ignore_dirs = set(
        DEFAULT_IGNORE_DIRS if ignore_dirs is None else ignore_dirs
    )
    ignore_suffixes = tuple(DEFAULT_IGNORE_SUFFIXES)
    extra_rules = list(extra_ignore_rules or [])

    tracked, untracked, git_available = _git_tracked_and_untracked(root_path)
    git_ignored_root_dirs = _git_ignored_root_dirs(root_path) if git_available else frozenset()

    files: list[dict[str, Any]] = []
    counts = {"tracked": 0, "untracked": 0, "unknown": 0}
    for path in _iter_allowed_files(
        root_path, effective_ignore_dirs, ignore_suffixes, git_ignored_root_dirs,
    ):
        rel = path.relative_to(root_path).as_posix()
        if git_available and rel in tracked:
            status = "tracked"
        elif git_available and rel in untracked:
            status = "untracked"
        else:
            status = "unknown"
        counts[status] += 1
        files.append({
            "path": rel,
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
            "status": status,
        })

    tree_hash = hashlib.sha256(
        json.dumps(
            [[f["path"], f["size"], f["sha256"]] for f in files],
            sort_keys=False,
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    return {
        "root": str(root_path),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_available": git_available,
        "ignore_rules": {
            "dirs": sorted(effective_ignore_dirs),
            "root_prefixes": list(DEFAULT_IGNORE_ROOT_PREFIXES),
            "git_ignored_root_dirs": sorted(git_ignored_root_dirs),
            "suffixes": list(ignore_suffixes),
            "extra": extra_rules,
        },
        "files": files,
        "counts": {**counts, "total": len(files)},
        "tree_hash": tree_hash,
    }


def write_content_manifest(
    root: str | Path,
    out_path: str | Path,
    *,
    extra_ignore_rules: list[str] | None = None,
) -> dict[str, Any]:
    """Build and persist the manifest (UTF-8, no BOM). Returns the manifest."""
    manifest = build_content_manifest(root, extra_ignore_rules=extra_ignore_rules)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def verify_content_manifest(manifest: dict[str, Any], root: str | Path) -> list[str]:
    """Re-hash ``root`` and diff against the recorded manifest.

    Returns a list of problems (empty == the recorded tree matches disk now).
    Catches: missing files, size/sha256 drift, tree_hash mismatch, files
    present now but absent from the manifest.
    """
    problems: list[str] = []
    ignore_rules = manifest.get("ignore_rules", {})
    configured_dirs = ignore_rules.get("dirs") if isinstance(ignore_rules, dict) else None
    current = build_content_manifest(
        root,
        ignore_dirs=configured_dirs if isinstance(configured_dirs, list) else None,
        extra_ignore_rules=(
            ignore_rules.get("extra")
            if isinstance(ignore_rules, dict)
            and isinstance(ignore_rules.get("extra"), list)
            else None
        ),
    )
    recorded = {f["path"]: f for f in manifest.get("files", [])}
    now = {f["path"]: f for f in current["files"]}

    for rel, rec in recorded.items():
        if rel not in now:
            problems.append(f"missing on disk: {rel}")
            continue
        cur = now[rel]
        if cur["size"] != rec["size"]:
            problems.append(f"size drift: {rel} ({rec['size']} -> {cur['size']})")
        elif cur["sha256"] != rec["sha256"]:
            problems.append(f"content drift: {rel}")
    for rel in now:
        if rel not in recorded:
            problems.append(f"new file not in manifest: {rel}")

    if current["tree_hash"] != manifest.get("tree_hash"):
        problems.append(
            f"tree_hash mismatch: recorded {manifest.get('tree_hash')} "
            f"vs current {current['tree_hash']}"
        )
    return problems
