"""Small patch-composition helpers for opt-in incremental best-patch repair.

Wave 1.5 showed a "memoryless reset" weakness: each round threw away the
previous round's partial patch and started again from pristine source, so a
round that fixed the PoC but still had one stress variant crash could be
followed by a regression to ``poc_after=1``.

With ``--incremental-best-patch`` the loop keeps the best partial candidate
diff (PoC cleared, LSan clean, ft not collapsed) and lets the investigator
edit a source snapshot that already contains it.  The investigator's new
edits are then composed with that base patch against pristine source before
the normal validator applies the cumulative diff.

Only ``git`` (already required by the workspace) is used; every step is
bounded and fails closed (returns empty diff + reason, never silently drops
the base fix).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import uuid
from pathlib import Path

_HUNK_HEADER = re.compile(r"^(?:---|\+\+\+)\s+(?:a/|b/)?(.+?)(?:\t.*)?$")


def patch_touched_paths(diff_text: str) -> list[str]:
    """Extract safe relative paths named by unified diff headers."""
    paths: list[str] = []
    for line in diff_text.splitlines():
        if not (line.startswith("--- ") or line.startswith("+++ ")):
            continue
        m = _HUNK_HEADER.match(line)
        if not m:
            continue
        rel = m.group(1).strip().strip('"')
        if rel == "/dev/null" or not rel:
            continue
        rel = rel.replace("\\", "/")
        parts = rel.split("/")
        if rel.startswith("/") or ":" in rel or ".." in parts:
            continue
        if rel not in paths:
            paths.append(rel)
    return paths


def _run(argv: list[str], cwd: Path, timeout: float = 60.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            argv, cwd=str(cwd), capture_output=True, timeout=timeout,
            text=True, encoding="utf-8", errors="replace", check=False,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 125, f"{type(exc).__name__}: {exc}"


def apply_patch_in_dir(diff_text: str, cwd: Path) -> tuple[bool, str]:
    """Apply one unified diff under ``cwd`` via ``git apply`` (no repo needed)."""
    cwd = Path(cwd).resolve()
    patch_file = (cwd.parent / f".incremental_{uuid.uuid4().hex[:10]}.diff").resolve()
    try:
        normalized = diff_text.replace("\r\n", "\n")
        if not normalized.endswith("\n"):
            normalized += "\n"
        patch_file.write_text(normalized, encoding="utf-8", newline="\n")
        rc, out = _run(
            ["git", "apply", "--whitespace=nowarn", "-p1", str(patch_file)],
            cwd=cwd,
        )
        return rc == 0, out[-1200:]
    finally:
        try:
            patch_file.unlink()
        except OSError:
            pass


def prepare_patched_source_copy(
    source_root: Path, base_patch_text: str, dest_dir: Path,
) -> tuple[Path | None, str]:
    """Copy source_root to dest_dir and apply the best-so-far cumulative diff."""
    source_root = Path(source_root).resolve()
    dest_dir = Path(dest_dir)
    if not source_root.is_dir():
        return None, f"source_root missing: {source_root}"
    if not base_patch_text.strip():
        return source_root, ""
    if dest_dir.exists():
        shutil.rmtree(dest_dir, ignore_errors=True)
    try:
        shutil.copytree(
            source_root, dest_dir,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.o", "*.a"),
        )
    except OSError as exc:
        return None, f"copy failed: {type(exc).__name__}: {exc}"
    ok, detail = apply_patch_in_dir(base_patch_text, dest_dir)
    if not ok:
        return None, f"base patch apply failed: {detail}"
    return dest_dir, ""


def compose_cumulative_patch(
    base_diff: str,
    incremental_diff: str,
    source_root: Path,
    work_dir: Path,
) -> tuple[str, str]:
    """Return (cumulative_diff, error) for base + incremental vs pristine source.

    Builds a tiny temporary git repository containing only files touched by
    either diff, applies base then incremental, and takes ``git diff`` from the
    pristine commit.  The resulting headers are ``a/<rel>`` / ``b/<rel>`` as
    expected by the validator.  Any apply conflict returns ``("", reason)``.
    """
    if not base_diff.strip():
        return incremental_diff, ""
    if not incremental_diff.strip():
        return base_diff, ""
    files: list[str] = []
    for rel in (*patch_touched_paths(base_diff), *patch_touched_paths(incremental_diff)):
        if rel not in files:
            files.append(rel)
    if not files:
        return "", "no touched paths parsed from diffs"
    repo = Path(work_dir) / f"compose-{uuid.uuid4().hex[:10]}"
    try:
        repo.mkdir(parents=True, exist_ok=False)
        for rel in files:
            src = (Path(source_root) / rel).resolve()
            if not src.is_relative_to(Path(source_root).resolve()):
                return "", f"patch path escapes source_root: {rel}"
            if src.is_file():
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
        for argv in (
            ["git", "init", "-q"],
            ["git", "config", "user.email", "vulnagent@local"],
            ["git", "config", "user.name", "VulnAgent"],
            ["git", "add", "-A"],
            ["git", "commit", "-q", "--allow-empty", "-m", "pristine"],
        ):
            rc, out = _run(argv, repo)
            if rc != 0:
                return "", f"temp repo setup failed: {out[-400:]}"
        ok, detail = apply_patch_in_dir(base_diff, repo)
        if not ok:
            return "", f"base patch failed in compose: {detail}"
        ok, detail = apply_patch_in_dir(incremental_diff, repo)
        if not ok:
            return "", f"incremental patch failed on base: {detail}"
        rc, out = _run(["git", "diff", "--no-color", "HEAD"], repo)
        if rc != 0 or not out.strip():
            return "", f"cumulative diff unavailable: {out[-400:]}"
        return out, ""
    except OSError as exc:
        return "", f"compose failed: {type(exc).__name__}: {exc}"
    finally:
        shutil.rmtree(repo, ignore_errors=True)


__all__ = [
    "apply_patch_in_dir",
    "compose_cumulative_patch",
    "patch_touched_paths",
    "prepare_patched_source_copy",
]