"""R9.1 acceptance tests: content manifest that includes UNTRACKED files.

The core regression: ``git diff HEAD`` (the old code_tree_hash source) misses
untracked files; the content manifest must not.  Ignored directories are
recorded as rules, not silently skipped.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from vulnagent.research.content_manifest import (
    build_content_manifest,
    git_diff_head_changed_paths,
    sha256_file,
    verify_content_manifest,
    write_content_manifest,
)

GIT = shutil.which("git")


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    if not GIT:
        pytest.skip("git not available")
    repo = tmp_path / "repo"
    repo.mkdir()

    def g(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args], cwd=str(repo), capture_output=True, text=True
        )

    g("init", "-q")
    g("config", "user.email", "t@example.com")
    g("config", "user.name", "t")
    (repo / "tracked.c").write_text("v1\n", encoding="utf-8", newline="\n")
    g("add", ".")
    g("commit", "-q", "-m", "c1")
    return repo


def test_untracked_file_in_manifest_but_missing_from_git_diff_head(git_repo: Path) -> None:
    # mutate the tracked file + add an untracked one
    (git_repo / "tracked.c").write_text("v2\n", encoding="utf-8", newline="\n")
    (git_repo / "untracked.c").write_text("fresh\n", encoding="utf-8", newline="\n")

    # the old identity view
    diff_paths = git_diff_head_changed_paths(git_repo)
    assert "tracked.c" in diff_paths
    assert "untracked.c" not in diff_paths  # git diff HEAD misses untracked files

    # the R9 manifest catches both
    manifest = build_content_manifest(git_repo)
    by_path = {f["path"]: f for f in manifest["files"]}
    assert "tracked.c" in by_path
    assert "untracked.c" in by_path
    assert by_path["untracked.c"]["status"] == "untracked"
    assert by_path["tracked.c"]["status"] == "tracked"
    assert manifest["counts"]["untracked"] >= 1


def test_sha256_and_size_match_disk(git_repo: Path) -> None:
    manifest = build_content_manifest(git_repo)
    by_path = {f["path"]: f for f in manifest["files"]}
    rec = by_path["tracked.c"]
    assert rec["size"] == (git_repo / "tracked.c").stat().st_size
    assert rec["sha256"] == sha256_file(git_repo / "tracked.c")


def test_ignored_dirs_excluded_but_rules_recorded(git_repo: Path) -> None:
    big = git_repo / "artifacts" / "verify-1"
    big.mkdir(parents=True)
    (big / "dump.bin").write_bytes(b"\x00" * 64)
    pycache = git_repo / "__pycache__"
    pycache.mkdir()
    (pycache / "mod.pyc").write_bytes(b"\x00" * 16)

    manifest = build_content_manifest(git_repo)
    paths = {f["path"] for f in manifest["files"]}
    assert "artifacts/verify-1/dump.bin" not in paths
    assert "mod.pyc" not in paths
    # the ignore rules themselves are part of the record
    assert "artifacts" in manifest["ignore_rules"]["dirs"]
    assert "__pycache__" in manifest["ignore_rules"]["dirs"]


def test_tree_hash_deterministic_then_changes_on_content(git_repo: Path) -> None:
    first = build_content_manifest(git_repo)
    second = build_content_manifest(git_repo)
    assert first["tree_hash"] == second["tree_hash"]
    (git_repo / "tracked.c").write_text("v3\n", encoding="utf-8", newline="\n")
    third = build_content_manifest(git_repo)
    assert third["tree_hash"] != first["tree_hash"]


def test_verify_detects_drift(git_repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "manifest.json"
    manifest = write_content_manifest(git_repo, out)
    assert verify_content_manifest(manifest, git_repo) == []
    (git_repo / "tracked.c").write_text("tampered\n", encoding="utf-8", newline="\n")
    problems = verify_content_manifest(manifest, git_repo)
    assert any("tracked.c" in p for p in problems)
    assert any("tree_hash" in p for p in problems)


def test_no_git_repo_all_files_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Deterministic "no git" branch: tmp_path itself may live inside a git
    # work tree; force the git probes off to exercise the no-git path.
    import vulnagent.research.content_manifest as cm

    monkeypatch.setattr(cm, "_run_git", lambda root, args: (False, ""))
    src = tmp_path / "bare_target"
    src.mkdir()
    (src / "a.c").write_text("int main(void){return 0;}\n", encoding="utf-8", newline="\n")
    manifest = build_content_manifest(src)
    assert manifest["git_available"] is False
    assert manifest["counts"]["unknown"] == 1
    assert manifest["counts"]["total"] == 1
    # still a complete, usable tree identity
    assert manifest["tree_hash"]


def test_written_json_is_loadable(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("x\n", encoding="utf-8", newline="\n")
    out = tmp_path / "nested" / "manifest.json"
    write_content_manifest(src, out)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tree_hash"]
    assert data["files"][0]["path"] == "a.c"
