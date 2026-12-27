"""Run output must never mutate the checkpoint code identity.

``code_tree_hash`` hashes the repository working tree (tracked and untracked),
so root-level verify/pytest scratch changes the checkpoint identity and turns
a resume into ``identity_mismatch:code_tree_hash``.  These tests pin the two
defaults that keep run output out of the worktree.
"""

from __future__ import annotations

import os
from pathlib import Path

from vulnagent.core.checkpoint import _application_code_tree_hash
from vulnagent.research.content_manifest import (
    DEFAULT_IGNORE_DIRS,
    DEFAULT_IGNORE_ROOT_PREFIXES,
    DEFAULT_IGNORE_SUFFIXES,
    build_content_manifest,
    verify_content_manifest,
)
from vulnagent.verification.replay_verifier import ReplayVerifier

_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_NORMALIZED_REPOSITORY_ROOT = Path(os.path.normcase(str(_REPOSITORY_ROOT)))


def test_replay_default_work_root_is_project_runtime_dir() -> None:
    verifier = ReplayVerifier()
    workdir = verifier._new_workdir("task", "candidate")
    assert workdir.parent == _REPOSITORY_ROOT / "artifacts" / "independent_verify"
    assert workdir.parent != _REPOSITORY_ROOT


def test_pytest_basetemp_is_outside_the_worktree(pytestconfig) -> None:
    basetemp = Path(os.path.normcase(str(Path(pytestconfig._tmp_path_factory.getbasetemp()).resolve())))
    assert not basetemp.is_relative_to(_NORMALIZED_REPOSITORY_ROOT)


def test_pytest_cache_dir_is_outside_the_worktree(pytestconfig) -> None:
    cache_dir = Path(os.path.normcase(str(Path(pytestconfig.cache._cachedir).resolve())))
    assert not cache_dir.is_relative_to(_NORMALIZED_REPOSITORY_ROOT)


def test_run_outputs_do_not_change_code_tree_hash(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    before = build_content_manifest(root)

    replay = root / "artifacts" / "independent_verify" / "verify-abc"
    replay.mkdir(parents=True)
    (replay / "replay.log").write_text("output", encoding="utf-8")
    legacy = root / "verify-deadbeef"
    legacy.mkdir()
    (legacy / "crash.txt").write_text("output", encoding="utf-8")
    cache = root / ".pytest_cache" / "v"
    cache.mkdir(parents=True)
    (cache / "cache").write_text("output", encoding="utf-8")

    after = build_content_manifest(root)
    assert after["tree_hash"] == before["tree_hash"]
    assert verify_content_manifest(before, root) == []


# The quarantine of `.pytest_tmp_wp0f_cleanup_20261030` moved the leftover
# scratch into `artifacts/` instead of widening the hash ignore rules.  These
# two tests pin that decision: the rule sets must stay byte-identical to what
# was recorded when the manifest was introduced, and an underscore-named
# `.pytest_tmp_*` directory in the repository root must STILL enter the hash.
def test_manifest_ignore_rules_are_not_widened() -> None:
    assert DEFAULT_IGNORE_DIRS == (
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
    assert DEFAULT_IGNORE_ROOT_PREFIXES == (".pytest-tmp-", "verify-")
    assert DEFAULT_IGNORE_SUFFIXES == (".pyc", ".pyo", ".log")


def test_underscore_pytest_tmp_dir_still_changes_hash(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    before = build_content_manifest(root)

    probe = root / ".pytest_tmp_probe_20261103"
    probe.mkdir()
    (probe / "scratch.txt").write_text("output", encoding="utf-8")
    after = build_content_manifest(root)

    assert after["tree_hash"] != before["tree_hash"]
    assert any(
        ".pytest_tmp_probe_20261103" in entry["path"] for entry in after["files"]
    )

    # Boundary check: the recorded rule is the hyphen form, and only that form
    # is skipped.  If this ever starts being ignored, the rule was widened.
    hyphen = root / ".pytest-tmp-probe"
    hyphen.mkdir()
    (hyphen / "scratch.txt").write_text("output", encoding="utf-8")
    assert build_content_manifest(root)["tree_hash"] == after["tree_hash"]


def test_code_tree_hash_is_stable_across_recomputation() -> None:
    _application_code_tree_hash.cache_clear()
    first = _application_code_tree_hash()
    _application_code_tree_hash.cache_clear()
    second = _application_code_tree_hash()
    assert first == second
