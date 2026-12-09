"""Offline-cache snapshots must not leak the ``<repo>-<sha>/`` wrapper.

Two cache builders disagreed: one recorded the archive staging directory as
``source_root`` (so every repo-relative path carried ``trivy-<sha>/``), the
other recorded the project root. On 2026-12-09 that cost a correct
``.github/workflows/release.yaml:10 -> reusable-release.yaml:81`` finding
(GHSA-69FQ-XP46-6X23), because the evaluator only accepts repo-relative paths.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from vulnagent.benchmark.course_vulngym import (
    has_snapshot_wrapper_prefix,
    normalize_course_path,
    snapshot_project_root,
    strip_snapshot_wrapper,
    strip_wrapper_prefix,
    wrapper_prefix_pattern,
)
from vulnagent.benchmark.course_vulngym_batch import (
    SnapshotRecord,
    assert_no_wrapper_prefix,
    normalize_finding_wrapper_paths,
    repo_name_from_url,
)

SHA = "1885610c6a34811c8296416ae69f568002ef11ec"
WRAPPER = f"trivy-{SHA}"


def _make_repo(root: Path) -> None:
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.go").write_text("package main\n", encoding="utf-8")
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "release.yaml").write_text("on: push\n", encoding="utf-8")


@pytest.fixture()
def staged_snapshot(tmp_path: Path) -> Path:
    """``extracted/<repo>-<sha>/`` exactly as codeload tarballs arrive."""
    staging = tmp_path / "extracted"
    staging.mkdir()
    _make_repo(staging / WRAPPER)
    return staging


def test_strips_single_wrapper_directory(staged_snapshot: Path) -> None:
    resolved = snapshot_project_root(staged_snapshot)
    assert resolved == staged_snapshot / WRAPPER
    assert (resolved / ".github" / "workflows" / "release.yaml").is_file()


def test_idempotent_on_already_stripped_root(staged_snapshot: Path) -> None:
    project_root = staged_snapshot / WRAPPER
    assert snapshot_project_root(project_root) == project_root


def test_keeps_project_directory_that_only_looks_like_a_version(
    tmp_path: Path,
) -> None:
    """A real root whose only child is ``docs-2024`` must not be unwrapped."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "docs-2024").mkdir()
    (root / "docs-2024" / "guide.md").write_text("hi\n", encoding="utf-8")
    assert snapshot_project_root(root) == root


def test_ignores_archive_plumbing_next_to_the_wrapper(tmp_path: Path) -> None:
    staging = tmp_path / "extracted"
    staging.mkdir()
    _make_repo(staging / WRAPPER)
    (staging / "__MACOSX").mkdir()
    (staging / ".DS_Store").write_bytes(b"\0")
    assert snapshot_project_root(staging) == staging / WRAPPER


def test_multiple_top_level_directories_are_left_alone(tmp_path: Path) -> None:
    staging = tmp_path / "extracted"
    staging.mkdir()
    _make_repo(staging / WRAPPER)
    (staging / "second-0011223344").mkdir()
    assert snapshot_project_root(staging) == staging


def test_strip_wrapper_prefix_only_touches_the_wrapper() -> None:
    prefixed = f"{WRAPPER}/.github/workflows/release.yaml"
    stripped, changed = strip_wrapper_prefix(prefixed, "trivy")
    assert changed is True
    assert stripped == ".github/workflows/release.yaml"
    # A repository directory that merely starts with the repo name is content.
    untouched, changed_again = strip_wrapper_prefix("trivy-docs/README.md", "trivy")
    assert changed_again is False
    assert untouched == "trivy-docs/README.md"
    # Backslash / ``./`` forms normalize first.
    windows_style = rf".\{WRAPPER}\.github\workflows\release.yaml"
    stripped_windows, changed_windows = strip_wrapper_prefix(windows_style, "trivy")
    assert changed_windows is True
    assert stripped_windows == ".github/workflows/release.yaml"


def test_wrapper_pattern_is_repo_scoped() -> None:
    pattern = wrapper_prefix_pattern("trivy")
    assert pattern is not None and pattern.match(f"{WRAPPER}/x") is not None
    assert pattern.match("../etc/passwd") is None
    assert wrapper_prefix_pattern("") is None


def test_finding_normalisation_rewrites_every_path_role() -> None:
    finding = {
        "repo_url": "https://github.com/aquasecurity/trivy",
        "entry_point": {"file": f"{WRAPPER}/.github/workflows/release.yaml", "line": 10},
        "critical_operation": {
            "file": f"{WRAPPER}/.github/workflows/reusable-release.yaml", "line": 81,
        },
        "trace": [
            {"file": f"{WRAPPER}/.github/workflows/release.yaml", "line": 10},
            {"file": f"{WRAPPER}/.github/workflows/reusable-release.yaml", "line": 81},
        ],
    }
    rewritten = normalize_finding_wrapper_paths(
        finding, repo_name_from_url(finding["repo_url"]))
    assert rewritten == 4
    assert finding["entry_point"]["file"] == ".github/workflows/release.yaml"
    assert finding["critical_operation"]["file"] == (
        ".github/workflows/reusable-release.yaml")
    assert all(
        not str(step["file"]).startswith(WRAPPER) for step in finding["trace"])


def test_repo_name_from_url_handles_dot_git_and_trailing_slash() -> None:
    assert repo_name_from_url("https://github.com/aquasecurity/trivy.git") == "trivy"
    assert repo_name_from_url("https://github.com/aquasecurity/trivy/") == "trivy"
    assert repo_name_from_url("") == ""


def test_generic_strip_covers_project_label_wrappers() -> None:
    """``paperclipai/paperclip`` archives as ``paperclip-<sha>/``, not repo name."""
    wrapper = f"paperclip-{SHA}"
    stripped, changed = strip_snapshot_wrapper(f"{wrapper}/src/index.ts")
    assert (stripped, changed) == ("src/index.ts", True)
    # Content directories are never mistaken for a wrapper.
    assert strip_snapshot_wrapper("src/index.ts") == ("src/index.ts", False)
    assert has_snapshot_wrapper_prefix(f"{wrapper}/src/index.ts") is True
    assert has_snapshot_wrapper_prefix("src/index.ts") is False


def test_export_guard_fails_closed_on_a_surviving_prefix() -> None:
    finding = {
        "repo_url": "https://github.com/openclaw/openclaw",
        "project": "openclaw",
        "entry_point": {"file": f"openclaw-{SHA}/src/a.ts", "line": 1},
        "critical_operation": {"file": f"openclaw-{SHA}/src/b.ts", "line": 2},
    }
    # The generic fallback rewrites a project-labelled wrapper.
    assert normalize_finding_wrapper_paths(
        finding, repo_name_from_url(finding["repo_url"])) == 2
    assert assert_no_wrapper_prefix([finding]) == 1

    leaking = {
        "entry_point": {"file": f"openclaw-{SHA}/src/a.ts", "line": 1},
        "critical_operation": {"file": "src/b.ts", "line": 2},
    }
    with pytest.raises(RuntimeError, match="wrapper-prefixed paths"):
        assert_no_wrapper_prefix([leaking])


def test_source_cache_strips_wrapper_and_rewrites_marker(tmp_path: Path) -> None:
    """The offline path must normalise whatever an older cache recorded."""
    from vulnagent.benchmark.course_vulngym_batch import SourceCache

    cache_root = tmp_path / "source_cache"
    cache_dir = cache_root / "aquasecurity__trivy__1885610c6a34"
    cache_dir.mkdir(parents=True)
    mirror = cache_dir / "extracted"
    mirror.mkdir()
    _make_repo(mirror / WRAPPER)
    marker = cache_dir / ".extracted.json"
    marker.write_text(json.dumps({
        "repo_url": "https://github.com/aquasecurity/trivy",
        "commit": SHA,
        "source_root": str(mirror),  # the buggy value: staging dir, not root
        "tarball_sha256": "0" * 64,
        "fetch_method": "codeload_tarball",
        "bytes_downloaded": 1,
    }), encoding="utf-8")

    cache = SourceCache(cache_root, allow_download=False)
    record = asyncio.run(
        cache.get("https://github.com/aquasecurity/trivy", SHA))

    assert isinstance(record, SnapshotRecord)
    assert record.source_root == mirror / WRAPPER
    assert (record.source_root / ".github").is_dir()
    stored = json.loads(marker.read_text(encoding="utf-8"))["source_root"]
    assert normalize_course_path(stored).endswith(WRAPPER)