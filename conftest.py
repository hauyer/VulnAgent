"""Test-run compatibility shim for OneDrive-synced Windows workspaces.

On some OneDrive/Windows combinations, ``os.mkdir(path, 0o700)`` (the mode
that :func:`tempfile.mkdtemp` hardcodes) creates a directory that the creating
process cannot subsequently list or remove, failing every ``tmp_path`` test
with ``PermissionError: [WinError 5]``. Remapping that one mode to the default
``0o777`` keeps temporary directories listable without changing any test
semantics on normal filesystems. Scoped to Windows so Linux/CI behavior is
unchanged.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

_REPOSITORY_ROOT = Path(__file__).resolve().parent


def pytest_configure(config: pytest.Config) -> None:
    """Reject a pytest scratch directory that would land inside the worktree.

    ``code_tree_hash`` hashes the repository working tree, so a ``--basetemp``
    under the repo root silently changes the checkpoint identity and makes
    every resume fail with ``identity_mismatch:code_tree_hash``.  Failing
    closed here keeps that regression from being reintroduced by a one-off
    command line.
    """
    basetemp = getattr(config.option, "basetemp", None)
    if basetemp is None:
        return
    candidate = Path(os.path.normcase(os.path.abspath(str(basetemp))))
    repository = Path(os.path.normcase(str(_REPOSITORY_ROOT)))
    if candidate.is_relative_to(repository):
        raise pytest.UsageError(
            "--basetemp must stay outside the repository worktree: in-tree "
            "pytest output changes code_tree_hash and breaks checkpoint resume"
        )
    # Outside the worktree is not enough: a drive root (``D:\``) or one of its
    # direct children (``D:\_va_tmp_*``) never gets cleaned up and shows up as
    # machine-level clutter.  Point pytest at a real temp directory instead.
    if candidate.parent == Path(candidate.anchor):
        raise pytest.UsageError(
            "--basetemp must not live at a drive root or directly under one: "
            r"use $env:TEMP\vulnagent-pytest, or omit --basetemp entirely"
        )


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    """Initialize the test's ``tmp_path`` as a git repository with one commit.

    Tests that assert a *known target commit* need the target to live inside
    a repository.  Initializing one here keeps pytest scratch outside the
    project worktree (see ``pytest_configure``) without weakening those
    assertions.
    """
    subprocess.run(
        ["git", "init", "-q"], cwd=tmp_path, check=True, capture_output=True,
    )
    (tmp_path / "README.md").write_text("repo\n", encoding="utf-8")
    subprocess.run(
        ["git", "add", "README.md"], cwd=tmp_path, check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-c", "user.name=vulnagent-test",
         "-c", "user.email=test@vulnagent.local",
         "commit", "-q", "-m", "init"],
        cwd=tmp_path, check=True, capture_output=True,
    )
    return tmp_path


if os.name == "nt":
    _ORIGINAL_MKDIR = os.mkdir

    def _listable_mkdir(path, mode=0o777, *args, **kwargs):
        if mode == 0o700:
            mode = 0o777
        return _ORIGINAL_MKDIR(path, mode, *args, **kwargs)

    os.mkdir = _listable_mkdir
