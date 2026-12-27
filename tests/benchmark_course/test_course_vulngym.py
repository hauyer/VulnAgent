"""W1: course_vulngym 适配模块测试（输入契约、路径规范化、答案隔离）。"""

from __future__ import annotations

import json

import pytest

from vulnagent.benchmark.course_vulngym import (
    CourseWorkspace,
    CourseInput,
    ISOLATED_SUBSTRINGS,
    ISOLATED_PATH_SUFFIXES,
    load_course_input,
    normalize_commit,
    normalize_course_path,
    verify_target_revision,
)


def test_normalize_course_path_lockstep_with_evaluator() -> None:
    assert normalize_course_path(r"nltk\app\wordnet_app.py") == "nltk/app/wordnet_app.py"
    assert normalize_course_path("./nltk/app/wordnet_app.py") == "nltk/app/wordnet_app.py"
    assert normalize_course_path("a//b///c.py") == "a/b/c.py"
    assert normalize_course_path("nltk/app/wordnet_app.py") == "nltk/app/wordnet_app.py"


def test_normalize_commit_and_repo() -> None:
    commit = "40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e"
    assert normalize_commit(f" {commit.upper()} ") == commit
    assert normalize_commit(None) == ""
    assert normalize_commit(123) == ""


def test_course_input_parses_public_contract(tmp_path) -> None:
    payload = {
        "repo_url": "https://github.com/nltk/nltk",
        "commit": "40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        "project": "nltk",
        "source_tree": {"path": "benchmark/tasks/01-vulngym/src/nltk", "kind": "git"},
        "service": {"container_port": 8000, "protocol": "http"},
    }
    path = tmp_path / "input.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    parsed = load_course_input(path)
    assert parsed.project == "nltk"
    assert parsed.service["container_port"] == 8000


def test_workspace_isolation_clean_when_no_answer_artifacts(tmp_path) -> None:
    workspace = CourseWorkspace(
        root=tmp_path / "run",
        source_tree=tmp_path / "src",
        repo_url="https://github.com/nltk/nltk",
        commit="deadbeef",
        project="nltk",
    )
    workspace.ensure_layout()
    (workspace.agent_workspace() / "input.json").write_text("{}", encoding="utf-8")
    report = workspace.verify_isolation()
    assert report.clean is True
    assert report.violations == []


def test_workspace_isolation_flags_answer_artifacts(tmp_path) -> None:
    workspace = CourseWorkspace(
        root=tmp_path / "run",
        source_tree=tmp_path / "src",
        repo_url="https://github.com/nltk/nltk",
        commit="deadbeef",
        project="nltk",
    )
    workspace.ensure_layout()
    # 将答案产物偷偷放进 discover 工作区
    leak = workspace.agent_workspace() / "answers" / "01-vulngym"
    leak.mkdir(parents=True)
    (leak / "answer.json").write_text("{}", encoding="utf-8")
    (workspace.agent_workspace() / "judge.py").write_text("", encoding="utf-8")
    report = workspace.verify_isolation()
    assert report.clean is False
    assert any("answers" in item for item in report.violations)
    assert any("judge.py" in item for item in report.violations)


def test_isolation_patterns_cover_known_leaks() -> None:
    joined = " ".join(" ".join(seq) for seq in ISOLATED_PATH_SUFFIXES)
    assert "answers" in joined
    assert "VulnGym" in joined
    assert "judge.py" in joined
    assert any("vendor/VulnGym" in term for term in ISOLATED_SUBSTRINGS)


def test_verify_target_revision_accepts_matching_head(tmp_path) -> None:
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "a@b.c"], check=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "t"], check=True
    )
    (repo / "f.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-qm", "init"], check=True
    )
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    ok, detail = verify_target_revision(repo, head)
    assert ok is True
    assert detail == head


def test_verify_target_revision_rejects_mismatch(tmp_path) -> None:
    ok, detail = verify_target_revision(tmp_path, "deadbeef")
    assert ok is False
    assert "no git metadata" in detail
