"""W1: course_export 冻结导出与课程契约校验测试。"""

from __future__ import annotations

from pathlib import Path

from vulnagent.benchmark.course_export import (
    CourseFindingExporter,
    CourseLocation,
)
from vulnagent.contracts import VulnerabilityCandidate, VulnerabilityLocation


def _repo(tmp_path: Path) -> Path:
    """源码树根：与课程语义一致，findings 使用 ``nltk/`` 前缀路径。"""
    root = tmp_path / "source_root"
    repo = root / "nltk"
    repo.mkdir(parents=True)
    (repo / "app").mkdir()
    (repo / "app" / "wordnet_app.py").write_text(
        "\n".join(f"line {i}" for i in range(1, 101)), encoding="utf-8"
    )
    return root


def _candidate(
    *,
    entry_file: str = "nltk/app/wordnet_app.py",
    entry_line: int = 84,
    op_file: str = "nltk/app/wordnet_app.py",
    op_line: int = 93,
    with_trace: bool = True,
) -> VulnerabilityCandidate:
    trace = (
        [
            {"file": "nltk/app/wordnet_app.py", "line": 84},
            {"file": "nltk/app/wordnet_app.py", "line": 93},
        ]
        if with_trace
        else []
    )
    return VulnerabilityCandidate(
        vulnerability_id="cand-1",
        task_id="task-1",
        title="Unauthenticated process termination endpoint",
        vulnerability_type="authz_missing",
        cwe_id="CWE-306",
        description="handler reaches os._exit without auth",
        target_id="nltk",
        location=VulnerabilityLocation(
            file_path=op_file,
            line_start=op_line,
            line_end=op_line,
        ),
        source_agent="source_audit",
        source_type="source",
        producer="AuthorizationAnalyzer",
        confidence=0.7,
        severity="HIGH",
        metadata={
            "course_entry_point": {"file": entry_file, "line": entry_line, "symbol": "MyServerHandler.do_GET"},
            "course_trace": trace,
        },
    )


def test_export_accepts_valid_candidate(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    result = exporter.export(
        [_candidate()],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 1
    assert result.manifest.rejected == 0
    rows = (result.findings_path).read_text(encoding="utf-8").splitlines()
    assert len(rows) == 1
    assert '"line": 84' in rows[0]
    assert '"line": 93' in rows[0]


def test_export_rejects_missing_entry_point(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    candidate = _candidate()
    candidate.metadata["course_entry_point"] = {}
    result = exporter.export(
        [candidate],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 0
    assert result.manifest.rejected == 1
    assert any("missing file" in reason for reason in result.rejected[0].reasons)


def test_export_rejects_out_of_range_line(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    result = exporter.export(
        [_candidate(op_line=500)],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 0
    assert any("out of range" in reason for reason in result.rejected[0].reasons)


def test_export_rejects_escaping_path(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    result = exporter.export(
        [_candidate(op_file="nltk/../../outside.py")],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 0
    assert any("escapes" in reason for reason in result.rejected[0].reasons)


def test_export_rejects_wrong_repo_or_commit(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    candidate = _candidate()
    candidate.metadata["course_repo_url"] = "https://github.com/evil/repo"
    result = exporter.export(
        [candidate],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 0
    assert any("repo_url" in reason for reason in result.rejected[0].reasons)


def test_export_rejects_collapsed_locations(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    # entry 与 critical 落到同一行 → 位置不可互换，应拒绝
    result = exporter.export(
        [_candidate(entry_line=93, op_line=93)],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 0
    assert any("collapse" in reason for reason in result.rejected[0].reasons)


def test_export_rejects_duplicate_normalized_pair(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    first = _candidate()
    second = _candidate()
    second.vulnerability_id = "cand-2"
    result = exporter.export(
        [first, second],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    assert result.manifest.accepted == 1
    assert any("duplicate" in reason for reason in result.rejected[0].reasons)


def test_rejection_reasons_are_preserved_in_manifest(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    exporter = CourseFindingExporter(
        repo_url="https://github.com/nltk/nltk",
        commit="40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e",
        source_root=repo,
        repo_prefix="nltk/",
    )
    result = exporter.export(
        [_candidate()],
        out_dir=tmp_path / "export",
        run_id="run-1",
    )
    manifest_path = tmp_path / "export" / "export_manifest.json"
    import json

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["accepted"] == 1
    assert manifest["selection_policy"] == "all_validated"
