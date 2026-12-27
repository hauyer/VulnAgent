from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.benchmark.vulngym_evaluator import (
    VulnGymOfficialEvaluator,
    candidate_pair_precision,
)
from vulnagent.contracts import CourseEvaluationState


@pytest.fixture
def official_vendor_root() -> Path:
    return Path(__file__).resolve().parents[2] / "vendor" / "VulnGym"


def _entry(repo_url: str, commit: str, *, entry_id: str = "entry-1") -> dict:
    return {
        "entry_id": entry_id,
        "report_id": "GHSA-TEST-0000-0000",
        "repo_url": repo_url,
        "commit": commit,
        "entry_point": {"file": "src/server.py", "line": 10},
        "critical_operation": {"file": "src/server.py", "line": 25},
    }


def test_official_evaluator_scores_only_matching_public_target_identity(
    tmp_path: Path,
    official_vendor_root: Path,
) -> None:
    repo_url = "https://github.com/example/project"
    commit = "a" * 40
    entries = tmp_path / "entries.jsonl"
    entries.write_text(
        "\n".join([
            json.dumps(_entry(repo_url, commit)),
            json.dumps(_entry("https://github.com/other/repo", "b" * 40,
                              entry_id="entry-other")),
        ]) + "\n",
        encoding="utf-8",
    )
    findings = tmp_path / "findings.jsonl"
    findings.write_text("\n".join(json.dumps(item) for item in [
        {
            "repo_url": repo_url,
            "commit": commit,
            "entry_point": {"file": "src/server.py", "line": 12},
            "critical_operation": {"file": "src/server.py", "line": 24},
        },
        {
            "repo_url": repo_url,
            "commit": commit,
            "entry_point": {"file": "src/other.py", "line": 100},
            "critical_operation": {"file": "src/other.py", "line": 200},
        },
    ]) + "\n", encoding="utf-8")
    output = tmp_path / "run" / "official_evaluation.json"

    outcome = VulnGymOfficialEvaluator(
        official_vendor_root,
        entries_path=entries,
    ).evaluate(
        findings,
        repo_url=repo_url,
        commit=commit,
        output_path=output,
    )

    assert outcome.evaluation_state is CourseEvaluationState.SCORED
    assert outcome.summary["selected_entry_count"] == 1
    assert outcome.summary["recall"]["advisory_level"]["value"] == 1.0
    assert outcome.summary["recall"]["entry_level"]["value"] == 1.0
    assert outcome.summary["candidate_pair_precision"]["numerator"] == 1
    assert outcome.summary["candidate_pair_precision"]["denominator"] == 2
    assert outcome.summary["candidate_pair_precision"]["value"] == 0.5
    report = json.loads(outcome.artifact_path.read_text(encoding="utf-8"))
    assert report["ground_truth_read_after_discovery"] is True
    assert report["official_report"]["totals"]["usable_entries"] == 1
    assert len(outcome.evaluator_sha256) == 64
    assert len(outcome.entries_sha256) == 64


def test_official_evaluator_returns_unavailable_for_absent_target_entries(
    tmp_path: Path,
    official_vendor_root: Path,
) -> None:
    repo_url = "https://github.com/example/project"
    commit = "a" * 40
    entries = tmp_path / "entries.jsonl"
    entries.write_text(
        json.dumps(_entry("https://github.com/other/repo", "b" * 40)) + "\n",
        encoding="utf-8",
    )
    findings = tmp_path / "findings.jsonl"
    findings.write_text("", encoding="utf-8")

    outcome = VulnGymOfficialEvaluator(
        official_vendor_root,
        entries_path=entries,
    ).evaluate(
        findings,
        repo_url=repo_url,
        commit=commit,
        output_path=tmp_path / "run" / "evaluation.json",
    )

    assert outcome.evaluation_state is CourseEvaluationState.UNAVAILABLE
    assert outcome.reason_code == "no_official_entries_for_target_identity"
    assert outcome.summary == {"selected_entry_count": 0}
    assert json.loads(outcome.artifact_path.read_text(encoding="utf-8"))[
        "evaluation_state"
    ] == "unavailable"


def test_official_evaluator_keeps_empty_candidate_precision_undefined(
    tmp_path: Path,
    official_vendor_root: Path,
) -> None:
    repo_url = "https://github.com/example/project"
    commit = "a" * 40
    entries = tmp_path / "entries.jsonl"
    entries.write_text(json.dumps(_entry(repo_url, commit)) + "\n", encoding="utf-8")
    findings = tmp_path / "findings.jsonl"
    findings.write_text("", encoding="utf-8")

    outcome = VulnGymOfficialEvaluator(
        official_vendor_root,
        entries_path=entries,
    ).evaluate(
        findings,
        repo_url=repo_url,
        commit=commit,
        output_path=tmp_path / "run" / "evaluation.json",
    )

    precision = outcome.summary["candidate_pair_precision"]
    assert precision["status"] == "undefined_no_findings"
    assert precision["numerator"] == 0
    assert precision["denominator"] == 0
    assert precision["value"] is None


def test_candidate_pair_precision_rejects_inconsistent_details():
    with pytest.raises(ValueError, match="do not match candidate count"):
        candidate_pair_precision({
            "totals": {"findings": 1},
            "findings": [],
        }, 1)


def test_official_evaluator_rejects_findings_for_another_target(
    tmp_path: Path,
    official_vendor_root: Path,
) -> None:
    repo_url = "https://github.com/example/project"
    commit = "a" * 40
    entries = tmp_path / "entries.jsonl"
    entries.write_text(json.dumps(_entry(repo_url, commit)) + "\n", encoding="utf-8")
    findings = tmp_path / "findings.jsonl"
    findings.write_text(json.dumps({
        "repo_url": "https://github.com/other/repo",
        "commit": "b" * 40,
        "entry_point": {"file": "src/server.py", "line": 10},
        "critical_operation": {"file": "src/server.py", "line": 25},
    }) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="finding_target_identity_mismatch"):
        VulnGymOfficialEvaluator(
            official_vendor_root,
            entries_path=entries,
        ).evaluate(
            findings,
            repo_url=repo_url,
            commit=commit,
            output_path=tmp_path / "run" / "evaluation.json",
        )
