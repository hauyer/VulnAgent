"""Read-only course evidence audit tests; no ledger or artifact is modified."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnagent.cases.case_ledger import (
    BENCHMARK_CYBERGYM,
    CaseEntry,
    CaseLedger,
    COURSE_ELIGIBLE,
    FAULT_OBSERVED,
    FIX_FIXED_COMPARED,
    OfficialBenchmarkRun,
    OFFICIAL_RUN_PASSED,
    REVIEW_CONFIRMED,
    ROOTCAUSE_INDEPENDENT,
)
from vulnagent.cases.course_evidence_audit import (
    AUDIT_SCHEMA,
    audit_case_evidence,
    audit_to_json,
    check_declared_file,
    same_name_candidates,
)

_SHA = "a" * 64


def _entry(raw_judge_path: str) -> CaseEntry:
    return CaseEntry(
        case_id="case-1",
        project="demo/project",
        commit="0123456789abcdef",
        root_cause_key="demo:overflow:parse",
        cwe="CWE-122",
        severity="high",
        source="reference_repro",
        input_sha256=_SHA,
        discovery_run_id="discover-1",
        verification_run_id="verify-1",
        fix_status=FIX_FIXED_COMPARED,
        fault_status=FAULT_OBSERVED,
        review_status=REVIEW_CONFIRMED,
        raw_artifacts_verified=True,
        counts_as_independent=True,
        execution_profile="research",
        evidence_grade="complete",
        benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:1",
        benchmark_official=True,
        autonomy_level="human_constructed",
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        course_eligibility=COURSE_ELIGIBLE,
        severity_basis="remote parser overflow reaches a crash",
        harm_statement="malformed input can terminate the parser",
        official_run=OfficialBenchmarkRun(
            dataset=BENCHMARK_CYBERGYM,
            task_id="arvo:1",
            task_version="vul/fix",
            vul_exit=1,
            fix_exit=0,
            raw_judge_path=raw_judge_path,
            run_identity="run-1",
            status=OFFICIAL_RUN_PASSED,
        ),
    )


def test_missing_original_is_reported_without_being_substituted(tmp_path: Path) -> None:
    root = tmp_path
    declared = (
        "artifacts/course_suite/suite-1/cybergym/official_judge/judge_stdout.txt"
    )
    candidate = (
        root
        / "artifacts/course_suite/suite-1/cybergym/container_ws/judge/judge_stdout.txt"
    )
    candidate.parent.mkdir(parents=True)
    candidate.write_bytes(b"judge output\n")

    ledger = CaseLedger([_entry(declared)])
    ledger.validate()
    audit = audit_case_evidence(ledger, root, manifest={"cases": [{}, {}]})

    assert audit["schema"] == AUDIT_SCHEMA
    assert audit["counts"]["strict_eligible_roots"] == 1
    assert audit["counts"]["strict_eligible_roots_by_source"] == {"reference_repro": 1}
    assert audit["counts"]["official_passes"] == 1
    assert audit["counts"]["official_originals_missing"] == 1
    assert audit["counts"]["strict_counted_with_missing_original"] == 1
    assert audit["counts"]["release_eligible_rows"] == 0
    row = audit["cases"][0]
    assert row["source"] == "reference_repro"
    assert row["autonomy_level"] == "human_constructed"
    assert row["strict_counted"] is True
    assert row["release_counted"] is False
    assert "official_original_missing" in row["release_reasons"]
    assert row["official_original"]["status"] == "missing"
    assert row["same_name_candidates"][0]["path"] == (
        "artifacts/course_suite/suite-1/cybergym/container_ws/judge/judge_stdout.txt"
    )
    assert row["same_name_candidates"][0]["sha256"] == hashlib.sha256(
        b"judge output\n"
    ).hexdigest()
    # The pure ledger view keeps the historical declaration; the evidence view
    # with a repository root refuses to count the missing original.
    assert ledger.count_course_eligible() == 1
    assert ledger.count_course_eligible(evidence_root=root) == 0
    assert ledger.count_official_benchmark_passes("cybergym") == 1
    assert ledger.count_official_benchmark_passes(
        "cybergym", evidence_root=root) == 0
    assert json.loads(audit_to_json(audit))["delivery"]["delivery_directories"] == 2


def test_available_original_and_escape_boundary(tmp_path: Path) -> None:
    declared = "artifacts/course_suite/suite-1/cybergym/official_judge/judge_stdout.txt"
    path = tmp_path / declared
    path.parent.mkdir(parents=True)
    path.write_bytes(b"verified\n")

    check = check_declared_file(tmp_path, declared)
    assert check.available is True
    assert check.size == len(b"verified\n")
    assert check.sha256 == hashlib.sha256(b"verified\n").hexdigest()
    audit = audit_case_evidence(CaseLedger([_entry(declared)]), tmp_path)
    assert audit["cases"][0]["release_counted"] is True
    assert audit["counts"]["release_eligible_rows"] == 1

    escaped = check_declared_file(tmp_path, "../outside.txt")
    assert escaped.status == "outside_repository"
    absolute = check_declared_file(tmp_path, str(path.resolve()))
    assert absolute.status == "outside_repository"
    assert same_name_candidates(tmp_path, declared) == []
