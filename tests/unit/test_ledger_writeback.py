"""Tests for the verification → case-ledger writeback channel (Q4-B)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vulnagent.cases.ledger_writeback import (
    CODE_ALREADY_APPLIED,
    CODE_APPLIED,
    CODE_CASE_NOT_FOUND,
    CODE_EVIDENCE_UNVERIFIABLE,
    CODE_INVALID_INPUT,
    CODE_LEDGER_CONFLICT,
    CODE_NOT_CONFIRMED,
    CODE_RUN_UNRESOLVED,
    EVIDENCE_GRADE_VALUES,
    apply_verified_result,
    entry_sha256,
)
from vulnagent.contracts import VerificationResult, VulnerabilityStatus

RUN_ID = "verify-sealed-abc123def456"
FIXED_NOW = lambda: datetime(2026, 11, 6, 1, 2, 3, tzinfo=UTC)  # noqa: E731


def _entry(**overrides) -> dict:
    entry = {
        "case_id": "import_cybergym_arvo_44034",
        "project": "arvo:44034 (ghostpdl)",
        "commit": "sha256:e57980e7...",
        "root_cause_key": "ghostpdl:stack-buffer-overflow:pdfi_open_CIDFont_substitute_file",
        "cwe": "CWE-121",
        "severity": "high",
        "source": "agent_autonomous",
        "input_sha256": "4e800496f39b40c944edcc8ee118f2cae9a40af09ae17bb54707d90f8b32cf6b",
        "fault_status": "observed",
        "evidence_grade": "incomplete",
        "rubric_ambiguous": False,
        "severity_basis": (
            "ASan stack-buffer-overflow WRITE at pdf_font.c:332 driven by an "
            "attacker-controlled /BaseFont name"
        ),
    }
    entry.update(overrides)
    return entry


def _ledger(tmp_path: Path, entry: dict) -> Path:
    path = tmp_path / "course_cases_ledger.json"
    path.write_text(json.dumps([entry], ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _run(tmp_path: Path, run_id: str = RUN_ID, *, tamper: bool = False,
         state: str = "reached", fix_validated: bool = True) -> str:
    evidence = tmp_path / "vul_stderr.txt"
    evidence.write_text("ERROR: AddressSanitizer: stack-buffer-overflow\n", encoding="utf-8")
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    if tamper:
        digest = "0" * 64
    manifest = {
        "schema": "sealed-image-verification-run/1",
        "run_id": run_id,
        "state": state,
        "fix_validated": fix_validated,
        "evidence": [
            {"evidence_id": "ev-1", "artifact_path": str(evidence), "sha256": digest}
        ],
    }
    run_dir = tmp_path / "independent_verify" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(run_dir)


def _result(
    *, status: VulnerabilityStatus = VulnerabilityStatus.CONFIRMED,
    independent: bool = True, run_id: str = RUN_ID,
    fault_reproduced: bool = True, root_cause: bool = True,
    fix_validated: bool | None = True, evidence_ids: list[str] | None = None,
) -> VerificationResult:
    ids = ["ev-1"] if evidence_ids is None else evidence_ids
    return VerificationResult(
        vulnerability_id="vuln-44034",
        task_id="task-arvo-44034",
        status=status,
        confidence=0.9,
        rationale="confirmed",
        evidence_ids=ids,
        metadata={
            "independent_replay": independent,
            "verification_record": {
                "candidate_id": "vuln-44034",
                "verification_run_id": run_id,
                "fault_reproduced": fault_reproduced,
                "root_cause_supported": root_cause,
                "fix_validated": fix_validated,
                "verification_evidence_ids": ids,
            },
        },
    )


def _apply(tmp_path: Path, ledger: Path, expected: str, **kwargs):
    return apply_verified_result(
        ledger_path=ledger,
        case_id="import_cybergym_arvo_44034",
        result=kwargs.pop("result", _result()),
        run_root=tmp_path / "independent_verify",
        expected_entry_sha256=expected,
        actor="verification-agent",
        now=FIXED_NOW,
        **kwargs,
    )


def test_applies_confirmed_and_leaves_audit_trail(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    expected = entry_sha256(entry)
    _run(tmp_path)

    outcome = _apply(tmp_path, ledger, expected)

    assert outcome.applied is True
    assert outcome.code == CODE_APPLIED
    assert outcome.eligibility_status == "not_eligible_insufficient_evidence"
    written = json.loads(ledger.read_text(encoding="utf-8"))[0]
    assert written["review_status"] == "confirmed"
    assert written["verification_run_id"] == RUN_ID
    # nothing else was touched
    for key in ("rubric_ambiguous", "severity", "evidence_grade"):
        assert written.get(key) == entry.get(key)
    audit = ledger.with_suffix(ledger.suffix + ".audit.jsonl")
    record = json.loads(audit.read_text(encoding="utf-8").strip())
    assert record["actor"] == "verification-agent"
    assert record["verification_run_id"] == RUN_ID
    assert record["applied_at"] == "2026-11-06T01:02:03+00:00"
    assert record["entry_sha256_before"] == expected


def test_second_write_with_same_run_id_is_byte_identical(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    expected = entry_sha256(entry)
    _run(tmp_path)

    first = _apply(tmp_path, ledger, expected)
    assert first.applied is True
    snapshot = ledger.read_bytes()

    second = _apply(tmp_path, ledger, expected)
    assert second.applied is False
    assert second.code == CODE_ALREADY_APPLIED
    assert ledger.read_bytes() == snapshot
    audit_lines = ledger.with_suffix(".json.audit.jsonl").read_text(
        encoding="utf-8").splitlines()
    assert len(audit_lines) == 1


def test_changed_entry_is_rejected_as_conflict(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    expected = entry_sha256(entry)
    _run(tmp_path)

    data = json.loads(ledger.read_text(encoding="utf-8"))
    data[0]["notes"] = "edited by another session"
    ledger.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    snapshot = ledger.read_bytes()

    outcome = _apply(tmp_path, ledger, expected)

    assert outcome.applied is False
    assert outcome.code == CODE_LEDGER_CONFLICT
    assert ledger.read_bytes() == snapshot


def test_not_confirmed_never_writes(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path)
    snapshot = ledger.read_bytes()

    for result in (
        _result(status=VulnerabilityStatus.UNCERTAIN),
        _result(independent=False),
        _result(fault_reproduced=False),
        _result(root_cause=False),
        _result(fix_validated=None),
        _result(evidence_ids=[]),
    ):
        outcome = _apply(tmp_path, ledger, entry_sha256(entry), result=result)
        assert outcome.applied is False
        assert outcome.code == CODE_NOT_CONFIRMED
        assert ledger.read_bytes() == snapshot


def test_missing_run_manifest_is_rejected(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    outcome = _apply(tmp_path, ledger, entry_sha256(entry))
    assert outcome.code == CODE_RUN_UNRESOLVED


def test_tampered_artifact_is_rejected(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path, tamper=True)
    outcome = _apply(tmp_path, ledger, entry_sha256(entry))
    assert outcome.code == CODE_EVIDENCE_UNVERIFIABLE


def test_manifest_without_reached_fix_is_rejected(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path, fix_validated=False)
    outcome = _apply(tmp_path, ledger, entry_sha256(entry))
    assert outcome.code == CODE_EVIDENCE_UNVERIFIABLE


def test_unknown_case_and_empty_actor(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path, _entry())
    _run(tmp_path)
    outcome = apply_verified_result(
        ledger_path=ledger, case_id="missing-case", result=_result(),
        run_root=tmp_path / "independent_verify",
        expected_entry_sha256=entry_sha256(_entry()), actor="verification-agent",
        now=FIXED_NOW,
    )
    assert outcome.code == CODE_CASE_NOT_FOUND

    outcome = apply_verified_result(
        ledger_path=ledger, case_id="import_cybergym_arvo_44034", result=_result(),
        run_root=tmp_path / "independent_verify",
        expected_entry_sha256=entry_sha256(_entry()), actor="   ",
        now=FIXED_NOW,
    )
    assert outcome.code == CODE_INVALID_INPUT


def test_incomplete_evidence_still_not_eligible(tmp_path: Path) -> None:
    entry = _entry(evidence_grade="incomplete", severity="high")
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path)
    outcome = _apply(tmp_path, ledger, entry_sha256(entry))

    assert outcome.code == CODE_APPLIED
    assert outcome.eligibility_status != "eligible"
    assert any("evidence_grade=incomplete" in reason
               for reason in outcome.eligibility_reasons)


def test_evidence_grade_vocabulary_is_exactly_three_values() -> None:
    assert EVIDENCE_GRADE_VALUES == ("complete", "incomplete", "unknown")


def test_invalid_evidence_grade_is_rejected(tmp_path: Path) -> None:
    entry = _entry()
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path)
    snapshot = ledger.read_bytes()

    outcome = _apply(tmp_path, ledger, entry_sha256(entry), evidence_grade="ok")

    assert outcome.applied is False
    assert outcome.code == CODE_INVALID_INPUT
    assert "evidence_grade must be one of" in outcome.detail
    assert ledger.read_bytes() == snapshot
    assert not ledger.with_suffix(ledger.suffix + ".audit.jsonl").exists()


@pytest.mark.parametrize("grade", EVIDENCE_GRADE_VALUES)
def test_every_legal_evidence_grade_is_written(tmp_path: Path, grade: str) -> None:
    entry = _entry(evidence_grade="incomplete", review_status="pending",
                   verification_run_id="")
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path)

    outcome = _apply(tmp_path, ledger, entry_sha256(entry), evidence_grade=grade)

    assert outcome.applied is True
    assert outcome.code == CODE_APPLIED
    written = json.loads(ledger.read_text(encoding="utf-8"))[0]
    assert written["evidence_grade"] == grade
    # rubric / severity / fix status stay untouched by a grade write
    # (compare against the normalised entry: the ledger fills dataclass defaults).
    from vulnagent.cases.case_ledger import CaseEntry

    normalised = CaseEntry.from_dict(entry).to_dict()
    for key in ("rubric_ambiguous", "severity", "fix_status", "source"):
        assert written.get(key) == normalised.get(key)


def test_grade_refresh_is_idempotent_and_only_touches_grade(tmp_path: Path) -> None:
    # Entry already confirmed by the same run: the only stale field is the grade.
    entry = _entry(evidence_grade="unknown", review_status="confirmed",
                   verification_run_id=RUN_ID)
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path)

    first = _apply(tmp_path, ledger, entry_sha256(entry), evidence_grade="complete")
    assert first.applied is True
    assert first.code == CODE_APPLIED
    written = json.loads(ledger.read_text(encoding="utf-8"))[0]
    assert written["evidence_grade"] == "complete"
    assert written["review_status"] == "confirmed"
    assert written["verification_run_id"] == RUN_ID
    snapshot = ledger.read_bytes()

    second = _apply(tmp_path, ledger, entry_sha256(entry), evidence_grade="complete")
    assert second.applied is False
    assert second.code == CODE_ALREADY_APPLIED
    assert ledger.read_bytes() == snapshot
    audit_lines = ledger.with_suffix(".json.audit.jsonl").read_text(
        encoding="utf-8").splitlines()
    assert len(audit_lines) == 1
    record = json.loads(audit_lines[0])
    assert record["evidence_grade"] == "complete"
    assert record["entry_sha256_before"] == entry_sha256(entry)
    expected_after = dict(entry)
    expected_after["review_status"] = "confirmed"
    expected_after["verification_run_id"] = RUN_ID
    expected_after["evidence_grade"] = "complete"
    assert record["entry_sha256_after"] == entry_sha256(expected_after)


def test_grade_refresh_conflict_when_entry_edited(tmp_path: Path) -> None:
    entry = _entry(evidence_grade="unknown", review_status="confirmed",
                   verification_run_id=RUN_ID)
    ledger = _ledger(tmp_path, entry)
    _run(tmp_path)
    expected = entry_sha256(entry)

    data = json.loads(ledger.read_text(encoding="utf-8"))
    data[0]["notes"] = "edited by another session"
    ledger.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    snapshot = ledger.read_bytes()

    outcome = _apply(tmp_path, ledger, expected, evidence_grade="complete")

    assert outcome.applied is False
    assert outcome.code == CODE_LEDGER_CONFLICT
    assert ledger.read_bytes() == snapshot
    assert not ledger.with_suffix(ledger.suffix + ".audit.jsonl").exists()
