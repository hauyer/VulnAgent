"""Verification → case-ledger writeback channel.

Only a *fully satisfied* gate may move ``review_status`` to ``confirmed``:

1. the verification verdict is ``CONFIRMED`` and came from an independent replay;
2. ``verification_run_id`` resolves to a project-internal run manifest whose
   recorded evidence artifacts all hash-match;
3. the ledger entry has not changed since the run captured
   ``expected_entry_sha256`` (otherwise ``ledger_conflict``).

The write is idempotent (the same run id is a no-op) and leaves an audit trail.
It never edits ``rubric_ambiguous``, ``severity`` or any eligibility threshold.
``evidence_grade`` is a projection of the evidence-integrity auditor
(``cases.evidence_audit``): this channel only refreshes it when the caller
passes the audit's grade, so the ledger and the audit cannot disagree.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from vulnagent.cases.case_ledger import CaseLedger, evaluate_course_eligibility
from vulnagent.cases.course_import_service import ledger_lock
from vulnagent.contracts import VerificationResult
from vulnagent.verification.sealed_image import load_verification_run
from vulnagent.verification.verification_record import is_confirmed_verdict

CODE_APPLIED = "applied"
CODE_ALREADY_APPLIED = "already_applied"
CODE_NOT_CONFIRMED = "not_confirmed"
CODE_RUN_UNRESOLVED = "run_unresolved"
CODE_EVIDENCE_UNVERIFIABLE = "evidence_unverifiable"
CODE_LEDGER_CONFLICT = "ledger_conflict"
CODE_CASE_NOT_FOUND = "case_not_found"
CODE_INVALID_INPUT = "invalid_input"

_REVIEW_CONFIRMED = "confirmed"

#: ``evidence_audit`` 的三个等级；写入通道只接受这三个值，不自行推断。
EVIDENCE_GRADE_VALUES: tuple[str, ...] = ("complete", "incomplete", "unknown")


def entry_sha256(entry: dict[str, Any]) -> str:
    """Stable hash of one ledger entry (formatting independent)."""
    payload = json.dumps(
        entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class WritebackOutcome:
    applied: bool
    code: str
    detail: str
    case_id: str
    verification_run_id: str
    eligibility_status: str
    eligibility_reasons: tuple[str, ...]
    ledger_path: str
    audit_path: str
    audited: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "code": self.code,
            "detail": self.detail,
            "case_id": self.case_id,
            "verification_run_id": self.verification_run_id,
            "eligibility_status": self.eligibility_status,
            "eligibility_reasons": list(self.eligibility_reasons),
            "ledger_path": self.ledger_path,
            "audit_path": self.audit_path,
            "audited": self.audited,
        }


def _outcome(
    *, applied: bool, code: str, detail: str, case_id: str,
    run_id: str, entries: list[dict[str, Any]] | None, ledger_path: Path,
    audit_path: Path, audited: bool,
) -> WritebackOutcome:
    status, reasons = "", ()
    if entries is not None:
        for raw in entries:
            if str(raw.get("case_id")) == case_id:
                decision = evaluate_course_eligibility(
                    _to_entry(raw)
                )
                status, reasons = decision.status, tuple(decision.reasons)
                break
    return WritebackOutcome(
        applied=applied, code=code, detail=detail, case_id=case_id,
        verification_run_id=run_id, eligibility_status=status,
        eligibility_reasons=reasons, ledger_path=str(ledger_path),
        audit_path=str(audit_path), audited=audited,
    )


def _to_entry(raw: dict[str, Any]):
    from vulnagent.cases.case_ledger import CaseEntry

    return CaseEntry.from_dict(raw)


def _read_entries(ledger_path: Path) -> list[dict[str, Any]]:
    payload = json.loads(ledger_path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("case ledger must be a JSON list")
    return payload


def _audit(
    audit_path: Path, record: dict[str, Any], case_id: str, run_id: str,
) -> bool:
    """Append one audit record; skip when the same (case, run) already exists."""
    if audit_path.is_file():
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                previous = json.loads(line)
            except ValueError:
                continue
            if (
                isinstance(previous, dict)
                and previous.get("case_id") == case_id
                and previous.get("verification_run_id") == run_id
            ):
                return False
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return True


def apply_verified_result(
    *,
    ledger_path: str | Path,
    case_id: str,
    result: VerificationResult,
    run_root: str | Path,
    expected_entry_sha256: str,
    actor: str,
    audit_path: str | Path | None = None,
    evidence_grade: str | None = None,
    now: Callable[[], datetime] | None = None,
) -> WritebackOutcome:
    """Write ``review_status=confirmed`` when all gates genuinely pass.

    ``evidence_grade`` is the authoritative grade produced by
    :func:`vulnagent.cases.evidence_audit.audit_case`; when supplied it is
    written to the ledger entry so both views agree. Passing ``None`` leaves
    the field untouched (legacy callers).
    """
    ledger = Path(ledger_path)
    audit = Path(audit_path) if audit_path else ledger.with_suffix(
        ledger.suffix + ".audit.jsonl")
    stamp = (now or (lambda: datetime.now(UTC)))().isoformat()
    if evidence_grade is not None and evidence_grade not in EVIDENCE_GRADE_VALUES:
        return _outcome(
            applied=False, code=CODE_INVALID_INPUT,
            detail=(
                f"evidence_grade must be one of {EVIDENCE_GRADE_VALUES}, "
                f"got {evidence_grade!r}"
            ),
            case_id=case_id, run_id="", entries=None, ledger_path=ledger,
            audit_path=audit, audited=False,
        )
    if not actor.strip():
        return _outcome(
            applied=False, code=CODE_INVALID_INPUT,
            detail="actor must be a non-empty operator identity",
            case_id=case_id, run_id="", entries=None, ledger_path=ledger,
            audit_path=audit, audited=False,
        )
    if not ledger.is_file():
        return _outcome(
            applied=False, code=CODE_INVALID_INPUT,
            detail=f"ledger not found: {ledger}", case_id=case_id, run_id="",
            entries=None, ledger_path=ledger, audit_path=audit, audited=False,
        )

    entries = _read_entries(ledger)
    index = next(
        (i for i, raw in enumerate(entries) if str(raw.get("case_id")) == case_id),
        None,
    )
    if index is None:
        return _outcome(
            applied=False, code=CODE_CASE_NOT_FOUND,
            detail=f"case {case_id!r} is not in the ledger", case_id=case_id,
            run_id="", entries=entries, ledger_path=ledger,
            audit_path=audit, audited=False,
        )

    record = result.metadata.get("verification_record")
    record = record if isinstance(record, dict) else {}
    run_id = str(record.get("verification_run_id") or "").strip()

    if (
        not is_confirmed_verdict(result)
        or result.metadata.get("independent_replay") is not True
        or record.get("fault_reproduced") is not True
        or record.get("root_cause_supported") is not True
        or record.get("fix_validated") is not True
        or not record.get("verification_evidence_ids")
    ):
        return _outcome(
            applied=False, code=CODE_NOT_CONFIRMED,
            detail=(
                "writeback requires CONFIRMED + independent replay + reproduced "
                "fault + supported root cause + validated fix + evidence ids; "
                f"status={result.status.value}, "
                f"record={ {k: record.get(k) for k in ('fault_reproduced', 'root_cause_supported', 'fix_validated')} }"
            ),
            case_id=case_id, run_id=run_id, entries=entries, ledger_path=ledger,
            audit_path=audit, audited=False,
        )

    if not run_id:
        return _outcome(
            applied=False, code=CODE_RUN_UNRESOLVED,
            detail="verification_record has no verification_run_id",
            case_id=case_id, run_id="", entries=entries, ledger_path=ledger,
            audit_path=audit, audited=False,
        )
    try:
        manifest = load_verification_run(run_root, run_id)
    except FileNotFoundError as exc:
        return _outcome(
            applied=False, code=CODE_RUN_UNRESOLVED, detail=str(exc),
            case_id=case_id, run_id=run_id, entries=entries,
            ledger_path=ledger, audit_path=audit, audited=False,
        )
    except ValueError as exc:
        return _outcome(
            applied=False, code=CODE_EVIDENCE_UNVERIFIABLE, detail=str(exc),
            case_id=case_id, run_id=run_id, entries=entries,
            ledger_path=ledger, audit_path=audit, audited=False,
        )
    if (
        manifest.get("state") != "reached"
        or manifest.get("fix_validated") is not True
        or not manifest.get("evidence")
    ):
        return _outcome(
            applied=False, code=CODE_EVIDENCE_UNVERIFIABLE,
            detail=(
                "run manifest does not record a reached fault with a validated fix "
                f"(state={manifest.get('state')}, "
                f"fix_validated={manifest.get('fix_validated')})"
            ),
            case_id=case_id, run_id=run_id, entries=entries,
            ledger_path=ledger, audit_path=audit, audited=False,
        )

    with ledger_lock(ledger):
        entries = _read_entries(ledger)
        index = next(
            (i for i, raw in enumerate(entries)
             if str(raw.get("case_id")) == case_id),
            None,
        )
        if index is None:
            return _outcome(
                applied=False, code=CODE_CASE_NOT_FOUND,
                detail=f"case {case_id!r} is not in the ledger", case_id=case_id,
                run_id=run_id, entries=entries, ledger_path=ledger,
                audit_path=audit, audited=False,
            )
        current = entries[index]
        already_written = (
            str(current.get("verification_run_id") or "") == run_id
            and str(current.get("review_status") or "") == _REVIEW_CONFIRMED
        )
        grade_stale = (
            evidence_grade is not None
            and str(current.get("evidence_grade") or "") != evidence_grade
        )
        if already_written and not grade_stale:
            return _outcome(
                applied=False, code=CODE_ALREADY_APPLIED,
                detail=f"run {run_id} already written for {case_id}; no change made",
                case_id=case_id, run_id=run_id, entries=entries,
                ledger_path=ledger, audit_path=audit, audited=False,
            )
        if entry_sha256(current) != expected_entry_sha256:
            return _outcome(
                applied=False, code=CODE_LEDGER_CONFLICT,
                detail=(
                    "ledger entry changed after the verification run captured "
                    f"expected_entry_sha256={expected_entry_sha256}"
                ),
                case_id=case_id, run_id=run_id, entries=entries,
                ledger_path=ledger, audit_path=audit, audited=False,
            )

        updated = dict(current)
        updated["review_status"] = _REVIEW_CONFIRMED
        updated["verification_run_id"] = run_id
        if evidence_grade is not None:
            updated["evidence_grade"] = evidence_grade
        entries[index] = updated
        CaseLedger.from_list(entries).dump_json(ledger)

        audit_record = {
            "schema": "case-ledger-writeback/1",
            "case_id": case_id,
            "verification_run_id": run_id,
            "actor": actor,
            "applied_at": stamp,
            "ledger_path": str(ledger),
            "entry_sha256_before": entry_sha256(current),
            "entry_sha256_after": entry_sha256(updated),
            "verification_status": result.status.value,
            "evidence_grade": evidence_grade,
            "verification_evidence_ids": list(
                record.get("verification_evidence_ids") or []),
            "source": "verification_agent.sealed_image",
        }
        audited = _audit(audit, audit_record, case_id, run_id)
        return _outcome(
            applied=True, code=CODE_APPLIED,
            detail=(
                f"evidence_grade refreshed to {evidence_grade} from audit"
                if already_written
                else f"review_status confirmed from run {run_id}"
            ),
            case_id=case_id, run_id=run_id, entries=entries,
            ledger_path=ledger, audit_path=audit, audited=audited,
        )
