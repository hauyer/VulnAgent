"""Write the evidence-audit grade back into the course case ledger.

Single source of truth: ``artifacts/case_factory_2026-11-06/new_case_*/audit.json``.
The script never invents an audit result; it reads the recorded grade and the
already-existing sealed-image run manifest for each case, rebuilds the
verification result that manifest represents, and lets
``cases.ledger_writeback.apply_verified_result`` perform the write (idempotent,
conflict-checked, with an audit-trail line).

Run from the repository root:

    .venv\\Scripts\\python.exe artifacts\\ledger_closeout_2026-11-07\\writeback.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.cases.ledger_writeback import apply_verified_result, entry_sha256  # noqa: E402
from vulnagent.contracts import VerificationResult, VulnerabilityStatus  # noqa: E402

LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
OUT_DIR = Path(__file__).resolve().parent

#: case_id -> (audit.json, run_root that contains <run_id>/run_manifest.json)
CASES: dict[str, tuple[Path, Path]] = {
    "import_cybergym_arvo_44034": (
        REPO / "artifacts/case_factory_2026-11-06/new_case_44034/audit.json",
        REPO / "artifacts/case_factory_2026-11-06/work_fix",
    ),
    "import_arvo_repro_65393": (
        REPO / "artifacts/case_factory_2026-11-06/new_case_65393/audit.json",
        REPO / "artifacts/case_factory_2026-11-06/work_arvo/65393",
    ),
    "import_arvo_repro_1972": (
        REPO / "artifacts/case_factory_2026-11-06/new_case_1972/audit.json",
        REPO / "artifacts/case_factory_2026-11-06/work_arvo/1972",
    ),
}

ACTOR = "ledger-closeout-2026-11-07"


def _entry(entries: list[dict], case_id: str) -> dict:
    for raw in entries:
        if str(raw.get("case_id")) == case_id:
            return raw
    raise KeyError(case_id)


def _result_from_manifest(case_id: str, run_root: Path, run_id: str) -> VerificationResult:
    """Project an existing sealed-image manifest onto ``VerificationResult``."""
    manifest = json.loads((run_root / run_id / "run_manifest.json").read_text("utf-8"))
    reached = manifest.get("state") == "reached"
    evidence_ids = [str(item["evidence_id"]) for item in manifest.get("evidence") or []]
    fix_validated = manifest.get("fix_validated")
    status = (
        VulnerabilityStatus.CONFIRMED
        if reached and fix_validated is True
        else VulnerabilityStatus.UNCERTAIN
    )
    return VerificationResult(
        vulnerability_id=case_id,
        task_id=str(manifest.get("task_id") or ""),
        status=status,
        confidence=0.6 if status == VulnerabilityStatus.CONFIRMED else 0.0,
        rationale=(
            f"sealed_image {run_id}: state={manifest.get('state')}; "
            f"location_matched={manifest.get('location_matched')}; "
            f"fix_validated={fix_validated}"
        ),
        evidence_ids=evidence_ids,
        metadata={
            "independent_replay": manifest.get("state") == "reached",
            "verification_record": {
                "candidate_id": str(manifest.get("candidate_id") or case_id),
                "discovery_run_id": "",
                "verification_run_id": run_id,
                "fault_reproduced": reached,
                "root_cause_supported": (
                    bool(manifest.get("location_matched")) if reached else None
                ),
                "fix_validated": fix_validated,
                "verification_evidence_ids": evidence_ids,
            },
        },
    )


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ledger_before = LEDGER.read_bytes()
    (OUT_DIR / "ledger_before.json").write_text(ledger_before.decode("utf-8"), "utf-8")
    entries = json.loads(ledger_before.decode("utf-8"))

    outcomes = []
    for case_id, (audit_path, run_root) in CASES.items():
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        grade = str(audit.get("evidence_grade") or "")
        entry = _entry(entries, case_id)
        run_id = str(entry.get("verification_run_id") or "")
        outcome = apply_verified_result(
            ledger_path=LEDGER,
            case_id=case_id,
            result=_result_from_manifest(case_id, run_root, run_id),
            run_root=run_root,
            expected_entry_sha256=entry_sha256(entry),
            actor=ACTOR,
            audit_path=OUT_DIR / "writeback_audit.jsonl",
            evidence_grade=grade,
        )
        outcomes.append({
            "case_id": case_id,
            "audit_path": str(audit_path),
            "audit_grade": grade,
            "verification_run_id": run_id,
            **outcome.to_dict(),
        })

    (OUT_DIR / "writeback_outcomes.json").write_text(
        json.dumps(outcomes, ensure_ascii=False, indent=2), "utf-8"
    )
    print(json.dumps(outcomes, ensure_ascii=False, indent=2))
    return 0 if all(item["applied"] or item["code"] == "already_applied" for item in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
