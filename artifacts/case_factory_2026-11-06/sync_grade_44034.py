"""One-off: align the 44034 ledger ``evidence_grade`` with the authoritative audit.

The ledger field came from the import-time manifest flag (``incomplete``);
the auditor re-derived it after the fix-side evidence landed (``unknown``,
because ``source_identity`` has no recorded source hash). This refreshes the
field through the sanctioned writeback channel instead of hand-editing JSON.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.cases.case_ledger import CaseLedger  # noqa: E402
from vulnagent.cases.evidence_audit import CaseSpec, audit_case  # noqa: E402
from vulnagent.cases.ledger_writeback import apply_verified_result, entry_sha256  # noqa: E402
from vulnagent.contracts import VerificationResult  # noqa: E402

OUT = Path(__file__).resolve().parent
CASE = OUT / "fix_44034" / "case"
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
CASE_ID = "import_cybergym_arvo_44034"
RUN_ID = "verify-sealed-53a4b5519411"


def record_image_digest() -> None:
    """Record the image actually used by the fix-side run (read, not typed)."""
    manifest = json.loads(
        (OUT / "work_fix" / RUN_ID / "run_manifest.json").read_text(encoding="utf-8"))
    identity = manifest["image_identity"]
    path = CASE / "run_identity.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["image_digest"] = identity["image_id"]
    payload["image_reference"] = manifest.get("image_reference")
    payload["image_digest_source"] = (
        f"work_fix/{RUN_ID}/run_manifest.json:image_identity.image_id")
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("IMAGE_DIGEST", payload["image_digest"], payload["image_reference"])


def main() -> None:
    record_image_digest()
    spec = CaseSpec(
        case_id=CASE_ID,
        case_root=CASE,
        input_path="poc.bin",
        record_file="verdict.json",
        discovery_log_candidates=("vul_stderr.txt",),
        discovery_signature_markers=("ERROR: AddressSanitizer", "stack-buffer-overflow"),
        fixed_log_candidates=("fixed_stderr.txt",),
        fixed_clean_markers=("Executed",),
        harness_path="gstoraster_fuzzer.cc",
        source_root=".",
    )
    first = audit_case(spec)
    second = audit_case(spec)
    assert first.evidence_grade == second.evidence_grade, (
        first.evidence_grade, second.evidence_grade)
    print("AUDIT_GRADE", first.evidence_grade, first.grade_reasons)

    entries = json.loads(LEDGER.read_text(encoding="utf-8"))
    current = next(e for e in entries if e.get("case_id") == CASE_ID)
    before = current.get("evidence_grade")
    before_count = CaseLedger.from_list(entries).count_course_eligible()

    result = VerificationResult.model_validate(
        json.loads((OUT / "fix_result.json").read_text(encoding="utf-8")))
    outcome = apply_verified_result(
        ledger_path=LEDGER,
        case_id=CASE_ID,
        result=result,
        run_root=OUT / "work_fix",
        expected_entry_sha256=entry_sha256(current),
        actor="case-factory-2026-11-06-grade-sync",
        audit_path=OUT / "writeback_audit.jsonl",
        evidence_grade=first.evidence_grade,
    )

    entries = json.loads(LEDGER.read_text(encoding="utf-8"))
    current = next(e for e in entries if e.get("case_id") == CASE_ID)
    after_count = CaseLedger.from_list(entries).count_course_eligible()
    print("WRITEBACK", outcome.code, outcome.applied, outcome.detail)
    print("ELIGIBILITY", outcome.eligibility_status, outcome.eligibility_reasons)
    print("GRADE", before, "->", current.get("evidence_grade"))
    print("REVIEW", current.get("review_status"), current.get("verification_run_id"))
    print("COUNT", before_count, "->", after_count)


if __name__ == "__main__":
    main()
