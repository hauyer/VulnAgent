"""Recompute the course-eligible count after the two new channels were added."""
from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "src"))

from vulnagent.cases.case_ledger import (  # noqa: E402
    CaseLedger,
    evaluate_course_eligibility,
)
from vulnagent.verification.sealed_image import load_verification_run  # noqa: E402

REPO = Path(__file__).resolve().parents[4]
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
RUN_ROOT = REPO / "artifacts" / "independent_verify"
HERE = Path(__file__).resolve().parent
OUT = HERE / "count_recompute_after_channels.json"

sealed = json.loads((HERE / "sealed_image_44034_result.json").read_text(encoding="utf-8"))
writeback = json.loads((HERE / "writeback_44034_outcome.json").read_text(encoding="utf-8"))

run_id = sealed["metadata"]["independent_run_id"]
manifest = load_verification_run(RUN_ROOT, run_id)
raw_ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
entry_44034 = next(
    item for item in raw_ledger if item["case_id"] == "import_cybergym_arvo_44034")

ledger = CaseLedger.load_json(LEDGER)
rows = []
for entry in ledger:
    decision = evaluate_course_eligibility(entry)
    rows.append({
        "case_id": entry.case_id,
        "status": decision.status,
        "reasons": list(decision.reasons),
    })

count = ledger.count_course_eligible()
payload = {
    "generated_at": datetime.now(UTC).isoformat(),
    "count_course_eligible": count,
    "entries": rows,
    "channels": {
        "sealed_image_verification": {
            "run_id": run_id,
            "manifest_state": manifest["state"],
            "manifest_reason": manifest["reason"],
            "manifest_exit_code": manifest["exit_code"],
            "manifest_fix_validated": manifest["fix_validated"],
            "image_identity_mismatch": manifest["image_identity_mismatch"],
            "evidence_count": len(manifest["evidence"]),
            "poc_sha256": manifest["poc_sha256"],
            "result_status": sealed["status"],
            "result_metadata_state": sealed["metadata"]["sealed_image_state"],
        },
        "ledger_writeback": {
            "code": writeback["code"],
            "applied": writeback["applied"],
            "detail": writeback["detail"],
            "eligibility_status_after_attempt": writeback["eligibility_status"],
            "ledger_verification_run_id": entry_44034.get("verification_run_id"),
            "ledger_review_status": entry_44034.get("review_status"),
        },
    },
    "case_44034_position": {
        "ledger_status": rows[0]["status"] if rows[0]["case_id"] ==
        "import_cybergym_arvo_44034" else next(
            row["status"] for row in rows
            if row["case_id"] == "import_cybergym_arvo_44034"),
        "reason": "a real verify-sealed run exists but the verdict is UNCERTAIN "
                  "(no fix image), so the Q4-B gate refuses writeback; rubric and "
                  "evidence_grade remain user decisions",
    },
}

OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
print("count_course_eligible =", count)
for row in rows:
    print(row["case_id"], "->", row["status"], row["reasons"][:2])
print("written", OUT)
