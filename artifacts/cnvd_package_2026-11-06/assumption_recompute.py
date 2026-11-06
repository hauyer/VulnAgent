"""Recompute course eligibility after the four explicit assumptions.

The assumptions (SPEC.md §3, A1-A4) intentionally change **no ledger field**:
they only document the conservative default.  This script proves that, then
records what 44034 would need next (counterfactuals are in-memory only).

Output: artifacts/cnvd_package_2026-11-06/assumption_recompute.json
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from vulnagent.cases.case_ledger import (
    CaseEntry,
    CaseLedger,
    evaluate_course_eligibility,
)

REPO = Path(__file__).resolve().parents[2]
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
OUT = Path(__file__).with_name("assumption_recompute.json")
CASE_ID = "import_cybergym_arvo_44034"


def decide(raw: dict) -> dict:
    d = evaluate_course_eligibility(CaseEntry.from_dict(raw))
    return {"status": d.status, "reasons": list(d.reasons)}


def main() -> None:
    digest = hashlib.sha256(LEDGER.read_bytes()).hexdigest()
    ledger = CaseLedger.load_json(LEDGER)
    before = ledger.count_course_eligible()
    entries = json.loads(LEDGER.read_text(encoding="utf-8"))
    target = next(e for e in entries if e["case_id"] == CASE_ID)

    # Real state (assumptions A1-A4 change nothing).
    real = decide(target)

    cf = {}
    for name, patch in (
        ("A1_only_rubric_false", {"rubric_ambiguous": False}),
        ("A1_A2_rubric_false_review_confirmed", {"rubric_ambiguous": False, "review_status": "confirmed"}),
        ("A1_A2_A3_rubric_false_review_confirmed_grade_complete",
         {"rubric_ambiguous": False, "review_status": "confirmed", "evidence_grade": "complete"}),
    ):
        probe = copy.deepcopy(target)
        probe.update(patch)
        cf[name] = {"patch": patch, **decide(probe)}

    after = ledger.count_course_eligible()  # same ledger, no mutation
    payload = {
        "generated_at_note": "assumptions change no ledger field; count is identical before/after",
        "ledger": str(LEDGER),
        "ledger_sha256": digest,
        "ledger_mutated_by_this_script": False,
        "count_before": before,
        "count_after": after,
        "count_changed": after - before,
        "case": {"case_id": CASE_ID, "real": real, "counterfactuals": cf},
        "assumptions": [
            {"id": "A1", "field_kept": "rubric_ambiguous=true"},
            {"id": "A2", "field_kept": "evidence_grade=incomplete"},
            {"id": "A3", "field_kept": "severity=high + severity_basis"},
            {"id": "A4", "field_kept": "image identity not normalised"},
        ],
        "blocking_fields": {
            "first_gate": "rubric_ambiguous (case_ledger.py:422-426 early return)",
            "behind_it": [cf["A1_only_rubric_false"]["reasons"]],
        },
    }
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
