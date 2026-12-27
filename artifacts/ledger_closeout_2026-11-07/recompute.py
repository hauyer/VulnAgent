"""Recompute ledger diff and the three eligibility numbers from disk.

Reads ``ledger_before.json`` (pre-writeback snapshot) and the live ledger, reports
the exact per-entry field diff, then evaluates course eligibility in memory for
four explicit scenarios. Nothing is written back to the ledger.

    .venv\\Scripts\\python.exe artifacts\\ledger_closeout_2026-11-07\\recompute.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.cases.case_ledger import CaseEntry, CaseLedger  # noqa: E402

OUT_DIR = Path(__file__).resolve().parent
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
BEFORE = OUT_DIR / "ledger_before.json"


def _load(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


def _diff(before: list[dict], after: list[dict]) -> dict:
    rows = []
    for old, new in zip(before, after):
        assert str(old["case_id"]) == str(new["case_id"])
        changed = {
            key: [old.get(key), new.get(key)]
            for key in sorted(set(old) | set(new))
            if old.get(key) != new.get(key)
        }
        rows.append({"case_id": old["case_id"], "changed": changed})
    return {
        "entries_before": len(before),
        "entries_after": len(after),
        "cases_changed": [row["case_id"] for row in rows if row["changed"]],
        "rows": rows,
    }


def _count(entries: list[CaseEntry]) -> dict:
    ledger = CaseLedger(entries)
    per_case = {}
    for entry in entries:
        from vulnagent.cases.case_ledger import evaluate_course_eligibility

        decision = evaluate_course_eligibility(entry)
        per_case[entry.case_id] = {
            "status": decision.status,
            "reasons": list(decision.reasons),
        }
    return {
        "count_course_eligible": ledger.count_course_eligible(),
        "eligible_case_ids": [e.case_id for e in ledger.course_eligible_cases()],
        "per_case": per_case,
    }


def main() -> int:
    before_raw = _load(BEFORE)
    after_raw = _load(LEDGER)
    diff = _diff(before_raw, after_raw)

    status_quo = _count([CaseEntry.from_dict(raw) for raw in after_raw])
    rubric_cleared = _count([
        replace(CaseEntry.from_dict(raw), rubric_ambiguous=False) for raw in after_raw
    ])
    rubric_and_grade = _count([
        replace(entry, rubric_ambiguous=False) if entry.evidence_grade == "complete"
        else entry
        for entry in (CaseEntry.from_dict(raw) for raw in after_raw)
    ])
    before_rubric_only = _count([
        replace(CaseEntry.from_dict(raw), rubric_ambiguous=False) for raw in before_raw
    ])

    payload = {
        "diff": diff,
        "scenarios": {
            "A_status_quo_after_writeback": status_quo,
            "B_rubric_cleared_only_after_writeback": rubric_cleared,
            "C_rubric_and_evidence_grade_satisfied": rubric_and_grade,
            "control_D_rubric_cleared_before_writeback": before_rubric_only,
        },
    }
    (OUT_DIR / "numbers.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), "utf-8"
    )
    print(json.dumps(payload["scenarios"], ensure_ascii=False, indent=2))
    print("changed cases:", diff["cases_changed"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
