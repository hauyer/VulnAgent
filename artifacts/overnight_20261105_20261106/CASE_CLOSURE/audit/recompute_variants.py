"""只读假设：逐项打开 44034 的三道门，看判定变化（不改台账文件）。"""
from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "src"))

from vulnagent.cases.case_ledger import (  # noqa: E402
    CaseLedger,
    evaluate_course_eligibility,
)

REPO = Path(__file__).resolve().parents[4]
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
OUT = Path(__file__).with_name("count_recompute_variants.json")

ledger = CaseLedger.load_json(LEDGER)
base = [e for e in ledger if e.case_id == "import_cybergym_arvo_44034"][0]

VARIANTS = {
    "V1_baseline": {},
    "V2_rubric_false": {"rubric_ambiguous": False},
    "V3_rubric_false_review_confirmed": {
        "rubric_ambiguous": False,
        "review_status": "confirmed",
    },
    "V4_all_three": {
        "rubric_ambiguous": False,
        "review_status": "confirmed",
        "evidence_grade": "complete",
    },
    # 只想清 B2（把 review_status 写 confirmed）而不补证据：仍被 evidence_grade 挡住
    "V5_grade_complete_review_pending": {
        "rubric_ambiguous": False,
        "evidence_grade": "complete",
    },
    # 只清 B4（replay_confirmed）而不补证据 / 不签核
    "V6_grade_complete_replay_confirmed": {
        "rubric_ambiguous": False,
        "evidence_grade": "complete",
        "review_status": "replay_confirmed",
    },
}

rows = []
for name, changes in VARIANTS.items():
    entry = dataclasses.replace(base, **changes) if changes else base
    decision = evaluate_course_eligibility(entry)
    rows.append(
        {
            "variant": name,
            "changes": changes,
            "status": decision.status,
            "reasons": list(decision.reasons),
        }
    )
    print(name, "->", decision.status, decision.reasons)

OUT.write_text(
    json.dumps(
        {
            "case_id": base.case_id,
            "changes_are_in_memory_only": True,
            "ledger_file_unchanged": True,
            "variants": rows,
        },
        ensure_ascii=False,
        indent=2,
    ),
    encoding="utf-8",
)
print("written", OUT)
