import json
from pathlib import Path

OUT = Path(__file__).resolve().parent
ledger = json.loads((OUT.parent / "course_cases_ledger.json").read_text(encoding="utf-8"))
for e in ledger:
    if e.get("case_id", "").startswith("import_arvo_repro"):
        print(json.dumps({
            "case_id": e["case_id"],
            "review_status": e.get("review_status"),
            "fix_status": e.get("fix_status"),
            "fault_status": e.get("fault_status"),
            "evidence_grade": e.get("evidence_grade"),
            "verification_run_id": e.get("verification_run_id"),
            "course_eligibility": e.get("course_eligibility"),
            "verification_evidence_ids": e.get("verification_evidence_ids"),
            "sealed_run_evidence": len(e.get("sealed_image_run", {}).get("evidence", [])),
        }, ensure_ascii=False))
print("--- sealed results")
for d in sorted((OUT / "cases").glob("arvo_*")):
    rp = d / "sealed_result.json"
    if rp.exists():
        r = json.loads(rp.read_text(encoding="utf-8"))
        m = r.get("metadata", {})
        print(json.dumps({
            "dir": d.name,
            "status": r.get("status"),
            "state": m.get("sealed_image_state"),
            "reason": m.get("sealed_image_reason"),
            "run_id": m.get("independent_run_id"),
            "evidence_count": len(m.get("generated_evidence") or []),
            "fix_state": m.get("sealed_image", {}).get("fix_state"),
        }, ensure_ascii=False))
