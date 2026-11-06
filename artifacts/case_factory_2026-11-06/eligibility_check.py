import sys
sys.path.insert(0, "src")
from vulnagent.cases.case_ledger import CaseLedger, evaluate_course_eligibility

ledger = CaseLedger.load_json("artifacts/course_cases_ledger.json")
print("count_course_eligible=", ledger.count_course_eligible())
for entry in ledger.entries:
    if entry.case_id in {
        "import_cybergym_arvo_44034",
        "import_arvo_repro_65393",
        "import_arvo_repro_1972",
        "import_arvo_repro_395207094",
    }:
        decision = evaluate_course_eligibility(entry)
        print(entry.case_id)
        print("  status:", decision.status)
        print("  reasons:", list(decision.reasons))
