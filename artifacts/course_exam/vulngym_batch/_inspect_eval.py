import json
p = r"D:\课程设计小学期\VulnAgent\artifacts\course_exam\vulngym_batch\evaluate\eval_report.json"
r = json.load(open(p, encoding="utf-8"))
print("advisory recall:", r["recall"]["advisory_level"])
print("entry recall:", r["recall"]["entry_level"])
for a in r["advisories"]:
    if a["covered"]:
        print("COVERED:", a["report_id"], a["matched_entries"])
# show matching findings
for f in r["findings"]:
    if f["matched_entry_ids"]:
        print("FINDING MATCH:", f["finding_id"], f["entry_point"], "->", f["critical_operation"], "matches", f["matched_entry_ids"])
