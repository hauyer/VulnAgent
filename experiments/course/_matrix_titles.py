"""Attach project/title to covered VulnGym advisories from public entries."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
rows = {r["entry_id"]: r for r in
        (json.loads(l) for l in open(ROOT / "vendor/VulnGym/data/entries.jsonl", encoding="utf-8"))}
m = json.loads((ROOT / "artifacts/course_readiness_matrix.json").read_text(encoding="utf-8"))
for a in m["vulngym"]["covered_advisories"]:
    eid = a["matched_entries"][0]
    r = rows[eid]
    a["project"] = r["project"]
    a["repo"] = r["repo_url"]
    a["commit"] = r["commit"][:10]
    a["vuln_title"] = r["vuln_title"]
    a["category"] = f"{r['vuln_category_l1']} / {r['vuln_category_l2']}"
(ROOT / "artifacts/course_readiness_matrix.json").write_text(
    json.dumps(m, ensure_ascii=False, indent=2), encoding="utf-8")
for a in m["vulngym"]["covered_advisories"]:
    print(a["report_id"], "|", a["project"], "|", a["matched_entries"])
    print("   ", a["vuln_title"][:100])
