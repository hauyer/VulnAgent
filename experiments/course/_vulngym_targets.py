"""Select target advisories for the VulnGym localization run (public fields only)."""
import json
from pathlib import Path

entries = [json.loads(l) for l in Path("vendor/VulnGym/data/entries.jsonl").read_text(
    encoding="utf-8").splitlines() if l.strip()]

KEYWORDS = [
    "CVE-2026-32871", "CVE-2025-69196", "CVE-2026-25536",
    "CVE-2026-22688", "CVE-2026-30855", "CVE-2025-63389",
]

# group by report_id, print public info only
by_report = {}
for e in entries:
    by_report.setdefault(e["report_id"], []).append(e)

for rid, es in sorted(by_report.items()):
    e0 = es[0]
    ids = " ".join(e0.get("vuln_ids", []))
    want = any(k in ids or k in e0.get("vuln_title", "") for k in KEYWORDS)
    is_onnx = e0["project"] == "onnx"
    if not (want or is_onnx):
        continue
    print(f"report={rid}  n_entries={len(es)}  project={e0['project']}")
    print(f"  repo_url={e0['repo_url']}")
    print(f"  commit={e0['commit']}")
    print(f"  category={e0['vuln_category_l1']} / {e0['vuln_category_l2']}")
    print(f"  title={e0['vuln_title']}")
    print(f"  ids={ids}")
    print()
