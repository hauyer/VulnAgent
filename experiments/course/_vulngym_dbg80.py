import io
import json
import sys
import traceback
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from experiments.course.run_course_vulngym_localize import snapshot_dir_for
from vulnagent.benchmark.course_vulngym_localize import (
    classify_category, find_source_root, scan_tree, title_file_hints,
    synthesize_findings,
)

rows = {r["entry_id"]: r for r in
        (json.loads(l) for l in open(ROOT / "vendor/VulnGym/data/entries.jsonl", encoding="utf-8"))}
for eid in ("entry-00080", "entry-00276"):
    r = rows[eid]
    snap = snapshot_dir_for(r["repo_url"], r["commit"])
    print(eid, "snap:", snap.name if snap else None)
    src = find_source_root(snap)
    print("  src:", src)
    cat = f"{r['vuln_category_l1']} {r['vuln_category_l2']}"
    print("  cat:", cat)
    kn = classify_category(cat)
    print("  sink patterns:", len(kn.sink))
    ranked = scan_tree(src, kn, title_file_hints(r["vuln_title"]))
    print("  n ranked:", len(ranked))
    for h in ranked[:5]:
        print("   ", h.score, h.relpath, "sink=", h.sink_lines[:6], "src=", h.source_lines[:4])
    try:
        f = synthesize_findings(
            {"entry_id": eid, "repo_url": r["repo_url"], "commit": r["commit"],
             "vuln_title": r["vuln_title"], "vuln_category_l1": r["vuln_category_l1"],
             "vuln_category_l2": r["vuln_category_l2"]},
            ranked, {"entry_point": [], "critical_operation": []}, src)
        print("  findings:", len(f))
    except Exception:
        traceback.print_exc()
