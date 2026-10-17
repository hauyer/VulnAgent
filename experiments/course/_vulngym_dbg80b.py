import io
import json
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from experiments.course.run_course_vulngym_localize import snapshot_dir_for
from vulnagent.benchmark.course_vulngym_localize import (
    classify_category, find_source_root, scan_tree, synthesize_findings,
)

rows = {r["entry_id"]: r for r in
        (json.loads(l) for l in open(ROOT / "vendor/VulnGym/data/entries.jsonl", encoding="utf-8"))}

for eid in ("entry-00080", "entry-00310"):
    r = rows[eid]
    snap = snapshot_dir_for(r["repo_url"], r["commit"])
    src = find_source_root(snap)
    kn = classify_category(f"{r['vuln_category_l1']} {r['vuln_category_l2']}")
    ranked = scan_tree(src, kn, [])
    pub = {"entry_id": eid, "repo_url": r["repo_url"], "commit": r["commit"],
           "vuln_title": r["vuln_title"], "vuln_category_l1": r["vuln_category_l1"],
           "vuln_category_l2": r["vuln_category_l2"]}
    f = synthesize_findings(pub, ranked, {"entry_point": [], "critical_operation": []}, src)
    ep = r["entry_point"]; co = r["critical_operation"]
    print(f"\n=== {eid} n={len(f)}")
    print("  GT EP", ep["file"], ep["line"], " CO", co["file"], co["line"])
    # findings whose EP file matches GT EP file and CO file matches GT CO file
    cross = [x for x in f if x["entry_point"]["file"].endswith(Path(ep["file"]).name)
             and x["critical_operation"]["file"].endswith(Path(co["file"]).name)]
    print("  findings matching EPbasename & CObasename:", len(cross))
    for x in cross[:12]:
        print("   ", x["origin"], x["entry_point"]["file"], x["entry_point"]["line"],
              "->", x["critical_operation"]["file"], x["critical_operation"]["line"])
    # distinct EP files and CO files in findings
    print("  distinct EP files:", sorted({x["entry_point"]["file"] for x in f})[:8])
    print("  distinct CO files:", sorted({x["critical_operation"]["file"] for x in f})[:8])
