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
    classify_category, find_source_root, scan_tree, title_file_hints,
    synthesize_findings,
)

rows = {r["entry_id"]: r for r in
        (json.loads(l) for l in open(ROOT / "vendor/VulnGym/data/entries.jsonl", encoding="utf-8"))}
TARGETS = ["entry-00391", "entry-00310", "entry-00080", "entry-00276"]
for eid in TARGETS:
    r = rows[eid]
    snap = snapshot_dir_for(r["repo_url"], r["commit"])
    src = find_source_root(snap)
    cat = f"{r['vuln_category_l1']} {r['vuln_category_l2']}"
    kn = classify_category(cat)
    hints = title_file_hints(r["vuln_title"])
    ranked = scan_tree(src, kn, hints)
    focus = [h for h in sorted(ranked, key=lambda x: -x.score) if h.hint_tier][:5]
    print(f"\n===== {eid} | {r['vuln_title'][:60]}")
    print("  category:", cat)
    print("  focus files:", [(Path(h.relpath).name, len(h.sink_lines), h.score) for h in focus])
    pub = {"entry_id": eid, "repo_url": r["repo_url"], "commit": r["commit"],
           "vuln_title": r["vuln_title"], "vuln_category_l1": r["vuln_category_l1"],
           "vuln_category_l2": r["vuln_category_l2"]}
    f = synthesize_findings(pub, ranked, {"entry_point": [], "critical_operation": []}, src)
    ep = r["entry_point"]; co = r["critical_operation"]
    def L(v):
        return int(str(v).split("-")[0])
    print(f"  GT EP {ep['file']}:{ep['line']}  CO {co['file']}:{co['line']}")
    eps = sorted({x["entry_point"]["line"] for x in f if Path(x["entry_point"]["file"]).name == Path(ep["file"]).name})
    cos = sorted({x["critical_operation"]["line"] for x in f if Path(x["critical_operation"]["file"]).name == Path(co["file"]).name})
    print("  EPcand(name):", eps[:30])
    print("  COcand(name):", cos[:40])
