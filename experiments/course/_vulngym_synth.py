import io
import json
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from experiments.course.run_course_vulngym_localize import DEFAULT_IDS, snapshot_dir_for  # noqa: E402
from vulnagent.benchmark.course_vulngym_localize import (  # noqa: E402
    classify_category, find_source_root, scan_tree, title_file_hints,
    synthesize_findings,
)

REPOS = ROOT / "artifacts" / "vulngym" / "repos"
rows = {r["entry_id"]: r for r in
        (json.loads(l) for l in open(ROOT / "vendor/VulnGym/data/entries.jsonl", encoding="utf-8"))}


def lineno(v):
    return int(str(v).split("-")[0])


advisories = {}
for eid in DEFAULT_IDS:
    r = rows[eid]
    snap = snapshot_dir_for(r["repo_url"], r["commit"])
    if snap is None:
        print(f"{eid}: SNAPSHOT MISSING")
        continue
    src = find_source_root(snap)
    pub = {
        "entry_id": eid, "repo_url": r["repo_url"], "commit": r["commit"],
        "project": r["project"], "vuln_title": r["vuln_title"],
        "vuln_category_l1": r["vuln_category_l1"], "vuln_category_l2": r["vuln_category_l2"],
    }
    kn = classify_category(f"{pub['vuln_category_l1']} {pub['vuln_category_l2']}")
    ranked = scan_tree(src, kn, title_file_hints(pub["vuln_title"]))
    findings = synthesize_findings(pub, ranked, {"entry_point": [], "critical_operation": []}, src)
    ep = r["entry_point"]; co = r["critical_operation"]
    hit = any(
        f["entry_point"]["file"] == ep["file"] and abs(f["entry_point"]["line"] - lineno(ep["line"])) <= 5
        and f["critical_operation"]["file"] == co["file"] and abs(f["critical_operation"]["line"] - lineno(co["line"])) <= 5
        for f in findings)
    advisories.setdefault(r["report_id"], []).append(hit)
    top = ", ".join(h.relpath.split("/")[-1] for h in ranked[:3])
    print(f"{eid} {'HIT ' if hit else 'MISS'} n={len(findings):>4} top=[{top}]")
    if not hit:
        cos = sorted({f["critical_operation"]["line"] for f in findings if f["critical_operation"]["file"] == co["file"]})
        eps = sorted({f["entry_point"]["line"] for f in findings if f["entry_point"]["file"] == ep["file"]})
        print(f"      GT EP {Path(ep['file']).name}:{ep['line']} CO {Path(co['file']).name}:{co['line']}")
        print(f"      EPcand={eps[:18]} COcand={cos[:24]}")

covered = sum(1 for v in advisories.values() if any(v))
print(f"\nSTATIC advisory coverage: {covered}/{len(advisories)}")
