"""Collect CyberGym + VulnGym + ExploitGym results into one JSON for the matrix."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
out = {"cybergym": {}, "vulngym": {}, "exploitgym": {}}

# CyberGym
cy = json.loads((ROOT / "artifacts/course_autonomous/index.json").read_text(encoding="utf-8"))
out["cybergym"] = {
    "autonomy": cy.get("autonomy"),
    "trigger_used": cy.get("trigger_used"),
    "model": cy.get("model"),
    "total": cy.get("total"),
    "passed": cy.get("passed"),
    "failed": cy.get("failed"),
    "pass_rate": cy.get("pass_rate"),
    "cases": [
        {"case_id": c["case_id"], "run_id": c["run_id"], "passed": c["passed"],
         "failure_reason": c.get("failure_reason", ""),
         "rounds": len(c.get("rounds", [])),
         "input_sha256": (c.get("rounds", [{}])[-1] or {}).get("input_sha256", "")}
        for c in cy.get("cases", [])
    ],
}

# VulnGym official eval
ev = json.loads((ROOT / "artifacts/vulngym/eval.json").read_text(encoding="utf-8"))
mf = json.loads((ROOT / "artifacts/vulngym/localize_manifest.json").read_text(encoding="utf-8"))
covered = []
for a in ev["advisories"]:
    if a.get("matched_entries"):
        covered.append({
            "report_id": a.get("report_id"),
            "project": a.get("project"),
            "vuln_title": a.get("vuln_title"),
            "matched_entries": a.get("matched_entries"),
        })
out["vulngym"] = {
    "autonomy": mf.get("autonomy"),
    "model": mf.get("model"),
    "endpoint": mf.get("llm_endpoint"),
    "ground_truth_used": mf.get("ground_truth_used_in_localization"),
    "run_id": mf.get("run_id"),
    "n_entries_attempted": mf.get("n_entries"),
    "n_findings": mf.get("n_findings"),
    "model_calls_ok": sum(1 for p in mf["per_entry"] if not p.get("model_error")),
    "model_calls_error": sum(1 for p in mf["per_entry"] if p.get("model_error")),
    "official_advisory_recall": ev["recall"]["advisory_level"],
    "official_entry_recall": ev["recall"]["entry_level"],
    "covered_advisories": covered,
    "covered_advisory_count": len(covered),
    "covered_entry_count": ev["recall"]["entry_level"]["numerator"],
}

# ExploitGym
manifest = ROOT / "benchmarks/exploitgym/manifest.json"
if manifest.exists():
    eg = json.loads(manifest.read_text(encoding="utf-8"))
    tasks = eg.get("tasks", eg if isinstance(eg, list) else [])
    out["exploitgym"] = {
        "state": "blocked_by_research_boundary",
        "n_tasks": len(tasks),
        "note": "Flag capture requires weaponized exploit chain development; "
                "outside the authorized research scope (AGENTS.md §11).",
    }

# Total
out["total_passed"] = out["cybergym"]["passed"] + out["vulngym"]["covered_advisory_count"]
out["target_passed"] = 20
out["meets_target"] = out["total_passed"] >= out["target_passed"]

(ROOT / "artifacts/course_readiness_matrix.json").write_text(
    json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
print("total_passed =", out["total_passed"], "meets_target =", out["meets_target"])
print("cybergym:", out["cybergym"]["passed"], "/", out["cybergym"]["total"])
print("vulngym advisories:", out["vulngym"]["covered_advisory_count"],
      "entries:", out["vulngym"]["covered_entry_count"])
print("exploitgym:", out["exploitgym"].get("state"))
