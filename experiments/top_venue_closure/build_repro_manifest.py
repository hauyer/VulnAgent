"""Build a deterministic reproducibility manifest for the Overnight V6 package.

Verifies the official VulnGym evaluator hash was untouched, summarizes all
Overnight V6 ledgers read-only, checks the status-doc line budget, and hashes
the core JSON/Markdown artifacts that back Tables 1-4 and Stage 5.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ARTIFACTS_ROOT = REPO_ROOT / "artifacts" / "overnight_v6"
DEFAULT_OUT_DIR = DEFAULT_ARTIFACTS_ROOT / "top_venue_closure"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ledger_stats(path: Path) -> dict[str, Any]:
    con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        total = int(con.execute("select count(*) from attempts").fetchone()[0])
        settled = int(con.execute(
            "select count(*) from attempts where state='settled'").fetchone()[0])
        unmetered = int(con.execute(
            "select count(*) from attempts "
            "where state='settled' and tokens_reported is null").fetchone()[0])
        pending = int(con.execute(
            "select count(*) from attempts "
            "where state='pending_reconciliation'").fetchone()[0])
        reserved = int(con.execute(
            "select count(*) from attempts where state='reserved'").fetchone()[0])
        tokens = int(con.execute(
            "select coalesce(sum(tokens_reported),0) from attempts").fetchone()[0])
    finally:
        con.close()
    return {
        "ledger": path.name,
        "attempts": total,
        "settled": settled,
        "settled_unmetered": unmetered,
        "pending_reconciliation": pending,
        "reserved": reserved,
        "tokens_reported": tokens,
    }


def _git(args: list[str]) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=REPO_ROOT, check=True, capture_output=True,
            text=True, timeout=20).stdout.strip()
    except Exception:
        return ""


def build_manifest(artifacts_root: Path) -> dict[str, Any]:
    files_to_hash = {
        "table1_protocols.json": artifacts_root / "stage2_measurement/table1_protocols.json",
        "table1_protocols.md": artifacts_root / "stage2_measurement/table1_protocols.md",
        "table2_upstream_frr.json": artifacts_root / "stage2_measurement/table2_upstream_frr.json",
        "table2_upstream_frr.md": artifacts_root / "stage2_measurement/table2_upstream_frr.md",
        "table3_cross_model.json": artifacts_root / "stage3_cross_model/table3_cross_model.json",
        "table3_cross_model.md": artifacts_root / "stage3_cross_model/table3_cross_model.md",
        "table4_cross_model_adjudicator.json": (
            artifacts_root / "stage4_adjudicator_transfer/table4_cross_model_adjudicator.json"),
        "table4_cross_model_adjudicator.md": (
            artifacts_root / "stage4_adjudicator_transfer/table4_cross_model_adjudicator.md"),
        "deterministic_build_proof.json": (
            artifacts_root / "stage5_multibug_case_study/repro_22244/"
            "deterministic_build_proof.json"),
        "multibug_seeds.json": (
            artifacts_root / "stage5_multibug_case_study/multibug_seeds.json"),
        "case_study.md": (
            artifacts_root / "stage5_multibug_case_study/case_study.md"),
        "OVERNIGHT_V6_RESEARCH_REPORT.md": (
            artifacts_root / "OVERNIGHT_V6_RESEARCH_REPORT.md"),
        "summary.json": artifacts_root / "summary.json",
        "gate_results.json": artifacts_root / "gate_results.json",
        "official_evaluate.py": (
            REPO_ROOT / "vendor/VulnGym/examples/evaluate.py"),
        "statistical_audit.py": (
            REPO_ROOT / "experiments/top_venue_closure/statistical_audit.py"),
        "annotation_tools.py": (
            REPO_ROOT / "experiments/top_venue_closure/annotation_tools.py"),
        "build_repro_manifest.py": (
            REPO_ROOT / "experiments/top_venue_closure/build_repro_manifest.py"),
        "statistical_audit.json": (
            artifacts_root / "top_venue_closure/stats/statistical_audit.json"),
        "statistical_audit.md": (
            artifacts_root / "top_venue_closure/stats/statistical_audit.md"),
        "annotation_protocol.md": (
            artifacts_root / "top_venue_closure/annotation/annotation_protocol.md"),
        "annotation_workbook.csv": (
            artifacts_root / "top_venue_closure/annotation/annotation_workbook.csv"),
        "annotation_analysis.json": (
            artifacts_root / "top_venue_closure/annotation/annotation_analysis.json"),
        "GAP_CLOSURE_REPORT.md": (
            artifacts_root / "top_venue_closure/GAP_CLOSURE_REPORT.md"),
        "PAPER_DRAFT.md": (
            artifacts_root / "top_venue_closure/paper/PAPER_DRAFT.md"),
        "VENUE_AND_CLAIM_MATRIX.md": (
            artifacts_root / "top_venue_closure/paper/VENUE_AND_CLAIM_MATRIX.md"),
        "WCPV_RESEARCH_REPORT.md": (
            artifacts_root / "witness_carrying/WCPV_RESEARCH_REPORT.md"),
        "WCPV_PAPER_DRAFT.md": (
            artifacts_root / "witness_carrying/WCPV_PAPER_DRAFT.md"),
        "wcpv_summary.json": (
            artifacts_root / "witness_carrying/wcpv_summary.json"),
        "witness_inventory.json": (
            artifacts_root / "witness_carrying/witness_inventory.json"),
        "upstream_abstention.json": (
            artifacts_root / "witness_carrying/upstream_abstention.json"),
        "chain_65393.json": (
            artifacts_root / "witness_carrying/chain_65393.json"),
        "wcpv_certificates.json": (
            artifacts_root / "witness_carrying/certificates.json"),
        "wcpv_replay_44574.json": (
            artifacts_root / "witness_carrying/replay_44574/replay_evidence.json"),
        "witness_audit.py": (
            REPO_ROOT / "experiments/witness_carrying/witness_audit.py"),
        "upstream_abstain.py": (
            REPO_ROOT / "experiments/witness_carrying/upstream_abstain.py"),
        "chain_audit.py": (
            REPO_ROOT / "experiments/witness_carrying/chain_audit.py"),
        "certificate.py": (
            REPO_ROOT / "experiments/witness_carrying/certificate.py"),
        "replay_witness.py": (
            REPO_ROOT / "experiments/witness_carrying/replay_witness.py"),
        "report.py": (
            REPO_ROOT / "experiments/witness_carrying/report.py"),
        "wcpv_run_all.py": (
            REPO_ROOT / "experiments/witness_carrying/run_all.py"),
        "test_witness_carrying.py": (
            REPO_ROOT / "tests/unit/test_witness_carrying.py"),
    }
    hashed: dict[str, Any] = {}
    missing: list[str] = []
    for label, path in files_to_hash.items():
        if not path.is_file():
            missing.append(str(path))
            continue
        hashed[label] = {
            "path": str(path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }
    table4 = json.loads(
        (artifacts_root / "stage4_adjudicator_transfer/"
         "table4_cross_model_adjudicator.json").read_text("utf-8"))
    recorded_eval_sha = (
        table4.get("methodology", {}).get("official_evaluate_sha256"))
    current_eval_sha = hashed.get("official_evaluate.py", {}).get("sha256")
    ledgers = [
        _ledger_stats(path)
        for path in sorted((REPO_ROOT / "_external").glob(
            "model_spend_overnight_v6_*.sqlite3"))
    ]

    def totals(items: list[dict[str, Any]]) -> dict[str, int]:
        keys = ("attempts", "settled", "settled_unmetered",
                "pending_reconciliation", "reserved", "tokens_reported")
        return {k: sum(int(item[k]) for item in items) for k in keys}

    status_doc = REPO_ROOT / "docs/current/status.md"
    status_lines = len(status_doc.read_text(encoding="utf-8").splitlines())
    gates_path = artifacts_root / "gate_results.json"
    gates = json.loads(gates_path.read_text("utf-8")) if gates_path.is_file() else {}
    final_ledgers = [
        item for item in ledgers
        if "aborted" not in item["ledger"]
        and "probe" not in item["ledger"]
    ]
    checks = {
        "all_expected_files_present": not missing,
        "official_evaluate_unchanged": (
            recorded_eval_sha is not None
            and current_eval_sha == recorded_eval_sha),
        "status_doc_within_100_lines": status_lines <= 100,
        "final_study_ledgers_pending_zero": all(
            int(item["pending_reconciliation"]) == 0 for item in final_ledgers),
        "table4_ledger_pending_zero": int(table4.get("ledger", {}).get(
            "pending_reconciliation", -1)) == 0,
        "fast_gates_all_passed": bool(gates.get("all_passed")),
    }
    return {
        "schema": "overnight-v6-repro-manifest/1",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "branch": _git(["rev-parse", "--abbrev-ref", "HEAD"]),
        "git_head": _git(["rev-parse", "HEAD"]),
        "official_evaluate": {
            "path": "vendor/VulnGym/examples/evaluate.py",
            "current_sha256": current_eval_sha,
            "recorded_sha256": recorded_eval_sha,
            "unchanged": current_eval_sha == recorded_eval_sha,
        },
        "files": hashed,
        "missing_files": missing,
        "status_doc_lines": status_lines,
        "ledgers": {
            "entries": ledgers,
            "totals_all_8": totals(ledgers),
            "final_study_ledger_count": len(final_ledgers),
            "final_study_totals": totals(final_ledgers),
        },
        "fast_gates": {
            "all_passed": gates.get("all_passed"),
            "finished_at": gates.get("finished_at"),
            "steps": [
                {"name": s.get("name"), "exit_code": s.get("exit_code")}
                for s in gates.get("steps", [])
            ],
        },
        "checks": checks,
        "all_checks_passed": all(checks.values()),
    }


def render_markdown(manifest: dict[str, Any]) -> str:
    lines = ["# Overnight V6 Reproducibility Audit\n"]
    lines.append(f"- Generated: `{manifest['generated_at']}`")
    lines.append(f"- Git HEAD: `{manifest['git_head']}` on `{manifest['branch']}`")
    lines.append(f"- Official evaluator unchanged: "
                 f"`{manifest['official_evaluate']['unchanged']}` "
                 f"(`{manifest['official_evaluate']['current_sha256']}`)")
    lines.append(f"- Status doc lines: `{manifest['status_doc_lines']}` (<=100)")
    lines.append(f"- All checks passed: `{manifest['all_checks_passed']}`\n")
    lines.append("## Check matrix\n")
    for name, passed in manifest["checks"].items():
        lines.append(f"- `{name}`: `{passed}`")
    if manifest["missing_files"]:
        lines.append(f"\nMissing files: `{manifest['missing_files']}`\n")
    lines.append("\n## Core file hashes\n")
    lines.append("| artifact | bytes | SHA-256 |")
    lines.append("|---|---:|---|")
    for label, info in manifest["files"].items():
        lines.append(
            f"| `{label}` | {info['bytes']:,} | `{info['sha256']}` |")
    lines.append("\n## Ledger summary (read-only SQLite)\n")
    lines.append("| ledger | attempts | settled | settled_unmetered | pending | reserved | tokens |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for item in manifest["ledgers"]["entries"]:
        lines.append(
            f"| `{item['ledger']}` | {item['attempts']} | {item['settled']} | "
            f"{item['settled_unmetered']} | {item['pending_reconciliation']} | "
            f"{item['reserved']} | {item['tokens_reported']:,} |")
    all_t = manifest["ledgers"]["totals_all_8"]
    final_t = manifest["ledgers"]["final_study_totals"]
    lines.append(
        f"| **final study ({manifest['ledgers']['final_study_ledger_count']} ledgers)** | "
        f"**{final_t['attempts']}** | **{final_t['settled']}** | "
        f"**{final_t['settled_unmetered']}** | **{final_t['pending_reconciliation']}** | "
        f"**{final_t['reserved']}** | **{final_t['tokens_reported']:,}** |")
    lines.append(
        f"| **all 8 ledgers** | **{all_t['attempts']}** | **{all_t['settled']}** | "
        f"**{all_t['settled_unmetered']}** | **{all_t['pending_reconciliation']}** | "
        f"**{all_t['reserved']}** | **{all_t['tokens_reported']:,}** |")
    lines.append("\n## Fast offline gates\n")
    for step in manifest["fast_gates"]["steps"]:
        lines.append(f"- `{step['name']}`: rc={step['exit_code']}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-root", type=Path, default=DEFAULT_ARTIFACTS_ROOT)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()
    manifest = build_manifest(args.artifacts_root)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "artifact_manifest.json"
    md_path = args.out_dir / "REPRODUCIBILITY_AUDIT.md"
    json_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    md_path.write_text(render_markdown(manifest), encoding="utf-8")
    print(json.dumps({
        "json": str(json_path),
        "md": str(md_path),
        "all_checks_passed": manifest["all_checks_passed"],
        "checks": manifest["checks"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())