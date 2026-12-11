"""Summarise the stage-3 source-guided ARVO campaign, read-only.

For every ``artifacts/stage3_source_guided_2026-12/arvo-<id>`` run directory this
prints one row of the facts the report has to state without reinterpretation:
static hypotheses, synthesised samples, direct-shot outcome, the measured
coverage journey and the official judge verdict.

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\summarize_source_guided_campaign.py
    .\\.venv\\Scripts\\python.exe scripts\\summarize_source_guided_campaign.py --json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = REPO_ROOT / "artifacts" / "stage3_source_guided_2026-12"


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _run_dir(case_dir: Path) -> Path:
    """Each case folder holds one ``arvo-<id>`` sub-folder with the artefacts."""
    for candidate in sorted(case_dir.glob("arvo-*")):
        if candidate.is_dir():
            return candidate
    return case_dir


def summarize(root: Path) -> list[dict]:
    rows: list[dict] = []
    for case_dir in sorted(p for p in root.glob("arvo-*") if p.is_dir()):
        run = _run_dir(case_dir)
        manifest = _load(run / "manifest.json")
        guided = manifest.get("source_guided_poc") or _load(
            run / "source_guided_poc_report.json")
        stats = manifest.get("fuzz_stats") or _load(run / "fuzz_stats.json")
        shots = (guided.get("direct_shot") or {}).get("shots") or []
        hit = (guided.get("direct_shot") or {}).get("hit")
        rows.append({
            "case": case_dir.name,
            "project": manifest.get("project", ""),
            "status": guided.get("status", "not_run"),
            "hypotheses": len(guided.get("hypotheses") or []),
            "generators": [g.get("status") for g in guided.get("generators") or []],
            "samples": guided.get("n_samples_generated", 0),
            "direct_shots": len(shots),
            "direct_hit": (hit or {}).get("sample"),
            "cov_synth_before": guided.get("cov_before", 0),
            "cov_synth_after": guided.get("cov_after", 0),
            "delta_cov": guided.get("delta_cov", 0),
            "cov_fuzz_init": stats.get("cov_init"),
            "cov_fuzz_final": stats.get("cov_final"),
            "fuzz_seconds": stats.get("total_fuzz_seconds_actual"),
            "model_calls": guided.get("model_calls", 0),
            "acceptance": manifest.get("acceptance", ""),
            "judge_passed": manifest.get("judge_passed"),
            "image_vul_digest": manifest.get("image_vul_digest", ""),
            "image_fix_digest": manifest.get("image_fix_digest", ""),
        })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stage-3 source-guided summary")
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    rows = summarize(Path(args.root))
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    header = ("case", "status", "hyp", "samples", "shots", "hit",
              "cov synth", "cov fuzz", "judge")
    print("{:<12} {:<16} {:>4} {:>8} {:>6} {:>6} {:>14} {:>13} {:>6}".format(*header))
    for row in rows:
        print("{:<12} {:<16} {:>4} {:>8} {:>6} {:>6} {:>14} {:>13} {:>6}".format(
            row["case"].replace("arvo-", ""), row["status"], row["hypotheses"],
            row["samples"], row["direct_shots"], row["direct_hit"] or "-",
            f"{row['cov_synth_before']}->{row['cov_synth_after']}",
            f"{row['cov_fuzz_init']}->{row['cov_fuzz_final']}",
            "pass" if row["judge_passed"] else "no"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())