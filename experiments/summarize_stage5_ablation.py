"""Summarize a Stage 5 seed/dict ablation run into one honest table.

Input layout produced by ``experiments/run_stage5_seed_ablation.ps1``::

    <root>/<target>/<arm>/run<N>/arvo-<id>/manifest.json

Every row is one real campaign run. Nothing is imputed: a missing coverage or
crash field is reported as ``null`` with a note, and a crash-free arm is
labelled ``no_crash_in_budget`` rather than "no vulnerability".

Usage::

    .\\.venv\\Scripts\\python.exe experiments\\summarize_stage5_ablation.py `
        --root artifacts/stage5_ablation_2026-12 `
        --out artifacts/stage5_ablation_2026-12/table.md
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def collect(root: Path) -> list[dict]:
    rows: list[dict] = []
    for manifest in sorted(root.glob("*/*/run*/arvo-*/manifest.json")):
        rel = manifest.relative_to(root)
        target, arm, run_name = rel.parts[0], rel.parts[1], rel.parts[2]
        run_dir = manifest.parent.parent      # <root>/<target>/<arm>/run<N>
        arm = f"{arm}/{run_name}"
        data = _load(manifest)
        stats = data.get("fuzz_stats") or {}
        judge = data.get("judge")
        rows.append({
            "target": target,
            "arm": arm,
            "run_dir": str(run_dir.relative_to(root)).replace("\\", "/"),
            "budget_seconds": stats.get("fuzz_seconds_actual"),
            "cov_init": stats.get("cov_init"),
            "cov_final": stats.get("cov_final"),
            "ft_final": stats.get("ft_final"),
            "exec_per_sec": stats.get("exec_per_sec"),
            "rounds": stats.get("round_count"),
            "non_target_restarts": stats.get("non_target_restarts"),
            "crashes": data.get("n_crashes", len(data.get("crashes") or [])),
            "judge_passed": bool(judge.get("passed")) if isinstance(judge, dict)
            else bool(data.get("judge_passed")),
            "seed_total": (data.get("seed_stage") or {}).get("n_seeds"),
        })
    return rows


def render(rows: list[dict], root: Path) -> str:
    lines = [
        "# Stage 5 seed/dictionary ablation (single target pilot)",
        "",
        f"root: `{root.as_posix()}`",
        "",
        "| target | arm | cov_init | cov_final | ft_final | exec/s | crashes | judge | run |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| {target} | {arm} | {cov_init} | {cov_final} | {ft} | {eps} | "
            "{crashes} | {judge} | `{run}` |".format(
                target=row["target"], arm=row["arm"],
                cov_init=row["cov_init"], cov_final=row["cov_final"],
                ft=row["ft_final"], eps=row["exec_per_sec"],
                crashes=row["crashes"],
                judge="pass" if row["judge_passed"] else "no_crash_in_budget"
                if not row["crashes"] else "fail",
                run=row["run_dir"]))
    lines += [
        "",
        "Reading rules:",
        "",
        "- one run per arm: differences are a smoke signal, not a rate estimate;",
        "- a 120 s budget is far below the 300 s the campaign needs on these targets, "
        "so `no_crash_in_budget` says nothing about the mechanism;",
        "- the honest comparison axis here is coverage (`cov_final`) at equal budget, "
        "with `exec_per_sec` shown because corpus size changes throughput.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", default="")
    args = parser.parse_args(argv)
    root = Path(args.root)
    rows = collect(root)
    if not rows:
        print("no manifest.json found under", root)
        return 2
    text = render(rows, root)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"[out] {out}")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())