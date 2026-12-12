"""Summarize a Stage 5 seed/dict ablation matrix into one honest table.

Input layout produced by ``experiments/run_stage5_seed_ablation.ps1``::

    <root>/<target>/<arm>/run<N>/arvo-<id>/manifest.json

Every row is one real campaign run read from the campaign manifest:
``n_seeds``, ``acceptance``, ``poc_sha256``, ``judge_passed``,
``budget_ledger.actual_fuzz_seconds`` and the per-round ``artifacts`` count.
Nothing is imputed: an arm that never crashed reports no time-to-first-crash
instead of borrowing the budget, and attribution labels describe only what the
runs in this matrix show.

Usage::

    .\\.venv\\Scripts\\python.exe experiments\\summarize_stage5_ablation.py `
        --root artifacts/stage5_ablation_matrix_2026-12 `
        --out artifacts/stage5_ablation_matrix_2026-12/table.md `
        --json-out artifacts/stage5_ablation_matrix_2026-12/results.json
"""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

BASELINE_ARM = "all_on"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _number(value):
    """Return a float for real numbers, ``None`` for missing/blank values."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 2) if values else None


def _std(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    return round(statistics.stdev(values), 2)


def collect(root: Path) -> list[dict]:
    """Read every ``manifest.json`` under the matrix root, one row per run."""
    rows: list[dict] = []
    for manifest in sorted(root.glob("*/*/run*/arvo-*/manifest.json")):
        rel = manifest.relative_to(root)
        target, arm_base, run_name = rel.parts[0], rel.parts[1], rel.parts[2]
        run_dir = manifest.parent.parent      # <root>/<target>/<arm>/run<N>
        data = _load(manifest)
        stats = data.get("fuzz_stats") or {}
        rounds = [r for r in (stats.get("rounds") or []) if isinstance(r, dict)]
        ledger = data.get("budget_ledger") or {}

        actual_fuzz_seconds = _number(ledger.get("actual_fuzz_seconds"))
        if actual_fuzz_seconds is None:
            actual_fuzz_seconds = _number(stats.get("fuzz_seconds_actual"))
        # ``budget_seconds`` is the budget the arm was GIVEN, not the time it
        # happened to spend before a crash; mixing the two made the table title
        # read like a list of unrelated wall times.
        budget_seconds = _number(ledger.get("requested_seconds"))
        if budget_seconds is None:
            budget_seconds = _number(ledger.get("effective_fuzz_seconds"))
        if budget_seconds is None:
            budget_seconds = _number(stats.get("budget_seconds"))
        if budget_seconds is None:
            budget_seconds = actual_fuzz_seconds
        judge_passed = bool(data.get("judge_passed"))
        poc_found = bool(data.get("poc_sha256"))
        cov_init = _number(stats.get("cov_init"))
        cov_final = _number(stats.get("cov_final"))
        rows.append({
            "target": target,
            "arm_base": arm_base,
            "arm": f"{arm_base}/{run_name}",
            "run_name": run_name,
            "run_dir": str(run_dir.relative_to(root)).replace("\\", "/"),
            "acceptance": str(data.get("acceptance") or ""),
            "judge_passed": judge_passed,
            "poc_found": poc_found,
            "n_seeds": data.get("n_seeds"),
            "artifacts": sum(
                int(r.get("artifacts") or 0) for r in rounds),
            "budget_seconds": budget_seconds,
            "actual_fuzz_seconds": actual_fuzz_seconds,
            "elapsed_seconds": _number(stats.get("seconds")),
            # Only a run that actually produced a crash may claim a TTFC; a
            # crash-free arm is not allowed to borrow the wall budget.
            "ttfc_seconds": (
                actual_fuzz_seconds if (judge_passed or poc_found) else None),
            "cov_init": cov_init,
            "cov_final": cov_final,
            "ft_final": _number(stats.get("ft_final")),
            "exec_per_sec": _number(stats.get("exec_per_sec")),
            "rounds": stats.get("round_count"),
            "non_target_restarts": stats.get("non_target_restarts"),
        })
    return rows


def _attribution(group: dict, baseline: dict | None) -> str:
    """Label what the matrix actually shows for one ablated arm.

    Order matters and is deliberate:

    1. a ≥2-run drop in judge passes is ``significant_positive_contribution``;
    2. a ≥25% drop in mean ``cov_final`` with non-overlapping ranges is
       ``severe_coverage_collapse`` **even when the pass count also fell** --
       ``1112 → 0`` is a 100% coverage collapse, not "no observable effect";
    3. a >5% drop with disjoint ranges is ``coverage_positive_no_crash_delta``;
    4. an arm that passes more often or covers more than ``all_on`` is
       ``negative_or_overhead``;
    5. everything else is ``no_observable_effect_in_budget``.
    """
    if baseline is None:
        return "no_baseline"
    if group["arm_base"] == BASELINE_ARM:
        return "baseline"
    base_pass = baseline["judge_passed_count"]
    arm_pass = group["judge_passed_count"]
    if base_pass - arm_pass >= 2:
        return "significant_positive_contribution"
    if arm_pass > base_pass:
        return "negative_or_overhead"
    base_cov = baseline["cov_final_mean"]
    arm_cov = group["cov_final_mean"]
    if base_cov is not None and arm_cov is not None and base_cov > 0:
        drop = base_cov - arm_cov
        disjoint = (
            arm_cov + (group["cov_final_std"] or 0.0)
            < base_cov - (baseline["cov_final_std"] or 0.0)
        )
        if drop >= 0.25 * base_cov and disjoint:
            return "severe_coverage_collapse"
        if arm_pass == base_pass and drop > 0.05 * base_cov and disjoint:
            return "coverage_positive_no_crash_delta"
        if arm_cov > base_cov * 1.05:
            return "negative_or_overhead"
    return "no_observable_effect_in_budget"


def aggregate(rows: list[dict]) -> list[dict]:
    """Group runs by ``(target, arm_base)`` and label each arm honestly."""
    buckets: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        buckets.setdefault((row["target"], row["arm_base"]), []).append(row)

    summary: list[dict] = []
    for (target, arm_base), group_rows in sorted(buckets.items()):
        cov_final = [r["cov_final"] for r in group_rows if r["cov_final"] is not None]
        cov_init = [r["cov_init"] for r in group_rows if r["cov_init"] is not None]
        eps = [r["exec_per_sec"] for r in group_rows
               if r["exec_per_sec"] is not None]
        ttfc = [r["ttfc_seconds"] for r in group_rows
                if r["ttfc_seconds"] is not None]
        seeds = [r["n_seeds"] for r in group_rows if r["n_seeds"] is not None]
        summary.append({
            "target": target,
            "arm_base": arm_base,
            "n_runs": len(group_rows),
            "judge_passed_count": sum(1 for r in group_rows if r["judge_passed"]),
            "poc_found_count": sum(1 for r in group_rows if r["poc_found"]),
            "n_seeds_mean": _mean([float(s) for s in seeds]),
            "cov_init_mean": _mean(cov_init),
            "cov_final_mean": _mean(cov_final),
            "cov_final_std": _std(cov_final),
            "cov_final_min": min(cov_final) if cov_final else None,
            "cov_final_max": max(cov_final) if cov_final else None,
            "exec_per_sec_mean": _mean(eps),
            "ttfc_mean": _mean(ttfc),
            "ttfc_std": _std(ttfc),
        })

    for group in summary:
        baseline = next(
            (s for s in summary
             if s["target"] == group["target"]
             and s["arm_base"] == BASELINE_ARM), None)
        group["attribution"] = _attribution(group, baseline)
    return summary


def _fmt(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _fmt_mean_std(mean, std) -> str:
    if mean is None:
        return "—"
    if std is None:
        return f"{_fmt(mean)}"
    return f"{_fmt(mean)} ± {_fmt(std)}"


def _title_summary(summary: list[dict], rows: list[dict]) -> str:
    n_runs = max((g["n_runs"] for g in summary), default=0)
    targets = len({g["target"] for g in summary})
    if n_runs <= 1:
        return "# Stage 5 seed/dictionary ablation (single-run pilot)"
    budgets = sorted({r["budget_seconds"] for r in rows
                      if r["budget_seconds"] is not None})
    budget = "/".join(_fmt(b) for b in budgets) if budgets else "?"
    return (f"# Stage 5 seed/dictionary ablation matrix "
            f"({targets} target(s) × {len(summary) // max(targets, 1)} arm(s) × "
            f"n={n_runs}, {budget} s)")


def render(rows: list[dict], summary: list[dict], root: Path) -> str:
    lines = [
        _title_summary(summary, rows),
        "",
        f"root: `{root.as_posix()}`",
        "",
        "## Grouped summary (by target and arm)",
        "",
        "| target | arm | n | seeds | judge_pass | ttfc (s) | cov_init | "
        "cov_final (mean±std) | exec/s | attribution |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for group in summary:
        lines.append(
            "| {target} | {arm} | {n} | {seeds} | {jp}/{n} | {ttfc} | {ci} | "
            "{cf} | {eps} | `{attr}` |".format(
                target=group["target"], arm=group["arm_base"],
                n=group["n_runs"], seeds=_fmt(group["n_seeds_mean"]),
                jp=group["judge_passed_count"],
                ttfc=_fmt_mean_std(group["ttfc_mean"], group["ttfc_std"]),
                ci=_fmt(group["cov_init_mean"]),
                cf=_fmt_mean_std(group["cov_final_mean"],
                                 group["cov_final_std"]),
                eps=_fmt(group["exec_per_sec_mean"]),
                attr=group["attribution"]))

    lines += [
        "",
        "## Per-run audit trail",
        "",
        "| target | arm | run | acceptance | poc_found | artifacts | actual_s | "
        "cov_init | cov_final | judge | run_dir |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| {target} | {arm_base} | {run} | {acc} | {poc} | {art} | {s} | "
            "{ci} | {cf} | {judge} | `{dir}` |".format(
                target=row["target"], arm_base=row["arm_base"],
                run=row["run_name"], acc=row["acceptance"] or "—",
                poc="yes" if row["poc_found"] else "no", art=row["artifacts"],
                s=_fmt(row["actual_fuzz_seconds"]),
                ci=_fmt(row["cov_init"]), cf=_fmt(row["cov_final"]),
                judge="pass" if row["judge_passed"] else "no",
                dir=row["run_dir"]))

    budgets = sorted({r["budget_seconds"] for r in rows
                      if r["budget_seconds"] is not None})
    budget_text = "/".join(_fmt(b) for b in budgets) or "?"
    lines += [
        "",
        "Reading rules:",
        "",
        f"- {budget_text} s per run; `ttfc` is only reported for runs that "
        "actually crashed, and `—` means no crash in budget, never a fake time;",
        "- `judge_pass` counts runs whose PoC reproduced on the vulnerable build "
        "and stayed silent on the fixed build;",
        "- attribution compares each arm with the same target's `all_on` arm in this "
        "order: a ≥2 run drop in judge passes is "
        "`significant_positive_contribution`; a ≥25% drop in mean `cov_final` "
        "with non-overlapping ranges is `severe_coverage_collapse` even when the "
        "pass count also fell (a `1112 → 0` arm is a collapse, not a no-op); a "
        ">5% drop with disjoint ranges at equal pass count is "
        "`coverage_positive_no_crash_delta`; an arm that passes more or covers "
        "more than `all_on` is `negative_or_overhead`; anything else stays "
        "`no_observable_effect_in_budget`;",
        "- a `no_crash_in_budget` arm says nothing about exploitable absence "
        "outside this budget.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", default="")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)
    root = Path(args.root)
    rows = collect(root)
    if not rows:
        print("no manifest.json found under", root)
        return 2
    summary = aggregate(rows)
    text = render(rows, summary, root)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"[out] {out}")
    if args.json_out:
        json_out = Path(args.json_out)
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps({"root": root.as_posix(), "summary": summary,
                        "rows": rows}, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(f"[json] {json_out}")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())