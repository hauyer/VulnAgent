"""Zero-token statistical audit for Overnight V6 top-venue closure.

Computes exact binomial confidence intervals, target-cluster bootstrap intervals,
paired exact McNemar tests across Table 3 arms, Holm correction for Table 4,
and sample-size/power planning for a genuinely held-out follow-up study.
Reads only existing JSON artifacts; never calls a model or modifies source data.
"""
from __future__ import annotations

import argparse
import json
import math
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from scipy.stats import beta, binom

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ARTIFACTS_ROOT = REPO_ROOT / "artifacts" / "overnight_v6"
DEFAULT_OUT_DIR = DEFAULT_ARTIFACTS_ROOT / "top_venue_closure" / "stats"


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> list[float | None]:
    """Two-sided Clopper-Pearson exact binomial confidence interval."""
    if n <= 0:
        return [None, None]
    if k < 0 or k > n:
        raise ValueError(f"k={k} outside [0, {n}]")
    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return [round(lo, 6), round(hi, 6)]


def exact_mcnemar(b: int, c: int) -> float:
    """Two-sided exact binomial McNemar p-value for discordant counts b, c."""
    if b < 0 or c < 0:
        raise ValueError("discordant counts must be non-negative")
    n = b + c
    if n == 0:
        return 1.0
    tail = float(binom.cdf(min(b, c), n, 0.5))
    return round(min(1.0, 2.0 * tail), 6)


def holm_adjust(p_values: dict[str, float]) -> dict[str, float]:
    """Holm-Bonferroni adjusted p-values preserving input keys."""
    items = sorted(p_values.items(), key=lambda kv: kv[1])
    m = len(items)
    adjusted: dict[str, float] = {}
    running = 0.0
    for rank, (key, p_value) in enumerate(items):
        candidate = min(1.0, (m - rank) * float(p_value))
        running = max(running, candidate)
        adjusted[key] = round(running, 6)
    return adjusted


def _percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return float("nan")
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (len(sorted_values) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_values[lo]
    frac = pos - lo
    return sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac


def _summarize_samples(values: Iterable[float]) -> dict[str, float]:
    ordered = sorted(float(v) for v in values)
    return {
        "mean": round(sum(ordered) / len(ordered), 6),
        "std": round(
            math.sqrt(
                sum((v - sum(ordered) / len(ordered)) ** 2 for v in ordered)
                / max(1, len(ordered) - 1)
            ),
            6,
        ),
        "ci95": [
            round(_percentile(ordered, 0.025), 6),
            round(_percentile(ordered, 0.975), 6),
        ],
    }


def cluster_bootstrap_table1(
    table1: dict[str, Any], reps: int = 10_000, seed: int = 20261225
) -> dict[str, Any]:
    """Target-cluster bootstrap for Table 1 patch-level rates and gap."""
    by_target = table1["by_target"]
    target_ids = sorted(by_target)
    rows = []
    for tid in target_ids:
        v = by_target[tid]
        rows.append((
            int(v["total_unique_patches"]),
            int(v["P1_pass"]),
            int(v["P2_pass"]),
            int(v["P3_pass"]),
        ))
    rng = random.Random(seed)
    p1, p2, p3, gap, p1_false_accept = [], [], [], [], []
    for _ in range(reps):
        idxs = [rng.randrange(len(rows)) for _ in rows]
        denom = sum(rows[i][0] for i in idxs)
        s1 = sum(rows[i][1] for i in idxs)
        s2 = sum(rows[i][2] for i in idxs)
        s3 = sum(rows[i][3] for i in idxs)
        if denom == 0:
            continue
        p1.append(s1 / denom)
        p2.append(s2 / denom)
        p3.append(s3 / denom)
        gap.append((s1 - s3) / s1 if s1 else float("nan"))
        p1_false_accept.append((s1 - s3) / denom)

    totals = table1["totals"]
    n = int(totals["total_unique_patches"])
    p1_hat = totals["P1_pass"] / n
    srs_var = p1_hat * (1.0 - p1_hat) / n
    boot_mean = sum(p1) / len(p1)
    boot_var = sum((v - boot_mean) ** 2 for v in p1) / max(1, len(p1) - 1)
    design_effect = boot_var / srs_var if srs_var > 0 else float("nan")
    return {
        "method": {
            "reps": reps,
            "seed": seed,
            "unit": "target (10 targets resampled with replacement; patch counts summed)",
        },
        "P1_rate": _summarize_samples(p1),
        "P2_rate": _summarize_samples(p2),
        "P3_rate": _summarize_samples(p3),
        "gap_conditional_p1": _summarize_samples(gap),
        "p1_false_accept_rate_patch_level": _summarize_samples(p1_false_accept),
        "design_effect_p1_bootstrap_vs_srs": round(design_effect, 4),
        "srs_binomial_se_p1": round(math.sqrt(srs_var), 6),
        "bootstrap_se_p1": round(math.sqrt(boot_var), 6),
    }


def exact_binomial_power(p0: float, p1: float, n: int, alpha: float = 0.05) -> float:
    """Exact two-sided level-alpha binomial test power for H0 p0 vs p1."""
    if n <= 0:
        return 0.0
    # Rejection region for a two-sided exact binomial test with equal tail split.
    k_hi = n + 1
    for k in range(n + 1):
        tail = float(binom.sf(k - 1, n, p0))
        if tail <= alpha / 2.0 + 1e-12:
            k_hi = k
            break
    k_lo = -1
    for k in range(n, -1, -1):
        tail = float(binom.cdf(k, n, p0))
        if tail <= alpha / 2.0 + 1e-12:
            k_lo = k
            break
    power = 0.0
    for x in range(n + 1):
        if x >= k_hi or x <= k_lo:
            power += float(binom.pmf(x, n, p1))
    return round(power, 4)


def power_planning() -> dict[str, Any]:
    """Plan held-out sample sizes and FRR CI widths (design inputs, not results)."""
    p0 = 0.325  # observed all40 baseline at_k@5 recall
    alts = [0.40, 0.45, 0.50]
    sample_sizes = [12, 20, 30, 40, 60, 100]
    power_table: dict[str, Any] = {}
    for alt in alts:
        powers = {str(n): exact_binomial_power(p0, alt, n) for n in sample_sizes}
        n_req = None
        for n in range(1, 5001):
            if exact_binomial_power(p0, alt, n) >= 0.80:
                n_req = n
                break
        power_table[f"p1={alt:.2f}"] = {
            "n_to_80pct_power": n_req,
            "power_by_n": powers,
        }
    frr_widths: dict[str, Any] = {}
    for n in [10, 20, 30, 50, 100]:
        k = round(0.4 * n)
        ci = clopper_pearson(k, n)
        frr_widths[str(n)] = {
            "observed_fraction": f"{k}/{n}",
            "ci95": ci,
            "half_width": round((ci[1] - ci[0]) / 2.0, 4) if ci[1] is not None else None,
        }
    n_half_width = None
    for n in range(10, 5001):
        k = round(0.4 * n)
        ci = clopper_pearson(k, n)
        if ci[1] is not None and (ci[1] - ci[0]) / 2.0 <= 0.10:
            n_half_width = n
            break
    return {
        "note": (
            "Planning-only calculations from observed baseline/FRR; not new experimental "
            "results. Power ignores target clustering and is optimistic; multiply by "
            "design effect computed in table1 before budgeting a held-out study."
        ),
        "paired_rerank_power_baseline_p0": p0,
        "paired_rerank_power": power_table,
        "frr_precision_at_p0_0_4": frr_widths,
        "frr_n_for_half_width_le_0_10": n_half_width,
    }


def audit_table2(table2: dict[str, Any]) -> dict[str, Any]:
    s = table2["summary"]
    out: dict[str, Any] = {}
    for key, k in (
        ("P1_pass", s["P1_pass"]),
        ("P2_pass", s["P2_pass"]),
        ("P3_pass", s["P3_pass"]),
        ("frr_all", s["frr_all_count"]),
        ("true_frr", s["true_frr_count"]),
        ("upstream_defects_caught_by_stress", s["upstream_defects_caught_by_stress"]),
        ("verifier_false_rejection_semantic_audit", s["classification_counts"].get(
            "verifier_false_rejection_semantic_audit", 0)),
        ("accepted_p3", s["classification_counts"].get("accepted_p3", 0)),
    ):
        out[key] = {
            "count": k,
            "n": s["upstream_targets_total"],
            "ci95": clopper_pearson(k, s["upstream_targets_total"]),
        }
    out["classification_counts"] = s["classification_counts"]
    return out


def audit_table3(table3: dict[str, Any]) -> dict[str, Any]:
    arms = table3["arms"]
    arm_rates: dict[str, Any] = {}
    target_sets: dict[str, dict[str, bool]] = {}
    for name in ("q_legacy", "q_investigator", "d_legacy"):
        a = arms[name]
        n = int(a["targets_completed"])
        k = int(a["targets_strict_verified"])
        arm_rates[name] = {
            "model": a["model"],
            "generator": a["generator"],
            "strict_verified": k,
            "targets_completed": n,
            "rate": round(k / n, 6),
            "ci95": clopper_pearson(k, n),
            "total_tokens_settled": int(a["total_tokens_settled"]),
            "avg_tokens_per_target": float(a["avg_tokens_per_target"]),
            "tokens_per_strict_verified_target": (
                round(a["total_tokens_settled"] / k, 1) if k else None
            ),
            "avg_elapsed_seconds_per_target": float(a["avg_elapsed_seconds_per_target"]),
            "pending_reconciliation": int(a["pending_reconciliation"]),
        }
        target_sets[name] = {
            str(e["target_id"]): bool(e["strict_verified"]) for e in a["entries"]
        }
    paired: dict[str, Any] = {}
    for left, right in (
        ("q_legacy", "q_investigator"),
        ("q_legacy", "d_legacy"),
        ("q_investigator", "d_legacy"),
    ):
        common = sorted(set(target_sets[left]) & set(target_sets[right]))
        left_only = sum(
            1 for t in common if target_sets[left][t] and not target_sets[right][t])
        right_only = sum(
            1 for t in common if target_sets[right][t] and not target_sets[left][t])
        paired[f"{left}__vs__{right}"] = {
            "common_targets": common,
            "left_only_strict": left_only,
            "right_only_strict": right_only,
            "mcnemar_exact_p_two_sided": exact_mcnemar(left_only, right_only),
        }
    cost_ratios = {
        "q_investigator_vs_q_legacy_avg_tokens_per_target": round(
            arm_rates["q_investigator"]["avg_tokens_per_target"]
            / arm_rates["q_legacy"]["avg_tokens_per_target"], 4),
        "q_investigator_vs_q_legacy_tokens_per_strict_target": round(
            arm_rates["q_investigator"]["tokens_per_strict_verified_target"]
            / arm_rates["q_legacy"]["tokens_per_strict_verified_target"], 4),
        "q_investigator_vs_d_legacy_tokens_per_strict_target": round(
            arm_rates["q_investigator"]["tokens_per_strict_verified_target"]
            / arm_rates["d_legacy"]["tokens_per_strict_verified_target"], 4),
    }
    return {
        "arm_rates": arm_rates,
        "paired_comparisons": paired,
        "cost_ratios": cost_ratios,
        "historical_control_note": (
            "D-Investigator is not a new stage-3 arm; historical control remains "
            "patch-level 22/77 P3 and must not be pooled into paired tests."
        ),
    }


def audit_table4(table4: dict[str, Any]) -> dict[str, Any]:
    primary: dict[str, Any] = {}
    raw_p: dict[str, float] = {}
    for subset in ("fresh12", "all40"):
        models = table4["subsets"][subset]["models"]
        for model_name, model in models.items():
            ag = model["seed_aggregate"]
            maj = ag.get("seed_majority_mcnemar_at_k5", {})
            p_value = float(maj.get("p_value", 1.0))
            key = f"{subset}::{model_name}"
            raw_p[key] = p_value
            primary[key] = {
                "at_k5_mean": ag["at_k5_recall"]["mean"],
                "at_k5_std": ag["at_k5_recall"]["std"],
                "precision5_mean": ag["precision_at5"]["mean"],
                "mrr_mean": ag["mrr"]["mean"],
                "tau_across_seeds_mean": ag["kendall_tau_across_seeds"]["mean"],
                "tau_across_seeds_std": ag["kendall_tau_across_seeds"]["std"],
                "mcnemar_majority_p": p_value,
                "bootstrap_95ci_delta_at_k5": ag.get("bootstrap_95ci_delta_at_k5"),
                "bootstrap_95ci_delta_precision_at5": ag.get(
                    "bootstrap_95ci_delta_precision_at5"),
                "bootstrap_95ci_delta_mrr": ag.get("bootstrap_95ci_delta_mrr"),
                "calls_ok": ag.get("calls_ok"),
            }
    adjusted = holm_adjust(raw_p)
    for key in primary:
        primary[key]["mcnemar_family_holm_p"] = adjusted[key]
    return {
        "primary_model_subset_tests": primary,
        "family_size": len(raw_p),
        "correction": "Holm-Bonferroni across 2 subsets x 2 available models",
        "unavailable_models": sorted({
            str(m) for subset in table4["subsets"].values()
            for m in (subset.get("unavailable_models") or {})
        }),
        "verdict": (
            "No primary model-subset test is significant after Holm correction; "
            "position sensitivity remains (tau 0.43-0.64), so Table 4 must be "
            "reported as a negative/boundary result."
        ),
    }


def build_audit(artifacts_root: Path) -> dict[str, Any]:
    table1 = json.loads(
        (artifacts_root / "stage2_measurement/table1_protocols.json").read_text("utf-8"))
    table2 = json.loads(
        (artifacts_root / "stage2_measurement/table2_upstream_frr.json").read_text("utf-8"))
    table3 = json.loads(
        (artifacts_root / "stage3_cross_model/table3_cross_model.json").read_text("utf-8"))
    table4 = json.loads(
        (artifacts_root / "stage4_adjudicator_transfer/table4_cross_model_adjudicator.json")
        .read_text("utf-8"))
    totals1 = table1["totals"]
    n1 = int(totals1["total_unique_patches"])
    table1_out = {
        "P1_pass": {"count": totals1["P1_pass"], "n": n1,
                    "ci95_patch_binomial": clopper_pearson(totals1["P1_pass"], n1)},
        "P2_pass": {"count": totals1["P2_pass"], "n": n1,
                    "ci95_patch_binomial": clopper_pearson(totals1["P2_pass"], n1)},
        "P3_pass": {"count": totals1["P3_pass"], "n": n1,
                    "ci95_patch_binomial": clopper_pearson(totals1["P3_pass"], n1)},
        "P1_false_accept_gap_conditional": {
            "count": totals1["P1_pass"] - totals1["P3_pass"],
            "n": totals1["P1_pass"],
            "ci95": clopper_pearson(totals1["P1_pass"] - totals1["P3_pass"],
                                    totals1["P1_pass"]),
        },
        "P2_to_P3_extra_interception": {
            "count": totals1["P2_pass"] - totals1["P3_pass"],
            "n": totals1["P2_pass"],
            "ci95": clopper_pearson(totals1["P2_pass"] - totals1["P3_pass"],
                                    totals1["P2_pass"]),
        },
        "cluster_bootstrap": cluster_bootstrap_table1(table1),
        "bucket_counts": totals1["bucket_counts"],
        "target_count": len(table1["by_target"]),
        "per_target_patch_range": {
            "min": min(v["total_unique_patches"] for v in table1["by_target"].values()),
            "max": max(v["total_unique_patches"] for v in table1["by_target"].values()),
        },
    }
    return {
        "schema": "overnight-v6-top-venue-statistical-audit/1",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "inputs": {
            "table1": str((artifacts_root / "stage2_measurement/table1_protocols.json")
                          .relative_to(REPO_ROOT)).replace("\\", "/"),
            "table2": str((artifacts_root / "stage2_measurement/table2_upstream_frr.json")
                          .relative_to(REPO_ROOT)).replace("\\", "/"),
            "table3": str((artifacts_root / "stage3_cross_model/table3_cross_model.json")
                          .relative_to(REPO_ROOT)).replace("\\", "/"),
            "table4": str((artifacts_root / "stage4_adjudicator_transfer/"
                           "table4_cross_model_adjudicator.json")
                          .relative_to(REPO_ROOT)).replace("\\", "/"),
        },
        "table1": table1_out,
        "table2": audit_table2(table2),
        "table3": audit_table3(table3),
        "table4": audit_table4(table4),
        "power_planning": power_planning(),
        "limitations": [
            "Table 1 target-cluster bootstrap uses 10 targets; intervals are wide and "
            "cannot substitute for a pre-registered held-out target set.",
            "Table 2 confidence intervals at n=10 are wide; FRR point estimates are "
            "hypothesis-generating, not precise population estimates.",
            "Table 3 paired McNemar tests have only 6 targets and low power.",
            "Table 4 has only 2 available models; deepseek-v4.1-flash is unavailable "
            "after bounded calibration and was not imputed.",
            "Human adjudication of P1/P2/P3 and false-reject/false-accept labels "
            "remains pending; no artificial gold labels were generated.",
        ],
    }


def render_markdown(audit: dict[str, Any]) -> str:
    t1 = audit["table1"]
    t2 = audit["table2"]
    t3 = audit["table3"]
    t4 = audit["table4"]
    power = audit["power_planning"]
    lines: list[str] = []
    lines.append("# Statistical Audit and Power Planning (Overnight V6)\n")
    lines.append(f"- Generated: `{audit['generated_at']}`")
    lines.append("- Scope: zero-token secondary analysis of existing JSON artifacts; "
                 "does not replace human adjudication or a locked held-out study.\n")
    lines.append("## 1. Table 1 — exact and target-cluster intervals\n")
    lines.append("| estimand | count / n | patch-level exact 95% CI | target-cluster bootstrap 95% CI |")
    lines.append("|---|---:|---|---|")
    for label, key in (
        ("P1 pass", "P1_pass"), ("P2 pass", "P2_pass"), ("P3 pass", "P3_pass"),
    ):
        row = t1[key]
        cl = t1["cluster_bootstrap"][key.replace("_pass", "_rate")]
        lines.append(
            f"| {label} | {row['count']}/{row['n']} | "
            f"[{row['ci95_patch_binomial'][0]:.4f}, {row['ci95_patch_binomial'][1]:.4f}] | "
            f"[{cl['ci95'][0]:.4f}, {cl['ci95'][1]:.4f}] |")
    gap = t1["P1_false_accept_gap_conditional"]
    gap_c = t1["cluster_bootstrap"]["gap_conditional_p1"]
    lines.append(
        f"| P1 false acceptance `(P1-P3)/P1` | {gap['count']}/{gap['n']} | "
        f"[{gap['ci95'][0]:.4f}, {gap['ci95'][1]:.4f}] | "
        f"[{gap_c['ci95'][0]:.4f}, {gap_c['ci95'][1]:.4f}] |")
    p23 = t1["P2_to_P3_extra_interception"]
    lines.append(
        f"| P2→P3 extra interception | {p23['count']}/{p23['n']} | "
        f"[{p23['ci95'][0]:.4f}, {p23['ci95'][1]:.4f}] | — |")
    lines.append(
        f"\n- Target cluster design effect for P1 rate: "
        f"`{t1['cluster_bootstrap']['design_effect_p1_bootstrap_vs_srs']:.2f}` "
        f"(bootstrap SE `{t1['cluster_bootstrap']['bootstrap_se_p1']:.4f}` vs "
        f"SRS SE `{t1['cluster_bootstrap']['srs_binomial_se_p1']:.4f}`). "
        "Because only 10 targets exist, report target-level cluster intervals alongside "
        "patch-level counts.\n")

    lines.append("## 2. Table 2 — upstream FRR precision\n")
    lines.append("| estimand | count / n | exact 95% CI |")
    lines.append("|---|---:|---|")
    for label, key in (
        ("P1 pass", "P1_pass"), ("P2 pass", "P2_pass"), ("P3 pass", "P3_pass"),
        ("FRR_all", "frr_all"), ("True FRR", "true_frr"),
        ("accepted_p3", "accepted_p3"),
        ("verifier_false_rejection (semantic audit)",
         "verifier_false_rejection_semantic_audit"),
        ("upstream defect caught by stress", "upstream_defects_caught_by_stress"),
    ):
        row = t2[key]
        lines.append(
            f"| {label} | {row['count']}/{row['n']} | "
            f"[{row['ci95'][0]:.4f}, {row['ci95'][1]:.4f}] |")
    lines.append("\n- n=10 yields wide exact intervals; the 40% True FRR point estimate "
                 "must not be quoted as a precise population rate.\n")

    lines.append("## 3. Table 3 — arm intervals, paired exact tests, cost\n")
    lines.append("| arm | strict / completed | exact 95% CI | avg tokens/target | tokens / strict target |")
    lines.append("|---|---:|---|---:|---:|")
    for name in ("q_legacy", "q_investigator", "d_legacy"):
        a = t3["arm_rates"][name]
        lines.append(
            f"| `{name}` | {a['strict_verified']}/{a['targets_completed']} | "
            f"[{a['ci95'][0]:.4f}, {a['ci95'][1]:.4f}] | "
            f"{a['avg_tokens_per_target']:,.1f} | "
            f"{a['tokens_per_strict_verified_target']:,.0f} |")
    lines.append("")
    lines.append("| paired comparison | left-only | right-only | exact McNemar p |")
    lines.append("|---|---:|---:|---:|")
    for key, p in t3["paired_comparisons"].items():
        lines.append(
            f"| `{key}` | {p['left_only_strict']} | {p['right_only_strict']} | "
            f"{p['mcnemar_exact_p_two_sided']:.4f} |")
    lines.append(
        f"\n- 4/6 vs 1/6 is **not** statistically significant under a paired exact test "
        f"(p=0.25); treat Table 3 as directional evidence. "
        f"Q-Investigator costs `{t3['cost_ratios']['q_investigator_vs_q_legacy_avg_tokens_per_target']:.2f}x` "
        "per target and `"
        f"{t3['cost_ratios']['q_investigator_vs_q_legacy_tokens_per_strict_target']:.2f}x` "
        "per strict target versus Q-Legacy.\n")

    lines.append("## 4. Table 4 — family-wise correction\n")
    lines.append("| subset::model | at_k@5 mean (std) | tau (std) | McNemar p | Holm-adjusted p |")
    lines.append("|---|---:|---:|---:|---:|")
    for key, row in t4["primary_model_subset_tests"].items():
        lines.append(
            f"| `{key}` | {row['at_k5_mean']:.4f} ({row['at_k5_std']:.4f}) | "
            f"{row['tau_across_seeds_mean']:.3f} ({row['tau_across_seeds_std']:.3f}) | "
            f"{row['mcnemar_majority_p']:.4f} | {row['mcnemar_family_holm_p']:.4f} |")
    lines.append(f"\n- {t4['verdict']}")
    lines.append(f"- Unavailable models: {', '.join(t4['unavailable_models']) or 'none'}.\n")

    lines.append("## 5. Planning-only power and precision calculations\n")
    lines.append("Baseline `all40` at_k@5 = 32.5%; exact two-sided binomial tests at alpha=0.05:\n")
    lines.append("| alternative at_k@5 | n for 80% power | power at n=12 | n=40 | n=100 |")
    lines.append("|---:|---:|---:|---:|---:|")
    for key, row in power["paired_rerank_power"].items():
        pby = row["power_by_n"]
        lines.append(
            f"| {key} | {row['n_to_80pct_power']} | {pby['12']:.3f} | "
            f"{pby['40']:.3f} | {pby['100']:.3f} |")
    lines.append("")
    lines.append("FRR precision if true p≈0.4 (Clopper-Pearson exact 95% CI):\n")
    lines.append("| n | k/n | 95% CI | half-width |")
    lines.append("|---|---:|---|---:|")
    for n, row in power["frr_precision_at_p0_0_4"].items():
        lines.append(
            f"| {n} | {row['observed_fraction']} | "
            f"[{row['ci95'][0]:.4f}, {row['ci95'][1]:.4f}] | {row['half_width']:.4f} |")
    lines.append(
        f"\n- Planning note: n≈`{power['frr_n_for_half_width_le_0_10']}` upstream true "
        "patches are needed for a ±10pp half-width at p≈0.4 (before any clustering "
        "inflation); current n=10 is a pilot calibration.\n")
    lines.append("## 6. Limitations\n")
    for item in audit["limitations"]:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-root", type=Path, default=DEFAULT_ARTIFACTS_ROOT)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()
    audit = build_audit(args.artifacts_root)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "statistical_audit.json"
    md_path = args.out_dir / "statistical_audit.md"
    json_path.write_text(json.dumps(audit, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    md_path.write_text(render_markdown(audit), encoding="utf-8")
    print(json.dumps({
        "json": str(json_path),
        "md": str(md_path),
        "table3_paired_p": audit["table3"]["paired_comparisons"],
        "table1_cluster_gap": audit["table1"]["cluster_bootstrap"][
            "gap_conditional_p1"]["ci95"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())