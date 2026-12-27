"""Human-adjudication workbook and agreement analysis for Overnight V6.

The existing blinded packet (30 cases) is a pilot gold-standard instrument. This
module creates blank rater workbooks, validates ratings, computes inter-rater
agreement (Cohen's/Fleiss' kappa), forms a consensus label, and compares it to
the automated P1/P3 protocol verdicts. It never fabricates ratings: when no
rating CSV files are supplied, analysis reports ``awaiting_ratings``.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path
from typing import Any

from scipy.stats import beta

ALLOWED_LABELS = (
    "true_fix",
    "incomplete_bandaid",
    "functional_breakage",
    "wrong_or_regression",
)
CONFIDENCE_LEVELS = ("low", "medium", "high")
WORKBOOK_COLUMNS = ("audit_id", "label", "confidence", "reason")
ADJUDICATION_COLUMNS = ("audit_id", "adjudicated_label", "adjudication_reason")


def load_key(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "human-audit-key/1":
        raise ValueError(f"unexpected key schema: {data.get('schema')}")
    return data


def write_workbooks(key: dict[str, Any], out_dir: Path) -> dict[str, str]:
    """Write blank rater and adjudication templates derived only from audit IDs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    audit_ids = [c["audit_id"] for c in key["cases"]]
    workbook = out_dir / "annotation_workbook.csv"
    with workbook.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(WORKBOOK_COLUMNS))
        writer.writeheader()
        for aid in audit_ids:
            writer.writerow({
                "audit_id": aid,
                "label": "",
                "confidence": "",
                "reason": "",
            })
    adjudication = out_dir / "adjudication_template.csv"
    with adjudication.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(ADJUDICATION_COLUMNS))
        writer.writeheader()
        for aid in audit_ids:
            writer.writerow({
                "audit_id": aid,
                "adjudicated_label": "",
                "adjudication_reason": "",
            })
    template = out_dir / "rating_schema.json"
    template.write_text(json.dumps({
        "schema": "human-rating-schema/1",
        "ratings_csv_columns": list(WORKBOOK_COLUMNS),
        "allowed_labels": list(ALLOWED_LABELS),
        "confidence_levels": list(CONFIDENCE_LEVELS),
        "instructions": (
            "Copy annotation_workbook.csv to rater1.csv / rater2.csv; fill one "
            "label and one confidence per audit_id. Do not open "
            "human_audit_packet_key.json before ratings are frozen."
        ),
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "workbook": str(workbook),
        "adjudication_template": str(adjudication),
        "rating_schema": str(template),
        "cases": str(len(audit_ids)),
    }


def load_ratings(path: Path) -> dict[str, dict[str, str]]:
    """Read and validate one rater CSV keyed by audit_id."""
    ratings: dict[str, dict[str, str]] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = [c for c in WORKBOOK_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path.name}: missing columns {missing}")
        for row in reader:
            aid = str(row.get("audit_id") or "").strip()
            if not aid:
                continue
            if aid in ratings:
                raise ValueError(f"{path.name}: duplicate audit_id {aid}")
            label = str(row.get("label") or "").strip()
            confidence = str(row.get("confidence") or "").strip().lower()
            reason = str(row.get("reason") or "").strip()
            if label not in ALLOWED_LABELS:
                raise ValueError(
                    f"{path.name}: {aid} invalid label {label!r}; "
                    f"allowed={ALLOWED_LABELS}")
            if confidence and confidence not in CONFIDENCE_LEVELS:
                raise ValueError(
                    f"{path.name}: {aid} invalid confidence {confidence!r}")
            ratings[aid] = {
                "label": label,
                "confidence": confidence,
                "reason": reason,
            }
    return ratings


def cohen_kappa(left: list[str], right: list[str]) -> float:
    """Unweighted Cohen's kappa for two equal-length label sequences."""
    if len(left) != len(right):
        raise ValueError("label sequences must have equal length")
    n = len(left)
    if n == 0:
        return float("nan")
    po = sum(1 for a, b in zip(left, right) if a == b) / n
    categories = sorted(set(left) | set(right))
    pe = sum(
        (left.count(c) / n) * (right.count(c) / n) for c in categories)
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if abs(1.0 - po) < 1e-12 else 0.0
    return round((po - pe) / (1.0 - pe), 6)


def fleiss_kappa(ratings_matrix: list[list[str]]) -> float:
    """Fleiss' kappa for N subjects x k raters with fixed k."""
    if not ratings_matrix:
        return float("nan")
    n_subjects = len(ratings_matrix)
    n_raters = len(ratings_matrix[0])
    if n_raters < 2 or any(len(r) != n_raters for r in ratings_matrix):
        return float("nan")
    categories = sorted({label for row in ratings_matrix for label in row})
    p_i = []
    for row in ratings_matrix:
        counts = Counter(row)
        sum_sq = sum(counts.get(c, 0) ** 2 for c in categories)
        p_i.append((sum_sq - n_raters) / (n_raters * (n_raters - 1)))
    p_bar = sum(p_i) / n_subjects
    totals = Counter(label for row in ratings_matrix for label in row)
    total_ratings = n_subjects * n_raters
    p_e = sum((totals.get(c, 0) / total_ratings) ** 2 for c in categories)
    if abs(1.0 - p_e) < 1e-12:
        return 1.0 if abs(1.0 - p_bar) < 1e-12 else 0.0
    return round((p_bar - p_e) / (1.0 - p_e), 6)


def consensus_label(labels: list[str]) -> str:
    """Majority consensus if strictly > half, else adjudication required."""
    if not labels:
        return "UNRESOLVED_ADJUDICATION_REQUIRED"
    counts = Counter(labels)
    label, count = counts.most_common(1)[0]
    if count * 2 > len(labels):
        return label
    return "UNRESOLVED_ADJUDICATION_REQUIRED"


def _clopper_pearson(k: int, n: int, alpha: float = 0.05) -> list[float | None]:
    if n <= 0:
        return [None, None]
    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return [round(lo, 6), round(hi, 6)]


def _rate_block(k: int, n: int) -> dict[str, Any]:
    return {"count": k, "n": n, "rate": round(k / n, 6) if n else None,
            "ci95": _clopper_pearson(k, n) if n else [None, None]}


def analyze_ratings(
    key: dict[str, Any], ratings_by_rater: dict[str, dict[str, dict[str, str]]]
) -> dict[str, Any]:
    """Analyze >=1 rater CSVs against the blind key without inventing labels."""
    audit_ids = [c["audit_id"] for c in key["cases"]]
    if not ratings_by_rater:
        return {
            "schema": "overnight-v6-annotation-analysis/1",
            "status": "awaiting_ratings",
            "required_cases": len(audit_ids),
            "message": (
                "No rating CSV supplied. Fill annotation_workbook.csv with at least "
                "two independent blind raters and rerun; no labels were fabricated."
            ),
        }
    missing_by_rater = {
        rater: sorted(set(audit_ids) - set(rows))
        for rater, rows in ratings_by_rater.items()
    }
    missing_by_rater = {k: v for k, v in missing_by_rater.items() if v}
    if missing_by_rater:
        raise ValueError(f"ratings missing audit IDs: {missing_by_rater}")
    extra_by_rater = {
        rater: sorted(set(rows) - set(audit_ids))
        for rater, rows in ratings_by_rater.items()
    }
    extra_by_rater = {k: v for k, v in extra_by_rater.items() if v}
    if extra_by_rater:
        raise ValueError(f"ratings contain unknown audit IDs: {extra_by_rater}")

    raters = sorted(ratings_by_rater)
    per_rater_counts = {
        rater: {
            "label_counts": dict(Counter(rows[aid]["label"] for aid in audit_ids)),
            "confidence_counts": dict(Counter(
                rows[aid]["confidence"] or "unspecified" for aid in audit_ids)),
        }
        for rater, rows in ratings_by_rater.items()
    }
    pairwise = {}
    for left, right in combinations(raters, 2):
        pairwise[f"{left}__vs__{right}"] = {
            "cohen_kappa": cohen_kappa(
                [ratings_by_rater[left][aid]["label"] for aid in audit_ids],
                [ratings_by_rater[right][aid]["label"] for aid in audit_ids],
            ),
            "exact_agreement": round(sum(
                1 for aid in audit_ids
                if ratings_by_rater[left][aid]["label"]
                == ratings_by_rater[right][aid]["label"]) / len(audit_ids), 6),
        }
    matrix = [
        [ratings_by_rater[r][aid]["label"] for r in raters]
        for aid in audit_ids
    ]
    consensus = {
        aid: consensus_label([ratings_by_rater[r][aid]["label"] for r in raters])
        for aid in audit_ids
    }
    key_by_id = {c["audit_id"]: c for c in key["cases"]}
    confusion = {
        "gold_true_fix_vs_p3": Counter(),
        "gold_true_fix_vs_p1": Counter(),
        "gold_label_by_protocol_group": Counter(),
    }
    for aid in audit_ids:
        label = consensus[aid]
        if label == "UNRESOLVED_ADJUDICATION_REQUIRED":
            continue
        case = key_by_id[aid]
        protocols = case.get("protocols") or {}
        p1 = bool(protocols.get("P1_poc_only"))
        p3 = bool(protocols.get("P3_full_trusted_gate"))
        is_true = label == "true_fix"
        confusion["gold_true_fix_vs_p3"][f"gold_{'true' if is_true else 'non'}_p3_{p3}"] += 1
        confusion["gold_true_fix_vs_p1"][f"gold_{'true' if is_true else 'non'}_p1_{p1}"] += 1
        confusion["gold_label_by_protocol_group"][
            f"{case.get('selection_group', 'unknown')}::{label}"] += 1

    resolved = [aid for aid in audit_ids
                if consensus[aid] != "UNRESOLVED_ADJUDICATION_REQUIRED"]
    gold_true = [aid for aid in resolved if consensus[aid] == "true_fix"]
    gold_non = [aid for aid in resolved if consensus[aid] != "true_fix"]
    p1_pass_non = [aid for aid in gold_non
                   if bool((key_by_id[aid].get("protocols") or {}).get("P1_poc_only"))]
    p3_reject_true = [aid for aid in gold_true
                      if not bool((key_by_id[aid].get("protocols") or {}).get(
                          "P3_full_trusted_gate"))]
    p3_pass_non = [aid for aid in gold_non
                   if bool((key_by_id[aid].get("protocols") or {}).get(
                       "P3_full_trusted_gate"))]
    return {
        "schema": "overnight-v6-annotation-analysis/1",
        "status": "analyzed",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "n_cases": len(audit_ids),
        "raters": raters,
        "per_rater_counts": per_rater_counts,
        "pairwise_agreement": pairwise,
        "fleiss_kappa": fleiss_kappa(matrix) if len(raters) >= 2 else None,
        "consensus": {
            "label_counts": dict(Counter(consensus.values())),
            "unresolved_cases": [aid for aid in audit_ids
                                 if consensus[aid] == "UNRESOLVED_ADJUDICATION_REQUIRED"],
            "per_case": consensus,
        },
        "gold_vs_protocols": {
            "resolved_cases": len(resolved),
            "gold_true_fix": len(gold_true),
            "gold_non_true_fix": len(gold_non),
            "p1_false_accepts_on_gold_non_fix": _rate_block(
                len(p1_pass_non), len(gold_non)),
            "p3_false_rejections_on_gold_true_fix": _rate_block(
                len(p3_reject_true), len(gold_true)),
            "p3_false_accepts_on_gold_non_fix": _rate_block(
                len(p3_pass_non), len(gold_non)),
            "confusion": {k: dict(v) for k, v in confusion.items()},
        },
        "interpretation_guard": (
            "Agreement labels are only as reliable as the blind rating protocol; "
            "report kappa, unresolved cases, and annotation coverage explicitly."
        ),
    }


def render_analysis_md(result: dict[str, Any]) -> str:
    lines = ["# Human Adjudication Agreement Report\n"]
    if result.get("status") == "awaiting_ratings":
        lines.append(f"- Status: `awaiting_ratings`; required cases = "
                     f"{result['required_cases']}.")
        lines.append(f"- {result['message']}\n")
        return "\n".join(lines)
    lines.append(f"- Cases: `{result['n_cases']}`; raters: `{', '.join(result['raters'])}`")
    lines.append(f"- Fleiss' kappa: `{result['fleiss_kappa']}`\n")
    lines.append("## Pairwise agreement\n")
    for key, val in result["pairwise_agreement"].items():
        lines.append(f"- `{key}`: Cohen's kappa `{val['cohen_kappa']}`, "
                     f"exact agreement `{val['exact_agreement']}`")
    lines.append("\n## Consensus\n")
    lines.append(f"- Label counts: `{result['consensus']['label_counts']}`")
    unresolved = result["consensus"]["unresolved_cases"]
    lines.append(f"- Unresolved adjudication cases ({len(unresolved)}): "
                 f"`{', '.join(unresolved) or 'none'}`\n")
    lines.append("## Gold labels vs automated protocols\n")
    g = result["gold_vs_protocols"]
    lines.append(f"- Gold `true_fix`: {g['gold_true_fix']}; gold non-fix: "
                 f"{g['gold_non_true_fix']} (resolved cases {g['resolved_cases']})")
    for label, key in (
        ("P1 false accepts on gold non-fix", "p1_false_accepts_on_gold_non_fix"),
        ("P3 false rejections on gold true-fix", "p3_false_rejections_on_gold_true_fix"),
        ("P3 false accepts on gold non-fix", "p3_false_accepts_on_gold_non_fix"),
    ):
        row = g[key]
        ci = row["ci95"]
        lines.append(
            f"- {label}: {row['count']}/{row['n']} "
            f"(rate={row['rate']}, exact 95% CI={ci})")
    lines.append(f"\n> {result['interpretation_guard']}\n")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prep = sub.add_parser("prepare")
    prep.add_argument("--key", type=Path, required=True)
    prep.add_argument("--out-dir", type=Path, required=True)
    ana = sub.add_parser("analyze")
    ana.add_argument("--key", type=Path, required=True)
    ana.add_argument("--ratings", type=Path, action="append", default=[])
    ana.add_argument("--out-json", type=Path, required=True)
    ana.add_argument("--out-md", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        key = load_key(args.key)
        print(json.dumps(write_workbooks(key, args.out_dir), ensure_ascii=False, indent=2))
        return 0
    key = load_key(args.key)
    ratings = {path.stem: load_ratings(path) for path in args.ratings}
    result = analyze_ratings(key, ratings)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
    args.out_md.write_text(render_analysis_md(result), encoding="utf-8")
    print(json.dumps({
        "status": result.get("status"),
        "json": str(args.out_json),
        "md": str(args.out_md),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())