"""Train the frozen linear reranker for VulnGym localization candidates.

The runtime reranker (:mod:`vulnagent.research.candidate_reranker`) only sees
structure. This script is the *only* place that reads ground truth, and it is
strictly offline:

* inputs are already-produced run directories (``findings.jsonl`` plus the
  official ``evaluate/eval_report.json`` that carries ``matched_report_ids``),
* cross-validation is **GroupKFold by repository**, so a model is never scored
  on a repo it trained on,
* the emitted config records the dataset hash, the fold metrics, and which
  features the offline records could not supply (those are zero-filled at
  runtime and cannot create a spurious bonus).

Usage::

    .\\.venv\\Scripts\\python.exe experiments\\train_vulngym_reranker.py `
        --run artifacts/course_exam_v2/<run-a> `
        --run artifacts/course_exam_v2/<run-b> `
        --out configs/reranker/vulngym_linear_v1.json `

Nothing here contacts a model or a container.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

from vulnagent.research.candidate_reranker import (
    FEATURE_NAMES,
    RERANKER_SCHEMA,
    features_from_candidate,
    sigmoid,
)

K_FOR_ACCEPTANCE = 5


def load_run(run_dir: Path) -> list[dict]:
    """Return per-candidate rows: features + label + group, in emit order."""
    findings_path = run_dir / "findings.jsonl"
    report_path = run_dir / "evaluate" / "eval_report.json"
    if not findings_path.is_file() or not report_path.is_file():
        raise FileNotFoundError(f"{run_dir} lacks findings.jsonl or eval_report.json")
    findings = [json.loads(line) for line in
                findings_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    details = report.get("findings") or []
    rows: list[dict] = []
    for detail in details:
        index = detail.get("index")
        if not isinstance(index, int) or not 0 <= index < len(findings):
            continue
        finding = findings[index]
        candidate = {
            "origin": finding.get("origin"),
            "entry_file": (finding.get("entry_point") or {}).get("file"),
            "sink_file": (finding.get("critical_operation") or {}).get("file"),
            "sources": [finding.get("origin") or ""],
            "graph_supported": False,
            "ranks": {},
        }
        features = features_from_candidate(candidate)
        repo = str(detail.get("repo_url") or finding.get("repo_url") or "")
        group = repo.rstrip("/").rsplit("/", 1)[-1].lower()
        label = 1 if detail.get("matched_report_ids") else 0
        rows.append({
            "group": group,
            "repo_url": repo,
            "label": label,
            "features": features.values,
            "missing": features.missing,
        })
    return rows


def group_folds(groups: list[str], k: int) -> dict[str, int]:
    """Deterministic GroupKFold: sort unique groups, deal round-robin."""
    unique = sorted(set(groups))
    return {group: index % k for index, group in enumerate(unique)}


def standardize(rows: list[dict]) -> tuple[dict[str, float], dict[str, float]]:
    means: dict[str, float] = {}
    stds: dict[str, float] = {}
    for name in FEATURE_NAMES:
        values = [float(row["features"].get(name, 0.0)) for row in rows]
        mean = sum(values) / len(values) if values else 0.0
        var = sum((v - mean) ** 2 for v in values) / len(values) if values else 0.0
        means[name] = mean
        stds[name] = math.sqrt(var) or 1.0
    return means, stds


def vector(row: dict, means: dict[str, float], stds: dict[str, float]) -> list[float]:
    return [
        (float(row["features"].get(name, means[name])) - means[name]) / stds[name]
        for name in FEATURE_NAMES
    ]


def fit_logistic(
    rows: list[dict],
    *,
    epochs: int = 400,
    lr: float = 0.15,
    l2: float = 0.01,
) -> tuple[list[float], float, dict[str, float], dict[str, float]]:
    means, stds = standardize(rows)
    weights = [0.0] * len(FEATURE_NAMES)
    intercept = 0.0
    xs = [vector(row, means, stds) for row in rows]
    ys = [int(row["label"]) for row in rows]
    for _ in range(epochs):
        grad = [0.0] * len(weights)
        grad_b = 0.0
        for x, y in zip(xs, ys):
            z = intercept + sum(w * v for w, v in zip(weights, x))
            error = sigmoid(z) - y
            grad_b += error
            for i, value in enumerate(x):
                grad[i] += error * value
        n = max(1, len(xs))
        intercept -= lr * grad_b / n
        for i in range(len(weights)):
            weights[i] -= lr * (grad[i] / n + l2 * weights[i])
    return weights, intercept, means, stds


def evaluate_fold(
    rows: list[dict],
    weights: list[float],
    intercept: float,
    means: dict[str, float],
    stds: dict[str, float],
) -> dict[str, float]:
    by_group: dict[str, list[tuple[float, int, str]]] = defaultdict(list)
    for row in rows:
        x = vector(row, means, stds)
        score = intercept + sum(w * v for w, v in zip(weights, x))
        by_group[row["group"]].append((score, int(row["label"]), row.get("repo_url", "")))
    hits_at_k = 0
    precision_num = 0
    precision_den = 0
    possible_at_k = 0
    possible_all = 0
    for group, items in by_group.items():
        items.sort(key=lambda t: -t[0])
        top = items[:K_FOR_ACCEPTANCE]
        has_hit = any(label for _, label, _ in top)
        hits_at_k += int(has_hit)
        precision_num += sum(1 for _, label, _ in top if label)
        precision_den += len(top)
        possible_at_k += int(any(label for _, label, _ in top))
        possible_all += int(any(label for _, label, _ in items))
    return {
        "groups": len(by_group),
        "hit_rate_at_k": hits_at_k / len(by_group) if by_group else 0.0,
        "precision_at_k": precision_num / precision_den if precision_den else 0.0,
        "recall_at_k_vs_possible_hits": (
            possible_at_k / possible_all if possible_all else 0.0),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="append", default=[],
                       help="VulnGym run directory (repeatable)")
    parser.add_argument("--out", default="configs/reranker/vulngym_linear_v1.json")
    parser.add_argument("--folds", type=int, default=5)
    args = parser.parse_args(argv)
    if not args.run:
        parser.error("at least one --run is required")

    rows: list[dict] = []
    for run in args.run:
        loaded = load_run(Path(run))
        rows.extend(loaded)
        print(f"[data] {run}: {len(loaded)} candidates, "
              f"{sum(r['label'] for r in loaded)} positives")
    if not rows:
        print("no labelled candidates found", file=sys.stderr)
        return 2
    if len({r["label"] for r in rows}) < 2:
        print("dataset has only one class; refusing to train", file=sys.stderr)
        return 2

    fold_of = group_folds([r["group"] for r in rows], args.folds)
    fold_metrics: list[dict[str, float]] = []
    for fold in range(args.folds):
        train = [r for r in rows if fold_of[r["group"]] != fold]
        test = [r for r in rows if fold_of[r["group"]] == fold]
        if not train or not test:
            continue
        weights, intercept, means, stds = fit_logistic(train)
        metrics = evaluate_fold(test, weights, intercept, means, stds)
        metrics["fold"] = fold
        fold_metrics.append(metrics)
        print(f"[fold {fold}] {metrics}")

    weights, intercept, means, stds = fit_logistic(rows)
    missing_counts: dict[str, int] = defaultdict(int)
    for row in rows:
        for name in row["missing"]:
            missing_counts[name] += 1
    dataset_hash = hashlib.sha256(
        json.dumps(sorted((r["group"], r["label"]) for r in rows)).encode()
    ).hexdigest()

    def _mean(key: str) -> float:
        if not fold_metrics:
            return 0.0
        return round(sum(m[key] for m in fold_metrics) / len(fold_metrics), 6)

    config = {
        "schema": RERANKER_SCHEMA,
        "version": "vulngym_linear_v1",
        "feature_names": list(FEATURE_NAMES),
        "weights": {name: round(w, 6) for name, w in zip(FEATURE_NAMES, weights)},
        "intercept": round(intercept, 6),
        "normalization": {
            name: {"mean": round(means[name], 6), "std": round(stds[name], 6)}
            for name in FEATURE_NAMES
        },
        "training": {
            "dataset_sha256": dataset_hash,
            "n_candidates": len(rows),
            "n_positives": sum(r["label"] for r in rows),
            "n_groups": len({r["group"] for r in rows}),
            "cv": f"GroupKFold({args.folds}) by repository",
            "runs": [str(Path(r).resolve()) for r in args.run],
            "folds": fold_metrics,
            "metrics_mean": {
                "hit_rate_at_5": _mean("hit_rate_at_k"),
                "precision_at_5": _mean("precision_at_k"),
                "recall_at_5_vs_possible_hits": _mean("recall_at_k_vs_possible_hits"),
            },
            "offline_missing_feature_counts": dict(missing_counts),
            "notes": (
                "Offline records carry only origin/paths; route_slice_tier, "
                "unguarded_signal, sink_risk, rrf_score and snap_distance come "
                "from the live adapter at inference time and were therefore "
                "trained at their neutral value. Metrics are computed per "
                "repository group on held-out folds."
            ),
        },
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(config, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(f"[out] {out_path}  metrics={config['training']['metrics_mean']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())