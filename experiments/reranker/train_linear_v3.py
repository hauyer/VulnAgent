"""Train `vulngym_linear_v3` on conquest batches and hold it out on P6.

Training pool: the 2026-12-11 conquest batches (batch1/2/3).
Held-out pool: the P6 uncovered20 run — disjoint from every conquest batch.

Labels come from the official evaluator's *match* output on our own findings
(``eval_report.*.json`` -> ``findings[i].matched_entry_ids``). They are used to
fit weights and to score the hold-out only; they never influence case
selection or which code the agent reads.

Grouping is by repository, so GroupKFold validation folds contain repos that do
not appear in their training folds.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/course_exam_v2"
P6 = BASE / "2026-12-11-uncovered20-p6-semantic-neural-skeptic"
BATCHES = [BASE / "2026-12-11-conquest-batch1",
           BASE / "2026-12-11-conquest-batch2",
           BASE / "2026-12-11-conquest-batch3"]
BASE_FEATURES = [
    "branch_support", "dual_consensus", "ensemble_consensus", "ast_anchor",
    "graph_mitm", "route_slice_tier", "unguarded_signal", "same_file",
    "snap_distance", "sink_risk", "rrf_score",
]
FEATURES = BASE_FEATURES + ["neural_rerank_score", "heuristic_score"]
OUT_CONFIG = ROOT / "configs/reranker/vulngym_linear_v3.json"
OUT_REPORT = BASE / "2026-12-11-reranker-v3-eval.json"


def _key(row: dict) -> tuple[str, int, str, int]:
    ep = row.get("entry_point") or {}
    co = row.get("critical_operation") or {}
    return (str(ep.get("file") or ""), int(ep.get("line") or 0),
            str(co.get("file") or ""), int(co.get("line") or 0))


def _cand_key(feature: dict) -> tuple[str, int, str, int] | None:
    key = feature.get("key")
    if isinstance(key, list) and len(key) == 4:
        return (str(key[0]), int(key[1] or 0), str(key[2]), int(key[3] or 0))
    return None


def _vector(feature: dict) -> dict[str, float]:
    raw = feature.get("features") or {}
    out = {name: float(raw.get(name) or 0.0) for name in BASE_FEATURES}
    out["neural_rerank_score"] = float(feature.get("neural_rerank_score") or 0.0)
    out["heuristic_score"] = float(feature.get("heuristic_score") or 0.0)
    return out


def load_pool(run_dir: Path) -> list[dict]:
    manifest_path = run_dir / "manifest.json"
    eval_files = sorted((run_dir / "evaluate").glob("eval_report.*.json"))
    findings_path = run_dir / "findings.jsonl"
    if not (manifest_path.is_file() and eval_files and findings_path.is_file()):
        return []
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload = json.loads(eval_files[0].read_text(encoding="utf-8"))
    findings: list[dict] = []
    with findings_path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                findings.append(json.loads(line))

    hit_keys: set[tuple[str, tuple]] = set()
    for row in payload.get("findings") or []:
        if not row.get("matched_entry_ids"):
            continue
        hit_keys.add((str(row.get("repo_url") or ""), _key(row)))

    traces = {}
    for tf in sorted((run_dir / "decision_traces").rglob("*.json")):
        data = json.loads(tf.read_text(encoding="utf-8"))
        if isinstance(data, list) and data:
            traces[data[0].get("report_id")] = data[0]

    # Map each finding to its entry by candidate key, then label by repo.
    repo_of_report = {rid: "" for rid in (manifest.get("per_report") or {})}
    for row in payload.get("findings") or []:
        for rid in row.get("matched_report_ids") or []:
            repo_of_report.setdefault(rid, str(row.get("repo_url") or ""))
    rows: list[dict] = []
    for report_id, info in (manifest.get("per_report") or {}).items():
        trace = traces.get(report_id)
        if not trace:
            continue
        icb = trace.get("interactive_code_browser") or {}
        candidates = icb.get("candidate_features") or []
        key_to_repo = {}
        for finding in findings:
            kk = _key(finding)
            key_to_repo.setdefault(kk, str(finding.get("repo_url") or ""))
        for rank, feature in enumerate(candidates):
            ck = _cand_key(feature)
            repo = key_to_repo.get(ck, "") if ck else ""
            label = 1 if ck and (repo, ck) in hit_keys else 0
            rows.append({
                "run": run_dir.name,
                "report_id": report_id,
                "project": str(info.get("project") or report_id),
                "repo_url": repo or str(info.get("project") or ""),
                "order": rank,
                "label": label,
                "features": _vector(feature),
            })
    return rows


def matrix(rows: list[dict], names: list[str]) -> tuple[np.ndarray, np.ndarray]:
    x = np.array([[row["features"][n] for n in names] for row in rows], dtype=float)
    y = np.array([row["label"] for row in rows], dtype=float)
    return x, y


def fit_logistic(x: np.ndarray, y: np.ndarray, l2: float = 1.0,
                 epochs: int = 4000, lr: float = 0.1) -> tuple[np.ndarray, float, np.ndarray, np.ndarray]:
    mean = x.mean(axis=0)
    std = x.std(axis=0)
    std[std == 0] = 1.0
    xs = (x - mean) / std
    w = np.zeros(xs.shape[1])
    b = 0.0
    n = len(y)
    for _ in range(epochs):
        logits = xs @ w + b
        pred = 1.0 / (1.0 + np.exp(-np.clip(logits, -30, 30)))
        grad_w = xs.T @ (pred - y) / n + l2 * w / n
        grad_b = float(np.mean(pred - y))
        w -= lr * grad_w
        b -= lr * grad_b
    return w, b, mean, std


def score(rows: list[dict], w, b, mean, std, names: list[str]) -> np.ndarray:
    x = np.array([[row["features"][n] for n in names] for row in rows], dtype=float)
    return ((x - mean) / std) @ w + b


def rank_metrics(rows: list[dict], values: np.ndarray, k: int = 5) -> dict:
    by_repo: dict[str, list[int]] = {}
    for i, row in enumerate(rows):
        by_repo.setdefault(row["repo_url"] or row["project"], []).append(i)
    hits, precisions, recalls = [], [], []
    for _, idxs in by_repo.items():
        idxs.sort(key=lambda i: -values[i])
        top = idxs[:k]
        pos_top = sum(rows[i]["label"] for i in top)
        pos_all = sum(rows[i]["label"] for i in idxs)
        if pos_all == 0:
            continue
        hits.append(1.0 if pos_top else 0.0)
        precisions.append(pos_top / max(1, len(top)))
        recalls.append(pos_top / pos_all)
    if not hits:
        return {"groups": 0}
    return {
        "groups": len(hits),
        "hit_at_5": round(float(np.mean(hits)), 4),
        "precision_at_5": round(float(np.mean(precisions)), 4),
        "recall_vs_possible": round(float(np.mean(recalls)), 4),
    }


def group_folds(rows: list[dict], k: int = 5) -> list[list[int]]:
    repos = sorted({row["repo_url"] or row["project"] for row in rows})
    folds: list[list[int]] = [[] for _ in range(k)]
    for i, repo in enumerate(repos):
        folds[i % k].append(repo)
    out = []
    for fold in folds:
        out.append([i for i, row in enumerate(rows)
                    if (row["repo_url"] or row["project"]) in fold])
    return out


def main() -> int:
    train_rows: list[dict] = []
    for run_dir in BATCHES:
        if run_dir.is_dir():
            train_rows.extend(load_pool(run_dir))
    holdout_rows = load_pool(P6) if P6.is_dir() else []
    positives = sum(row["label"] for row in train_rows)
    print(f"train rows={len(train_rows)} positives={positives} "
          f"repos={len({r['repo_url'] for r in train_rows})} "
          f"holdout rows={len(holdout_rows)} "
          f"positives={sum(r['label'] for r in holdout_rows)}")
    if len(train_rows) < 20 or positives < 3:
        print("not enough labelled candidates to fit v3")
        return 1

    x, y = matrix(train_rows, FEATURES)
    cv = []
    for fold_rows in group_folds(train_rows):
        if not fold_rows:
            continue
        mask = np.ones(len(train_rows), dtype=bool)
        mask[fold_rows] = False
        w, b, mean, std = fit_logistic(x[mask], y[mask])
        sub = [train_rows[i] for i in fold_rows]
        values = score(sub, w, b, mean, std, FEATURES)
        cv.append(rank_metrics(sub, values))
    cv_clean = [m for m in cv if m.get("groups")]
    cv_summary = {
        "folds": len(cv_clean),
        "hit_at_5": round(float(np.mean([m["hit_at_5"] for m in cv_clean])), 4) if cv_clean else 0.0,
        "precision_at_5": round(float(np.mean([m["precision_at_5"] for m in cv_clean])), 4) if cv_clean else 0.0,
        "recall_vs_possible": round(float(np.mean([m["recall_vs_possible"] for m in cv_clean])), 4) if cv_clean else 0.0,
    }

    w, b, mean, std = fit_logistic(x, y)
    config = {
        "schema": "reranker/1",
        "version": "vulngym_linear_v3",
        "feature_names": FEATURES,
        "weights": {name: round(float(val), 6) for name, val in zip(FEATURES, w)},
        "intercept": round(float(b), 6),
        "normalization": {
            name: {"mean": round(float(m), 6), "std": round(float(s), 6)}
            for name, m, s in zip(FEATURES, mean, std)
        },
        "training": {
            "source_runs": [p.name for p in BATCHES if p.is_dir()],
            "candidates": len(train_rows),
            "positives": int(positives),
            "repo_groups": len({r["repo_url"] for r in train_rows}),
            "group_kfold": cv_summary,
            "holdout_run": P6.name if holdout_rows else None,
        },
    }
    OUT_CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")

    report = {"training": config["training"], "cv": cv_summary}
    if holdout_rows:
        v3 = score(holdout_rows, w, b, mean, std, FEATURES)
        heuristic = np.array([-r["order"] for r in holdout_rows], dtype=float)
        neural = np.array([r["features"]["neural_rerank_score"] for r in holdout_rows])
        v2_cfg = json.loads((ROOT / "configs/reranker/vulngym_linear_v2.json").read_text(encoding="utf-8"))
        v2_names = v2_cfg["feature_names"]
        v2_values = []
        for row in holdout_rows:
            total = v2_cfg["intercept"]
            for name in v2_names:
                norm = v2_cfg["normalization"][name]
                z = (row["features"].get(name, 0.0) - norm["mean"]) / (norm["std"] or 1.0)
                total += v2_cfg["weights"][name] * z
            v2_values.append(total)
        report["holdout"] = {
            "run": P6.name,
            "candidates": len(holdout_rows),
            "positives": int(sum(r["label"] for r in holdout_rows)),
            "v3": rank_metrics(holdout_rows, v3),
            "v2": rank_metrics(holdout_rows, np.array(v2_values)),
            "heuristic_order": rank_metrics(holdout_rows, heuristic),
            "bge_reranker_score_only": rank_metrics(holdout_rows, neural),
        }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if holdout_rows:
        # Freeze the cross-set check into the config itself: whoever loads v3
        # must be able to see whether it actually beat ``heuristic`` on cases
        # it never trained on, instead of trusting the version number.
        holdout = report["holdout"]
        config["training"]["holdout"] = holdout
        config["training"]["holdout_beats_heuristic"] = (
            holdout["v3"]["hit_at_5"] > holdout["heuristic_order"]["hit_at_5"]
            or (
                holdout["v3"]["hit_at_5"] == holdout["heuristic_order"]["hit_at_5"]
                and holdout["v3"]["precision_at_5"] > holdout["heuristic_order"]["precision_at_5"]
            )
        )
        OUT_CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())