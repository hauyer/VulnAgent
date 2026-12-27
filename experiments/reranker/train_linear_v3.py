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

import hashlib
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


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def project_key(value: object) -> str:
    """Normalise a repository URL so the same project cannot hide behind spellings."""
    text = str(value or "").strip().lower().rstrip("/")
    for prefix in ("https://github.com/", "http://github.com/", "github.com/"):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    if text.endswith(".git"):
        text = text[:-4].rstrip("/")
    return text


def _selected_eval_file(run_dir: Path, manifest: dict) -> Path:
    """Read the evaluation file named by the manifest and verify its digest.

    Falling back to the first glob is forbidden when a manifest declares an
    identity: the directory can contain both a full-dataset report and a scoped
    report, and silently picking the wrong one changes the denominator.
    """
    declared = manifest.get("evaluation_output_path")
    if isinstance(declared, str) and declared.strip():
        candidate = (run_dir / declared).resolve()
        try:
            candidate.relative_to(run_dir.resolve())
        except ValueError as exc:
            raise ValueError("evaluation_output_path escapes run directory") from exc
        if not candidate.is_file():
            raise ValueError(f"declared evaluation file is missing: {declared}")
        expected = str(manifest.get("evaluation_output_sha256") or "").strip().lower()
        actual = _sha256_file(candidate)
        if expected and expected != actual:
            raise ValueError(
                f"evaluation file sha256 mismatch: {declared} "
                f"expected={expected} actual={actual}"
            )
        return candidate
    files = sorted((run_dir / "evaluate").glob("eval_report.*.json"))
    if not files:
        raise ValueError("no evaluation report and no manifest-declared file")
    return files[0]


def load_pool(run_dir: Path) -> list[dict]:
    manifest_path = run_dir / "manifest.json"
    findings_path = run_dir / "findings.jsonl"
    if not (manifest_path.is_file() and findings_path.is_file()):
        return []
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    eval_path = _selected_eval_file(run_dir, manifest)
    payload = json.loads(eval_path.read_text(encoding="utf-8"))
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
        hit_keys.add((project_key(row.get("repo_url")), _key(row)))

    traces = {}
    for tf in sorted((run_dir / "decision_traces").rglob("*.json")):
        data = json.loads(tf.read_text(encoding="utf-8"))
        if isinstance(data, list) and data:
            traces[data[0].get("report_id")] = data[0]

    # Map each finding to its entry by candidate key, then label by project.
    rows: list[dict] = []
    for report_id, info in (manifest.get("per_report") or {}).items():
        trace = traces.get(report_id)
        if not trace:
            continue
        icb = trace.get("interactive_code_browser") or {}
        candidates = icb.get("candidate_features") or []
        key_to_project = {}
        for finding in findings:
            kk = _key(finding)
            key_to_project.setdefault(kk, project_key(finding.get("repo_url")))
        for rank, feature in enumerate(candidates):
            ck = _cand_key(feature)
            project = key_to_project.get(ck, "") if ck else ""
            label = 1 if ck and (project, ck) in hit_keys else 0
            rows.append({
                "run": run_dir.name,
                "report_id": report_id,
                "project": str(info.get("project") or report_id),
                "project_key": project or project_key(info.get("project") or report_id),
                "order": rank,
                "label": label,
                "features": _vector(feature),
                "evaluation_file": eval_path.relative_to(run_dir).as_posix(),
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


def _group_rank_metrics(rows: list[dict], idxs: list[int],
                        values: np.ndarray, k: int) -> dict:
    idxs = sorted(idxs, key=lambda i: -values[i])
    top = idxs[:k]
    pos_top = sum(rows[i]["label"] for i in top)
    pos_all = sum(rows[i]["label"] for i in idxs)
    return {
        "top": len(top),
        "pos_top": pos_top,
        "pos_all": pos_all,
        "hit": bool(pos_top),
        "precision": pos_top / max(1, len(top)),
    }


def rank_metrics(rows: list[dict], values: np.ndarray, k: int = 5) -> dict:
    """Report full-panel and positive-only ranking denominators separately.

    A group with no positive label cannot demonstrate a hit.  The old metric
    silently dropped those groups, so a panel with five positive groups always
    looked like ``Hit@5=100%``.  ``conditional`` keeps that diagnostic view,
    while ``all_groups`` keeps the original panel size in the denominator.
    """
    by_project: dict[str, list[int]] = {}
    for i, row in enumerate(rows):
        by_project.setdefault(project_key(row.get("project_key")
                                          or row.get("repo_url")
                                          or row.get("project")), []).append(i)
    conditional: list[dict] = []
    all_groups: list[dict] = []
    for idxs in by_project.values():
        item = _group_rank_metrics(rows, idxs, values, k)
        all_groups.append(item)
        if item["pos_all"] > 0:
            conditional.append(item)

    def summary(items: list[dict]) -> dict:
        if not items:
            return {
                "groups": 0,
                "hit_at_5": None,
                "precision_at_5": None,
                "recall_vs_possible": None,
            }
        pos_top = sum(item["pos_top"] for item in items)
        pos_all = sum(item["pos_all"] for item in items)
        return {
            "groups": len(items),
            "hit_at_5": round(float(np.mean([item["hit"] for item in items])), 4),
            "precision_at_5": round(float(np.mean(
                [item["precision"] for item in items])), 4),
            "recall_vs_possible": (
                round(pos_top / pos_all, 4) if pos_all else None
            ),
        }

    return {
        "groups_total": len(by_project),
        "groups_with_positives": len(conditional),
        "groups_without_positives": len(by_project) - len(conditional),
        "conditional": summary(conditional),
        "all_groups": summary(all_groups),
    }


def _mean_rank_metric(items: list[dict], section: str, key: str) -> float | None:
    values = [
        item[section][key] for item in items
        if item.get(section, {}).get(key) is not None
    ]
    return round(float(np.mean(values)), 4) if values else None


def group_folds(rows: list[dict], k: int = 5) -> list[list[int]]:
    repos = sorted({project_key(row.get("project_key") or row.get("repo_url")
                               or row.get("project")) for row in rows})
    folds: list[list[int]] = [[] for _ in range(k)]
    for i, repo in enumerate(repos):
        folds[i % k].append(repo)
    out = []
    for fold in folds:
        out.append([i for i, row in enumerate(rows)
                    if project_key(row.get("project_key") or row.get("repo_url")
                                   or row.get("project")) in fold])
    return out


def main() -> int:
    train_rows: list[dict] = []
    try:
        for run_dir in BATCHES:
            if run_dir.is_dir():
                train_rows.extend(load_pool(run_dir))
        holdout_rows = load_pool(P6) if P6.is_dir() else []
    except ValueError as exc:
        print(f"invalid evaluation input: {exc}")
        return 1
    positives = sum(row["label"] for row in train_rows)
    train_projects = {
        project_key(r.get("project_key") or r.get("project"))
        for r in train_rows
    }
    holdout_projects = {
        project_key(r.get("project_key") or r.get("project"))
        for r in holdout_rows
    }
    overlap = sorted(train_projects & holdout_projects)
    disjoint_rows = [
        r for r in holdout_rows
        if project_key(r.get("project_key") or r.get("project")) not in train_projects
    ]
    print(f"train rows={len(train_rows)} positives={positives} "
          f"projects={len(train_projects)} "
          f"holdout rows={len(holdout_rows)} "
          f"positives={sum(r['label'] for r in holdout_rows)} "
          f"project_overlap={len(overlap)}")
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
    cv_clean = [m for m in cv if m.get("groups_total")]
    cv_summary = {
        "folds": len(cv_clean),
        "conditional": {
            key: _mean_rank_metric(cv_clean, "conditional", key)
            for key in ("hit_at_5", "precision_at_5", "recall_vs_possible")
        },
        "all_groups": {
            key: _mean_rank_metric(cv_clean, "all_groups", key)
            for key in ("hit_at_5", "precision_at_5", "recall_vs_possible")
        },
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
            "project_groups": len(train_projects),
            "group_kfold": cv_summary,
            "holdout_run": P6.name if holdout_rows else None,
        },
    }
    OUT_CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")

    v2_cfg = json.loads(
        (ROOT / "configs/reranker/vulngym_linear_v2.json").read_text(encoding="utf-8")
    )

    def arm_metrics(rows: list[dict]) -> dict:
        v3 = score(rows, w, b, mean, std, FEATURES)
        heuristic = np.array([-r["order"] for r in rows], dtype=float)
        neural = np.array([r["features"]["neural_rerank_score"] for r in rows])
        v2_values = []
        for row in rows:
            total = v2_cfg["intercept"]
            for name in v2_cfg["feature_names"]:
                norm = v2_cfg["normalization"][name]
                z = (row["features"].get(name, 0.0) - norm["mean"]) / (
                    norm["std"] or 1.0)
                total += v2_cfg["weights"][name] * z
            v2_values.append(total)
        return {
            "v3": rank_metrics(rows, v3),
            "v2": rank_metrics(rows, np.array(v2_values)),
            "heuristic_order": rank_metrics(rows, heuristic),
            "bge_reranker_score_only": rank_metrics(rows, neural),
        }

    report = {"training": config["training"], "cv": cv_summary}
    if holdout_rows:
        report["holdout"] = {
            "run": P6.name,
            "candidates": len(holdout_rows),
            "positives": int(sum(r["label"] for r in holdout_rows)),
            "evaluation_files": sorted({r["evaluation_file"] for r in holdout_rows}),
            "project_overlap": overlap,
            "cross_project_holdout": not overlap,
            "metrics_scope": (
                "same_project_diagnostic" if overlap else "cross_project"
            ),
            **arm_metrics(holdout_rows),
        }
        if disjoint_rows:
            report["holdout"]["disjoint_projects"] = {
                "projects": sorted({
                    project_key(r.get("project_key") or r.get("project"))
                    for r in disjoint_rows
                }),
                "candidates": len(disjoint_rows),
                "positives": int(sum(r["label"] for r in disjoint_rows)),
                **arm_metrics(disjoint_rows),
            }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if holdout_rows:
        # Freeze the scope check into the config itself: a panel that shares
        # projects with training is a diagnostic, not a cross-project holdout.
        holdout = report["holdout"]
        config["training"]["holdout"] = holdout
        config["training"]["holdout_scope"] = holdout["metrics_scope"]
        v3_hit = holdout["v3"]["conditional"]["hit_at_5"]
        base_hit = holdout["heuristic_order"]["conditional"]["hit_at_5"]
        v3_precision = holdout["v3"]["conditional"]["precision_at_5"]
        base_precision = holdout["heuristic_order"]["conditional"]["precision_at_5"]
        config["training"]["holdout_beats_heuristic"] = (
            None if overlap or v3_hit is None or base_hit is None
            else (
                v3_hit > base_hit
                or (v3_hit == base_hit and (v3_precision or 0) > (base_precision or 0))
            )
        )
        OUT_CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())