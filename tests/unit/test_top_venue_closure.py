"""Unit tests for Overnight V6 top-venue closure tooling."""
from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path

import pytest

from experiments.top_venue_closure import annotation_tools
from experiments.top_venue_closure import build_repro_manifest
from experiments.top_venue_closure import statistical_audit


def test_clopper_pearson_boundaries_and_4_of_10() -> None:
    assert statistical_audit.clopper_pearson(0, 10) == [0.0, pytest.approx(0.3085, abs=1e-3)]
    assert statistical_audit.clopper_pearson(10, 10) == [pytest.approx(0.6915, abs=1e-3), 1.0]
    lo, hi = statistical_audit.clopper_pearson(4, 10)
    assert lo == pytest.approx(0.1216, abs=1e-3)
    assert hi == pytest.approx(0.7376, abs=1e-3)
    assert statistical_audit.clopper_pearson(0, 0) == [None, None]


def test_exact_mcnemar_and_holm_adjust() -> None:
    assert statistical_audit.exact_mcnemar(0, 0) == 1.0
    assert statistical_audit.exact_mcnemar(0, 3) == 0.25
    assert statistical_audit.exact_mcnemar(1, 1) == 1.0
    adjusted = statistical_audit.holm_adjust({"a": 0.01, "b": 0.04, "c": 0.5})
    assert adjusted["a"] == pytest.approx(0.03)
    assert adjusted["b"] == pytest.approx(0.08)
    assert adjusted["c"] == pytest.approx(0.5)


def test_exact_binomial_power_is_monotone() -> None:
    low = statistical_audit.exact_binomial_power(0.325, 0.50, 40)
    high = statistical_audit.exact_binomial_power(0.325, 0.50, 100)
    assert 0.0 <= low <= high <= 1.0
    assert statistical_audit.power_planning()["frr_n_for_half_width_le_0_10"] == 100


def test_cluster_bootstrap_detects_design_effect() -> None:
    table1 = {
        "totals": {"total_unique_patches": 4, "P1_pass": 3, "P2_pass": 2, "P3_pass": 1},
        "by_target": {
            "t1": {"total_unique_patches": 2, "P1_pass": 2, "P2_pass": 1, "P3_pass": 0},
            "t2": {"total_unique_patches": 2, "P1_pass": 1, "P2_pass": 1, "P3_pass": 1},
        },
    }
    result = statistical_audit.cluster_bootstrap_table1(table1, reps=200, seed=7)
    assert 0.0 <= result["P1_rate"]["ci95"][0] <= result["P1_rate"]["ci95"][1] <= 1.0
    assert result["design_effect_p1_bootstrap_vs_srs"] >= 0.0


def test_annotation_agreement_metrics() -> None:
    assert annotation_tools.cohen_kappa(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == 1.0
    assert annotation_tools.cohen_kappa(["a", "b"], ["b", "a"]) == -1.0
    kappa = annotation_tools.fleiss_kappa([
        ["true_fix", "true_fix"], ["wrong_or_regression", "wrong_or_regression"]])
    assert kappa == 1.0
    assert annotation_tools.consensus_label(["true_fix", "true_fix"]) == "true_fix"
    assert annotation_tools.consensus_label(["true_fix", "wrong_or_regression"]) == (
        "UNRESOLVED_ADJUDICATION_REQUIRED")
    assert annotation_tools.consensus_label(
        ["true_fix", "true_fix", "wrong_or_regression"]) == "true_fix"


def test_annotation_workbook_and_analysis(tmp_path: Path) -> None:
    key = {
        "schema": "human-audit-key/1",
        "cases": [
            {"audit_id": "AUD-01", "selection_group": "A_P1_true_P3_false",
             "protocols": {"P1_poc_only": True, "P3_full_trusted_gate": False}},
            {"audit_id": "AUD-02", "selection_group": "B_P3_true",
             "protocols": {"P1_poc_only": True, "P3_full_trusted_gate": True}},
        ],
    }
    paths = annotation_tools.write_workbooks(key, tmp_path)
    assert paths["cases"] == "2"
    workbook = Path(paths["workbook"])
    rows = list(csv.DictReader(workbook.open(encoding="utf-8")))
    assert [r["audit_id"] for r in rows] == ["AUD-01", "AUD-02"]
    assert all(r["label"] == "" for r in rows)

    assert annotation_tools.analyze_ratings(key, {})["status"] == "awaiting_ratings"

    rater1 = tmp_path / "rater1.csv"
    rater2 = tmp_path / "rater2.csv"
    with rater1.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(annotation_tools.WORKBOOK_COLUMNS))
        writer.writeheader()
        writer.writerow({"audit_id": "AUD-01", "label": "wrong_or_regression",
                         "confidence": "high", "reason": "r1"})
        writer.writerow({"audit_id": "AUD-02", "label": "true_fix",
                         "confidence": "high", "reason": "r1"})
    with rater2.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(annotation_tools.WORKBOOK_COLUMNS))
        writer.writeheader()
        writer.writerow({"audit_id": "AUD-01", "label": "wrong_or_regression",
                         "confidence": "medium", "reason": "r2"})
        writer.writerow({"audit_id": "AUD-02", "label": "true_fix",
                         "confidence": "high", "reason": "r2"})
    ratings = {
        "rater1": annotation_tools.load_ratings(rater1),
        "rater2": annotation_tools.load_ratings(rater2),
    }
    result = annotation_tools.analyze_ratings(key, ratings)
    assert result["status"] == "analyzed"
    assert result["fleiss_kappa"] == 1.0
    assert result["consensus"]["unresolved_cases"] == []
    gold = result["gold_vs_protocols"]
    assert gold["p1_false_accepts_on_gold_non_fix"]["count"] == 1
    assert gold["p3_false_rejections_on_gold_true_fix"]["count"] == 0
    assert gold["p3_false_accepts_on_gold_non_fix"]["count"] == 0
    md = annotation_tools.render_analysis_md(result)
    assert "P1 false accepts" in md


def test_load_ratings_rejects_unknown_label(tmp_path: Path) -> None:
    path = tmp_path / "bad.csv"
    path.write_text(
        "audit_id,label,confidence,reason\nAUD-01,maybe_fix,high,nope\n",
        encoding="utf-8")
    with pytest.raises(ValueError, match="invalid label"):
        annotation_tools.load_ratings(path)


def test_manifest_ledger_stats_and_hash(tmp_path: Path) -> None:
    target = tmp_path / "payload.txt"
    target.write_text("overnight-v6", encoding="utf-8")
    assert len(build_repro_manifest.sha256_file(target)) == 64

    db = tmp_path / "ledger.sqlite3"
    con = sqlite3.connect(db)
    con.execute(
        "create table attempts (id text, tokens_reported integer, state text)")
    con.executemany(
        "insert into attempts values (?, ?, ?)",
        [("a", 10, "settled"), ("b", None, "settled"),
         ("c", None, "pending_reconciliation"), ("d", None, "reserved")])
    con.commit()
    con.close()
    stats = build_repro_manifest._ledger_stats(db)
    assert stats == {
        "ledger": "ledger.sqlite3",
        "attempts": 4,
        "settled": 2,
        "settled_unmetered": 1,
        "pending_reconciliation": 1,
        "reserved": 1,
        "tokens_reported": 10,
    }