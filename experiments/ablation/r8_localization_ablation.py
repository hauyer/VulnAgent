"""R8 four-arm localization ablation (deterministic, no network / no real model).

Compares four arms on ONE synthetic, identity-fixed sample program with the
same per-target budget (Top-K=3):

  * A  pure static           -- no model; reachability-filtered + ranked;
  * B  model raw             -- the old behavior: every model pick emitted as a
                                cartesian pair with NO cross-validation and NO
                                reachability filter (this is the historical 0/80
                                failure mode);
  * C  static + model rank   -- model picks cross-validated against program
                                facts, merged with static candidates, ranked,
                                Top-K capped;
  * D  full feedback         -- C + coverage-feedback re-ordering after a round.

The fake program has exactly one ground-truth bug: external entry
``http_parse_request`` reaches ``memcpy`` at ``parse_buffer`` (parse.c:42).
A second ``memcpy`` lives behind a non-external debug-only entry and must be
dropped as unreachable; a hallucinated model pick (nonexistent file / entry)
must be rejected by cross-validation.

Run:
    python -m experiments.ablation.r8_localization_ablation
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from vulnagent.research.localized_candidates import (
    CandidateBudget,
    DangerSiteFact,
    EntryFact,
    LocalizationFacts,
    build_static_candidates,
    boost_by_coverage,
    select_top_k,
    validate_llm_picks,
)

ROOT = Path(__file__).resolve().parents[2]
BASELINE = Path(__file__).resolve().parent / "r8_baseline_0_80.json"

TOP_K = 3

_GT: dict = {}


def _sample_facts() -> tuple[LocalizationFacts, dict]:
    """Build the one synthetic target. Returns (facts, ground_truth)."""

    facts = LocalizationFacts(
        call_graph={
            "http_parse_request": ("parse_buffer", "validate_token"),
            "parse_buffer": ("memcpy",),
            "validate_token": ("strcmp",),
            "debug_dump": ("memcpy",),
        },
        entries=(
            EntryFact(name="http_parse_request", file="http.c", line=10, external=True),
            EntryFact(name="debug_dump", file="debug.c", line=5, external=False),
        ),
        sites=(
            DangerSiteFact(
                site_id="s-parse-memcpy", enclosing="parse_buffer",
                callee="memcpy", file="parse.c", line=42,
            ),
            DangerSiteFact(
                site_id="s-auth-strcmp", enclosing="validate_token",
                callee="strcmp", file="auth.c", line=100,
            ),
            DangerSiteFact(
                site_id="s-debug-memcpy", enclosing="debug_dump",
                callee="memcpy", file="debug.c", line=5,
            ),
        ),
        covered=frozenset(),
        control_conditions={
            "parse_buffer": ("if (len > buf_size) guard at parse.c:40",),
        },
        context_hints=frozenset({"parse.c"}),
    )
    gt = {
        "entry": "http_parse_request",
        "sink_enclosing": "parse_buffer",
        "sink_file": "parse.c",
        "sink_line": 42,
    }
    return facts, gt


def _fake_llm_picks() -> list[dict]:
    """The local model's raw (untrusted) picks for this advisory."""

    return [
        {"entry": "http_parse_request", "sink_file": "parse.c",
         "sink_line": 42, "sink_callee": "memcpy", "confidence": 0.9},
        {"entry": "http_parse_request", "sink_file": "nope.c",
         "sink_line": 999, "sink_callee": "memcpy", "confidence": 0.99},
        {"entry": "fake_handler", "sink_file": "auth.c",
         "sink_line": 100, "sink_callee": "strcmp", "confidence": 0.99},
    ]


def _is_hit(cand, gt: dict) -> bool:
    return (
        cand.sink.enclosing == gt["sink_enclosing"]
        and cand.sink.file == gt["sink_file"]
        and cand.sink.line == gt["sink_line"]
    )


def _hit_path(kept, gt: dict) -> list:
    for c in kept:
        if _is_hit(c, gt):
            return list(c.propagation_path)
    return []


def arm_a(facts: LocalizationFacts, budget: CandidateBudget) -> dict:
    generated, dropped = build_static_candidates(facts)
    kept, report = select_top_k(generated, budget, dropped_unreachable=dropped)
    return {
        "arm": "A_static_only",
        "llm_calls": 0,
        "raw_candidates": len(generated),
        "kept": len(kept),
        "rejected_invalid": 0,
        "dropped_unreachable": dropped,
        "review_effort": report.review_effort,
        "topk_hit": any(_is_hit(c, _GT) for c in kept),
        "hit_path": _hit_path(kept, _GT),
        "order": [f"{c.entry.name}->{c.sink.callee}@{c.sink.enclosing}" for c in kept],
    }


def arm_b(facts: LocalizationFacts, budget: CandidateBudget) -> dict:
    """Historical behavior: emit every model pick as-is (no cross-validation)."""

    picks = _fake_llm_picks()
    raw = [
        {"entry": p["entry"], "sink": f"{p['sink_file']}:{p['sink_line']}",
         "confidence": p["confidence"]}
        for p in picks
    ]
    correct_present = any(
        p["entry"] == "http_parse_request"
        and p["sink_file"] == "parse.c" and p["sink_line"] == 42
        for p in picks
    )
    return {
        "arm": "B_model_raw",
        "llm_calls": 1,
        "raw_candidates": len(raw),
        "kept": len(raw),
        "rejected_invalid": 0,
        "dropped_unreachable": 0,
        "review_effort": len(raw),
        "topk_hit": correct_present,
        "hit_path": [],
        "order": [f"{r['entry']}->{r['sink']}" for r in raw],
        "note": "hallucinated picks kept because confidence was trusted",
    }


def arm_c(facts: LocalizationFacts, budget: CandidateBudget) -> dict:
    picks = _fake_llm_picks()
    validated = validate_llm_picks(picks, facts)
    static_generated, dropped = build_static_candidates(facts)
    merged = list(static_generated) + list(validated.accepted)
    merged.sort(key=lambda c: c.ranking_score, reverse=True)
    kept, report = select_top_k(
        merged, budget,
        rejected_invalid=len(validated.unknown), dropped_unreachable=dropped,
    )
    return {
        "arm": "C_static_plus_model_ranked",
        "llm_calls": 1,
        "raw_candidates": len(merged),
        "kept": len(kept),
        "rejected_invalid": len(validated.unknown),
        "rejections": list(validated.corrections),
        "dropped_unreachable": dropped,
        "review_effort": report.review_effort,
        "topk_hit": any(_is_hit(c, _GT) for c in kept),
        "hit_path": _hit_path(kept, _GT),
        "order": [f"{c.origin}:{c.entry.name}->{c.sink.callee}@{c.sink.enclosing}"
                  for c in kept],
    }


def arm_d(facts: LocalizationFacts, budget: CandidateBudget) -> dict:
    picks = _fake_llm_picks()
    validated = validate_llm_picks(picks, facts)
    static_generated, dropped = build_static_candidates(facts)
    merged = list(static_generated) + list(validated.accepted)
    boosted = boost_by_coverage(merged, newly_covered=frozenset({"parse_buffer"}))
    kept, report = select_top_k(
        boosted, budget,
        rejected_invalid=len(validated.unknown), dropped_unreachable=dropped,
    )
    return {
        "arm": "D_full_feedback",
        "llm_calls": 1,
        "raw_candidates": len(merged),
        "kept": len(kept),
        "rejected_invalid": len(validated.unknown),
        "dropped_unreachable": dropped,
        "review_effort": report.review_effort,
        "topk_hit": any(_is_hit(c, _GT) for c in kept),
        "hit_path": _hit_path(kept, _GT),
        "order": [f"{c.origin}:{c.entry.name}->{c.sink.callee}@{c.sink.enclosing}"
                  for c in kept],
        "feedback": "parse_buffer newly covered; its candidates boosted to top",
    }


def run() -> dict:
    facts, gt = _sample_facts()
    global _GT
    _GT = gt
    budget = CandidateBudget(top_k=TOP_K, min_score=0.0)

    arms = [arm_a(facts, budget), arm_b(facts, budget),
            arm_c(facts, budget), arm_d(facts, budget)]

    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    return {
        "experiment": "r8_localization_ablation",
        "budget_fairness": {"top_k": TOP_K, "same_facts": True,
                            "budget": asdict(budget)},
        "ground_truth": gt,
        "dataset_identity": "development_set_gt_aware",
        "holdout": "frozen; evaluated later per user arrangement",
        "arms": arms,
        "historical_baseline_preserved": baseline,
        "improvement_vs_baseline": {
            "baseline_llm_matches": baseline["summary"]["llm_gt_matches"],
            "baseline_llm_candidates": baseline["summary"]["llm_candidates"],
            "note": "Arm C/D reject hallucinated picks via cross-validation and "
                    "drop no-path sinks; Top-K concentrates review on evidence-"
                    "backed pairs. The historical 0/80 failure is not edited.",
        },
    }


def main() -> int:
    result = run()
    out_dir = ROOT / "artifacts" / "r8_ablation"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "ablation_results.json"
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(f"wrote {out}")
    for arm in result["arms"]:
        print(
            f"[{arm['arm']:32s}] kept={arm['kept']:2d} "
            f"rejected={arm['rejected_invalid']} "
            f"dropped_unreach={arm['dropped_unreachable']} "
            f"topk_hit={arm['topk_hit']} path={arm.get('hit_path')}"
        )
    s = result["historical_baseline_preserved"]["summary"]
    print(f"historical 0/80 baseline preserved: {s['llm_gt_matches']} matches / "
          f"{s['llm_candidates']} candidates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
