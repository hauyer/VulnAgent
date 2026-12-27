"""S3: auditable Observation->Decision->Input->Observation loop trace.

Uses the production backfill builder (experiments/research/seed_loop_evolve.py)
on a synthetic >=3-round paired result, and asserts:
  (a) at least 3 observe_coverage steps; every elite Decision's rationale
      references the immediately preceding incumbent ft;
  (b) a revert/keep_incumbent round does NOT mark the non-improving
      generator as the candidate_id carried forward as input;
  (c) DecisionTrace is append-only and to_records() is JSON-serializable.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
sys.path.insert(0, str(REPO_ROOT / "src"))

from seed_loop_evolve import build_trace_from_paired  # noqa: E402
from vulnagent.research.decision_trace import DecisionTrace  # noqa: E402


def _synthetic_paired() -> dict:
    """3 rounds: r0 keep, r1 revert, r2 keep -- mirrors the real cjson shape."""
    return {
        "target": "cjson-synth",
        "seconds_per_run": 60,
        "repeats_per_arm": 5,
        "evolution_rounds": 3,
        "baseline_fts": [5600, 5620, 5580, 5650, 5610],
        "evolved_fts": [5630, 5600, 5590, 5610, 5660],
        "rounds_log": [
            {
                "round": 0,
                "incumbent_ft": 5580,
                "incumbent_seeds": 14,
                "uncovered_sample": ["cJSON_Foo", "cJSON_Bar", "cJSON_Baz"],
                "revision_valid": True,
                "revision_note": "ok",
                "revised_seeds": 15,
                "revised_ft": 5677,
                "elite_kept": True,
                "note": "revision kept (new best)",
            },
            {
                "round": 1,
                "incumbent_ft": 5586,
                "incumbent_seeds": 15,
                "uncovered_sample": ["cJSON_Foo"],
                "revision_valid": True,
                "revision_note": "ok",
                "revised_seeds": 15,
                "revised_ft": 5633,  # beats incumbent but not historical best 5677
                "elite_kept": False,
                "note": "revision intermediate; best retained",
            },
            {
                "round": 2,
                "incumbent_ft": 5449,
                "incumbent_seeds": 15,
                "uncovered_sample": ["cJSON_Qux"],
                "revision_valid": True,
                "revision_note": "ok",
                "revised_seeds": 14,
                "revised_ft": 5683,
                "elite_kept": True,
                "note": "revision kept (new best)",
            },
        ],
        "paired_stats": {
            "n_a": 5, "n_b": 5,
            "a12_b_gt_a": 0.5, "one_sided_p": 0.5,
            "verdict": "test",
        },
    }


def test_trace_has_at_least_three_observations_per_round_chain():
    paired = _synthetic_paired()
    trace = build_trace_from_paired(
        paired, task_id="t", run_id="r"
    )
    steps = trace.to_records()
    obs = [s for s in steps if s["action"] == "observe_coverage"]
    # 5 baseline + 3 incumbent + 3 revised + 5 evolved = 16 observations.
    assert len(obs) >= 3, f"need >=3 observations, got {len(obs)}"
    # Each evolution round must have an incumbent observation + a revised one.
    incumbent_obs = [s for s in obs if s.get("gap_kind") == "parser_uncovered_functions"]
    revised_obs = [s for s in obs if s.get("gap_kind") == "revision_effect"]
    assert len(incumbent_obs) == 3
    assert len(revised_obs) == 3
    # Every elite decision rationale must reference its round's incumbent ft.
    # Walk: for each round, the incumbent ft appears in the decision step.
    for entry in paired["rounds_log"]:
        ft = entry["incumbent_ft"]
        dec_with_ft = [
            s for s in steps
            if s["gap_kind"] == "elite_decision" and str(ft) in s["rationale"]
        ]
        assert dec_with_ft, (
            f"elite decision for round {entry['round']} must reference "
            f"incumbent ft={ft}; got {[s['rationale'] for s in steps if s['gap_kind']=='elite_decision']}"
        )


def test_revert_round_does_not_carry_revised_generator_forward():
    paired = _synthetic_paired()
    trace = build_trace_from_paired(paired, task_id="t", run_id="r")
    steps = trace.to_records()
    # Round 1 is the revert round (elite_kept=False).
    revert_decisions = [
        s for s in steps
        if s["gap_kind"] == "elite_decision" and "KEEP INCUMBENT" in s["rationale"]
    ]
    assert len(revert_decisions) == 1
    rev = revert_decisions[0]
    # The revert decision's candidate_id must point at the incumbent, NOT the
    # revised generator -- i.e. the rejected generator is not the one carried
    # forward as input to future rounds.
    assert rev["candidate_id"] == "gen_r1_incumbent", (
        f"revert round must keep incumbent candidate_id, got {rev['candidate_id']}"
    )
    # And the rationale explicitly says revised is not fed forward.
    assert "NOT fed to future rounds" in rev["rationale"]


def test_trace_is_append_only_and_serializable():
    paired = _synthetic_paired()
    trace = build_trace_from_paired(paired, task_id="t", run_id="r")
    before = trace.to_records()
    # Append-only: recording more steps only grows the list.
    trace.record(action="observe_coverage", rationale="extra", fuzz_seconds=60)
    after = trace.to_records()
    assert len(after) == len(before) + 1
    # Earlier records are untouched (append-only).
    assert after[:len(before)] == before
    # to_records() must be JSON-serializable (this is what lands on disk).
    blob = json.dumps(after, ensure_ascii=False)
    assert isinstance(blob, str) and len(blob) > 0
    # And a fresh DecisionTrace() starts empty.
    fresh = DecisionTrace(task_id="x", run_id="y")
    assert fresh.to_records() == []
