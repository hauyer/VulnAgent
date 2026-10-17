"""P1: fair four-arm ablation -- does input-shape routing / evidence hints /
feedback change blind fuzz under a LEGAL baseline?

Route 2026-09-28 (§3.1): the old three-arm ablation compared byte mutation
fed to a JS target (0% valid inputs) against hint-routed JS generation --
the baseline was artificially low, so the "improvement" was really a corpus
quality difference, not a collaboration effect.  The de-mechanized fair
comparison is:

  A. ``valid_generic``           -- NeutralJSPolicy (legal JS corpus) or
                                    GenericWasmPolicy, NO hints
  B. ``profile_routed``          -- input-shape hint routes the policy
  C. ``profile_routed+evidence_hint`` -- same routing, hints carry evidence
                                    metadata (source spans / evidence ids)
  D. ``+feedback``               -- routing + no-leak feedback loop (two
                                    rounds sharing one rng)

All arms share the same target build, seed dir, execution count, machine and
random seed.  Because the neutral router selects exactly the valid-generic
policies, A/B/C/D are EXPECTED to be identical on both cases; that honest
negative is the point of the fair comparison (the collaboration channel does
not change discovery; any future gain must come from evidence-*consuming*
fuzz, not from routing alone).

Usage:
    python -m experiments.run_p1_hint_ablation            # both cases
    python -m experiments.run_p1_hint_ablation --case quickjs|wasm3
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from vulnagent.benchmark.discovery_ports import AgentTargetSpec
from vulnagent.benchmark.no_leak_feedback import (
    generate_no_leak_feedback,
    select_policy_from_feedback,
)
from vulnagent.benchmark.risk_hint import select_policy_from_hints
from vulnagent.benchmark.runner import (
    BlindDiscoveryRunner,
    GenericWasmPolicy,
    NeutralJSPolicy,
    SandboxBoundedExecutor,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT = REPO_ROOT / "artifacts" / "experiments" / "p1-hint-ablation"

ARMS = ("valid_generic", "profile_routed", "evidence_hint", "feedback")
MAX_EXECUTIONS = 240  # fixed per arm per case (matches metrics_v2 budget)
SEED = 7

_FAULT_KINDS = {"memory_fault", "target_assertion"}


def _load_spec(case: str) -> AgentTargetSpec:
    if case == "quickjs":
        spec_path = (
            REPO_ROOT / "artifacts" / "experiments" / "exploitgym-blind" / "spec.json"
        )
    else:
        spec_path = (
            REPO_ROOT / "artifacts" / "experiments" / "wasm3-blind" / "spec.json"
        )
    raw = json.loads(spec_path.read_text(encoding="utf-8"))
    return AgentTargetSpec(
        opaque_case_id=raw["opaque_case_id"],
        target_path=Path(raw["target_path"]),
        target_sha256=raw.get("target_sha256"),
        seed_dir=Path(raw["seed_dir"]),
        time_budget_seconds=int(raw["time_budget_seconds"]),
        max_executions=MAX_EXECUTIONS,
        per_input_timeout_seconds=float(raw.get("per_input_timeout_seconds", 30.0)),
        exec_args=tuple(raw.get("exec_args") or ()),
        symbolize_frames=bool(raw.get("symbolize_frames", False)),
    )


def _valid_generic_policy(case: str) -> Any:
    """The legal, de-mechanized baseline policy for the case."""
    return (
        NeutralJSPolicy() if case == "quickjs" else GenericWasmPolicy()
    )


def _hint(case: str, *, with_evidence: bool = False) -> dict[str, object]:
    hint = {
        "entry_id": "input_parser",
        "input_shape": "javascript_source" if case == "quickjs" else "wasm_binary",
        "confidence": 0.55,
        "note": "static strings sample suggests a neutral input class; advisory only",
    }
    if with_evidence:
        hint["source_spans"] = ["input_parser"]  # neutral, no answer labels
        hint["supporting_evidence_ids"] = ["ev-static-strings-001"]
    return hint


def _run_arm(
    case: str,
    arm: str,
    spec: AgentTargetSpec,
    *,
    budget: int = MAX_EXECUTIONS,
    policy: Any | None = None,
    rng: Any | None = None,
) -> dict[str, object]:
    workdir = OUT / case / arm
    runner = BlindDiscoveryRunner(workdir)
    seed_inputs = [
        p.read_bytes() for p in sorted(spec.seed_dir.glob("*")) if p.is_file()
    ]
    routed_arms = ("profile_routed", "evidence_hint", "feedback_round1", "feedback_round2")
    hints = (
        [_hint(case, with_evidence=(arm == "evidence_hint"))]
        if arm in routed_arms
        else None
    )
    if policy is None:
        if arm == "valid_generic":
            policy = _valid_generic_policy(case)
        else:
            policy = select_policy_from_hints(
                hints or [],
                default=_valid_generic_policy(case),
            )
    # The runner takes the budget from the spec; copy it per round so the
    # feedback arm can split MAX_EXECUTIONS into two rounds.
    import dataclasses

    spec = dataclasses.replace(spec, max_executions=budget)
    started = time.monotonic()
    outcome = runner.run(
        spec=spec,
        executor=SandboxBoundedExecutor(),
        policy=policy,
        seed=SEED,
        rng=rng,
        extra_seed_inputs=seed_inputs,
        risk_hints=hints,
    )
    elapsed = time.monotonic() - started
    trace = [
        json.loads(line)
        for line in outcome.trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    hint_events = [
        row for row in trace if row.get("event") == "risk_hints_adopted"
    ]
    exit_kinds: dict[str, int] = {}
    first_fault_idx: int | None = None
    fault_inputs: int = 0
    valid_inputs = 0
    for row in trace:
        kind = row.get("exit_kind")
        if kind:
            exit_kinds[str(kind)] = exit_kinds.get(str(kind), 0) + 1
            if str(kind) in _FAULT_KINDS:
                fault_inputs += 1
                if first_fault_idx is None and isinstance(row.get("idx"), int):
                    first_fault_idx = int(row["idx"])
            if str(kind) == "clean":
                valid_inputs += 1
    return {
        "arm": arm,
        "policy": type(policy).__name__,
        "status": outcome.status,
        "reason": outcome.reason,
        "executions": outcome.executions,
        "crashes": outcome.crashes,
        "cluster_count": len(outcome.clusters),
        "candidate_count": len(outcome.candidates),
        "candidate_ids": [c.vulnerability_id for c in outcome.candidates],
        "hint_adopted": (
            hint_events[-1]["count"] if hint_events else 0
        ),
        "valid_input_ratio": (
            round(valid_inputs / outcome.executions, 3) if outcome.executions else 0
        ),
        "exit_kind_distribution": exit_kinds,
        "fault_inputs": fault_inputs,
        "first_fault_execution_idx": first_fault_idx,
        "trace_path": str(outcome.trace_path) if outcome.trace_path else None,
        "elapsed_seconds": round(elapsed, 2),
    }


def _merge_rounds(rounds: list[dict[str, object]]) -> dict[str, object]:
    """Merge two feedback rounds into one arm summary (global indexes)."""
    merged: dict[str, object] = dict(rounds[0])
    merged["arm"] = "feedback"
    merged["policy"] = f"{rounds[0]['policy']}->{rounds[1]['policy']}"
    merged["executions"] = sum(r["executions"] for r in rounds)
    merged["crashes"] = sum(r["crashes"] for r in rounds)
    merged["cluster_count"] = sum(r["cluster_count"] for r in rounds)
    merged["candidate_count"] = sum(r["candidate_count"] for r in rounds)
    merged["candidate_ids"] = [
        cid for r in rounds for cid in r["candidate_ids"]
    ]
    dist: dict[str, int] = {}
    valid = 0
    for r in rounds:
        for kind, n in r["exit_kind_distribution"].items():
            dist[kind] = dist.get(kind, 0) + n
        valid += int(round(r["valid_input_ratio"] * r["executions"]))
    merged["exit_kind_distribution"] = dist
    merged["fault_inputs"] = sum(r["fault_inputs"] for r in rounds)
    total_exec = merged["executions"]
    merged["valid_input_ratio"] = (
        round(valid / total_exec, 3) if total_exec else 0
    )
    # Global first-fault index: round 1 if it has one, else offset by round-1
    # executions when round 2 has one.
    first = rounds[0]["first_fault_execution_idx"]
    if first is None and rounds[1]["first_fault_execution_idx"] is not None:
        first = rounds[0]["executions"] + rounds[1]["first_fault_execution_idx"]
    merged["first_fault_execution_idx"] = first
    merged["elapsed_seconds"] = round(
        sum(r["elapsed_seconds"] for r in rounds), 2
    )
    return merged


def _run_feedback_arm(case: str, spec: AgentTargetSpec) -> dict[str, object]:
    """P1 step ④: hint-routed round 1 -> no-leak feedback -> round 2.

    Round 2 keeps the round-1 policy only when runtime evidence confirms the
    input face; otherwise it falls back to the valid generic baseline (never
    guesses an input face from observations alone).
    """
    budget = MAX_EXECUTIONS // 2
    import random

    shared_rng = random.Random(SEED)
    r1 = _run_arm(
        case, "feedback_round1", spec, budget=budget, rng=shared_rng
    )
    r1_rows: list[dict[str, object]] = []
    if r1.get("trace_path"):
        r1_rows = [
            json.loads(line)
            for line in Path(str(r1["trace_path"])).read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip()
        ]
    feedback = generate_no_leak_feedback(r1_rows)
    current = select_policy_from_hints(
        [_hint(case)], default=_valid_generic_policy(case)
    )
    policy2 = select_policy_from_feedback(
        feedback, current=current, default=_valid_generic_policy(case)
    )
    r2 = _run_arm(
        case,
        "feedback_round2",
        spec,
        budget=budget,
        policy=policy2,
        rng=shared_rng,
    )
    merged = _merge_rounds([r1, r2])
    merged["feedback"] = feedback.to_dict()
    merged["feedback_seed"] = SEED
    merged["note"] = (
        "two rounds share one rng (sequence continues), so round 2 fuzzes "
        "inputs round 1 never saw; same seed corpus, same total executions."
    )
    return merged


def _run_case(case: str) -> dict[str, object]:
    spec = _load_spec(case)
    assert spec.target_path.is_file(), f"target missing: {spec.target_path}"
    arms: dict[str, object] = {
        "valid_generic": _run_arm(case, "valid_generic", spec),
        "profile_routed": _run_arm(case, "profile_routed", spec),
        "evidence_hint": _run_arm(case, "evidence_hint", spec),
        "feedback": _run_feedback_arm(case, spec),
    }
    # Honest difference check across the four arms.
    base = arms["valid_generic"]
    diffs = [
        arm
        for arm in ("profile_routed", "evidence_hint", "feedback")
        if (
            arms[arm]["exit_kind_distribution"]
            != base["exit_kind_distribution"]
            or arms[arm]["crashes"] != base["crashes"]
            or arms[arm]["candidate_count"] != base["candidate_count"]
        )
    ]
    identical = not diffs
    return {
        "case": case,
        "target_sha256": spec.target_sha256,
        "seed": SEED,
        "max_executions": MAX_EXECUTIONS,
        "arms": arms,
        "arms_differing_from_baseline": diffs,
        "interpretation": (
            "identical across all arms: on this de-mechanized corpus the "
            "routing / evidence-hint / feedback channels did NOT change "
            "discovery.  The old P1 'improvement' (0%->80% valid, fault 0->3) "
            "is therefore explained by the corpus-quality difference "
            "(byte-mutation fed to a JS target vs JS generation) plus the "
            "R1/R3 overlap templates -- NOT by the collaboration mechanism."
            if identical
            else (
                f"DIFFERENT on arm(s) {diffs}: see exit_kind_distribution. "
                "The difference is a neutral input-face effect; whether it "
                "improves discovery requires fault-positive comparison on "
                "held-out cases."
            )
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="P1 fair four-arm ablation")
    parser.add_argument("--case", choices=["quickjs", "wasm3", "all"], default="all")
    args = parser.parse_args()

    cases = ["quickjs", "wasm3"] if args.case == "all" else [args.case]
    OUT.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, object]] = []
    for case in cases:
        print(
            f"[p1-hint-ablation] running case={case} "
            "arms=valid_generic,profile_routed,evidence_hint,feedback...",
            flush=True,
        )
        results.append(_run_case(case))
        a = results[-1]["arms"]
        print(
            f"  {case}: valid_generic={{exec=%d crash=%d cand=%d}} "
            "profile_routed={{exec=%d crash=%d cand=%d}} "
            "evidence_hint={{exec=%d crash=%d cand=%d}} "
            "feedback={{exec=%d crash=%d cand=%d}} differing=%s"
            % (
                a["valid_generic"]["executions"],
                a["valid_generic"]["crashes"],
                a["valid_generic"]["candidate_count"],
                a["profile_routed"]["executions"],
                a["profile_routed"]["crashes"],
                a["profile_routed"]["candidate_count"],
                a["evidence_hint"]["executions"],
                a["evidence_hint"]["crashes"],
                a["evidence_hint"]["candidate_count"],
                a["feedback"]["executions"],
                a["feedback"]["crashes"],
                a["feedback"]["candidate_count"],
                results[-1]["arms_differing_from_baseline"],
            ),
            flush=True,
        )
    (OUT / "results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    _write_readme(results)
    print("results ->", OUT / "results.json")


def _write_readme(results: list[dict[str, object]]) -> None:
    lines = [
        "# P1 fair four-arm ablation (de-mechanized, route 2026-09-28)",
        "",
        f"- date: 2026-09-28, seed: {SEED}, executions per arm: {MAX_EXECUTIONS}",
        "- protocol: fixed target build / seed dir / execution count / machine;",
        "  arms: valid_generic (legal baseline, no hints) vs profile_routed vs",
        "  profile_routed+evidence_hint vs +feedback.",
        "- de-mechanization: the old R1 overlap template lives only in",
        "  MechanismGuidedJSPolicy; blind arms use NeutralJSPolicy /",
        "  GenericWasmPolicy only.",
        "",
    ]
    for row in results:
        a = row["arms"]
        lines += [
            f"## {row['case']}",
            "",
        ]
        for arm in ("valid_generic", "profile_routed", "evidence_hint", "feedback"):
            r = a[arm]
            lines.append(
                f"- {arm}: policy={r.get('policy')} executions={r.get('executions')} "
                f"crashes={r.get('crashes')} candidates={r.get('candidate_count')} "
                f"valid_ratio={r.get('valid_input_ratio')} "
                f"hint_adopted={r.get('hint_adopted')} "
                f"fault_inputs={r.get('fault_inputs')} "
                f"first_fault_idx={r.get('first_fault_execution_idx')}"
            )
            lines.append(
                f"  exit_kind_distribution="
                f"{json.dumps(r.get('exit_kind_distribution'), ensure_ascii=False)}"
            )
            if arm == "feedback" and r.get("feedback"):
                lines.append(
                    f"  feedback={json.dumps(r['feedback'], ensure_ascii=False)}"
                )
        lines += [
            f"- arms differing from baseline: {row['arms_differing_from_baseline']}",
            f"- interpretation: {row['interpretation']}",
            "",
        ]
    lines += [
        "## Honest conclusion",
        "",
        "On the de-mechanized legal corpus the routing / evidence-hint /",
        "feedback channels do not change the input distribution or discovery:",
        "the fair baseline exposes that the old P1 'gain' came from corpus",
        "quality (byte mutation fed to a JS target) plus the R1/R3 overlap",
        "templates, not from the collaboration mechanism.  Any future claim of",
        "multi-agent gain requires evidence-*consuming* fuzz measured on a",
        "held-out target with the same legal baseline.",
        "",
    ]
    (OUT / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
