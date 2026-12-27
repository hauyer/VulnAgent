"""Research-kernel container smoke (M3 round 4): loop + REAL fuzz execution.

Drives the ResearchLoop state machine with a deterministic strategy but
executes the RUN state for real (libFuzzer + sanitizers inside the
research container, network-isolated). Proves the kernel assembly end to
end: RECON -> SURFACE -> HYPOTHESIZE (pattern card seed) -> PLAN -> BUILD
-> RUN (real fuzz on a holdout-registered target) -> OBSERVE -> TRIAGE ->
EVIDENCE_PACKAGE -> DONE, with forced-journal discipline and a checkpoint.

This is NOT a vulnerability hunt: the strategy is scripted, the target is
the B0 practice/registry target, and 0-crash outcomes are honest. When a
real T1 model key is available the same machinery runs with LLM-filled
payloads (roles.py) — only the payload source changes.

Run inside research-base:m1 (has clang/libFuzzer):
  docker run --rm --network none --entrypoint python3 -v <repo>:/repo -w /repo \
    research-base:m1 experiments/research/run_research_smoke.py \
    --target cjson-1.7.18 --seconds 60
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))  # container system python
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.contracts.research import (  # noqa: E402
    Budget,
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
)
from vulnagent.knowledge.patterns import PatternCardLibrary  # noqa: E402
from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
import run_holdout_track as holdout  # noqa: E402


class KernelSmokeDriver:
    """Scripted strategy; RUN delegates to the real fuzz track."""

    def __init__(self, loop: ResearchLoop, *, target_key: str, cfg: dict,
                 work_dir: Path, seconds: int) -> None:
        self.loop = loop
        self.target_key = target_key
        self.cfg = cfg
        self.work_dir = work_dir
        self.seconds = seconds
        self.card = PatternCardLibrary().get("CWE-617")
        self.run_report: dict = {}

    def step(self) -> None:
        s = self.loop.state
        if s is ResearchState.RECON:
            self.loop.journal_entry(
                active_hypothesis=None,
                last_finding=f"target {self.target_key} registry present",
                next_action="surface",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.SURFACE)
        elif s is ResearchState.SURFACE:
            self.loop.journal_entry(
                active_hypothesis=None,
                last_finding="surface: sanitizer fuzz of registered target",
                next_action="hypothesize",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.HYPOTHESIZE)
        elif s is ResearchState.HYPOTHESIZE:
            plan = ExperimentPlan(
                kind=ExperimentKind.harness_fuzz,
                tools=["libfuzzer"],
                harness_ref=self.cfg["harness"],
                input_space=self.cfg.get("seed_dir", "seeds/"),
                success_criteria=["crash with sanitizer signature"],
                falsification_criteria=[
                    f"{self.seconds}s run yields 0 crashes",
                    "replay of any artifact on fix build stays clean",
                ],
                time_budget_s=self.seconds,
            )
            hypothesis = HypothesisRecord(
                hypothesis_id="h-smoke-1",
                task_id=self.loop.task_id,
                cwe_id=self.card.cwe,
                title="parse-path hypothesis",
                attack_surface_ref=self.target_key,
                source="parse()",
                sink="validate()",
                presumed_path=["parse()", "validate()"],
                rationale="smoke driver: single pattern-card hypothesis",
                pattern_card_refs=[self.card.cwe],
                predicted_fault="sanitizer crash",
                experiment_plan=plan,
                falsification_criteria=plan.falsification_criteria,
                budget=Budget(wallclock_s=self.seconds + 60, kernel_actions=30),
            )
            self.loop.board.add(hypothesis, round_no=self.loop.round)
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding="hypothesis admitted (falsifiable)",
                next_action="plan",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.PLAN)
        elif s is ResearchState.PLAN:
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding="plan: reuse holdout harness",
                next_action="build",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.BUILD)
        elif s is ResearchState.BUILD:
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding="build delegated to fuzz track",
                next_action="run",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.charge(wallclock_s=1, actions=1)
            self.loop.transition(ResearchState.RUN)
        elif s is ResearchState.RUN:
            self.run_report = holdout.run_track(
                target_key=self.target_key, cfg=self.cfg,
                work_dir=self.work_dir, seconds=self.seconds,
            )
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding=(
                    f"real run done: {self.run_report['fuzz'].get('execs', 0)} "
                    f"execs, {self.run_report['unique_crashes']} unique crashes"
                ),
                next_action="observe",
                why="smoke driver",
            )
            self.loop.charge(wallclock_s=self.seconds, actions=1)
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.OBSERVE)
        elif s is ResearchState.OBSERVE:
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding=(
                    f"manifest written: {self.run_report['unique_crashes']} "
                    "unique groups"
                ),
                next_action="triage",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.TRIAGE)
        elif s is ResearchState.TRIAGE:
            # Honest triage: no crash evidence -> close unresolved (kernel
            # never invents CONFIRMED from a 0-crash run).
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding="no crash evidence; closed unresolved",
                next_action="evidence package",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.board.close("h-smoke-1", "closed_unresolved")
            self.loop.transition(ResearchState.EVIDENCE_PACKAGE)
        elif s is ResearchState.EVIDENCE_PACKAGE:
            pkg = {
                "task_id": self.loop.task_id,
                "state_path": [e.state for e in self.loop.journal.entries],
                "hypotheses": [
                    {"id": h.hypothesis_id, "cwe": h.cwe_id,
                     "status": h.status}
                    for h in self.loop.board._records.values()
                ],
                "run": self.run_report,
                "honest_note": (
                    "kernel assembly smoke: scripted strategy, no T1 model; "
                    "no 0day/novel claim. Verify with verify_holdout after "
                    "GT sealing."
                ),
            }
            (self.work_dir / "smoke_report.json").write_text(
                json.dumps(pkg, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            save_checkpoint(self.loop, self.work_dir)
            self.loop.journal_entry(
                active_hypothesis="h-smoke-1",
                last_finding="evidence package + checkpoint written",
                next_action="done",
                why="smoke driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.DONE)
        else:
            raise AssertionError(f"driver cannot handle state {s}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="cjson-1.7.18")
    parser.add_argument("--workdir", default="artifacts/holdout/work/smoke")
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args(argv)

    targets = holdout.load_holdout_targets()
    if args.target not in targets:
        print(json.dumps({"error": f"unknown target {args.target!r}"}))
        return 2
    work_dir = REPO_ROOT / args.workdir / args.target
    work_dir.mkdir(parents=True, exist_ok=True)

    loop = ResearchLoop(
        task_id=f"kernel-smoke-{args.target}",
        budget=Budget(wallclock_s=args.seconds + 120, kernel_actions=50),
    )
    driver = KernelSmokeDriver(
        loop, target_key=args.target, cfg=targets[args.target],
        work_dir=work_dir, seconds=args.seconds,
    )
    while loop.state is not ResearchState.DONE:
        driver.step()

    report = {
        "final_state": loop.state.value,
        "journal_entries": len(loop.journal.entries),
        "wallclock_spent_s": int(loop._spent_wallclock_s),
        "actions_spent": loop._spent_actions,
        "smoke_report": str(work_dir / "smoke_report.json"),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
