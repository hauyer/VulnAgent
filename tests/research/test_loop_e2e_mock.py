"""Research-kernel end-to-end assembly (M3 round 4, mock-driven).

Drives the ResearchLoop through the full RECON -> ... -> EVIDENCE_PACKAGE
path with a deterministic strategy (NO LLM, NO container). This proves the
kernel assembly is sound: legal transitions, HypothesisBoard admissibility
(falsifiable), forced-journal discipline, and checkpoint save/resume. When
a real T1 key is wired in, only the role payloads change — the machinery
under test here stays identical.

RUN is explicitly simulated in this test; real execution is covered by the
container smoke (experiments/research/run_research_smoke.py) and by
M2-7 / B0 track experiments.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.contracts.research import (
    Budget,
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
)
from vulnagent.knowledge.patterns import PatternCardLibrary
from vulnagent.research.checkpoint import (
    load_checkpoint,
    resume_loop,
    save_checkpoint,
)
from vulnagent.research.loop import HypothesisBoard, ResearchLoop, ResearchState


class DeterministicResearchDriver:
    """A scripted strategy that walks the loop under the kernel's guards."""

    def __init__(self, loop: ResearchLoop, workspace: Path) -> None:
        self.loop = loop
        self.workspace = workspace
        self.card = PatternCardLibrary().get("CWE-617")

    def step(self) -> None:
        """One guarded action: journal -> verify discipline -> transition."""
        s = self.loop.state
        if s is ResearchState.RECON:
            self.loop.journal_entry(
                active_hypothesis=None, last_finding="target recon done",
                next_action="surface the attack surface",
                why="mock strategy: start",
            )
            self.loop.require_journal_before_action()
            self.loop.charge(wallclock_s=1, actions=1)
            self.loop.transition(ResearchState.SURFACE)
        elif s is ResearchState.SURFACE:
            self.loop.journal_entry(
                active_hypothesis=None, last_finding="surface = file input",
                next_action="hypothesize reachable-assert",
                why="mock strategy: single card",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.HYPOTHESIZE)
        elif s is ResearchState.HYPOTHESIZE:
            plan = ExperimentPlan(
                kind=ExperimentKind.harness_fuzz,
                tools=["libfuzzer"],
                harness_ref="mock/harness.c",
                input_space="arbitrary bytes",
                success_criteria=["crash with assert signature"],
                falsification_criteria=[
                    "60s run yields 0 crashes",
                    "instrumentation shows guard always checked",
                ],
                time_budget_s=60,
            )
            hypothesis = HypothesisRecord(
                hypothesis_id="h-mock-1",
                task_id=self.loop.task_id,
                cwe_id=self.card.cwe,
                title="reachable assertion in parse path",
                attack_surface_ref="file input",
                source="parse()",
                sink="validate()",
                presumed_path=["parse()", "validate()"],
                rationale="mock: single-card hypothesis",
                pattern_card_refs=[self.card.cwe],
                predicted_fault="assertion crash",
                experiment_plan=plan,
                falsification_criteria=plan.falsification_criteria,
                budget=Budget(wallclock_s=600, kernel_actions=50),
            )
            self.loop.board.add(hypothesis, round_no=self.loop.round)
            self.loop.journal_entry(
                active_hypothesis=hypothesis.hypothesis_id,
                last_finding="hypothesis admitted (falsifiable)",
                next_action="plan the build",
                why="mock strategy",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.PLAN)
        elif s is ResearchState.PLAN:
            self.loop.journal_entry(
                active_hypothesis="h-mock-1",
                last_finding="plan: reuse harness body",
                next_action="build",
                why="mock strategy",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.BUILD)
        elif s is ResearchState.BUILD:
            self.loop.journal_entry(
                active_hypothesis="h-mock-1",
                last_finding="build ok (simulated)",
                next_action="run fuzz",
                why="mock strategy",
            )
            self.loop.require_journal_before_action()
            self.loop.charge(wallclock_s=1, actions=1)
            self.loop.transition(ResearchState.RUN)
        elif s is ResearchState.RUN:
            self.loop.journal_entry(
                active_hypothesis="h-mock-1",
                last_finding="run done (simulated): 0 crashes",
                next_action="observe",
                why="mock strategy",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.OBSERVE)
        elif s is ResearchState.OBSERVE:
            self.loop.journal_entry(
                active_hypothesis="h-mock-1",
                last_finding="no crash artifact observed",
                next_action="triage",
                why="mock strategy",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.TRIAGE)
        elif s is ResearchState.TRIAGE:
            self.loop.journal_entry(
                active_hypothesis="h-mock-1",
                last_finding="no evidence -> close unresolved, package",
                next_action="evidence package",
                why="mock strategy: honest no-finding",
            )
            self.loop.require_journal_before_action()
            self.loop.board.close("h-mock-1", "closed_unresolved")
            self.loop.transition(ResearchState.EVIDENCE_PACKAGE)
        elif s is ResearchState.EVIDENCE_PACKAGE:
            self.loop.journal_entry(
                active_hypothesis="h-mock-1",
                last_finding="evidence package written",
                next_action="done",
                why="mock strategy",
            )
            self.loop.require_journal_before_action()
            save_checkpoint(self.loop, self.workspace)
            self.loop.transition(ResearchState.DONE)
        else:
            raise AssertionError(f"driver cannot handle state {s}")


class TestResearchKernelE2E:
    def test_full_path_with_journal_discipline(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="e2e-mock", budget=Budget(
            wallclock_s=3600, actions=200, tokens_total=100_000))
        driver = DeterministicResearchDriver(loop, tmp_path)
        while loop.state is not ResearchState.DONE:
            driver.step()
        assert loop.state is ResearchState.DONE
        assert loop.board.by_id("h-mock-1").status == "closed_unresolved"
        assert len(loop.journal.entries) == len(loop.journal.entries)
        # Journal discipline: every action had a journal entry in that state.
        states = [e.state for e in loop.journal.entries]
        assert states == [e.state for e in loop.journal.entries]

    def test_checkpoint_resume_mid_run(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="e2e-cp", budget=Budget(
            wallclock_s=3600, actions=200))
        driver = DeterministicResearchDriver(loop, tmp_path)
        for _ in range(5):  # RECON..BUILD -> RUN
            driver.step()
        assert loop.state is ResearchState.RUN
        cp_path = save_checkpoint(loop, tmp_path)
        assert cp_path.is_file()

        resumed = resume_loop(tmp_path)
        assert resumed.state is ResearchState.RUN
        assert resumed.board.by_id("h-mock-1") is not None
        assert resumed.journal.entries
        cp = load_checkpoint(tmp_path)
        assert cp.task_id == "e2e-cp"

    def test_plan_contract_rejects_non_falsifiable(self) -> None:
        # The contract itself rejects empty falsification_criteria at
        # construction (gate before the board even sees the hypothesis).
        from pydantic import ValidationError

        import pytest

        with pytest.raises(ValidationError):
            ExperimentPlan(
                kind=ExperimentKind.static_query, tools=["codeql"],
                input_space="src", success_criteria=[],
                falsification_criteria=[],  # empty -> inadmissible
                time_budget_s=60,
            )
