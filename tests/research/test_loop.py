"""Research loop state machine and HypothesisBoard discipline (M2)."""

from __future__ import annotations

import pytest

from vulnagent.contracts.research import (
    Budget,
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
    ResearchJournal,
)
from vulnagent.research.loop import (
    HypothesisBoard,
    ResearchLoop,
    ResearchLoopError,
    ResearchState,
)


def _falsifiable_plan() -> ExperimentPlan:
    return ExperimentPlan(
        kind=ExperimentKind.harness_fuzz,
        tools=["libfuzzer"],
        input_space="length-prefixed chunk",
        success_criteria=["crash in target code"],
        falsification_criteria=["1e4 runs without crash under ASan"],
    )


def _hypothesis(hypothesis_id: str = "h1", *, falsifiable: bool = True) -> HypothesisRecord:
    return HypothesisRecord(
        hypothesis_id=hypothesis_id,
        task_id="t1",
        cwe_id="CWE-787",
        title="length-confusion heap overflow",
        attack_surface_ref="parse_chunk",
        source="input_length",
        sink="memcpy",
        presumed_path=["parse", "chunk_loop", "memcpy"],
        rationale="length field not clamped",
        pattern_card_refs=["cwe-787-heap-write-length-confusion"],
        predicted_fault="heap-buffer-overflow write",
        experiment_plan=_falsifiable_plan(),
        falsification_criteria=(
            ["1e4 runs without crash under ASan"] if falsifiable else []
        ),
    )


def _loop() -> ResearchLoop:
    return ResearchLoop(task_id="t1", budget=Budget())


class TestTransitions:
    def test_initial_state_is_recon(self) -> None:
        assert _loop().state == ResearchState.RECON

    def test_legal_transition(self) -> None:
        loop = _loop()
        loop.transition(ResearchState.SURFACE)
        assert loop.state == ResearchState.SURFACE

    def test_illegal_transition_raises(self) -> None:
        loop = _loop()
        with pytest.raises(ResearchLoopError):
            loop.transition(ResearchState.BUILD)  # not reachable from RECON

    def test_noop_transition_raises(self) -> None:
        loop = _loop()
        with pytest.raises(ResearchLoopError):
            loop.transition(ResearchState.RECON)

    def test_terminal_done_has_no_transitions(self) -> None:
        loop = _loop()
        loop.state = ResearchState.DONE
        with pytest.raises(ResearchLoopError):
            loop.transition(ResearchState.PIVOT)

    def test_round_increments_on_hypothesize(self) -> None:
        loop = _loop()
        loop.transition(ResearchState.SURFACE)
        loop.transition(ResearchState.HYPOTHESIZE)
        assert loop.round == 1

    def test_wallclock_guard_per_state(self) -> None:
        loop = _loop()
        assert loop.wallclock_guard_s() > 0
        loop.state = ResearchState.PIVOT
        assert loop.wallclock_guard_s() == 10 * 60


class TestBudget:
    def test_charge_and_remaining(self) -> None:
        loop = _loop()
        loop.charge(wallclock_s=100, cpu_minutes=10, tokens=5_000, actions=5)
        remaining = loop.remaining()
        assert remaining["wallclock_s"] == loop.budget.wallclock_s - 100
        assert remaining["cpu_minutes"] == loop.budget.cpu_minutes - 10
        assert remaining["tokens"] == loop.budget.tokens_total - 5_000
        assert remaining["actions"] == loop.budget.kernel_actions - 5

    def test_budget_exhausted_flags(self) -> None:
        loop = _loop()
        loop.charge(tokens=loop.budget.tokens_total)
        assert loop.budget_exhausted()
        assert loop.remaining()["tokens"] == 0

    def test_exhaustion_forces_blocked_budget(self) -> None:
        loop = _loop()
        loop.transition(ResearchState.SURFACE)
        loop.charge(tokens=loop.budget.tokens_total)
        loop.transition(ResearchState.HYPOTHESIZE)
        assert loop.state == ResearchState.BLOCKED_BUDGET

    def test_exhaustion_allows_evidence_package(self) -> None:
        loop = _loop()
        loop.transition(ResearchState.SURFACE)
        loop.transition(ResearchState.HYPOTHESIZE)
        loop.charge(actions=loop.budget.kernel_actions)
        loop.transition(ResearchState.PLAN)  # forced BLOCKED_BUDGET
        assert loop.state == ResearchState.BLOCKED_BUDGET
        loop.transition(ResearchState.EVIDENCE_PACKAGE)
        assert loop.state == ResearchState.EVIDENCE_PACKAGE


class TestJournal:
    def test_journal_entry_append(self) -> None:
        loop = _loop()
        entry = loop.journal_entry(
            active_hypothesis=None,
            last_finding="surface scan done",
            next_action="hypothesize",
            why="two memory sinks found",
        )
        assert entry.seq == 0
        assert entry.state == "recon"
        assert len(loop.journal.entries) == 1

    def test_require_journal_before_action(self) -> None:
        loop = _loop()
        with pytest.raises(ResearchLoopError):
            loop.require_journal_before_action()
        loop.journal_entry(
            active_hypothesis=None,
            last_finding="done",
            next_action="hypothesize",
            why="continue",
        )
        loop.require_journal_before_action()  # same state -> ok

    def test_stale_journal_rejected(self) -> None:
        loop = _loop()
        loop.journal_entry(
            active_hypothesis=None,
            last_finding="done",
            next_action="hypothesize",
            why="continue",
        )
        loop.transition(ResearchState.SURFACE)
        with pytest.raises(ResearchLoopError):
            loop.require_journal_before_action()


class TestHypothesisBoard:
    def test_add_admissible(self) -> None:
        board = HypothesisBoard()
        board.add(_hypothesis(), round_no=1)
        assert len(board) == 1

    def test_reject_unfalsifiable(self) -> None:
        # The contract layer rejects empty falsification criteria at
        # construction — a hypothesis without executable falsification
        # cannot even be expressed (section 6.1 HYPOTHESIZE gate).
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            ExperimentPlan(
                kind=ExperimentKind.harness_fuzz,
                tools=["libfuzzer"],
                input_space="x",
                success_criteria=["crash"],
                falsification_criteria=[],  # rejected at contract layer
            )

    def test_duplicate_rejected(self) -> None:
        board = HypothesisBoard()
        board.add(_hypothesis(), round_no=1)
        with pytest.raises(ResearchLoopError):
            board.add(_hypothesis(), round_no=1)

    def test_board_full(self) -> None:
        board = HypothesisBoard(max_hypotheses=1)
        board.add(_hypothesis("h1"), round_no=1)
        with pytest.raises(ResearchLoopError):
            board.add(_hypothesis("h2"), round_no=1)

    def test_max_new_per_round(self) -> None:
        board = HypothesisBoard(max_new_per_round=1)
        board.add(_hypothesis("h1"), round_no=1)
        with pytest.raises(ResearchLoopError):
            board.add(_hypothesis("h2"), round_no=1)

    def test_pivot_limit(self) -> None:
        board = HypothesisBoard()
        hypothesis = _hypothesis()
        hypothesis.history.append(
            {"reason": "r", "new_information": "n", "next_tool_domain": "d"}
        )
        hypothesis.history.append(
            {"reason": "r", "new_information": "n", "next_tool_domain": "d"}
        )
        board.add(hypothesis, round_no=1)
        assert not board.can_pivot("h1")
        assert board.pivot_count("h1") == 2

    def test_active_and_close(self) -> None:
        board = HypothesisBoard()
        board.add(_hypothesis(), round_no=1)
        assert board.active("h1")
        board.close("h1", "falsified")
        assert not board.active("h1")

    def test_ordered_heuristic(self) -> None:
        board = HypothesisBoard()
        board.add(_hypothesis("h-basic"), round_no=1)
        rich = _hypothesis("h-rich")
        rich.presumed_path = ["a", "b", "c", "d"]
        rich.pattern_card_refs = ["card1", "card2"]
        board.add(rich, round_no=1)
        assert board.ordered()[0].hypothesis_id == "h-rich"
