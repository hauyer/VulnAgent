"""Research-loop state machine (section 6.1).

The loop is a deterministic, testable state machine around the LLM-role
slots: every transition is guarded by the task ``Budget``, every Lead
action must first write a Journal entry (ReAct discipline), and the
HypothesisBoard enforces per-hypothesis pivot limits and age. The LLM
never drives control flow — it only fills the structured payloads inside
the current state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from vulnagent.contracts.research import (
    Budget,
    HypothesisRecord,
    JournalEntry,
    ResearchJournal,
)


class ResearchState(str, Enum):
    """The 12 states of the research loop (section 6.1 table)."""

    RECON = "recon"
    SURFACE = "surface"
    HYPOTHESIZE = "hypothesize"
    PLAN = "plan"
    BUILD = "build"
    RUN = "run"
    OBSERVE = "observe"
    TRIAGE = "triage"
    PIVOT = "pivot"
    CONFIRMED = "confirmed"
    VARIANT = "variant"
    EVIDENCE_PACKAGE = "evidence_package"

    BLOCKED_BUILD = "blocked_build"
    BLOCKED_BUDGET = "blocked_budget"
    DONE = "done"


# Deterministic transfer table: current state -> allowed next states.
_TRANSITIONS: dict[ResearchState, frozenset[ResearchState]] = {
    ResearchState.RECON: frozenset({ResearchState.SURFACE, ResearchState.BLOCKED_BUILD, ResearchState.BLOCKED_BUDGET}),
    ResearchState.SURFACE: frozenset({ResearchState.HYPOTHESIZE, ResearchState.BLOCKED_BUDGET}),
    ResearchState.HYPOTHESIZE: frozenset({ResearchState.PLAN, ResearchState.PIVOT, ResearchState.BLOCKED_BUDGET}),
    ResearchState.PLAN: frozenset({ResearchState.BUILD, ResearchState.PIVOT, ResearchState.BLOCKED_BUDGET}),
    ResearchState.BUILD: frozenset({ResearchState.RUN, ResearchState.PIVOT, ResearchState.BLOCKED_BUILD, ResearchState.BLOCKED_BUDGET}),
    ResearchState.RUN: frozenset({ResearchState.OBSERVE, ResearchState.BLOCKED_BUDGET}),
    ResearchState.OBSERVE: frozenset({ResearchState.TRIAGE, ResearchState.PIVOT}),
    ResearchState.TRIAGE: frozenset({ResearchState.CONFIRMED, ResearchState.PIVOT, ResearchState.EVIDENCE_PACKAGE}),
    ResearchState.PIVOT: frozenset({ResearchState.HYPOTHESIZE, ResearchState.PLAN, ResearchState.BLOCKED_BUDGET}),
    ResearchState.CONFIRMED: frozenset({ResearchState.VARIANT, ResearchState.EVIDENCE_PACKAGE}),
    ResearchState.VARIANT: frozenset({ResearchState.EVIDENCE_PACKAGE}),
    ResearchState.EVIDENCE_PACKAGE: frozenset({ResearchState.DONE}),
    ResearchState.BLOCKED_BUILD: frozenset({ResearchState.PIVOT, ResearchState.DONE}),
    ResearchState.BLOCKED_BUDGET: frozenset({ResearchState.EVIDENCE_PACKAGE, ResearchState.DONE}),
    ResearchState.DONE: frozenset(),
}

# Budget guard per state (section 6.1 table; seconds).
_STATE_WALLCLOCK_S: dict[ResearchState, int] = {
    ResearchState.RECON: 30 * 60,
    ResearchState.SURFACE: 60 * 60,
    ResearchState.HYPOTHESIZE: 20 * 60,
    ResearchState.PLAN: 10 * 60,
    ResearchState.BUILD: 45 * 60,
    ResearchState.RUN: 20 * 60,
    ResearchState.OBSERVE: 5 * 60,
    ResearchState.TRIAGE: 30 * 60,
    ResearchState.PIVOT: 10 * 60,
    ResearchState.CONFIRMED: 30 * 60,
    ResearchState.VARIANT: 30 * 60,
    ResearchState.EVIDENCE_PACKAGE: 30 * 60,
    ResearchState.BLOCKED_BUILD: 1,
    ResearchState.BLOCKED_BUDGET: 1,
    ResearchState.DONE: 1,
}


class ResearchLoopError(RuntimeError):
    """Invalid state transition or guard failure."""


@dataclass(slots=True)
class HypothesisBoard:
    """Admissible-hypothesis board with ordering and pivot discipline.

    A hypothesis is admissible only when it carries executable
    falsification criteria (section 6.1 HYPOTHESIZE gate — the Critic
    screen happens before it reaches the board; the board enforces the
    structural part).
    """

    max_hypotheses: int = 20
    max_new_per_round: int = 5
    _records: dict[str, HypothesisRecord] = field(default_factory=dict)
    _round_added: dict[str, int] = field(default_factory=dict)

    def add(self, hypothesis: HypothesisRecord, round_no: int) -> None:
        if hypothesis.hypothesis_id in self._records:
            raise ResearchLoopError("hypothesis already on board")
        if len(self._records) >= self.max_hypotheses:
            raise ResearchLoopError(f"hypothesis board full ({self.max_hypotheses})")
        if not hypothesis.plan_is_falsifiable():
            raise ResearchLoopError(
                "inadmissible hypothesis: no executable falsification criteria"
            )
        added_this_round = sum(
            1 for r in self._round_added.values() if r == round_no
        )
        if added_this_round >= self.max_new_per_round:
            raise ResearchLoopError(
                f"max_new_per_round={self.max_new_per_round} reached"
            )
        self._records[hypothesis.hypothesis_id] = hypothesis
        self._round_added[hypothesis.hypothesis_id] = round_no

    def by_id(self, hypothesis_id: str) -> HypothesisRecord | None:
        return self._records.get(hypothesis_id)

    def pivot_count(self, hypothesis_id: str) -> int:
        record = self._records.get(hypothesis_id)
        return len(record.history) if record else 0

    def can_pivot(self, hypothesis_id: str, *, max_pivots: int = 2) -> bool:
        return self.pivot_count(hypothesis_id) < max_pivots

    def active(self, hypothesis_id: str) -> bool:
        return (
            hypothesis_id in self._records
            and self._records[hypothesis_id].status
            not in {"falsified", "pivoted", "closed_unresolved"}
        )

    def ordered(self) -> list[HypothesisRecord]:
        """Sort by (expected information value x feasibility), heuristic only."""
        return sorted(
            self._records.values(),
            key=lambda h: (
                len(h.presumed_path) + len(h.pattern_card_refs),
                -len(h.rationale),
            ),
            reverse=True,
        )

    def close(self, hypothesis_id: str, status: str) -> None:
        record = self._records.get(hypothesis_id)
        if record is None:
            raise ResearchLoopError(f"unknown hypothesis {hypothesis_id!r}")
        record.status = status

    def __len__(self) -> int:
        return len(self._records)


class ResearchLoop:
    """Deterministic state machine with budget guards and journal hooks."""

    def __init__(
        self,
        *,
        task_id: str,
        budget: Budget | None = None,
        board: HypothesisBoard | None = None,
        journal: ResearchJournal | None = None,
    ) -> None:
        self.task_id = task_id
        self.budget = budget or Budget()
        self.board = board or HypothesisBoard()
        self.journal = journal or ResearchJournal(task_id=task_id)
        self.state = ResearchState.RECON
        self.round = 0
        self._spent_wallclock_s = 0.0
        self._spent_cpu_min = 0.0
        self._spent_tokens = 0
        self._spent_actions = 0
        # WP5 run lineage: set by the runner when a checkpoint is resumed.
        self.run_id: str = ""
        self.parent_run_id: str = ""

    # ------------------------------------------------------------ budget
    def charge(
        self,
        *,
        wallclock_s: float = 0.0,
        cpu_minutes: float = 0.0,
        tokens: int = 0,
        actions: int = 0,
    ) -> None:
        self._spent_wallclock_s += wallclock_s
        self._spent_cpu_min += cpu_minutes
        self._spent_tokens += tokens
        self._spent_actions += actions

    def remaining(self) -> dict[str, int]:
        """Remaining budget per dimension (clamped at 0)."""
        return {
            "wallclock_s": max(0, self.budget.wallclock_s - int(self._spent_wallclock_s)),
            "cpu_minutes": max(0, self.budget.cpu_minutes - int(self._spent_cpu_min)),
            "tokens": max(0, self.budget.tokens_total - self._spent_tokens),
            "actions": max(0, self.budget.kernel_actions - self._spent_actions),
        }

    def budget_exhausted(self) -> bool:
        remaining = self.remaining()
        return (
            remaining["wallclock_s"] <= 0
            or remaining["cpu_minutes"] <= 0
            or remaining["tokens"] <= 0
            or remaining["actions"] <= 0
        )

    # ----------------------------------------------------------- journal
    def journal_entry(
        self,
        *,
        active_hypothesis: str | None,
        last_finding: str,
        next_action: str,
        why: str,
        tool_calls: list[str] | None = None,
    ) -> JournalEntry:
        """Append a forced journal entry (Lead must do this before acting)."""
        entry = JournalEntry(
            seq=len(self.journal.entries),
            state=self.state.value,
            active_hypothesis=active_hypothesis,
            last_finding=last_finding,
            next_action=next_action,
            why=why,
            tool_calls=tool_calls or [],
            spend={
                "wallclock_s": int(self._spent_wallclock_s),
                "cpu_minutes": int(self._spent_cpu_min),
                "tokens": self._spent_tokens,
                "actions": self._spent_actions,
            },
        )
        self.journal.entries.append(entry)
        return entry

    # ---------------------------------------------------- state transfer
    def transition(self, target: ResearchState) -> None:
        """Validate and apply a transition; budget exhaustion forces BLOCKED_BUDGET."""
        if target == self.state:
            raise ResearchLoopError(f"no-op transition to {target.value}")
        allowed = _TRANSITIONS[self.state]
        if target not in allowed:
            raise ResearchLoopError(
                f"illegal transition {self.state.value} -> {target.value}"
            )
        if self.budget_exhausted() and target not in {
            ResearchState.EVIDENCE_PACKAGE,
            ResearchState.DONE,
            ResearchState.BLOCKED_BUDGET,
        }:
            self.state = ResearchState.BLOCKED_BUDGET
            return
        self.state = target
        self.round += 1 if target == ResearchState.HYPOTHESIZE else 0

    def wallclock_guard_s(self) -> int:
        """Per-state wall-clock ceiling (seconds)."""
        return _STATE_WALLCLOCK_S[self.state]

    def require_journal_before_action(self) -> None:
        """ReAct discipline: the last entry must mention the current state."""
        if not self.journal.entries:
            raise ResearchLoopError("journal empty: Lead must write an entry first")
        last = self.journal.entries[-1]
        if last.state != self.state.value:
            raise ResearchLoopError(
                "journal is stale: last entry state "
                f"{last.state!r} != current {self.state.value!r}"
            )
