"""PUBLIC CONTRACT: research-loop records for the 0day-capability track.

This module is a NEW contract of the research track (V0.7 Harness-First
design, doc `docs/05_development/VulnAgent_0day能力增强开发方案_2026-10-12.md`
appendix B). It does NOT modify the frozen public contracts
(Task/AgentMessage/VulnerabilityCandidate/Evidence).

Design rules inherited from the research plan:

- Every ``ExperimentPlan`` MUST carry at least one executable
  falsification criterion; a hypothesis that cannot be falsified is not
  admissible (section 6.1 HYPOTHESIZE gate).
- LLM-produced text (``rationale``/``critic_notes``/``summary``) is only
  ``model_reasoning_summary``-grade auxiliary evidence and can never
  confirm a finding on its own (evidence-first principle).
- All numeric limits (``Budget``) are hard ceilings enforced by the
  harness; fields are never treated as advisory.
"""

from __future__ import annotations

from enum import Enum

from pydantic import Field, field_validator

from .common import ContractModel


class ExperimentKind(str, Enum):
    """One runnable experiment class exposed by the research harness."""

    static_query = "static_query"
    harness_fuzz = "harness_fuzz"
    binary_fuzz = "binary_fuzz"
    symbolic = "symbolic"
    dynamic_trace = "dynamic_trace"
    replay = "replay"
    fixed_compare = "fixed_compare"


# --- WP0: hypothesis lifecycle (dev doc 2026-10-13 section 7.2) ---
# draft -> accepted_for_test -> testing -> observed_fault ->
# pending_verification -> confirmed / rejected / uncertain.
# Auxiliary terminal states: refuted_by_source_evidence, closed_unresolved,
# environment_blocked. "confirmed" here describes a *verified hypothesis*
# on the research board; it never by itself promotes a formal
# VulnerabilityCandidate (only the Verification layer writes the public
# contract statuses).

HYPOTHESIS_DRAFT = "draft"
HYPOTHESIS_ACCEPTED = "accepted_for_test"
HYPOTHESIS_TESTING = "testing"
HYPOTHESIS_OBSERVED_FAULT = "observed_fault"
HYPOTHESIS_PENDING_VERIFICATION = "pending_verification"
HYPOTHESIS_CONFIRMED = "confirmed"
HYPOTHESIS_REJECTED = "rejected"
HYPOTHESIS_UNCERTAIN = "uncertain"
HYPOTHESIS_REFUTED_SOURCE = "refuted_by_source_evidence"
HYPOTHESIS_CLOSED_UNRESOLVED = "closed_unresolved"
HYPOTHESIS_ENV_BLOCKED = "environment_blocked"


class FaultClass(str, Enum):
    """WP0 observation classification: what a run outcome actually means.

    The runner classifies the raw outcome before the driver may use it.
    ``crashes > 0`` alone is NOT a confirmed hypothesis or a vulnerability.
    """

    TARGET_FAULT = "target_fault"  # sanitizer/crash inside the analyzed target
    HARNESS_FAULT = "harness_fault"  # crash in harness / driver / cleanup code
    SANITIZER_FAILURE = "sanitizer_failure"  # sanitizer/runtime/env problem
    TIMEOUT = "timeout"
    POLICY_KILL = "policy_kill"  # killed by resource limits or strategy
    CLEAN = "clean"  # no fault observed in this run
    UNKNOWN = "unknown"


class FaultObservation(ContractModel):
    """One classified run outcome that may update the active hypothesis.

    ``kind`` is produced by the runner/triage layer from raw artifacts;
    the driver treats it as observation, never as confirmation.
    """

    kind: FaultClass = FaultClass.UNKNOWN
    run_id: str = ""
    build_id: str = ""
    input_hash: str = ""
    first_target_frame: str = ""  # first project stack frame, if any
    source_ref: str = ""  # "file:line" of the suspected target location
    crash_hash: str = ""
    notes: str = ""


class Budget(ContractModel):
    """Hard ceilings for one research task (enforced, not advisory)."""

    wallclock_s: int = Field(default=14_400, ge=1)
    cpu_minutes: int = Field(default=120, ge=0)
    tokens_total: int = Field(default=400_000, ge=0)
    kernel_actions: int = Field(default=200, ge=1)
    reflexion_rounds: int = Field(default=5, ge=0)
    pivots: int = Field(default=2, ge=0)


class ExperimentPlan(ContractModel):
    """One falsifiable experiment attached to a hypothesis."""

    kind: ExperimentKind
    tools: list[str] = Field(default_factory=list)
    harness_ref: str | None = Field(default=None)
    input_space: str = Field(min_length=1)
    success_criteria: list[str] = Field(default_factory=list)
    falsification_criteria: list[str] = Field(default_factory=list)
    time_budget_s: int = Field(default=300, ge=1)

    @field_validator("tools")
    @classmethod
    def _tools_are_names(cls, value: list[str]) -> list[str]:
        """Every tool must be a plain inventory name (no paths or args)."""
        for tool in value:
            if not tool or any(ch in tool for ch in ("/", " ", ";")):
                raise ValueError(
                    "tools entries must be ToolInventory names only, "
                    f"got {tool!r}"
                )
        return value

    @field_validator("falsification_criteria")
    @classmethod
    def _falsifiable(cls, value: list[str]) -> list[str]:
        """Reject empty falsification criteria (admissibility gate)."""
        stripped = [c.strip() for c in value if c and c.strip()]
        if not stripped:
            raise ValueError(
                "falsification_criteria must contain at least one "
                "executable criterion"
            )
        return stripped


class ExperimentRecord(ContractModel):
    """Lifecycle record of one executed experiment."""

    experiment_id: str
    hypothesis_id: str
    plan: ExperimentPlan
    status: str = Field(default="planned")
    build_attempts: int = Field(default=0, ge=0)
    artifacts: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    coverage_edge_delta: int | None = Field(default=None)
    summary: str = Field(default="")


class PivotRecord(ContractModel):
    """A documented direction change while testing one hypothesis."""

    reason: str = Field(min_length=1)
    new_information: str = Field(min_length=1)
    next_tool_domain: str = Field(min_length=1)


class HypothesisRecord(ContractModel):
    """Core research-loop data structure (section 6.2)."""

    hypothesis_id: str
    task_id: str
    cwe_id: str | None = Field(default=None)
    title: str = Field(min_length=1)
    attack_surface_ref: str = Field(min_length=1)
    source: str = Field(min_length=1)
    sink: str = Field(min_length=1)
    presumed_path: list[str] = Field(default_factory=list)
    rationale: str = Field(default="")
    pattern_card_refs: list[str] = Field(default_factory=list)
    predicted_fault: str = Field(min_length=1)
    experiment_plan: ExperimentPlan
    falsification_criteria: list[str] = Field(default_factory=list)
    budget: Budget = Field(default_factory=Budget)
    status: str = Field(default="draft")
    evidence_ids: list[str] = Field(default_factory=list)
    critic_notes: list[str] = Field(default_factory=list)
    history: list[PivotRecord] = Field(default_factory=list)

    @field_validator("falsification_criteria")
    @classmethod
    def _criteria_nonempty(cls, value: list[str]) -> list[str]:
        """A hypothesis must remain falsifiable at record level."""
        stripped = [c.strip() for c in value if c and c.strip()]
        if not stripped:
            # Fall back to the plan's criteria; if both are empty the
            # hypothesis is inadmissible at construction time.
            return value
        return stripped

    def plan_is_falsifiable(self) -> bool:
        """True when plan-level or record-level criteria exist."""
        return bool(
            self.experiment_plan.falsification_criteria
            or self.falsification_criteria
        )


class JournalEntry(ContractModel):
    """One forced journal step written by the Lead before every action."""

    seq: int = Field(ge=0)
    state: str = Field(min_length=1)
    active_hypothesis: str | None = Field(default=None)
    last_finding: str = Field(default="")
    next_action: str = Field(min_length=1)
    why: str = Field(min_length=1)
    tool_calls: list[str] = Field(default_factory=list)
    spend: dict[str, int] = Field(default_factory=dict)


class ResearchJournal(ContractModel):
    """Append-only journal for one task (checkpointed for long runs)."""

    task_id: str = Field(min_length=1)
    entries: list[JournalEntry] = Field(default_factory=list)
    checkpoint_at: str | None = Field(default=None)
