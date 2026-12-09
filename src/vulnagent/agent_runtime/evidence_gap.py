"""Evidence-gap driven planning (WP3).

The planner is the platform's own routing core: instead of a fixed call order
it inspects what evidence a candidate actually lacks (concrete location, call
path, guard/sanitizer, runtime evidence, fixed-version contrast, engine
disagreement) and picks the next bounded action.  Each action carries a budget,
permission requirement, expected evidence and a failure fallback.

Design rules (development guide section 8.2):

- ``if target not admitted: STOP(blocked)``
- ``if no concrete location: parse_or_index``
- ``if candidate has source->sink but Guard unknown: guard_recheck``
- ``if two tools disagree: independent_review``
- ``if dynamic allowed and testable local input surface: bounded_fuzz``
- ``if evidence enough for decision: verification``
- ``else: STOP(uncertain_with_missing_evidence)``

The planner is deterministic; an LLM may *suggest* actions but never bypasses
the ToolRegistry.  Supervisor keeps the final route validation and loop limits.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from vulnagent.contracts import (
    AnalysisContext,
    EvidenceType,
    TargetType,
    Task,
    VulnerabilityCandidate,
)

# Candidate metadata keys the planner reads.  Native and external engines both
# write these through the audit / normalization paths (WP2).
_META_LOCATION_FILE = "location_file"
_META_LOCATION_LINE = "location_line"
_META_SINK = "sink"
_META_GUARD = "guard"
_META_GUARD_REACH = "guard_reachability"   # WP2: guard dominance over danger
_META_TAINT_SOURCE = "source_kinds"
_META_ENTRY = "entry_point"
_META_LIFECYCLE = "lifecycle_chain"        # WP2: alloc/free/access evidence ids
_META_HARNESS_ENTRY = "harness_entry"      # WP2: harness entry point evidence
_META_FIXED_COMPARED = "fixed_version_compared"
_META_FUZZ_CANDIDATE = "fuzz_candidate"
_META_ENGINE = "engine"
_META_PROVIDER = "provider"


class EvidenceGapKind(str, Enum):
    """The kinds of missing evidence the planner distinguishes."""

    NO_CONCRETE_LOCATION = "no_concrete_location"
    MISSING_CALL_PATH = "missing_call_path"
    UNKNOWN_GUARD = "unknown_guard"
    GUARD_AMBIGUOUS = "guard_ambiguous"            # WP2: guard seen, dominance unknown
    LIFECYCLE_UNRESOLVED = "lifecycle_unresolved"  # WP2: free/access without visible create chain
    REACHABILITY_WEAK = "reachability_weak"        # WP2: no call path entry->danger
    HARNESS_ENTRY_UNKNOWN = "harness_entry_unknown"  # WP2: no harness entry for dynamic check
    MISSING_RUNTIME = "missing_runtime"
    MISSING_FIXED_CONTRAST = "missing_fixed_contrast"
    ENGINE_DISAGREEMENT = "engine_disagreement"
    EVIDENCE_SUFFICIENT = "evidence_sufficient"
    TARGET_BLOCKED = "target_blocked"
    # AUD-16: observation-driven loop gaps.  Same enum, no parallel vocabulary.
    OBSERVATION_UNAVAILABLE = "observation_unavailable"
    HARNESS_BLOCKED = "harness_blocked"
    INPUT_REACH_UNPROVEN = "input_reach_unproven"
    EVIDENCE_INCOMPLETE = "evidence_incomplete"
    EVIDENCE_UNDETERMINED = "evidence_undetermined"
    COVERAGE_UNMEASURED = "coverage_unmeasured"
    COVERAGE_PLATEAU = "coverage_plateau"
    CRASH_ABSENT = "crash_absent"
    BUDGET_EXHAUSTED = "budget_exhausted"
    NO_GAP = "no_gap"


class PlannedAction(str, Enum):
    """Bounded next actions the planner may request."""

    PARSE_OR_INDEX = "parse_or_index"
    GUARD_RECHECK = "guard_recheck"
    LIFECYCLE_TRACE = "lifecycle_trace"        # WP2: build alloc/free/access chain
    SOURCE_QUERY = "source_query"              # WP2: targeted source read (guard dominance / reachability)
    HARNESS_SELFCHECK = "harness_selfcheck"    # WP2: probe harness entry for the danger
    INDEPENDENT_REVIEW = "independent_review"
    BOUNDED_FUZZ = "bounded_fuzz"
    VERIFICATION = "verification"
    STOP_BLOCKED = "stop_blocked"
    STOP_UNCERTAIN = "stop_uncertain_missing_evidence"
    # AUD-16: actions only the observation loop may request.
    COLLECT_COVERAGE = "collect_coverage"
    CHANGE_INPUT_STRATEGY = "change_input_strategy"
    COLLECT_EVIDENCE = "collect_evidence"
    STOP_BUDGET = "stop_budget"


@dataclass(frozen=True, slots=True)
class ActionBinding:
    """Budget, permission, expected evidence and fallback for one action."""

    action: PlannedAction
    budget_seconds: int
    permission_required: str
    expected_evidence: str
    failure_fallback: PlannedAction


@dataclass(slots=True)
class CandidateGap:
    """The evidence-gap summary for a single candidate."""

    candidate: VulnerabilityCandidate
    gap_kind: EvidenceGapKind
    reason: str
    components: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PlanDecision:
    """The planner's deterministic decision for the current context."""

    action: PlannedAction
    gap_kind: EvidenceGapKind
    rationale: str
    candidate_id: str | None = None
    binding: ActionBinding | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


_ACTION_BINDINGS: dict[PlannedAction, ActionBinding] = {
    PlannedAction.PARSE_OR_INDEX: ActionBinding(
        action=PlannedAction.PARSE_OR_INDEX,
        budget_seconds=120,
        permission_required="static_read",
        expected_evidence="concrete file/function/line location",
        failure_fallback=PlannedAction.STOP_UNCERTAIN,
    ),
    PlannedAction.GUARD_RECHECK: ActionBinding(
        action=PlannedAction.GUARD_RECHECK,
        budget_seconds=120,
        permission_required="static_read",
        expected_evidence="guard/sanitizer presence and reachability",
        failure_fallback=PlannedAction.STOP_UNCERTAIN,
    ),
    PlannedAction.LIFECYCLE_TRACE: ActionBinding(
        action=PlannedAction.LIFECYCLE_TRACE,
        budget_seconds=180,
        permission_required="static_read",
        expected_evidence="alloc/free/access lifecycle chain per object",
        failure_fallback=PlannedAction.SOURCE_QUERY,
    ),
    PlannedAction.SOURCE_QUERY: ActionBinding(
        action=PlannedAction.SOURCE_QUERY,
        budget_seconds=120,
        permission_required="static_read",
        expected_evidence="guard dominance / entry-to-danger call path",
        failure_fallback=PlannedAction.GUARD_RECHECK,
    ),
    PlannedAction.HARNESS_SELFCHECK: ActionBinding(
        action=PlannedAction.HARNESS_SELFCHECK,
        budget_seconds=180,
        permission_required="dynamic_run",
        expected_evidence="harness entry reaching the danger under controlled input",
        failure_fallback=PlannedAction.SOURCE_QUERY,
    ),
    PlannedAction.INDEPENDENT_REVIEW: ActionBinding(
        action=PlannedAction.INDEPENDENT_REVIEW,
        budget_seconds=120,
        permission_required="static_read",
        expected_evidence="independent engine or reviewer verdict",
        failure_fallback=PlannedAction.VERIFICATION,
    ),
    PlannedAction.BOUNDED_FUZZ: ActionBinding(
        action=PlannedAction.BOUNDED_FUZZ,
        budget_seconds=300,
        permission_required="dynamic_run",
        expected_evidence="runtime trace / crash / sanitizer output",
        failure_fallback=PlannedAction.GUARD_RECHECK,
    ),
    PlannedAction.VERIFICATION: ActionBinding(
        action=PlannedAction.VERIFICATION,
        budget_seconds=120,
        permission_required="static_read",
        expected_evidence="verification verdict with missing-evidence list",
        failure_fallback=PlannedAction.STOP_UNCERTAIN,
    ),
    PlannedAction.COLLECT_COVERAGE: ActionBinding(
        action=PlannedAction.COLLECT_COVERAGE,
        budget_seconds=120,
        permission_required="dynamic_run",
        expected_evidence="measured coverage rate and delta",
        failure_fallback=PlannedAction.STOP_UNCERTAIN,
    ),
    PlannedAction.CHANGE_INPUT_STRATEGY: ActionBinding(
        action=PlannedAction.CHANGE_INPUT_STRATEGY,
        budget_seconds=300,
        permission_required="dynamic_run",
        expected_evidence="new input strategy with measurable delta",
        failure_fallback=PlannedAction.STOP_UNCERTAIN,
    ),
    PlannedAction.COLLECT_EVIDENCE: ActionBinding(
        action=PlannedAction.COLLECT_EVIDENCE,
        budget_seconds=120,
        permission_required="static_read",
        expected_evidence="concrete evidence for each listed item",
        failure_fallback=PlannedAction.STOP_UNCERTAIN,
    ),
    PlannedAction.STOP_BUDGET: ActionBinding(
        action=PlannedAction.STOP_BUDGET,
        budget_seconds=0,
        permission_required="none",
        expected_evidence="no further action within the remaining budget",
        failure_fallback=PlannedAction.STOP_BLOCKED,
    ),
}


class EvidenceGapPlanner:
    """Deterministic evidence-gap planner.

    Pure and side-effect free: it reads ``AnalysisContext`` and returns a
    ``PlanDecision``.  It never executes tools and never mutates state.
    """

    def __init__(
        self,
        *,
        fuzz_budget_seconds: int = 300,
        guard_recheck_budget_seconds: int = 120,
        require_admission: bool = False,
    ) -> None:
        self.fuzz_budget_seconds = fuzz_budget_seconds
        self.guard_recheck_budget_seconds = guard_recheck_budget_seconds
        # Fail-closed for non-mock profiles: a task without an explicit
        # admission marker is treated as not admitted instead of assumed OK.
        self.require_admission = require_admission

    def plan(
        self,
        task: Task,
        context: AnalysisContext,
    ) -> PlanDecision:
        """Decide the next bounded action from accumulated evidence gaps."""

        if not self._admitted(task):
            return PlanDecision(
                action=PlannedAction.STOP_BLOCKED,
                gap_kind=EvidenceGapKind.TARGET_BLOCKED,
                rationale="target is not admitted; analysis is blocked",
                metadata={"admitted": False},
            )

        if not context.findings:
            return PlanDecision(
                action=PlannedAction.PARSE_OR_INDEX,
                gap_kind=EvidenceGapKind.NO_CONCRETE_LOCATION,
                rationale="no candidate yet; need parse/index to find concrete locations",
                binding=_ACTION_BINDINGS[PlannedAction.PARSE_OR_INDEX],
            )

        # Prefer the highest-priority candidate for gap analysis.
        ranked = sorted(
            context.findings,
            key=lambda item: item.confidence,
            reverse=True,
        )
        target_candidate = ranked[0]
        return self._plan_for(task, context, target_candidate)

    def _plan_for(
        self,
        task: Task,
        context: AnalysisContext,
        target_candidate: VulnerabilityCandidate,
    ) -> PlanDecision:
        """Shared per-candidate branch logic (plan() and recompute()).

        Deterministic and pure: reads context, returns a decision.  The
        EvidenceGap -> PlannedAction -> Evidence -> Gap recompute loop calls
        this for the candidate the new evidence belongs to.
        """
        if not self._has_location(target_candidate):
            return PlanDecision(
                action=PlannedAction.PARSE_OR_INDEX,
                gap_kind=EvidenceGapKind.NO_CONCRETE_LOCATION,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} lacks a "
                    "concrete location"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.PARSE_OR_INDEX],
            )

        if self._lifecycle_unresolved(target_candidate):
            return PlanDecision(
                action=PlannedAction.LIFECYCLE_TRACE,
                gap_kind=EvidenceGapKind.LIFECYCLE_UNRESOLVED,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} has an "
                    "open alloc/free/access lifecycle tail"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.LIFECYCLE_TRACE],
            )

        if self._missing_call_path(target_candidate, context):
            return PlanDecision(
                action=PlannedAction.GUARD_RECHECK,
                gap_kind=EvidenceGapKind.MISSING_CALL_PATH,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} has a sink "
                    "but no call path evidence"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.GUARD_RECHECK],
            )

        if self._guard_unknown(target_candidate, context):
            return PlanDecision(
                action=PlannedAction.GUARD_RECHECK,
                gap_kind=EvidenceGapKind.UNKNOWN_GUARD,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} has "
                    "source->sink but the guard/sanitizer is unknown"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.GUARD_RECHECK],
            )

        # WP2: reachability / harness-entry gaps. These run after the static
        # basics (location, call path, guard presence) so a dynamic probe is
        # never ordered without a harness entry, and a lifecycle suspicion is
        # not fuzzed before the alloc/free/access chain is visible.
        if self._guard_ambiguous(target_candidate):
            return PlanDecision(
                action=PlannedAction.SOURCE_QUERY,
                gap_kind=EvidenceGapKind.GUARD_AMBIGUOUS,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} has a "
                    "guard but its dominance over the danger is unproven"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.SOURCE_QUERY],
            )

        if self._reachability_weak(target_candidate, context):
            return PlanDecision(
                action=PlannedAction.SOURCE_QUERY,
                gap_kind=EvidenceGapKind.REACHABILITY_WEAK,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} lacks a "
                    "verified entry->danger call path"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.SOURCE_QUERY],
            )

        if self._harness_entry_unknown(task, target_candidate):
            return PlanDecision(
                action=PlannedAction.HARNESS_SELFCHECK,
                gap_kind=EvidenceGapKind.HARNESS_ENTRY_UNKNOWN,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} needs a "
                    "dynamic probe but no harness entry is established"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.HARNESS_SELFCHECK],
            )

        if self._engines_disagree(context):
            return PlanDecision(
                action=PlannedAction.INDEPENDENT_REVIEW,
                gap_kind=EvidenceGapKind.ENGINE_DISAGREEMENT,
                rationale="independent engines disagree on a candidate",
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.INDEPENDENT_REVIEW],
            )

        if self._fuzz_wanted(task, target_candidate, context):
            return PlanDecision(
                action=PlannedAction.BOUNDED_FUZZ,
                gap_kind=EvidenceGapKind.MISSING_RUNTIME,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} has a "
                    "testable local input surface and dynamic execution is "
                    "authorized"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.BOUNDED_FUZZ],
            )

        if not self._fixed_contrast_present(target_candidate):
            return PlanDecision(
                action=PlannedAction.GUARD_RECHECK,
                gap_kind=EvidenceGapKind.MISSING_FIXED_CONTRAST,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} lacks "
                    "fixed-version contrast evidence"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.GUARD_RECHECK],
            )

        if self._evidence_sufficient(target_candidate, context):
            return PlanDecision(
                action=PlannedAction.VERIFICATION,
                gap_kind=EvidenceGapKind.EVIDENCE_SUFFICIENT,
                rationale=(
                    f"candidate {target_candidate.vulnerability_id} has enough "
                    "evidence for an independent verdict"
                ),
                candidate_id=target_candidate.vulnerability_id,
                binding=_ACTION_BINDINGS[PlannedAction.VERIFICATION],
            )

        return PlanDecision(
            action=PlannedAction.STOP_UNCERTAIN,
            gap_kind=EvidenceGapKind.MISSING_RUNTIME,
            rationale=(
                f"candidate {target_candidate.vulnerability_id} remains "
                "uncertain with missing evidence"
            ),
            candidate_id=target_candidate.vulnerability_id,
        )

    # -- deterministic predicates ------------------------------------------

    def _admitted(self, task: Task) -> bool:
        """Admission is an explicit grant, never an implicit default.

        ``admitted`` in target metadata is authoritative when present.  When it
        is absent the task is blocked unless this planner was built for the
        mock profile (which exercises wiring, not real targets).
        """
        meta = task.target.metadata or {}
        if "admitted" in meta:
            return bool(meta.get("admitted"))
        return not self.require_admission

    @staticmethod
    def _has_location(candidate: VulnerabilityCandidate) -> bool:
        location = candidate.location
        if location is None:
            return False
        return bool(location.file_path or location.binary_address or location.module_name)

    @staticmethod
    def _missing_call_path(
        candidate: VulnerabilityCandidate,
        context: AnalysisContext,
    ) -> bool:
        has_path = any(
            item.evidence_type in {EvidenceType.CALL_PATH, EvidenceType.DATA_FLOW}
            for item in context.evidence
            if item.evidence_id in (candidate.evidence_ids or [])
        )
        sink = (candidate.metadata or {}).get(_META_SINK)
        entry = (candidate.metadata or {}).get(_META_ENTRY)
        # WP2: with an entry point known, the weaker "no verified path from
        # entry to danger" case is REACHABILITY_WEAK; MISSING_CALL_PATH is
        # reserved for "sink without any entry/path context at all".
        return bool(sink) and not entry and not has_path

    @staticmethod
    def _guard_unknown(
        candidate: VulnerabilityCandidate,
        context: AnalysisContext,
    ) -> bool:
        guard = (candidate.metadata or {}).get(_META_GUARD)
        if guard:
            return False
        guard_evidence = any(
            item.evidence_type in {EvidenceType.TAINT_PATH, EvidenceType.DATA_FLOW}
            and bool((item.data or {}).get("guard"))
            for item in context.evidence
            if item.evidence_id in (candidate.evidence_ids or [])
        )
        return not guard_evidence

    # ------------------------------------------------------------------
    # WP2 lifecycle / reachability / harness-entry predicates
    # ------------------------------------------------------------------
    def _harness_entry_unknown(
        self,
        task: Task,
        candidate: VulnerabilityCandidate,
    ) -> bool:
        dynamic_allowed = bool(
            (task.target.metadata or {}).get("dynamic_allowed")
            or (task.target.metadata or {}).get("fuzz_authorized")
        )
        if not dynamic_allowed:
            return False
        entry = (candidate.metadata or {}).get(_META_HARNESS_ENTRY)
        # explicit "needed"/"pending"/False triggers the gap; absence means
        # "not evaluated" and keeps the legacy entry_point-based fuzz flow.
        if entry is None or entry is True:
            return False
        if isinstance(entry, str):
            return entry in {"needed", "pending", "unknown", "missing"}
        return True

    @staticmethod
    def _lifecycle_unresolved(candidate: VulnerabilityCandidate) -> bool:
        """Open lifecycle tail: free/access without a resolvable create chain
        (or a chain the extractor marked unknown)."""
        chain = (candidate.metadata or {}).get(_META_LIFECYCLE)
        if chain is None:
            return False
        if isinstance(chain, str):
            return chain in {"open", "unknown", "missing"}
        if isinstance(chain, dict):
            return chain.get("status") in {"open", "unknown", "missing"}
        return False

    @staticmethod
    def _guard_ambiguous(candidate: VulnerabilityCandidate) -> bool:
        guard = (candidate.metadata or {}).get(_META_GUARD)
        if not guard:
            return False
        reach = (candidate.metadata or {}).get(_META_GUARD_REACH)
        # explicit "unknown" only — absence means "not evaluated" and keeps
        # the legacy guard-recheck flow untouched.
        return reach == "unknown"

    @staticmethod
    def _reachability_weak(
        candidate: VulnerabilityCandidate,
        context: AnalysisContext,
    ) -> bool:
        has_path = any(
            item.evidence_type in {EvidenceType.CALL_PATH, EvidenceType.DATA_FLOW}
            for item in context.evidence
            if item.evidence_id in (candidate.evidence_ids or [])
        )
        entry = (candidate.metadata or {}).get(_META_ENTRY)
        sink = (candidate.metadata or {}).get(_META_SINK)
        if not sink:
            return False
        # entry known but no verified path from it to the danger
        return bool(entry) and not has_path

    # ------------------------------------------------------------------
    # WP2: EvidenceGap -> PlannedAction -> Evidence -> Gap recompute loop.
    # The planner is deterministic and pure; a single step is one plan()
    # call.  ``recompute`` is the loop contract for tests and the driver:
    # after an action produced new evidence, recompute decides the next gap.
    # ------------------------------------------------------------------
    def recompute(
        self,
        candidate: VulnerabilityCandidate,
        context: AnalysisContext,
    ) -> PlanDecision:
        """Re-run planning for one candidate after new evidence arrived.

        Equivalent to a single plan() pass restricted to this candidate;
        it is what the driver calls after each PlannedAction completes, so
        the loop is EvidenceGap -> action -> evidence -> recompute -> ... .
        """
        if not self._admitted(context.task):
            return PlanDecision(
                action=PlannedAction.STOP_BLOCKED,
                gap_kind=EvidenceGapKind.TARGET_BLOCKED,
                rationale="target is not admitted; analysis is blocked",
                metadata={"admitted": False},
            )
        return self._plan_for(context.task, context, candidate)
    @staticmethod
    def _engines_disagree(context: AnalysisContext) -> bool:
        providers = {
            str(item.metadata.get(_META_PROVIDER) or item.metadata.get(_META_ENGINE) or "")
            for item in context.findings
        }
        providers.discard("")
        return len(providers) >= 2

    def _fuzz_wanted(
        self,
        task: Task,
        candidate: VulnerabilityCandidate,
        context: AnalysisContext,
    ) -> bool:
        metadata = task.target.metadata
        dynamic_allowed = bool(
            metadata.get("dynamic_allowed") or metadata.get("fuzz_authorized")
        )
        if not dynamic_allowed:
            return False
        if candidate.metadata.get(_META_FUZZ_CANDIDATE) is False:
            return False
        # WP2 recompute loop: once runtime evidence exists (crash / trace /
        # sanitizer output), bounded fuzz is done — don't re-order it.
        runtime_present = any(
            item.evidence_type
            in {
                EvidenceType.RUNTIME_TRACE,
                EvidenceType.CRASH_LOG,
                EvidenceType.SANITIZER_OUTPUT,
                EvidenceType.STACK_TRACE,
            }
            for item in context.evidence
            if item.evidence_id in (candidate.evidence_ids or [])
        )
        if runtime_present:
            return False
        entry = candidate.metadata.get(_META_ENTRY) or metadata.get("input_surface")
        return bool(entry)

    @staticmethod
    def _fixed_contrast_present(candidate: VulnerabilityCandidate) -> bool:
        return bool(candidate.metadata.get(_META_FIXED_COMPARED))

    @staticmethod
    def _evidence_sufficient(
        candidate: VulnerabilityCandidate,
        context: AnalysisContext,
    ) -> bool:
        owned = {
            item.evidence_id
            for item in context.evidence
            if item.evidence_id in (candidate.evidence_ids or [])
        }
        return len(owned) >= 1


__all__ = [
    "ActionBinding",
    "CandidateGap",
    "EvidenceGapKind",
    "EvidenceGapPlanner",
    "PlanDecision",
    "PlannedAction",
]
