"""AUD-16 observation-driven loop: rule-based gap -> next-round target.

Pure and deterministic: ``plan(task, context, state)`` only reads the already
produced ``ObservationLedger`` and the latest FUZZ_RESULT metadata.  It never
calls a model, executes a tool, writes a Task/Candidate status or creates
Evidence.  The Supervisor owns routing; this module only produces ordered
candidates ("what is still missing").
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from vulnagent.contracts import AnalysisContext, Task

from .evidence_gap import EvidenceGapKind, PlannedAction
from .fact_graph import FactKind, LayeredFactGraph
from .observation import (
    REQUIRED_OBSERVATION_KEYS,
    Observation,
    ObservationLedger,
    ObservationState,
    canonical_json,
    collect_observations,
    latest_fuzz_result_payload,
)
from .router import AgentRoute
from .state import RuntimeState

SCHEMA = "observation-loop/1"

#: At most one extra FUZZ round beyond the original call.
MAX_EXTRA_ROUNDS = 1

#: Matches ``RuntimePolicy.max_agent_steps``: an extra round may only run when
#: four more executable steps still fit inside the hard step budget.
MAX_AGENT_STEPS = 15

#: One-sentence explanations for every termination code the loop may emit.
TERMINATION_DETAILS: dict[str, str] = {
    "observation_blocked": "目标未通过门禁，已停止动态观测。",
    "observation_unavailable": "关键观测缺失或无法解析，无法判断目标是否达成。",
    "observation_budget_exhausted": "任务预算已耗尽，停止追加观测轮次。",
    "observation_no_progress": "再无新增观测收益或已达到追加轮次上限，停止追加观测轮次。",
    "observation_harness_blocked": "Harness 构建或烟测未通过，无法执行有效观测。",
    "observation_input_reach_unproven": "输入可达性未证实，无法确认目标代码被执行。",
    "observation_evidence_gap": "证据审计不完整或存在未知项，现有证据不足以判定。",
    "observation_coverage_unmeasured": "覆盖数据缺失或不可解析，不能把未知覆盖当作已测。",
}

_FUZZ_ACTIONS = frozenset({
    PlannedAction.BOUNDED_FUZZ,
    PlannedAction.CHANGE_INPUT_STRATEGY,
})

_NO_APPEND_PROGRESS = frozenset({"stalled", "regressed", "blocked", "degraded"})

#: Optional observations whose absence must degrade the plan (signed Q5).
_OPTIONAL_DECISION_KEYS = ("evidence.grade", "budget.status")

_CONFIG_KEYS = (
    "seed",
    "mode",
    "corpus_entries",
    "mutation_strategy",
    "executions",
    "target_functions",
)

_MAX_FUNCTIONS = 50


def _sha16(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()[:16]


def _measured(ledger: ObservationLedger, key: str) -> Observation | None:
    observation = ledger.get(key)
    if observation is None or observation.state is not ObservationState.MEASURED:
        return None
    return observation


def _value(ledger: ObservationLedger, key: str) -> object | None:
    observation = _measured(ledger, key)
    return observation.value if observation is not None else None


def _as_list(value: object | None) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value][:_MAX_FUNCTIONS]
    return []


def _config_signature(payload: dict[str, object] | None, delta: dict[str, object]) -> str:
    metadata = payload.get("metadata") if isinstance(payload, dict) else None
    config: dict[str, object] = {}
    if isinstance(metadata, dict):
        for key in _CONFIG_KEYS:
            value = metadata.get(key)
            if isinstance(value, (str, int, float, bool)):
                config[key] = value
            elif isinstance(value, (list, tuple)) and all(
                isinstance(item, (str, int, float, bool)) for item in value
            ):
                config[key] = list(value)
    config["strategy_delta"] = delta
    return "cfg_" + _sha16(config)


def _strategy_delta(functions: list[str]) -> dict[str, object]:
    if functions:
        return {"preferred_direction_exclude": list(functions)}
    return {"mutation_strategy": "rotate"}


@dataclass(frozen=True, slots=True)
class ObservationTarget:
    """One ordered, machine-checkable next-round goal."""

    target_id: str
    priority: int
    gap_kind: EvidenceGapKind
    action: PlannedAction
    rationale: str
    parameters: dict[str, object]
    expected: dict[str, object]
    source_observation_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...] = ()
    degraded: bool = False

    def to_public_dict(self) -> dict[str, object]:
        return {
            "target_id": self.target_id,
            "priority": self.priority,
            "gap_kind": self.gap_kind.value,
            "action": self.action.value,
            "rationale": self.rationale,
            "parameters": self.parameters,
            "expected": self.expected,
            "source_observation_ids": list(self.source_observation_ids),
            "evidence_refs": list(self.evidence_refs),
            "degraded": self.degraded,
        }


@dataclass(frozen=True, slots=True)
class ProgressVerdict:
    """Whether round n moved closer to the previous round's target."""

    state: str
    previous_digest: str | None
    ledger_digest: str
    satisfied_target_ids: tuple[str, ...]
    reason: str

    def to_public_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            "previous_digest": self.previous_digest,
            "ledger_digest": self.ledger_digest,
            "satisfied_target_ids": list(self.satisfied_target_ids),
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ObservationPlan:
    """The planner's deterministic decision for the current round."""

    ledger_digest: str
    round_index: int
    targets: tuple[ObservationTarget, ...]
    route: AgentRoute
    termination: str | None
    degraded: bool
    degraded_reason: str
    progress: ProgressVerdict
    termination_detail: str | None = None
    #: "active" once the graph carries at least one live HYPOTHESIS node;
    #: "unavailable_no_hypotheses" when the whitebox-hypothesis branch
    #: contributes nothing, so callers cannot report it as in effect.
    hypothesis_branch_status: str = "unavailable_no_hypotheses"

    def to_public_dict(self) -> dict[str, object]:
        targets = [target.to_public_dict() for target in self.targets]
        return {
            "schema": SCHEMA,
            "round": self.round_index,
            "ledger_digest": self.ledger_digest,
            "hypothesis_branch_status": self.hypothesis_branch_status,
            "targets": targets,
            "route": self.route.value,
            "termination_reason": self.termination,
            "termination_detail": self.termination_detail,
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "progress": self.progress.to_public_dict(),
            "next_target": (
                targets[0]
                if self.route is AgentRoute.FUZZ and targets else None
            ),
        }


class ObservationLoopPlanner:
    """Rules-only planner; no LLM scoring and no side effects."""

    def __init__(
        self,
        *,
        max_extra_rounds: int = MAX_EXTRA_ROUNDS,
        max_agent_steps: int = MAX_AGENT_STEPS,
        require_admission: bool = False,
    ) -> None:
        if max_extra_rounds < 0:
            raise ValueError("max_extra_rounds cannot be negative")
        if max_agent_steps < 1:
            raise ValueError("max_agent_steps must be positive")
        self.max_extra_rounds = max_extra_rounds
        self.max_agent_steps = max_agent_steps
        # Non-mock profiles fail closed: no admission marker means blocked.
        self.require_admission = require_admission

    # ------------------------------------------------------------------
    def plan(
        self,
        task: Task,
        context: AnalysisContext,
        state: RuntimeState,
    ) -> ObservationPlan:
        ledger = collect_observations(task, context, state)
        known_evidence = {
            item.evidence_id for item in context.evidence
            if isinstance(getattr(item, "evidence_id", None), str)
        }
        payload = latest_fuzz_result_payload(state)

        targets: list[ObservationTarget] = []
        blocked = self._target_blocked(task, ledger, known_evidence)
        required_failure = self._observation_unavailable(ledger, known_evidence)
        harness_blocked = self._harness_blocked(ledger, known_evidence)
        reach_unproven = self._input_reach_unproven(ledger, known_evidence)
        evidence_gap = self._evidence_gap(ledger, known_evidence)
        coverage_unmeasured = (
            None if required_failure is not None
            else self._coverage_unmeasured(ledger, known_evidence)
        )
        coverage_plateau = (
            None if coverage_unmeasured is not None
            else self._coverage_plateau(ledger, payload, known_evidence)
        )
        crash_absent = (
            None if (coverage_unmeasured is not None or coverage_plateau is not None)
            else self._crash_absent(ledger, payload, known_evidence)
        )
        hypothesis_gap = self._fact_graph_hypothesis_gap(
            context, ledger, payload, known_evidence,
        )
        budget = self._budget(ledger, known_evidence)

        for candidate in (
            blocked, required_failure, harness_blocked, reach_unproven,
            evidence_gap, coverage_unmeasured, coverage_plateau, hypothesis_gap,
            crash_absent, budget,
        ):
            if candidate is not None:
                targets.append(candidate)

        degraded_reasons: list[str] = []
        if required_failure is not None:
            for key in sorted(REQUIRED_OBSERVATION_KEYS):
                observation = ledger.get(key)
                if observation is not None and observation.state is not ObservationState.MEASURED:
                    degraded_reasons.append(observation.reason)
        else:
            for key in _OPTIONAL_DECISION_KEYS:
                observation = ledger.get(key)
                if observation is not None and observation.state is not ObservationState.MEASURED:
                    degraded_reasons.append(observation.reason)
        degraded = bool(degraded_reasons)
        primary_reasons = sorted(set(
            reason for reason in degraded_reasons if reason
        ))
        degraded_reason = primary_reasons[0] if primary_reasons else ""

        if not targets and not degraded:
            targets.append(
                self._make_target(
                    priority=9,
                    gap_kind=EvidenceGapKind.NO_GAP,
                    action=PlannedAction.VERIFICATION,
                    rationale="all required observations are measured and no gap remains",
                    parameters={},
                    expected={"kind": "all_satisfied"},
                    observations=[],
                    known_evidence=known_evidence,
                )
            )
        elif not targets:
            # Q5: a degraded plan must never be presented as "no gap".
            targets.append(
                self._make_target(
                    priority=9,
                    gap_kind=EvidenceGapKind.OBSERVATION_UNAVAILABLE,
                    action=PlannedAction.STOP_UNCERTAIN,
                    rationale="optional observation is missing; cannot claim no_gap",
                    parameters={"missing": sorted(set(degraded_reasons))},
                    expected={},
                    observations=[
                        ledger.get(key) for key in _OPTIONAL_DECISION_KEYS
                        if ledger.get(key) is not None
                    ],
                    known_evidence=known_evidence,
                )
            )

        targets.sort(
            key=lambda item: (
                item.priority,
                item.action.value,
                item.gap_kind.value,
                item.target_id,
            )
        )

        progress = self._progress(ledger, context, blocked, required_failure)
        history_length = len(state.get("route_history") or [])
        route, termination = self._route(
            targets[0], ledger, progress, budget, history_length,
        )
        return ObservationPlan(
            ledger_digest=ledger.digest,
            round_index=ledger.round_index,
            targets=tuple(targets),
            route=route,
            termination=termination,
            termination_detail=(
                TERMINATION_DETAILS.get(termination) if termination else None
            ),
            degraded=degraded,
            degraded_reason=degraded_reason,
            progress=progress,
            hypothesis_branch_status=self._hypothesis_branch_status(context),
        )

    # ------------------------------------------------------------------
    # P0..P8 targets
    # ------------------------------------------------------------------
    def _target_blocked(
        self,
        task: Task,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        admitted = self._admitted_marker(task)
        type_origin = _value(ledger, "harness.type_origin")
        if admitted and type_origin != "confused":
            return None
        return self._make_target(
            priority=0,
            gap_kind=EvidenceGapKind.TARGET_BLOCKED,
            action=PlannedAction.STOP_BLOCKED,
            rationale="target is blocked by admittance or a confused type origin",
            parameters={
                "type_origin": type_origin,
                "admitted": admitted,
                "admission_marker_missing": "admitted" not in (task.target.metadata or {}),
            },
            expected={},
            observations=[ledger.get("harness.type_origin")],
            known_evidence=known_evidence,
        )

    def _admitted_marker(self, task: Task) -> bool:
        """Admission is an explicit grant, never an implicit default."""
        meta = task.target.metadata or {}
        if "admitted" in meta:
            return bool(meta.get("admitted"))
        return not self.require_admission

    def _observation_unavailable(
        self,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        missing = [
            key for key in sorted(REQUIRED_OBSERVATION_KEYS)
            if _measured(ledger, key) is None
        ]
        if not missing:
            return None
        return self._make_target(
            priority=1,
            gap_kind=EvidenceGapKind.OBSERVATION_UNAVAILABLE,
            action=PlannedAction.STOP_UNCERTAIN,
            rationale="required observations are missing or unparsable",
            parameters={"missing": missing, "errors": list(ledger.extraction_errors)},
            expected={},
            observations=[ledger.get(key) for key in missing],
            known_evidence=known_evidence,
            degraded=True,
        )

    def _harness_blocked(
        self,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        reasons: list[str] = []
        build_valid = _value(ledger, "harness.build_valid")
        if build_valid is False:
            reasons.append("build_valid_false")
        smoke = _value(ledger, "harness.smoke")
        if isinstance(smoke, str) and smoke != "smoke_ok":
            reasons.append(f"smoke:{smoke}")
        validity = _value(ledger, "harness.validity")
        if isinstance(validity, str) and validity == "invalid":
            reasons.append("harness_invalid")
        reach = _value(ledger, "harness.input_reach")
        if isinstance(reach, str) and reach == "not_reached_proven":
            reasons.append("input_not_reached_proven")
        if not reasons:
            return None
        return self._make_target(
            priority=2,
            gap_kind=EvidenceGapKind.HARNESS_BLOCKED,
            action=PlannedAction.HARNESS_SELFCHECK,
            rationale="harness is invalid; prove or repair it before any fuzz round",
            parameters={"reasons": reasons},
            expected={
                "kind": "all_of",
                "items": [
                    {"kind": "bool_true", "key": "harness.build_valid"},
                    {"kind": "enum_equals", "key": "harness.smoke", "value": "smoke_ok"},
                ],
            },
            observations=[
                ledger.get(key) for key in (
                    "harness.build_valid", "harness.smoke",
                    "harness.validity", "harness.input_reach",
                )
            ],
            known_evidence=known_evidence,
        )

    def _input_reach_unproven(
        self,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        reach = _value(ledger, "harness.input_reach")
        if reach != "undetermined":
            return None
        return self._make_target(
            priority=3,
            gap_kind=EvidenceGapKind.INPUT_REACH_UNPROVEN,
            action=PlannedAction.HARNESS_SELFCHECK,
            rationale="input reach is undetermined; it is not proof of reaching",
            parameters={"reason": "input_reach_undetermined"},
            expected={
                "kind": "enum_equals",
                "key": "input_reach.state",
                "value": "reached",
            },
            observations=[ledger.get("harness.input_reach")],
            known_evidence=known_evidence,
        )

    def _evidence_gap(
        self,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        missing = _as_list(_value(ledger, "evidence.missing"))
        mismatch = _as_list(_value(ledger, "evidence.mismatch"))
        undetermined = _as_list(_value(ledger, "evidence.undetermined"))
        grade_observation = _measured(ledger, "evidence.grade")
        grade = grade_observation.value if grade_observation is not None else None
        complete = _value(ledger, "evidence.complete")

        incomplete = (
            grade == "incomplete"
            or bool(mismatch)
            or bool(missing)
            or complete is False
        )
        if incomplete:
            items = sorted(set(missing) | set(mismatch))
            return self._make_target(
                priority=4,
                gap_kind=EvidenceGapKind.EVIDENCE_INCOMPLETE,
                action=PlannedAction.COLLECT_EVIDENCE,
                rationale="evidence is incomplete; collect the listed concrete items",
                parameters={"items": items, "grade": grade},
                expected={
                    "kind": "all_of",
                    "items": [
                        {"kind": "set_empty", "key": "evidence.missing"},
                        {"kind": "set_empty", "key": "evidence.undetermined"},
                    ],
                },
                observations=[
                    ledger.get(key) for key in (
                        "evidence.missing", "evidence.mismatch",
                        "evidence.grade", "evidence.complete",
                    )
                ],
                known_evidence=known_evidence,
            )
        if grade == "unknown" or undetermined:
            items = sorted(set(undetermined) | set(missing))
            return self._make_target(
                priority=4,
                gap_kind=EvidenceGapKind.EVIDENCE_UNDETERMINED,
                action=PlannedAction.COLLECT_EVIDENCE,
                rationale="evidence audit is unknown; undetermined is not ok",
                parameters={"items": items, "grade": grade},
                expected={
                    "kind": "all_of",
                    "items": [
                        {"kind": "set_empty", "key": "evidence.missing"},
                        {"kind": "set_empty", "key": "evidence.undetermined"},
                    ],
                },
                observations=[
                    ledger.get(key) for key in (
                        "evidence.missing", "evidence.undetermined",
                        "evidence.grade",
                    )
                ],
                known_evidence=known_evidence,
            )
        return None

    def _coverage_unmeasured(
        self,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        status_observation = _measured(ledger, "coverage.status")
        rate_observation = _measured(ledger, "coverage.target_coverage_rate")
        if (
            status_observation is not None
            and status_observation.value == "ok"
            and rate_observation is not None
        ):
            return None
        return self._make_target(
            priority=5,
            gap_kind=EvidenceGapKind.COVERAGE_UNMEASURED,
            action=PlannedAction.COLLECT_COVERAGE,
            rationale="coverage is unavailable or incomplete; do not treat it as zero",
            parameters={},
            expected={
                "kind": "enum_equals",
                "key": "coverage.status",
                "value": "ok",
            },
            observations=[
                ledger.get("coverage.status"),
                ledger.get("coverage.target_coverage_rate"),
            ],
            known_evidence=known_evidence,
        )

    def _coverage_plateau(
        self,
        ledger: ObservationLedger,
        payload: dict[str, object] | None,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        status = _value(ledger, "coverage.status")
        rate = _value(ledger, "coverage.target_coverage_rate")
        if status != "ok" or not isinstance(rate, (int, float)) or isinstance(rate, bool):
            return None
        delta_observation = _measured(ledger, "coverage.delta")
        delta = delta_observation.value if delta_observation is not None else None
        effectively_tested = _value(ledger, "coverage.target_effectively_tested")
        plateau = (
            isinstance(delta, (int, float)) and not isinstance(delta, bool) and delta <= 0
        ) or (float(rate) == 0.0 and effectively_tested is True)
        if not plateau:
            return None
        functions = _as_list(_value(ledger, "coverage.reachable_not_observed"))
        delta_plan = _strategy_delta(functions)
        previous_signature = _config_signature(payload, {})
        next_signature = _config_signature(payload, delta_plan)
        action = (
            PlannedAction.BOUNDED_FUZZ if functions
            else PlannedAction.CHANGE_INPUT_STRATEGY
        )
        return self._make_target(
            priority=6,
            gap_kind=EvidenceGapKind.COVERAGE_PLATEAU,
            action=action,
            rationale="coverage did not increase; change the input strategy instead of repeating it",
            parameters={
                "functions": functions,
                "previous_config_signature": previous_signature,
                "next_config_signature": next_signature,
                "strategy_delta": delta_plan,
            },
            expected={
                "kind": "or",
                "items": [
                    {"kind": "number_gt", "key": "coverage.delta", "value": 0},
                    {"kind": "set_shrunk", "key": "coverage.reachable_not_observed"},
                ],
            },
            observations=[
                ledger.get("coverage.delta"),
                ledger.get("coverage.reachable_not_observed"),
                ledger.get("coverage.target_coverage_rate"),
            ],
            known_evidence=known_evidence,
        )

    def _crash_absent(
        self,
        ledger: ObservationLedger,
        payload: dict[str, object] | None,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        total = _value(ledger, "crash.total")
        if total != 0:
            return None
        functions = _as_list(_value(ledger, "coverage.reachable_not_observed"))
        delta_plan = _strategy_delta(functions)
        previous_signature = _config_signature(payload, {})
        next_signature = _config_signature(payload, delta_plan)
        return self._make_target(
            priority=7,
            gap_kind=EvidenceGapKind.CRASH_ABSENT,
            action=PlannedAction.BOUNDED_FUZZ,
            rationale="no deduplicated crash yet; one bounded round with a new strategy",
            parameters={
                "previous_config_signature": previous_signature,
                "next_config_signature": next_signature,
                "strategy_delta": delta_plan,
            },
            expected={
                "kind": "or",
                "items": [
                    {"kind": "number_gt", "key": "crash.clusters", "value": 0},
                    {"kind": "number_gt", "key": "coverage.delta", "value": 0},
                ],
            },
            observations=[
                ledger.get("crash.total"),
                ledger.get("crash.clusters"),
            ],
            known_evidence=known_evidence,
        )

    def _budget(
        self,
        ledger: ObservationLedger,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        status = _value(ledger, "budget.status")
        remaining_observation = _measured(ledger, "budget.remaining_seconds")
        remaining = (
            remaining_observation.value if remaining_observation is not None else None
        )
        exhausted = (
            status is None
            or status == "exhausted"
            or remaining is None
            or (isinstance(remaining, (int, float)) and remaining <= 0)
        )
        if not exhausted:
            return None
        return self._make_target(
            priority=8,
            gap_kind=EvidenceGapKind.BUDGET_EXHAUSTED,
            action=PlannedAction.STOP_BUDGET,
            rationale="no task budget remains for an additional bounded round",
            parameters={
                "snapshot": {"status": status, "remaining_seconds": remaining},
            },
            expected={},
            observations=[
                ledger.get("budget.status"),
                ledger.get("budget.remaining_seconds"),
            ],
            known_evidence=known_evidence,
        )

    # ------------------------------------------------------------------
    def _progress(
        self,
        ledger: ObservationLedger,
        context: AnalysisContext,
        blocked: ObservationTarget | None,
        required_failure: ObservationTarget | None,
    ) -> ProgressVerdict:
        cache = context.metadata.get("observation_loop")
        previous = (
            cache.get("ledger_digest")
            if isinstance(cache, dict) and isinstance(cache.get("ledger_digest"), str)
            else None
        )
        if blocked is not None:
            state, reason = "blocked", "target_blocked"
        elif required_failure is not None:
            state, reason = "degraded", "observation_unavailable"
        elif previous is None:
            state, reason = "unavailable", "no_previous_round"
        elif previous == ledger.digest:
            state, reason = "stalled", "identical_ledger_digest"
        else:
            delta = _value(ledger, "coverage.delta")
            clusters = _value(ledger, "crash.clusters")
            improved = (
                isinstance(delta, (int, float))
                and not isinstance(delta, bool)
                and delta > 0
            ) or (
                isinstance(clusters, (int, float))
                and not isinstance(clusters, bool)
                and clusters > 0
            )
            state = "improved" if improved else "stalled"
            reason = "measurable_delta" if improved else "no_measurable_delta"
        return ProgressVerdict(
            state=state,
            previous_digest=previous,
            ledger_digest=ledger.digest,
            satisfied_target_ids=(),
            reason=reason,
        )

    def _hypothesis_branch_status(self, context: AnalysisContext) -> str:
        """Report whether the whitebox-hypothesis branch is actually populated."""
        raw_graph = (
            context.metadata.get("fact_graph")
            if isinstance(context.metadata, dict)
            else None
        )
        if not isinstance(raw_graph, dict):
            return "unavailable_no_hypotheses"
        graph = LayeredFactGraph.from_dict(raw_graph)
        live = graph.layer1_index(kinds=(FactKind.HYPOTHESIS.value,), limit=1)
        return "active" if live else "unavailable_no_hypotheses"

    def _fact_graph_hypothesis_gap(
        self,
        context: AnalysisContext,
        ledger: ObservationLedger,
        payload: dict[str, object] | None,
        known_evidence: set[str],
    ) -> ObservationTarget | None:
        """Turn recorded whitebox hypotheses into the next observation goal."""
        raw_graph = (
            context.metadata.get("fact_graph")
            if isinstance(context.metadata, dict)
            else None
        )
        if not isinstance(raw_graph, dict):
            return None
        graph = LayeredFactGraph.from_dict(raw_graph)
        hyp_nodes = [
            node for node in graph.layer2_summaries(limit=64)
            if node.get("kind") == FactKind.HYPOTHESIS.value
        ]
        if not hyp_nodes:
            return None
        clusters = _value(ledger, "crash.clusters")
        if isinstance(clusters, (int, float)) and clusters > 0:
            return None
        active_hyps = [
            node for node in hyp_nodes
            if node.get("status") in {"verified_location", "observed", "open"}
        ]
        weakened_hyps = [
            node for node in hyp_nodes
            if node.get("status") == "weakened"
        ]
        # All hypotheses were counter-evidenced: stop blind fuzz growth and
        # hand the bounded run to verification/report for convergence.
        if not active_hyps and weakened_hyps:
            return self._make_target(
                priority=5,
                gap_kind=EvidenceGapKind.NO_GAP,
                action=PlannedAction.STOP_UNCERTAIN,
                rationale=(
                    "all recorded hypotheses were weakened by counter-evidence; "
                    "stop extra fuzz rounds"
                ),
                parameters={
                    "weakened_hypothesis_ids": [
                        str(node["fact_id"]) for node in weakened_hyps[:8]
                    ],
                },
                expected={"kind": "converge_early"},
                observations=[ledger.get("crash.clusters")],
                known_evidence=known_evidence,
            )
        # Verified, disk-checked hypotheses remain untriggered: let the
        # Supervisor append a targeted dynamic strategy round.
        if active_hyps:
            target_funcs = [
                str(
                    (node.get("metadata") or {}).get("function")
                    or node.get("title")
                    or ""
                )[:80]
                for node in active_hyps[:6]
            ]
            delta = {
                "targeted_hypotheses": [
                    str(node["fact_id"]) for node in active_hyps[:6]
                ],
            }
            return self._make_target(
                priority=6,
                gap_kind=EvidenceGapKind.CRASH_ABSENT,
                action=PlannedAction.CHANGE_INPUT_STRATEGY,
                rationale=(
                    "verified whitebox hypotheses remain untriggered; "
                    "pivot dynamic input strategy"
                ),
                parameters={
                    "target_functions": target_funcs,
                    "config_signature": _config_signature(payload, delta),
                    **delta,
                },
                expected={"kind": "reach_hypothesis_or_crash"},
                observations=[
                    ledger.get("coverage.delta"),
                    ledger.get("crash.clusters"),
                ],
                known_evidence=known_evidence,
            )
        return None

    def _route(
        self,
        top: ObservationTarget,
        ledger: ObservationLedger,
        progress: ProgressVerdict,
        budget: ObservationTarget | None,
        history_length: int = 0,
    ) -> tuple[AgentRoute, str | None]:
        if top.action in _FUZZ_ACTIONS:
            budget_ok = budget is None
            cap_reached = ledger.round_index >= 1 + self.max_extra_rounds
            step_margin_ok = history_length + 4 <= self.max_agent_steps
            if (
                budget_ok
                and not cap_reached
                and step_margin_ok
                and progress.state not in _NO_APPEND_PROGRESS
            ):
                return AgentRoute.FUZZ, None
            if not budget_ok:
                return AgentRoute.VERIFICATION, "observation_budget_exhausted"
            return AgentRoute.VERIFICATION, "observation_no_progress"
        if top.gap_kind is EvidenceGapKind.TARGET_BLOCKED:
            return AgentRoute.VERIFICATION, "observation_blocked"
        if top.gap_kind is EvidenceGapKind.OBSERVATION_UNAVAILABLE:
            return AgentRoute.VERIFICATION, "observation_unavailable"
        if top.action is PlannedAction.STOP_BUDGET:
            return AgentRoute.VERIFICATION, "observation_budget_exhausted"
        if top.gap_kind is EvidenceGapKind.HARNESS_BLOCKED:
            return AgentRoute.VERIFICATION, "observation_harness_blocked"
        if top.gap_kind is EvidenceGapKind.INPUT_REACH_UNPROVEN:
            return AgentRoute.VERIFICATION, "observation_input_reach_unproven"
        if top.gap_kind in {
            EvidenceGapKind.EVIDENCE_INCOMPLETE,
            EvidenceGapKind.EVIDENCE_UNDETERMINED,
        }:
            return AgentRoute.VERIFICATION, "observation_evidence_gap"
        if top.gap_kind is EvidenceGapKind.COVERAGE_UNMEASURED:
            return AgentRoute.VERIFICATION, "observation_coverage_unmeasured"
        if top.action is PlannedAction.STOP_UNCERTAIN:
            return AgentRoute.VERIFICATION, "observation_no_progress"
        return AgentRoute.VERIFICATION, None

    # ------------------------------------------------------------------
    def _make_target(
        self,
        *,
        priority: int,
        gap_kind: EvidenceGapKind,
        action: PlannedAction,
        rationale: str,
        parameters: dict[str, object],
        expected: dict[str, object],
        observations: list[Observation | None],
        known_evidence: set[str],
        degraded: bool = False,
    ) -> ObservationTarget:
        sources = sorted(
            {item.observation_id for item in observations if item is not None}
        )
        refs = sorted({
            ref
            for item in observations if item is not None
            for ref in item.evidence_refs
            if ref in known_evidence
        })
        target_id = "obs_target_" + _sha16(
            {
                "priority": priority,
                "gap_kind": gap_kind.value,
                "action": action.value,
                "parameters": parameters,
            }
        )
        return ObservationTarget(
            target_id=target_id,
            priority=priority,
            gap_kind=gap_kind,
            action=action,
            rationale=rationale,
            parameters=parameters,
            expected=expected,
            source_observation_ids=tuple(sources),
            evidence_refs=tuple(refs),
            degraded=degraded,
        )
