"""R4: the bounded, observation-driven research turn loop.

This is NOT a second orchestrator. ``AutomationDiscoveryEngine`` already owns
the campaign (ingest -> build -> episode block -> candidates -> verification).
What P1-E / R4 found missing is that ``discovery.py`` used to compute ONE
``TurnDecision`` *after* all the work and never consumed it -- the inline
"improve harness" branch ran on its own conditions and at most once. This
module supplies the single bounded dispatcher that turns a decision into a real
next action and then reads the NEW observation:

    Observation -> decide_next_turn -> budget/permission gate
                -> execute Action -> NEW Observation -> decide ...

until the budget is exhausted, no new evidence appears, or a candidate is handed
off. The loop:

* keeps libFuzzer internal episode rounds (a block's ``rounds``) SEPARATE from
  research turns (decision -> action units); one turn may contain one episode
  block, and the two counters are never collapsed;
* never writes CONFIRMED/REJECTED -- a ``CONTINUE`` decision only stops the loop
  so the existing candidate hand-off / verification path runs;
* treats budget exhaustion / environment failure as an honest stop
  (under-observation / inconclusive), NEVER as a hypothesis being refuted;
* records every step (decision, gate result, action result, budget before/after)
  so a run is auditable turn by turn.

The action callables are injected: production wires them to the existing harness
improvement / seed-probe machinery (R2 sealed versions + R3 legality gates);
tests drive them with fakes. The loop makes no direct I/O, Docker, or model-client
calls; optional bounded model reasoning is supplied through an injected callback.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from uuid import uuid4

from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnMemoryAdvice,
    TurnAction,
    TurnDecision,
    decide_next_turn,
)
from vulnagent.research.decision_trace import DecisionTrace
from vulnagent.utils.research_operation import bind_research_operation

__all__ = [
    "FocusActionReasoning",
    "TurnActionOutcome",
    "TurnStep",
    "TurnLoopResult",
    "run_research_turns",
]


@dataclass(frozen=True, slots=True)
class TurnActionOutcome:
    """Result of executing one research action.

    ``observation`` is the NEW observation the next decision reads. A skipped /
    no-op action MUST still return an observation (it usually echoes the input
    observation with the budget updated) so the loop can make a fresh, honest
    decision instead of blindly repeating the same action.
    """

    observation: EpisodeObservation
    #: machine-readable action result: improved | no_gain | build_failed |
    #: run_error | cancelled | probe_accepted | probe_rejected |
    #: skipped_preconditions | crashes | environment_blocked.
    status: str
    note: str = ""
    #: extra structured facts (ft before/after, accepted seed count, ...).
    facts: dict = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TurnStep:
    """One auditable research turn: decision -> gate -> action -> new observation."""

    round_no: int
    action: str
    reason: str
    #: allowed | budget_exhausted | preconditions_not_met | candidate_handoff |
    #: stopped | action_unwired.
    gate: str
    action_status: str
    coverage_delta: int | None
    budget_before: float | None
    budget_after: float | None
    note: str = ""
    facts: dict = field(default_factory=dict)
    #: pre-execution hypothesis this turn advances ("" = none).
    hypothesis_id: str = ""
    #: sequence number of the decision-first DecisionTrace record.
    trace_seq: int | None = None


@dataclass(frozen=True, slots=True)
class TurnLoopResult:
    steps: tuple[TurnStep, ...]
    final_observation: EpisodeObservation
    #: candidate_handoff | budget_exhausted | environment_blocked |
    #: no_signal | max_turns.
    stopped_reason: str
    #: decision-first trace: every decision was recorded here BEFORE its action
    #: executed (see ``record`` call ordering in ``run_research_turns``).
    trace: DecisionTrace | None = None
    #: final auditable hypothesis ranking (schema hypothesis-portfolio/1).
    portfolio: dict | None = None

    @property
    def turn_count(self) -> int:
        return len(self.steps)


@dataclass(frozen=True, slots=True)
class FocusActionReasoning:
    """Validated bounded model recommendation for advancing one open lead.

    The model can choose the wired lead fuzz action, same-build seed probe, or
    stop with uncertainty preserved. It cannot change task authorization,
    target, build identity, selected callsite, or verification state.
    ``keep_policy_action`` is reserved for deterministic fallback when model
    output is unavailable or invalid.
    """

    choice: str
    rationale: str = ""
    provider: str = "configured_model"
    model: str = ""
    local_summary_provider: str = "disabled"
    local_summary_model: str = ""
    local_critic_provider: str = "disabled"
    local_critic_model: str = ""
    helper_disposition: str = "not_used"
    helper_disposition_reason: str = ""
    helper_dispositions: tuple[tuple[str, str, str], ...] = ()
    fallback_error: str = ""
    retry_count: int = 0
    retry_reason: str = ""
    validation_status: str = "unknown"
    fallback_action: str = ""
    context_manifest_ref: dict[str, object] | None = None
    model_call_refs: tuple[dict[str, object], ...] = ()
    route_details: tuple[dict[str, object], ...] = ()
    observability_error: str = ""
    evidence_refs: tuple[str, ...] = ()


def run_research_turns(
    obs: EpisodeObservation,
    *,
    budget: RunBudget,
    improve_harness: Callable[[EpisodeObservation], TurnActionOutcome],
    probe_seed: Callable[[EpisodeObservation], TurnActionOutcome],
    max_turns: int = 3,
    hypotheses: tuple[object, ...] = (),
    fuzz: Callable[[EpisodeObservation], TurnActionOutcome] | None = None,
    fuzz_for_hypothesis: Callable[[EpisodeObservation, str], TurnActionOutcome] | None = None,
    collect_coverage: Callable[[EpisodeObservation], TurnActionOutcome] | None = None,
    task_id: str = "turn-loop",
    run_id: str = "",
    ledger=None,
    targeted_probe: Callable[[EpisodeObservation], TurnActionOutcome] | None = None,
    fix_environment: Callable[[EpisodeObservation], TurnActionOutcome] | None = None,
    focus_action_reasoner: Callable[
        [EpisodeObservation, str, tuple[object, ...], str, tuple[str, ...]],
        FocusActionReasoning,
    ] | None = None,
    environment_repairable: bool = False,
    replay_handoff: bool = False,
    callsite_reached_provider: Callable[[str], tuple] | None = None,
    minimum_action_budget_s: float = 0.0,
    minimum_action_budget_for_decision: Callable[[TurnDecision], float] | None = None,
    harness_improvement_already_attempted: bool = False,
    memory_advice: TurnMemoryAdvice | None = None,
    event_recorder: Callable[[str, dict[str, object]], str | None] | None = None,
) -> TurnLoopResult:
    """Drive the bounded Observation -> decision -> action loop.

    Args:
        obs: the observation of the FIRST episode block (the baseline).
        budget: the shared whole-Task budget; it is checked before every action
            and actions are expected to settle in ``finally`` on their side.
        improve_harness: execute IMPROVE_HARNESS (production: the sealed,
            versioned harness rebuild + follow-up episode block).
        probe_seed: execute PROBE_SEED (production: same-build seed gate,
            accepted seeds merge into the accumulating corpus).
        max_turns: hard upper bound on research turns (budget). One turn = one
            decision->action unit, NOT one libFuzzer round.
        hypotheses: the bounded pre-execution candidate set (C1); the policy
            binds each chosen action to the leading open hypothesis.
        fuzz: execute FUZZ (production: another bounded episode block on the
            same build/corpus). Optional; an unwired FUZZ decision stops honestly.
        fuzz_for_hypothesis: optional target-aware FUZZ adapter. When supplied,
            it receives the selected hypothesis ID for this action, never the
            previous Observation's callsite as an implicit target.
        collect_coverage: execute COLLECT_COVERAGE (re-read/re-run the coverage
            collection on the SAME build). Optional; an unwired decision stops.
        task_id/run_id: identity stamped on the decision-first trace.
        ledger: optional HypothesisLedger. After EVERY action (crash or not) the
            NEW observation is folded into the lead's evidence balance, and the
            decision trace is closed with the 5-tuple actual-outcome /
            hypothesis-update.
        targeted_probe: execute TARGETED_PROBE (structured / constraint-aware
            probe at the reached-but-no-fault callsite). Optional.
        fix_environment: execute FIX_ENV (repair the build/exec environment and
            return a fresh clean observation). Optional; when the policy emits
            FIX_ENV without a wired repair action the loop stops honestly.
        focus_action_reasoner: optional configured-model choice between the
            policy-proposed FUZZ / PROBE_SEED action, the other wired action,
            or ``stop_unknown`` while an open lead remains. It receives the
            exact allowed choices and must preserve uncertainty. Invalid output
            leaves the deterministic policy action unchanged.
        minimum_action_budget_s: reserve below which no new external action is
            started, leaving time to stop cleanly and read back evidence.
        minimum_action_budget_for_decision: optional action-aware reserve. Use
            this when actions have different follow-up work, such as preserving
            the same-build coverage refresh after a fuzz block.
        environment_repairable: forward to the policy so a build/exec failure
            becomes a repair branch instead of a bare stop.
        replay_handoff: forward to the policy so a crash signature hands off via
            INDEPENDENT_REPLAY (same candidate-handoff stop, explicit label).
        harness_improvement_already_attempted: the fixed initial Harness stage
            already consumed an attempt for this Observation; prevent the first
            policy turn from repeating it without new feedback.
        memory_advice: optional exact-identity measured memory from the fixed
            first Harness stage. It is supplied to the pure policy for the
            first turn only and can suppress only a duplicate Harness action.
        event_recorder: optional durable event sink. It receives a decision
            before any action gate/runner call and an observation after each
            completed action. If persistence fails, the error propagates before
            another action starts.
    """
    if max_turns < 1:
        raise ValueError("max_turns must be >= 1")

    steps: list[TurnStep] = []
    trace = DecisionTrace(task_id=task_id, run_id=run_id)
    stopped_reason = "max_turns"
    current = obs
    plateau = [0]  # consecutive sub-threshold (plateau) rounds, mutated per turn
    unavailable_focus_attempted = False
    model_seed_probe_attempts: set[tuple[str, int]] = set()

    #: Expected change per candidate action -- the "expected" half of the 5-tuple.
    EXPECTED_CHANGE = {
        TurnAction.IMPROVE_HARNESS: (
            "expect target_effectively_tested=True and newly hit statically-"
            "reachable target functions on the same build identity"
        ),
        TurnAction.PROBE_SEED: (
            "expect accepted structured seeds to grow target ft without a crash"
        ),
        TurnAction.FUZZ: "expect bounded ft growth toward the lead and a possible fault at its callsite",
        TurnAction.COLLECT_COVERAGE: (
            "expect coverage_state=ok with a real static-reachable denominator; "
            "missing is never 0"
        ),
        TurnAction.TARGETED_PROBE: (
            "expect the reached callsite to exercise its input-constraint "
            "branches and grow target edges toward the lead"
        ),
        TurnAction.FIX_ENV: (
            "expect build_verdict=clean again on the same source identity; the "
            "original failure stays a logged environment fact, not a finding"
        ),
        TurnAction.INDEPENDENT_REPLAY: (
            "expect the crash input to reproduce on the clean, identity-bound "
            "independent build before formal verification"
        ),
    }

    def portfolio_projection(remaining_budget_s: float | None) -> dict | None:
        """Project the current lead ranking without letting it break the loop."""
        if ledger is None or not hasattr(ledger, "portfolio_summary"):
            return None
        try:
            return ledger.portfolio_summary(remaining_budget_s=remaining_budget_s)
        except Exception:  # pragma: no cover - projection must never kill the run
            return None

    def record_action_cost(
        decision: TurnDecision,
        budget_before: float | None,
        budget_after: float | None,
    ) -> None:
        """Feed the measured budget delta back into the portfolio, best effort."""
        if ledger is None or not decision.hypothesis_id:
            return
        if budget_before is None or budget_after is None:
            return
        try:
            spent = float(budget_before) - float(budget_after)
        except (TypeError, ValueError):
            return
        recorder = getattr(ledger, "record_action_cost", None)
        if recorder is None:
            return
        try:
            recorder(decision.hypothesis_id, spent)
        except Exception:  # pragma: no cover - cost feedback must not kill the run
            return

    def persist_observation_event(
        *,
        operation_id: str,
        round_no: int,
        decision: TurnDecision,
        decision_evidence_id: str | None,
        before_observation: EpisodeObservation,
        outcome: TurnActionOutcome,
        budget_before: float | None,
        budget_after: float | None,
    ) -> str | None:
        if event_recorder is None:
            return None
        actual_action = outcome.facts.get("actual_action")
        if not (
            isinstance(actual_action, str) and actual_action.strip()
        ) and not isinstance(actual_action, dict):
            actual_action = None
        action_status = outcome.facts.get("actual_action_status")
        if not isinstance(action_status, str) or not action_status.strip():
            action_status = "reported" if actual_action is not None else "unknown"
        payload: dict[str, object] = {
            "schema": "research-turn-event/2",
            "operation_id": operation_id,
            "round_no": round_no,
            "requested_action": decision.action,
            "actual_action": actual_action,
            "actual_action_status": action_status,
            "decision_evidence_id": decision_evidence_id,
            "action": decision.action,
            "hypothesis_id": decision.hypothesis_id,
            "status": outcome.status,
            "note": outcome.note[:1000],
            "budget_before": budget_before,
            "budget_after": budget_after,
            "before_observation": _observation_snapshot(before_observation),
            "observation": _observation_snapshot(outcome.observation),
        }
        result_evidence_id = outcome.facts.get("result_evidence_id")
        result_evidence_stage = outcome.facts.get("result_evidence_stage")
        if isinstance(result_evidence_id, str) and result_evidence_id:
            payload["result_evidence_id"] = result_evidence_id
        if isinstance(result_evidence_stage, str) and result_evidence_stage:
            payload["result_evidence_stage"] = result_evidence_stage
        return event_recorder("observation", payload)

    def invoke_action(
        *,
        operation_id: str,
        round_no: int,
        decision: TurnDecision,
        decision_evidence_id: str | None,
        budget_before: float | None,
        adapter_action: str,
        callback: Callable[[], TurnActionOutcome],
    ) -> TurnActionOutcome:
        """Persist an action intent before calling an adapter, then its outcome."""
        if event_recorder is not None:
            event_recorder("action_started", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": round_no,
                "requested_action": decision.action,
                "adapter_action": adapter_action,
                # The adapter may refine this only after it knows what the
                # Runner actually received. Never infer it from the decision.
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": decision_evidence_id,
                "hypothesis_id": decision.hypothesis_id,
                "budget_before": budget_before,
            })
        capture = None
        try:
            with bind_research_operation(
                operation_id, decision_evidence_id=decision_evidence_id,
            ) as capture:
                outcome = callback()
                if not isinstance(outcome, TurnActionOutcome):
                    raise TypeError("research action adapter returned an invalid outcome")
        except BaseException as exc:
            if event_recorder is not None:
                try:
                    captured_actions = (
                        capture.snapshot() if capture is not None and capture.call_count else None
                    )
                    event_recorder("action_failed", {
                        "schema": "research-turn-event/2",
                        "operation_id": operation_id,
                        "round_no": round_no,
                        "requested_action": decision.action,
                        "adapter_action": adapter_action,
                        "actual_action": captured_actions,
                        "actual_action_status": (
                            "runner_invocations_recorded"
                            if captured_actions is not None else "unknown"
                        ),
                        "failure_kind": type(exc).__name__,
                        "outcome": "unknown; action may have partially executed",
                        "decision_evidence_id": decision_evidence_id,
                    })
                except Exception:
                    # Keep the original action error/cancellation authoritative.
                    pass
            raise
        facts = dict(outcome.facts)
        facts.setdefault("operation_id", operation_id)
        facts.setdefault("requested_action", decision.action)
        if capture is not None and capture.call_count:
            facts["actual_action"] = capture.snapshot()
            facts["actual_action_status"] = "runner_invocations_recorded"
        return replace(outcome, facts=facts)

    for round_no in range(1, max_turns + 1):
        operation_id = f"op-{uuid4().hex}"
        prev_lead = ledger.lead() if ledger is not None else ""
        # G2: per-round CallsiteFact built BEFORE the policy decision.  The
        # provider returns reachability, precision and (when resolved) the
        # stable callsite id. Coverage currently proves function hits only.
        if prev_lead and callsite_reached_provider is not None:
            current = replace(
                current, callsite_reached=None,
                callsite_precision="unknown", callsite_id="",
            )
        if callsite_reached_provider is not None and prev_lead:
            try:
                result = callsite_reached_provider(prev_lead)
                if len(result) >= 3:
                    reached, precision, callsite_id = result[:3]
                else:
                    reached, precision = result
                    callsite_id = ""
                current = replace(
                    current, callsite_reached=reached,
                    callsite_precision=precision, callsite_id=callsite_id,
                )
            except Exception:  # pragma: no cover - provider must never kill loop
                pass
        decision = decide_next_turn(
            current,
            hypotheses=hypotheses,
            ledger=ledger,
            plateau_rounds=plateau[0],
            environment_repairable=environment_repairable,
            replay_handoff=replay_handoff,
            fuzz_available=(fuzz is not None or fuzz_for_hypothesis is not None),
            unavailable_focus_attempted=unavailable_focus_attempted,
            memory_advice=memory_advice if round_no == 1 else None,
        )
        if (
            round_no == 1
            and harness_improvement_already_attempted
            and decision.action == TurnAction.IMPROVE_HARNESS
        ):
            decision = replace(
                decision,
                action=TurnAction.STOP_EXHAUSTED,
                reason=(
                    "the fixed initial Harness attempt already ran for this "
                    "Observation and the target remains untested; do not repeat "
                    "the same improvement without new feedback"
                ),
                next_uses=(
                    "stop this no-progress branch as inconclusive; a later fresh "
                    "Observation may justify another Harness candidate"
                ),
            )
        focus_reasoning: FocusActionReasoning | None = None
        if (
            decision.action in {TurnAction.FUZZ, TurnAction.PROBE_SEED}
            and current.coverage_state in {"ok", "unavailable"}
            and current.target_effectively_tested is not False
            and bool(decision.hypothesis_id)
            and focus_action_reasoner is not None
        ):
            try:
                open_hypotheses = tuple(
                    hypothesis for hypothesis in hypotheses
                    if ledger is None
                    or getattr(hypothesis, "hypothesis_id", "") in ledger.open_leads()
                )
                allowed_choices = ["run_bounded_same_build_experiment"]
                if fuzz is None and fuzz_for_hypothesis is None:
                    allowed_choices.remove("run_bounded_same_build_experiment")
                probe_key = (decision.hypothesis_id, current.round_no)
                if probe_key not in model_seed_probe_attempts:
                    allowed_choices.append("probe_seed")
                allowed_choices.append("stop_unknown")
                focus_reasoning = focus_action_reasoner(
                    current, decision.hypothesis_id, open_hypotheses,
                    decision.action, tuple(allowed_choices),
                )
                if not isinstance(focus_reasoning, FocusActionReasoning):
                    raise TypeError("focus action reasoner returned an invalid result")
                if focus_reasoning.choice == "stop_unknown":
                    decision = replace(
                        decision,
                        action=TurnAction.STOP_EXHAUSTED,
                        reason=(
                            f"configured model selected stop_unknown for lead "
                            f"{decision.hypothesis_id}: "
                            f"{focus_reasoning.rationale[:300]}; source coverage "
                            "and fault mechanism remain unknown, not refuted"
                        ),
                        next_uses=(
                            "stop with source coverage and mechanism unknown; "
                            "do not infer zero coverage or refute the hypothesis"
                        ),
                    )
                elif focus_reasoning.choice == "run_bounded_same_build_experiment":
                    decision = replace(
                        decision,
                        action=TurnAction.FUZZ,
                        reason=(
                            f"{decision.reason}; configured model selected bounded "
                            f"same-build fuzz for {decision.hypothesis_id}: "
                            f"{focus_reasoning.rationale[:300]}"
                        ),
                    )
                elif focus_reasoning.choice == "probe_seed":
                    decision = replace(
                        decision,
                        action=TurnAction.PROBE_SEED,
                        reason=(
                            f"{decision.reason}; configured model selected a same-build "
                            f"seed probe for {decision.hypothesis_id}: "
                            f"{focus_reasoning.rationale[:300]}"
                        ),
                    )
                elif focus_reasoning.choice == "keep_policy_action":
                    decision = replace(
                        decision,
                        reason=(
                            f"{decision.reason}; model choice unavailable or invalid, "
                            "retained the deterministic policy action"
                        ),
                    )
                else:
                    raise ValueError("focus action reasoner choice is not allowed")
            except Exception as exc:
                focus_reasoning = FocusActionReasoning(
                    choice="keep_policy_action",
                    rationale=(
                        "deterministic policy action retained after model "
                        "selection was unavailable or failed"
                    ),
                    provider="deterministic_fallback",
                    fallback_error=type(exc).__name__,
                )
                decision = replace(
                    decision,
                    reason=(
                        f"{decision.reason}; model selection failed "
                        f"({type(exc).__name__}); retained the pre-authorized "
                        "deterministic policy action"
                    ),
                )
        before = budget.available
        delta = decision.coverage_delta
        focus_reasoning_facts = ({
            "focus_action_reasoning": {
                "choice": focus_reasoning.choice,
                "rationale": focus_reasoning.rationale[:300],
                "provider": focus_reasoning.provider,
                "model": focus_reasoning.model,
                "local_summary_provider": focus_reasoning.local_summary_provider,
                "local_summary_model": focus_reasoning.local_summary_model,
                "local_critic_provider": focus_reasoning.local_critic_provider,
                "local_critic_model": focus_reasoning.local_critic_model,
                "helper_disposition": focus_reasoning.helper_disposition,
                "helper_disposition_reason": focus_reasoning.helper_disposition_reason,
                "helper_dispositions": [
                    {
                        "role": role,
                        "disposition": disposition,
                        "reason": reason,
                    }
                    for role, disposition, reason
                    in focus_reasoning.helper_dispositions
                ],
                "fallback_error": focus_reasoning.fallback_error,
                "retry_count": focus_reasoning.retry_count,
                "retry_reason": focus_reasoning.retry_reason,
                "validation_status": focus_reasoning.validation_status,
                "fallback_action": focus_reasoning.fallback_action,
                "context_manifest_ref": focus_reasoning.context_manifest_ref,
                "model_call_refs": list(focus_reasoning.model_call_refs),
                "route_details": list(focus_reasoning.route_details),
                "observability_error": focus_reasoning.observability_error,
                "evidence_refs": list(focus_reasoning.evidence_refs),
            }
        } if focus_reasoning is not None else {})
        callsite_snapshot = {
            "hypothesis_id": prev_lead,
            "callsite_id": current.callsite_id,
            "dynamic_hit": current.callsite_reached,
            "precision": current.callsite_precision or "unknown",
            "region_hit": None,
            "mechanism_observed": None,
            "target_effectively_tested": current.target_effectively_tested,
            "target_attribution_state": current.target_attribution_state,
        }
        decision_evidence_id = None
        if event_recorder is not None:
            decision_evidence_id = event_recorder("decision", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": round_no,
                "action": decision.action,
                "requested_action": decision.action,
                "reason": decision.reason,
                "next_uses": decision.next_uses,
                "hypothesis_id": decision.hypothesis_id,
                "expected_change": EXPECTED_CHANGE.get(decision.action, ""),
                "budget_before": before,
                "observation": _observation_snapshot(current),
                "memory_advice": (
                    decision.memory_advice.as_dict()
                    if decision.memory_advice is not None else None
                ),
                "portfolio": portfolio_projection(before),
            })

        # --- stops the policy already chose (environment / exhaustion) ------
        if decision.action == TurnAction.STOP_BLOCKED:
            rec = trace.record(
                action=decision.action, rationale=decision.reason,
                budget_snapshot={"before": before, "after": budget.available},
                gap_kind="stopped", candidate_id=decision.hypothesis_id or None,
                expected_change="expect: no re-run on the same failed identity; "
                                "termination recorded as environment_blocked",
            )
            trace.close_step(
                rec.seq,
                actual_outcome="environment_blocked: build/exec failure kept as "
                              "log fact; NOT a coverage-0 / no-vuln verdict",
            )
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="stopped", action_status="environment_blocked",
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available, note=decision.next_uses,
                facts={"lead_callsite": callsite_snapshot,
                       "decision_evidence_id": decision_evidence_id,
                       **focus_reasoning_facts},
                hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
            ))
            stopped_reason = "environment_blocked"
            break

        # --- stage-F: build/exec failure -> repair branch, not a stop -------
        if decision.action == TurnAction.FIX_ENV:
            if fix_environment is None:
                steps.append(TurnStep(
                    round_no=round_no, action=decision.action,
                    reason=decision.reason, gate="action_unwired",
                    action_status="action_unwired",
                    coverage_delta=delta, budget_before=before,
                    budget_after=budget.available,
                    note="FIX_ENV decided but no repair callable wired; honest stop",
                    hypothesis_id=decision.hypothesis_id, trace_seq=None,
                ))
                stopped_reason = "environment_blocked"
                break
            rec = trace.record(
                action=decision.action, rationale=decision.reason,
                budget_snapshot={"before": before, "after": None,
                                 "hypothesis_id": decision.hypothesis_id},
                gap_kind="fix_env", candidate_id=decision.hypothesis_id or None,
                expected_change=EXPECTED_CHANGE[TurnAction.FIX_ENV],
            )
            outcome = invoke_action(
                operation_id=operation_id, round_no=round_no,
                decision=decision, decision_evidence_id=decision_evidence_id,
                budget_before=before, adapter_action="fix_environment",
                callback=lambda: fix_environment(current),
            )
            after = budget.available
            record_action_cost(decision, before, after)
            observation_evidence_id = persist_observation_event(
                operation_id=operation_id, round_no=round_no, decision=decision,
                decision_evidence_id=decision_evidence_id,
                before_observation=current, outcome=outcome,
                budget_before=before, budget_after=after,
            )
            updated = _fold_observation(
                ledger, round_no, decision.hypothesis_id, outcome)
            trace.close_step(
                rec.seq,
                actual_outcome=f"{outcome.status}: {outcome.note}",
                hypothesis_updated=updated,
            )
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="allowed", action_status=outcome.status,
                coverage_delta=outcome.observation.coverage_delta_value(),
                budget_before=before, budget_after=after, note=outcome.note,
                facts={
                    **dict(outcome.facts),
                    "lead_callsite": callsite_snapshot,
                    "decision_evidence_id": decision_evidence_id,
                    "observation_evidence_id": observation_evidence_id,
                },
                hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
            ))
            current = outcome.observation
            # A repaired environment must reset the plateau counter: the next
            # decision reads a FRESH observation, not the failed one.
            plateau[0] = 0
            continue

        if decision.action == TurnAction.STOP_EXHAUSTED:
            execution_exhausted = budget.exhausted or current.execution_budget_exhausted
            rec = trace.record(
                action=decision.action, rationale=decision.reason,
                budget_snapshot={"before": before, "after": budget.available},
                gap_kind="stopped", candidate_id=decision.hypothesis_id or None,
                expected_change="expect: stop with under-observation recorded; "
                                "no CONFIRMED/REJECTED from exhaustion",
            )
            trace.close_step(
                rec.seq,
                actual_outcome=("budget_exhausted" if execution_exhausted
                               else "no_signal: inconclusive, not refuted"),
            )
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="stopped",
                action_status=("budget_exhausted" if execution_exhausted else "no_signal"),
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available, note=decision.next_uses,
                facts={
                    "lead_callsite": callsite_snapshot,
                    "decision_evidence_id": decision_evidence_id,
                    **({"decision_memory": decision.memory_advice.as_dict()}
                       if decision.memory_advice is not None else {}),
                    **focus_reasoning_facts,
                },
                hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
            ))
            stopped_reason = (
                "budget_exhausted" if execution_exhausted else "no_signal"
            )
            break

        # --- a real target fault this observation: hand off, do not loop ----
        # (CONTINUE and INDEPENDENT_REPLAY both stop the loop here; the formal
        #  Verification layer -- not this loop -- owns the verdict.)
        if decision.action in (TurnAction.CONTINUE, TurnAction.INDEPENDENT_REPLAY):
            rec = trace.record(
                action=decision.action, rationale=decision.reason,
                budget_snapshot={"before": before, "after": budget.available},
                gap_kind="candidate_handoff", candidate_id=decision.hypothesis_id or None,
                expected_change=EXPECTED_CHANGE.get(
                    decision.action,
                    "expect: identity-bound candidate reaches the independent "
                    "Verification layer",
                ),
            )
            if ledger is not None and decision.hypothesis_id:
                st = ledger.update(
                    hypothesis_id=decision.hypothesis_id, round_no=round_no,
                    observation=current,
                )
                updated = st.last_update
            else:
                updated = ""
            trace.close_step(
                rec.seq,
                actual_outcome=f"candidate handoff: {decision.reason}",
                hypothesis_updated=updated,
            )
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="candidate_handoff", action_status="candidate_handoff",
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available, note=decision.next_uses,
                facts={
                    "lead_callsite": callsite_snapshot,
                    "decision_evidence_id": decision_evidence_id,
                },
                hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
            ))
            stopped_reason = "candidate_handoff"
            break

        # --- a target action: gate on remaining balance ---------------------
        required_action_budget = max(0.0, minimum_action_budget_s)
        if minimum_action_budget_for_decision is not None:
            required_action_budget = max(
                0.0, float(minimum_action_budget_for_decision(decision)),
            )
        if (budget.available is not None
                and budget.available < required_action_budget):
            rec = trace.record(
                action=decision.action, rationale=decision.reason,
                budget_snapshot={"before": before, "after": budget.available,
                                 "gated_by": "safe_action_reserve"},
                gap_kind="budget_exhausted", candidate_id=decision.hypothesis_id or None,
            )
            note = (
                "action not launched: remaining Task budget is below the "
                f"{required_action_budget:.0f}s action/coverage/readback reserve"
            )
            trace.close_step(rec.seq, actual_outcome="budget_reserve_exhausted")
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="budget_exhausted", action_status="budget_exhausted",
                coverage_delta=delta, budget_before=before,
                budget_after=budget.available,
                note=note,
                facts={"lead_callsite": callsite_snapshot,
                       "decision_evidence_id": decision_evidence_id,
                       **focus_reasoning_facts},
                hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
            ))
            stopped_reason = "budget_exhausted"
            break

        # --- DECISION-FIRST: the decision is committed to the trace BEFORE the
        #     action executes. A test can therefore observe the trace record
        #     from inside the action callable and prove ordering. -------------
        rec = trace.record(
            action=decision.action, rationale=decision.reason,
            budget_snapshot={"before": before, "after": None,
                             "hypothesis_id": decision.hypothesis_id},
            gap_kind="allowed", candidate_id=decision.hypothesis_id or None,
            expected_change=EXPECTED_CHANGE.get(decision.action, ""),
        )

        if decision.action == TurnAction.IMPROVE_HARNESS:
            outcome = invoke_action(
                operation_id=operation_id, round_no=round_no,
                decision=decision, decision_evidence_id=decision_evidence_id,
                budget_before=before, adapter_action="improve_harness",
                callback=lambda: improve_harness(current),
            )
        elif decision.action == TurnAction.PROBE_SEED:
            if focus_reasoning is not None and focus_reasoning.choice == "probe_seed":
                model_seed_probe_attempts.add((decision.hypothesis_id, current.round_no))
            outcome = invoke_action(
                operation_id=operation_id, round_no=round_no,
                decision=decision, decision_evidence_id=decision_evidence_id,
                budget_before=before, adapter_action="probe_seed",
                callback=lambda: probe_seed(current),
            )
        elif decision.action == TurnAction.FUZZ:
            if current.coverage_state == "unavailable":
                unavailable_focus_attempted = True
            if fuzz_for_hypothesis is not None:
                outcome = invoke_action(
                    operation_id=operation_id, round_no=round_no,
                    decision=decision, decision_evidence_id=decision_evidence_id,
                    budget_before=before, adapter_action="fuzz_for_hypothesis",
                    callback=lambda: fuzz_for_hypothesis(
                        current, decision.hypothesis_id,
                    ),
                )
            elif fuzz is None:
                steps.append(TurnStep(
                    round_no=round_no, action=decision.action, reason=decision.reason,
                    gate="action_unwired", action_status="action_unwired",
                    coverage_delta=delta, budget_before=before,
                    budget_after=budget.available,
                    note="FUZZ decided but no fuzz callable wired; honest stop",
                    hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
                ))
                stopped_reason = "no_signal"
                break
            else:
                outcome = invoke_action(
                    operation_id=operation_id, round_no=round_no,
                    decision=decision, decision_evidence_id=decision_evidence_id,
                    budget_before=before, adapter_action="fuzz",
                    callback=lambda: fuzz(current),
                )
        elif decision.action == TurnAction.COLLECT_COVERAGE:
            if collect_coverage is None:
                steps.append(TurnStep(
                    round_no=round_no, action=decision.action, reason=decision.reason,
                    gate="action_unwired", action_status="action_unwired",
                    coverage_delta=delta, budget_before=before,
                    budget_after=budget.available,
                    note="COLLECT_COVERAGE decided but no collector wired; honest stop",
                    hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
                ))
                stopped_reason = "no_signal"
                break
            outcome = invoke_action(
                operation_id=operation_id, round_no=round_no,
                decision=decision, decision_evidence_id=decision_evidence_id,
                budget_before=before, adapter_action="collect_coverage",
                callback=lambda: collect_coverage(current),
            )
        elif decision.action == TurnAction.TARGETED_PROBE:
            if targeted_probe is None:
                steps.append(TurnStep(
                    round_no=round_no, action=decision.action, reason=decision.reason,
                    gate="action_unwired", action_status="action_unwired",
                    coverage_delta=delta, budget_before=before,
                    budget_after=budget.available,
                    note="TARGETED_PROBE decided but no structured-probe callable "
                         "wired; honest stop",
                    hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
                ))
                stopped_reason = "no_signal"
                break
            outcome = invoke_action(
                operation_id=operation_id, round_no=round_no,
                decision=decision, decision_evidence_id=decision_evidence_id,
                budget_before=before, adapter_action="targeted_probe",
                callback=lambda: targeted_probe(current),
            )
        else:  # pragma: no cover - decide_next_turn only emits the known labels
            outcome = TurnActionOutcome(
                observation=current, status="unknown_action",
                note=f"unhandled action {decision.action}")

        if outcome.status in {"budget_exhausted", "budget_deferred"}:
            after = budget.available
            observation_evidence_id = persist_observation_event(
                operation_id=operation_id, round_no=round_no, decision=decision,
                decision_evidence_id=decision_evidence_id,
                before_observation=current, outcome=outcome,
                budget_before=before, budget_after=after,
            )
            trace.close_step(
                rec.seq,
                actual_outcome=f"{outcome.status}: {outcome.note}",
            )
            steps.append(TurnStep(
                round_no=round_no, action=decision.action, reason=decision.reason,
                gate="budget_exhausted", action_status=outcome.status,
                coverage_delta=delta, budget_before=before, budget_after=after,
                note=outcome.note,
                facts={
                    **dict(outcome.facts),
                    "lead_callsite": callsite_snapshot,
                    "decision_evidence_id": decision_evidence_id,
                    "observation_evidence_id": observation_evidence_id,
                },
                hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
            ))
            stopped_reason = "budget_exhausted"
            break

        result_callsite_snapshot = None
        if callsite_reached_provider is not None and decision.hypothesis_id:
            # The pre-action fact selected this action. Refresh a SECOND time
            # after its result so the ledger folds the new episode's coverage,
            # never the prior episode's callsite hit.
            observed = replace(
                outcome.observation, callsite_reached=None,
                callsite_precision="unknown", callsite_id="",
            )
            if (observed.coverage_state == "ok"
                    and observed.build_verdict in {"clean", "target_crash"}
                    and not observed.build_errors):
                try:
                    result = callsite_reached_provider(decision.hypothesis_id)
                    if len(result) >= 3:
                        reached, precision, callsite_id = result[:3]
                    else:
                        reached, precision = result
                        callsite_id = ""
                    observed = replace(
                        observed, callsite_reached=reached,
                        callsite_precision=precision,
                        callsite_id=callsite_id,
                    )
                except Exception:  # pragma: no cover - provider is best effort
                    pass
            outcome = replace(outcome, observation=observed)
            result_callsite_snapshot = {
                "hypothesis_id": decision.hypothesis_id,
                "callsite_id": observed.callsite_id,
                "dynamic_hit": observed.callsite_reached,
                "precision": observed.callsite_precision or "unknown",
                "region_hit": None,
                "mechanism_observed": None,
            }

        no_progress_skip = (
            outcome.status.startswith("skipped_")
            and _same_observation_facts(outcome.observation, current)
        )

        after = budget.available
        record_action_cost(decision, before, after)
        observation_evidence_id = persist_observation_event(
            operation_id=operation_id, round_no=round_no, decision=decision,
            decision_evidence_id=decision_evidence_id,
            before_observation=current, outcome=outcome,
            budget_before=before, budget_after=after,
        )

        # --- fold the NEW observation into the evidence ledger (crash or not)
        #     and close the decision's 5-tuple: expected -> actual -> did the
        #     hypothesis move? ------------------------------------------------
        updated = "" if no_progress_skip else _fold_observation(
            ledger, round_no, decision.hypothesis_id, outcome)
        if (ledger is not None and decision.action == TurnAction.FUZZ
                and decision.hypothesis_id and prev_lead
                and decision.hypothesis_id != prev_lead):
            ledger.mark_switched(
                prev_lead,
                f"plateau: coverage flat; fuzzing switched to {decision.hypothesis_id}")
            updated = (f"lead switched {prev_lead} -> {decision.hypothesis_id}; "
                       f"{updated}")
        trace.close_step(
            rec.seq,
            actual_outcome=f"{outcome.status}: {outcome.note}",
            hypothesis_updated=updated,
        )

        # --- plateau counter: reset on measured growth / crash; accumulate on
        #     flat or missing-delta observations so unknown metrics do not keep
        #     a research branch alive indefinitely. --------------------------
        new_delta = outcome.observation.coverage_delta_value()
        if ((new_delta is not None and new_delta >= 200)
                or int(getattr(outcome.observation, "crashes", 0) or 0) > 0):
            plateau[0] = 0
        else:
            plateau[0] += 1

        steps.append(TurnStep(
            round_no=round_no, action=decision.action, reason=decision.reason,
            gate="allowed", action_status=outcome.status,
            coverage_delta=outcome.observation.coverage_delta_value(),
            budget_before=before, budget_after=after, note=outcome.note,
            facts={
                **dict(outcome.facts),
                "lead_callsite": callsite_snapshot,
                "result_callsite": result_callsite_snapshot,
                "decision_evidence_id": decision_evidence_id,
                "observation_evidence_id": observation_evidence_id,
                    **focus_reasoning_facts,
            },
            hypothesis_id=decision.hypothesis_id, trace_seq=rec.seq,
        ))
        current = outcome.observation
        if no_progress_skip:
            # The action was unavailable and produced no new observation. Keep
            # its trace, but do not spend remaining turns repeating the same
            # unsupported request or treating the stale observation as new
            # evidence about the hypothesis.
            stopped_reason = "no_signal"
            break

    return TurnLoopResult(
        steps=tuple(steps), final_observation=current,
        stopped_reason=stopped_reason, trace=trace,
        portfolio=portfolio_projection(budget.available),
    )


def _fold_observation(ledger, round_no: int, hypothesis_id: str,
                      outcome: TurnActionOutcome) -> str:
    """Fold one action's NEW observation into the ledger; return the update note.

    Returns "" when no ledger / no hypothesis is bound. Never raises: a ledger
    inconsistency must not break the research loop.
    """
    if ledger is None or not hypothesis_id:
        return ""
    try:
        st = ledger.update(
            hypothesis_id=hypothesis_id, round_no=round_no,
            observation=outcome.observation,
        )
        return st.last_update
    except Exception:  # pragma: no cover - ledger update must never kill the run
        return "ledger update failed (logged); hypothesis state unchanged"


def _same_observation_facts(
    left: EpisodeObservation,
    right: EpisodeObservation,
) -> bool:
    """Compare research facts while ignoring turn and budget bookkeeping.

    A skipped action can settle a little Task budget without producing a new
    experiment observation. Treating that accounting change as progress would
    repeat unsupported actions until the turn ceiling.
    """
    return replace(
        left, round_no=0, remaining_budget_s=None,
    ) == replace(
        right, round_no=0, remaining_budget_s=None,
    )


def _observation_snapshot(observation: EpisodeObservation) -> dict[str, object]:
    """Return a storage-bounded observation summary for incremental Evidence."""
    def bounded(values: tuple[str, ...], *, limit: int, width: int) -> dict[str, object]:
        return {
            "count": len(values),
            "preview": [str(value)[:width] for value in values[:limit]],
            "truncated": len(values) > limit,
        }

    return {
        "round_no": observation.round_no,
        "crashes": observation.crashes,
        "prev_ft": observation.prev_ft,
        "current_ft": observation.current_ft,
        "coverage_state": observation.coverage_state,
        "gap_ratio": observation.gap_ratio,
        "target_effectively_tested": observation.target_effectively_tested,
        "target_attribution_state": observation.target_attribution_state,
        "build_verdict": observation.build_verdict,
        "remaining_budget_s": observation.remaining_budget_s,
        "execution_budget_exhausted": observation.execution_budget_exhausted,
        "harness_improvement_available": observation.harness_improvement_available,
        "hit_functions": bounded(observation.hit_functions, limit=16, width=160),
        "crash_signatures": bounded(observation.crash_signatures, limit=8, width=240),
        "build_errors": bounded(observation.build_errors, limit=4, width=240),
        "callsite_reached": observation.callsite_reached,
        "callsite_precision": observation.callsite_precision[:120],
        "callsite_id": observation.callsite_id[:160],
        "crash_callsite_ids": bounded(
            observation.crash_callsite_ids, limit=12, width=160,
        ),
    }
