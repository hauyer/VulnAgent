"""LangGraph-backed execution of the bounded VulnAgent agent workflow."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import re
from typing import Any

from langgraph.graph import END, START, StateGraph

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    DomainEvent,
    EventType,
    ModuleExecutionError,
    Task,
    TaskStatus,
)
from vulnagent.core.pipeline import Pipeline, PipelineStage
from vulnagent.core.trace_safety import ensure_public_trace_payload
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.call_context import agent_scope, run_scope, task_spend_scopes
from vulnagent.llm.refusals import classify_refusal
from vulnagent.llm.task_deadline import task_deadline_scope
from vulnagent.utils.ids import new_message_id
from vulnagent.utils.collaboration import retain_collaboration
from vulnagent.utils.task_budget import remaining_task_deadline_ms

from .policies import RuntimePolicy
from .router import AgentRoute, AgentRouter, RouteDecision
from .state import RuntimeState, initial_runtime_state
from .supervisor import Supervisor
from .tool_registry import ToolRegistry
from .compaction import CompactionPolicy, compact_history
from .fact_graph import LayeredFactGraph
from .output_guard import DISCOVERY_ROUTES, OutputGuard
from vulnagent.prompts import delegation_spec

EventPublisher = Callable[[DomainEvent], None]
RouteObserver = Callable[[AgentRoute], None]
ContextCheckpoint = Callable[[AnalysisContext], None]

_STAGE_METADATA = {
    AgentRoute.CODE_AUDIT: ("fact_graph",),
    AgentRoute.FUZZ: ("task_budget", "verification_reserve_ms"),
    AgentRoute.VERIFICATION: ("patch_certificate_ids",),
}

_MESSAGE_OWNERS = {
    AgentMessageType.PLAN: AgentRoute.PLANNER,
    AgentMessageType.FUZZ_RESULT: AgentRoute.FUZZ,
    AgentMessageType.VERIFICATION_RESULT: AgentRoute.VERIFICATION,
    AgentMessageType.REVIEW_RESULT: AgentRoute.REVIEWER,
    AgentMessageType.REPORT_RESULT: AgentRoute.REPORT,
}


@dataclass(frozen=True, slots=True)
class RuntimeResult:
    """Structured outcome of one agent graph invocation."""

    state: RuntimeState
    context: AnalysisContext
    termination_reason: str
    step_limit_reached: bool = False
    execution_failed: bool = False


@dataclass(frozen=True, slots=True)
class AgentSuite:
    """Injected agents available to the V0.2 runtime."""

    planner: BaseAgent
    source_analysis: BaseAgent
    binary_analysis: BaseAgent
    fuzz: BaseAgent
    verification: BaseAgent
    reviewer: BaseAgent
    report: BaseAgent
    course_task: BaseAgent | None = None

    def as_mapping(self) -> dict[str, BaseAgent]:
        """Return graph route names mapped to their replaceable agent."""
        mapping = {
            AgentRoute.PLANNER.value: self.planner,
            AgentRoute.SOURCE_ANALYSIS.value: self.source_analysis,
            AgentRoute.BINARY_ANALYSIS.value: self.binary_analysis,
            AgentRoute.FUZZ.value: self.fuzz,
            AgentRoute.VERIFICATION.value: self.verification,
            AgentRoute.REVIEWER.value: self.reviewer,
            AgentRoute.REPORT.value: self.report,
        }
        if self.course_task is not None:
            mapping[AgentRoute.COURSE_TASK.value] = self.course_task
        return mapping


class AgentRuntime:
    """Build and execute a dynamic graph over injected ``BaseAgent`` objects."""

    _BUDGET_FINALIZATION_ROUTES = frozenset(
        {
            AgentRoute.FUZZ,
            AgentRoute.VERIFICATION,
            AgentRoute.REPORT,
        }
    )

    def __init__(
        self,
        agents: Mapping[str, BaseAgent],
        *,
        supervisor: Supervisor | None = None,
        router: AgentRouter | None = None,
        policy: RuntimePolicy | None = None,
        pipeline: Pipeline | None = None,
        publish_event: EventPublisher | None = None,
        tool_registry: ToolRegistry | None = None,
        llm: BaseLLM | None = None,
    ) -> None:
        self.policy = policy or RuntimePolicy()
        self.router = router or AgentRouter(self.policy)
        self._agents = dict(agents)
        self._context_checkpoint: ContextCheckpoint | None = None
        self.supervisor = supervisor or Supervisor(
            self.policy.max_analysis_retries,
            available_routes=set(self._agents),
        )
        self.pipeline = pipeline or Pipeline()
        self.publish_event = publish_event
        self.tool_registry = tool_registry or ToolRegistry()
        self.llm = llm
        self._task_budget_scopes: dict[str, str] = {}
        required = {
            AgentRoute.PLANNER.value,
            AgentRoute.SOURCE_ANALYSIS.value,
            AgentRoute.BINARY_ANALYSIS.value,
            AgentRoute.FUZZ.value,
            AgentRoute.VERIFICATION.value,
            AgentRoute.REVIEWER.value,
            AgentRoute.REPORT.value,
        }
        missing = required.difference(self._agents)
        if missing:
            raise ValueError(f"Missing runtime agents: {sorted(missing)}")

    def set_context_checkpoint(
        self,
        callback: ContextCheckpoint | None,
    ) -> None:
        """Install the Orchestrator-owned durable context checkpoint hook.

        The runtime calls this before invoking an Agent and again after its
        result is merged. The first write records an in-progress boundary so
        recovery can refuse to replay a stage with uncertain side effects;
        the second records the completed routing cursor. Storage and Evidence
        ordering remain owned by the Orchestrator.
        """
        self._context_checkpoint = callback

    async def run(
        self,
        task: Task,
        context: AnalysisContext,
        *,
        on_route: RouteObserver | None = None,
        initial_state: RuntimeState | None = None,
        recovered_agent_results: Mapping[str, AgentResult] | None = None,
    ) -> RuntimeResult:
        """Execute from fresh, READY, or explicitly recovered result state."""
        restored_results = dict(recovered_agent_results or {})
        recoverable_types = {
            AgentRoute.FUZZ.value: AgentMessageType.FUZZ_RESULT,
            AgentRoute.VERIFICATION.value: AgentMessageType.VERIFICATION_RESULT,
        }
        if set(restored_results) - set(recoverable_types):
            raise ValueError(
                "only validated FuzzAgent or VerificationAgent results may be recovered"
            )
        for route, result in restored_results.items():
            recovery = context.metadata.get("last_recovery")
            message = result.messages[0] if (
                isinstance(result, AgentResult) and len(result.messages) == 1
            ) else None
            payload = message.payload if message is not None else None
            fuzz_payload = payload if isinstance(payload, dict) else None
            fuzz_metadata = (
                fuzz_payload.get("metadata")
                if isinstance(fuzz_payload, dict) else None
            )
            partial_recovery = (
                fuzz_metadata.get("partial_recovery")
                if isinstance(fuzz_metadata, dict) else None
            )
            partial_mode_contracts = {
                "completed_longhaul_partial_result": (
                    "process_interrupted_after_completed_longhaul_chunk",
                    "completed_chunk_boundary",
                ),
                "completed_initial_episode_partial_result": (
                    "process_interrupted_after_completed_initial_episode",
                    "completed_initial_episode_boundary",
                ),
            }
            recovery_mode = recovery.get("mode") if isinstance(recovery, dict) else None
            partial_contract = (
                partial_mode_contracts.get(recovery_mode)
                if isinstance(recovery_mode, str) else None
            )
            task_execution = context.metadata.get("task_execution")
            partial_fuzz_failure = bool(
                route == AgentRoute.FUZZ.value
                and isinstance(recovery, dict)
                and partial_contract is not None
                and isinstance(task_execution, dict)
                and isinstance(fuzz_payload, dict)
                and isinstance(fuzz_metadata, dict)
                and isinstance(partial_recovery, dict)
                and result.success is False
                and result.error == partial_contract[0]
                and fuzz_payload.get("task_id") == task.task_id
                and fuzz_payload.get("target_id") == task.target.target_id
                and fuzz_metadata.get("run_id") == task_execution.get("run_id")
                and fuzz_metadata.get("failed") is True
                and fuzz_metadata.get("reason") == result.error
                and partial_recovery.get("status") == partial_contract[1]
                and partial_recovery.get("runner_reexecuted") is False
                and partial_recovery.get("target_reexecuted") is False
                and all(
                    finding.task_id == task.task_id
                    and finding.target_id == task.target.target_id
                    and set(finding.evidence_ids).issubset({
                        item.evidence_id for item in result.evidence
                    })
                    for finding in result.findings
                )
                and all(item.task_id == task.task_id for item in result.evidence)
                and set(message.evidence_ids).issuperset({
                    evidence_id
                    for finding in result.findings
                    for evidence_id in finding.evidence_ids
                })
            )
            if (
                not isinstance(result, AgentResult)
                or result.agent_name != self._agents[route].name
                or (result.success is not True and not partial_fuzz_failure)
                or len(result.messages) != 1
                or any(
                    message.task_id != task.task_id
                    or message.sender != result.agent_name
                    or message.message_type is not recoverable_types[route]
                    for message in result.messages
                )
                or result.reports
                or result.artifacts
            ):
                raise ValueError("Recovered AgentResult identity does not match Task route")
        graph = self._build_graph(
            task, context, on_route,
            recovered_agent_results=restored_results,
        )
        state = initial_runtime_state(task.task_id) if initial_state is None else initial_state
        if state["task_id"] != task.task_id:
            raise ValueError("Runtime checkpoint belongs to a different task")
        if state["step_count"] != len(state["route_history"]):
            raise ValueError("Runtime checkpoint step count does not match route history")
        if state["route_history"] and state["current_agent"] != state["route_history"][-1]:
            raise ValueError("Runtime checkpoint current agent does not match route history")
        if (
            AgentRoute.FUZZ.value in restored_results
            and AgentRoute.FUZZ.value in state["route_history"]
        ):
            raise ValueError("Recovered FuzzAgent result conflicts with completed route history")
        final = await graph.ainvoke(
            state,
            config={"recursion_limit": self.policy.max_agent_steps * 3 + 10},
        )
        state = RuntimeState(**final)
        step_limit = bool(state["runtime_metadata"].get("step_limit_reached", False))
        execution_failed = bool(
            state["runtime_metadata"].get("execution_failed", False)
        )
        reason = str(state["runtime_metadata"].get("termination_reason", "workflow complete"))
        return RuntimeResult(
            state=state,
            context=context,
            termination_reason=reason,
            step_limit_reached=step_limit,
            execution_failed=execution_failed,
        )

    def cancel_task(self, task_id: str) -> bool:
        """Forward a cooperative stop request to active execution adapters."""
        course_agent = self._agents.get(AgentRoute.COURSE_TASK.value)
        course_cancel = getattr(course_agent, "cancel_task", None)
        if callable(course_cancel) and course_cancel(task_id):
            return True
        fuzz_agent = self._agents.get(AgentRoute.FUZZ.value)
        cancel = getattr(fuzz_agent, "cancel_task", None)
        return bool(cancel(task_id)) if callable(cancel) else False

    def _build_graph(
        self,
        task: Task,
        context: AnalysisContext,
        on_route: RouteObserver | None,
        *,
        recovered_agent_results: Mapping[str, AgentResult] | None = None,
    ):
        builder = StateGraph(RuntimeState)
        pending_recovered_results = dict(recovered_agent_results or {})

        async def supervise(
            state: RuntimeState,
        ) -> RuntimeState:
            metadata = dict(state["runtime_metadata"])
            observation = state.get("observation")
            budget_expired, budget_error = self._task_budget_expired(context)
            recovered_route = next(
                (name for name in pending_recovered_results if name in self._agents),
                None,
            )

            # -------------------------------------------------
            # 1. Agent failure can force the next route
            # -------------------------------------------------

            forced_reason = metadata.pop(
                "force_fallback_reason",
                None,
            )

            if recovered_route is not None:
                proposed = RouteDecision(
                    route=AgentRoute(recovered_route),
                    reason="resume_completed_agent_result_without_reexecution",
                    metadata={"recovered_result": True},
                )
            elif budget_expired:
                route = (
                    AgentRoute.FINISH
                    if AgentRoute.REPORT.value in state["route_history"]
                    else AgentRoute.REPORT
                )
                termination_code = (
                    "invalid_task_deadline"
                    if budget_error is not None
                    else "budget_exhausted"
                )
                termination_detail = (
                    f"{budget_error}_before_agent_route"
                    if budget_error is not None
                    else "task_deadline_expired_before_agent_route"
                )
                metadata.update(
                    {
                        "termination_code": termination_code,
                        "termination_detail": termination_detail,
                        "termination_reason": termination_detail,
                    }
                )
                proposed = RouteDecision(
                    route=route,
                    reason=termination_detail,
                )
            elif forced_reason is not None:
                fallback_route = (
                    AgentRoute.FINISH
                    if AgentRoute.REPORT.value
                    in state["route_history"]
                    else AgentRoute.REPORT
                )

                proposed = RouteDecision(
                    route=fallback_route,
                    reason=str(forced_reason),
                    fallback_used=True,
                    execution_failed=True,
                )

            else:
                # ---------------------------------------------
                # 2. Supervisor itself must not crash runtime
                # ---------------------------------------------

                try:
                    proposed = self.supervisor.decide(
                        task,
                        context,
                        state,
                    )

                except Exception as exc:
                    fallback_route = (
                        AgentRoute.FINISH
                        if AgentRoute.REPORT.value
                        in state["route_history"]
                        else AgentRoute.REPORT
                    )

                    proposed = RouteDecision(
                        route=fallback_route,
                        reason=(
                            "supervisor execution failed: "
                            f"{type(exc).__name__}"
                        ),
                        fallback_used=True,
                        execution_failed=True,
                    )

            try:
                proposed = self._public_route_decision(proposed)
            except ValueError:
                fallback_route = (
                    AgentRoute.FINISH
                    if AgentRoute.REPORT.value
                    in state["route_history"]
                    else AgentRoute.REPORT
                )
                proposed = RouteDecision(
                    route=fallback_route,
                    reason="supervisor supplied non-public route metadata",
                    fallback_used=True,
                    execution_failed=True,
                )

            # -------------------------------------------------
            # 3. Runtime independently enforces retry policy
            # -------------------------------------------------

            retry_requested = bool(
                proposed.metadata.get(
                    "retry",
                    False,
                )
            )

            retry_route = proposed.route in {
                AgentRoute.SOURCE_ANALYSIS,
                AgentRoute.BINARY_ANALYSIS,
            }

            retry_from_verification = (
                state["current_agent"]
                == AgentRoute.VERIFICATION.value
            )

            actual_retry_request = (
                retry_requested
                and retry_route
                and retry_from_verification
            )

            retry_attempts = int(
                metadata.get(
                    "analysis_retries",
                    0,
                )
            )

            # Even a custom/injected Supervisor cannot exceed
            # RuntimePolicy.max_analysis_retries.
            if (
                actual_retry_request
                and retry_attempts
                >= self.policy.max_analysis_retries
            ):
                proposed = RouteDecision(
                    route=AgentRoute.REVIEWER,
                    reason=(
                        "runtime analysis retry limit reached; "
                        "continue to reviewer"
                    ),
                    metadata={
                        "retry_exhausted": True,
                    },
                )

                actual_retry_request = False

            # -------------------------------------------------
            # 4. Router is the final route authority
            # -------------------------------------------------

            routed = self.router.resolve(
                proposed.route,
                state["route_history"],
            )

            # When Router accepts the proposed route, retain
            # Supervisor's semantic reason instead of replacing
            # it with the generic "validated supervisor route".
            if (
                routed.route == proposed.route
                and not routed.fallback_used
            ):
                decision = RouteDecision(
                    route=routed.route,
                    reason=proposed.reason,
                    fallback_used=proposed.fallback_used,
                    execution_failed=proposed.execution_failed,
                    step_limit_reached=proposed.step_limit_reached,
                    metadata=dict(proposed.metadata),
                )
            else:
                decision = routed

            if (
                decision.route is not AgentRoute.FINISH
                and decision.route.value not in self._agents
            ):
                decision = RouteDecision(
                    route=(
                        AgentRoute.FINISH
                        if AgentRoute.REPORT.value in state["route_history"]
                        else AgentRoute.REPORT
                    ),
                    reason=f"optional agent is not configured: {decision.route.value}",
                    fallback_used=True,
                    execution_failed=True,
                )

            # -------------------------------------------------
            # 5. Count retry only after Router accepted it
            # -------------------------------------------------

            retry_executed = (
                actual_retry_request
                and decision.route == proposed.route
                and not decision.fallback_used
            )

            if retry_executed:
                retry_attempts += 1

                metadata[
                    "analysis_retries"
                ] = retry_attempts

                self._emit(
                    EventType.AGENT_RETRY,
                    task.task_id,
                    "supervisor",
                    {
                        "route": decision.route.value,
                        "attempt": retry_attempts,
                        "max_attempts":
                            self.policy.max_analysis_retries,
                    },
                )

            if proposed.metadata.get(
                "retry_exhausted",
                False,
            ):
                metadata[
                    "analysis_retry_exhausted"
                ] = True

            # -------------------------------------------------
            # 6. Record fallback / termination information
            # -------------------------------------------------

            if decision.fallback_used:
                metadata["fallback_used"] = True
                metadata[
                    "termination_reason"
                ] = decision.reason

            metadata["dispatch_decision"] = {
                "proposed": getattr(proposed.route, "value", str(proposed.route)),
                "route": decision.route.value,
                "reason": decision.reason[:500],
                "fallback": decision.fallback_used,
            }
            self._record_observation_plan(metadata, context, decision)
            if isinstance(metadata.get("observation_loop"), dict):
                observation = dict(metadata["observation_loop"])

            if decision.execution_failed:
                metadata["execution_failed"] = True

            if decision.step_limit_reached:
                metadata["step_limit_reached"] = True

            # -------------------------------------------------
            # 7. Structured route trace
            # -------------------------------------------------

            self._emit(
                EventType.AGENT_ROUTED,
                task.task_id,
                "supervisor",
                {
                    "route": decision.route.value,
                    "reason": decision.reason,
                    "fallback_used":
                        decision.fallback_used,
                },
            )

            return {
                **state,
                "next_agent":
                    decision.route.value,
                "runtime_metadata":
                    metadata,
                "observation":
                    observation,
            }

        builder.add_node("supervisor", supervise)
        for route in AgentRoute:
            if route is AgentRoute.FINISH or route.value not in self._agents:
                continue
            builder.add_node(
                route.value,
                self._agent_node(
                    route, task, context, on_route, pending_recovered_results,
                ),
            )
            builder.add_edge(route.value, "supervisor")

        builder.add_edge(START, "supervisor")
        builder.add_conditional_edges(
            "supervisor",
            lambda state: state["next_agent"],
            {
                **{
                    route.value: route.value
                    for route in AgentRoute
                    if route is not AgentRoute.FINISH and route.value in self._agents
                },
                AgentRoute.FINISH.value: END,
            },
        )
        return builder.compile()

    def _agent_node(
        self,
        route: AgentRoute,
        task: Task,
        context: AnalysisContext,
        on_route: RouteObserver | None,
        pending_recovered_results: dict[str, AgentResult],
    ):
        async def execute(state: RuntimeState) -> RuntimeState:
            recovered_result = pending_recovered_results.pop(route.value, None)
            is_recovered_result = recovered_result is not None
            budget_expired, _budget_error = self._task_budget_expired(context)
            if (
                budget_expired
                and route not in self._BUDGET_FINALIZATION_ROUTES
                and not is_recovered_result
            ):
                # A deadline can elapse between the supervisor decision and
                # entry to a graph node. Do not start another analysis stage;
                # return to the supervisor so it can preserve the existing
                # context and route to Report. Fuzz and Verification have
                # their own zero-budget result paths and must still run to
                # close candidates and record the honest stop reason.
                return {
                    **state,
                    "next_agent": None,
                }
            if on_route is not None:
                on_route(route)
            agent = self._agents[route.value]
            if is_recovered_result:
                request_type = {
                    AgentRoute.FUZZ: AgentMessageType.FUZZ_REQUEST,
                    AgentRoute.VERIFICATION: AgentMessageType.REQUEST_VERIFICATION,
                }[route]
                request = next(
                    (
                        item for item in reversed(context.messages)
                        if item.task_id == task.task_id
                        and item.sender == "supervisor"
                        and item.receiver == agent.name
                        and item.message_type is request_type
                    ),
                    None,
                )
                if request is None:
                    raise ModuleExecutionError(
                        "Recovered AgentResult has no persisted request message"
                    )
            else:
                checkpoint = context.metadata.get("runtime_checkpoint")
                resume_request = None
                if (
                    route is AgentRoute.FUZZ
                    and isinstance(checkpoint, dict)
                    and checkpoint.get("phase") == "in_progress"
                    and checkpoint.get("route") == AgentRoute.FUZZ.value
                ):
                    persisted_ids = {
                        item.message_id for item in state["messages"]
                    }
                    resume_request = next(
                        (
                            item for item in reversed(context.messages)
                            if (
                                item.message_id in persisted_ids
                                and item.task_id == task.task_id
                                and item.sender == "supervisor"
                                and item.receiver == agent.name
                                and item.message_type is AgentMessageType.FUZZ_REQUEST
                            )
                        ),
                        None,
                    )
                request = resume_request or self._request_message(
                    task.task_id, route, agent.name, context,
                )
                if resume_request is None:
                    context.messages.append(request)
                    selected = state["runtime_metadata"].get("dispatch_decision", {})
                    context.metadata.setdefault("dispatch_log", []).append({
                        **(selected if selected.get("route") == route.value else {}),
                        "task_id": task.task_id, "request_id": request.message_id,
                        "route": route.value, "agent": agent.name, "step": state["step_count"] + 1,
                    })
            self._persist_runtime_checkpoint(
                context, state, phase="in_progress", route=route,
            )
            self._emit(EventType.AGENT_STARTED, task.task_id, agent.name, {"route": route.value})
            if route is AgentRoute.VERIFICATION:
                self._emit(EventType.VERIFICATION_STARTED, task.task_id, agent.name)
            cooperative_cancel = False
            structured_fuzz_failure = False
            structured_fuzz_failure_reason = ""
            updates: dict[str, Any] = {}
            truncations: list = []
            previews: list = []
            try:
                if is_recovered_result:
                    result = recovered_result
                else:
                    with task_deadline_scope(context.metadata.get("task_execution")):
                        # Announce the Agent so remote spend is attributed to the
                        # role that actually issued the call, not to the process;
                        # bind the task budget scope for the same duration.
                        ledger = getattr(self.llm, "spend_ledger", None)
                        task_scope = self._task_budget_scopes.get(task.task_id)
                        if (
                            task_scope is None
                            and ledger is not None
                            and hasattr(ledger, "ensure_task_scope")
                        ):
                            task_scope = ledger.ensure_task_scope(task.task_id)
                            if task_scope:
                                self._task_budget_scopes[task.task_id] = task_scope
                        run_id = str(
                            (task.metadata or {}).get("run_id") or ""
                        ).strip() or None
                        with task_spend_scopes((task_scope,)), agent_scope(
                                agent.name), run_scope(run_id):
                            result = await self.pipeline.execute_stage(
                                PipelineStage(self._task_status(route), agent),
                                context,
                                metadata_updates=updates,
                                allowed_metadata=_STAGE_METADATA.get(route, ()),
                            )
                if result.agent_name != agent.name:
                    raise ModuleExecutionError("Unexpected agent result identity")
                result = result.model_copy(deep=True)
                cooperative_cancel = self._is_cooperative_cancel(route, result)
                fuzz_result_payload = next(
                    (
                        message.payload
                        for message in reversed(result.messages)
                        if (
                            route is AgentRoute.FUZZ
                            and message.message_type is AgentMessageType.FUZZ_RESULT
                            and message.sender == agent.name
                            and message.task_id == task.task_id
                        )
                    ),
                    None,
                )
                fuzz_metadata = (
                    fuzz_result_payload.get("metadata")
                    if isinstance(fuzz_result_payload, dict)
                    else None
                )
                if (
                    not result.success
                    and not cooperative_cancel
                    and route is AgentRoute.FUZZ
                    and isinstance(fuzz_metadata, dict)
                    and fuzz_metadata.get("failed") is True
                ):
                    # A returned FuzzResult with failed=True is a structured
                    # research outcome (for example, an unsupported resume
                    # request), not an exception thrown by the Agent. Preserve
                    # its message/evidence. Durable candidates can still enter
                    # independent Verification; without candidates, report the
                    # failed Task directly. Other Agent failures keep the
                    # existing path.
                    structured_fuzz_failure = True
                    structured_fuzz_failure_reason = str(
                        fuzz_metadata.get("reason")
                        or result.error
                        or "fuzz execution returned a failed result"
                    )
                if (
                    not result.success
                    and not cooperative_cancel
                    and not structured_fuzz_failure
                ):
                    raise ModuleExecutionError(result.error or f"Agent failed: {result.agent_name}")
                for message in result.messages:
                    ensure_public_trace_payload(message.payload)
                self._validate_finding_authority(route, result, context)
                result, truncations, previews = self._guard_output(route, result, context)
                # Progress evidence may have been committed while the agent ran.
                # Start from that boundary, then stage the whole result and graph.
                pending = context.model_copy(deep=True)
                pending.metadata.update(updates)
                self.pipeline.merge(
                    pending, result,
                    replace_findings=route is AgentRoute.VERIFICATION,
                    stage_route=route.value,
                )
                pending.metadata["fact_graph"] = (
                    LayeredFactGraph.project_from_context(pending).to_dict()
                )
            except Exception as exc:
                refusal = classify_refusal(exc)
                if refusal is not None:
                    metadata_refusal = {
                        "route": route.value,
                        "agent": agent.name,
                        **refusal,
                    }
                else:
                    metadata_refusal = None
                error_message = AgentMessage(
                    message_id=new_message_id(),
                    task_id=task.task_id,
                    sender=agent.name,
                    receiver="orchestrator",
                    message_type=AgentMessageType.ERROR,
                    payload={
                        "route": route.value,
                        "error": "agent execution failed",
                        "error_type": type(exc).__name__,
                        **(
                            {"refusal": refusal} if refusal is not None else {}
                        ),
                    },
                )

                context.messages.append(
                    error_message
                )

                self._emit(
                    EventType.AGENT_FINISHED,
                    task.task_id,
                    agent.name,
                    {
                        "route": route.value,
                        "success": False,
                        "error": "agent execution failed",
                        "error_type": type(exc).__name__,
                    },
                )

                history = [
                    *state["route_history"],
                    route.value,
                ]

                messages = [
                    *state["messages"],
                    request,
                    error_message,
                ]

                metadata = dict(
                    state["runtime_metadata"]
                )

                metadata["force_fallback_reason"] = (
                    f"remote call refused ({metadata_refusal['code']}): "
                    f"{route.value}"
                    if metadata_refusal is not None
                    else f"agent execution failed: {route.value}"
                )

                metadata["execution_failed"] = True
                if metadata_refusal is not None:
                    metadata["refusal"] = metadata_refusal
                    metadata["refusal_code"] = metadata_refusal["code"]

                metadata["last_agent_error"] = {
                    "route": route.value,
                    "agent": agent.name,
                    "error": "agent execution failed",
                    "error_type": type(exc).__name__,
                    **(
                        {"refusal": metadata_refusal}
                        if metadata_refusal is not None else {}
                    ),
                }

                next_state = {
                    **state,
                    "current_agent": route.value,
                    "next_agent": None,
                    "step_count": state["step_count"] + 1,
                    "route_history": history,
                    "messages": messages,
                    "runtime_metadata": metadata,
                }
                self._persist_runtime_checkpoint(
                    context, next_state, phase="ready", route=route,
                )
                return next_state
            history = [*state["route_history"], route.value]
            completed = list(state["completed_agents"])
            if not cooperative_cancel and not structured_fuzz_failure:
                completed.append(agent.name)
            metadata = dict(state["runtime_metadata"])
            if cooperative_cancel:
                metadata.update(
                    {
                        "force_fallback_reason": "cancelled",
                        "execution_failed": True,
                        "termination_reason": "cancelled",
                    }
                )
            if structured_fuzz_failure:
                failure_reason = f"fuzz execution failed: {structured_fuzz_failure_reason}"
                if structured_fuzz_failure_reason == "task_budget_exhausted_before_fuzz":
                    metadata["termination_code"] = "budget_exhausted"
                    metadata["termination_detail"] = structured_fuzz_failure_reason
                metadata["execution_failed"] = True
                metadata["termination_reason"] = failure_reason
                if result.findings:
                    # A failed fuzz episode can still contain durable
                    # candidates from earlier completed chunks. Let the
                    # existing Supervisor send those candidates through the
                    # independent Verification route, while retaining the
                    # Task's failed execution outcome for finalization.
                    metadata["partial_fuzz_candidates_pending_verification"] = len(
                        result.findings
                    )
                else:
                    metadata["force_fallback_reason"] = failure_reason
            if truncations:
                metadata["output_truncations"] = [
                    {
                        "location": item.location,
                        "original_chars": item.original_chars,
                        "truncated_to": item.truncated_to,
                    }
                    for item in truncations
                ]
            if previews:
                # Display projection only: the artifacts themselves are untouched.
                metadata["visible_previews"] = [
                    {
                        "location": item.location,
                        "original_chars": item.original_chars,
                        "truncated": item.truncated,
                        "content_sha256": item.content_sha256,
                    }
                    for item in previews
                    if item.truncated
                ]
            messages = [
                *state["messages"],
                *([] if (
                    is_recovered_result
                    or any(
                        item.message_id == request.message_id
                        for item in state["messages"]
                    )
                ) else [request]),
                *result.messages,
            ]
            # P1-1: compaction fallback.  Once the graph trace exceeds the
            # budget, old messages collapse into one pointer-style summary
            # and the context view is kept consistent with the trace.
            if len(messages) > self.policy.context_compaction_threshold:
                retain_collaboration(pending, messages[:-self.policy.context_keep_recent_messages])
                messages = compact_history(
                    messages,
                    task_id=task.task_id,
                    policy=CompactionPolicy(
                        threshold_messages=self.policy.context_compaction_threshold,
                        keep_recent=self.policy.context_keep_recent_messages,
                    ),
                )
                pending.messages = messages
                metadata["context_compacted"] = True
            next_state = {
                **state,
                "current_agent": route.value,
                "next_agent": None,
                "step_count": state["step_count"] + 1,
                "route_history": history,
                "messages": messages,
                "completed_agents": completed,
                "runtime_metadata": metadata,
            }
            self._persist_runtime_checkpoint(
                pending, next_state, phase="ready", route=route,
            )
            # No await between the successful checkpoint and publication.
            for field in ("metadata", "messages", "findings", "evidence",
                          "verifications", "reports", "artifacts"):
                setattr(context, field, getattr(pending, field))
            self._emit_result_events(task.task_id, route, result)
            self._emit(
                EventType.AGENT_FINISHED,
                task.task_id,
                agent.name,
                {
                    "route": route.value,
                    "success": result.success and not cooperative_cancel,
                    **({"termination_reason": "cancelled"} if cooperative_cancel else {}),
                    **(
                        {"termination_reason": structured_fuzz_failure_reason}
                        if structured_fuzz_failure
                        else {}
                    ),
                },
            )
            return next_state

        return execute

    @staticmethod
    def _record_observation_plan(
        metadata: dict[str, Any],
        context: AnalysisContext,
        decision: RouteDecision,
    ) -> None:
        """Expose the observation plan and its termination explanation."""

        plan = decision.metadata.get("observation_loop")
        if not isinstance(plan, dict):
            return
        metadata["observation_loop"] = dict(plan)
        context.metadata["observation_loop"] = dict(plan)
        termination = decision.metadata.get("observation_termination")
        if isinstance(termination, str) and termination:
            metadata["termination_reason"] = termination
            metadata["termination_code"] = termination
            detail = plan.get("termination_detail")
            if isinstance(detail, str) and detail:
                metadata["termination_detail"] = detail

    def _persist_runtime_checkpoint(
        self,
        context: AnalysisContext,
        state: RuntimeState,
        *,
        phase: str,
        route: AgentRoute,
    ) -> None:
        """Persist a bounded routing cursor beside the shared task context."""
        context.metadata["runtime_checkpoint"] = {
            "schema": "agent-runtime-stage/1",
            "run_id": (
                context.metadata.get("task_execution", {}).get("run_id")
                if isinstance(context.metadata.get("task_execution"), dict)
                else None
            ),
            "identity_hash": (
                context.metadata.get("checkpoint_identity", {}).get("identity_hash")
                if isinstance(context.metadata.get("checkpoint_identity"), dict)
                else None
            ),
            "task_id": context.task.task_id,
            "phase": phase,
            "route": route.value,
            "current_agent": state.get("current_agent"),
            "step_count": int(state.get("step_count", 0)),
            "route_history": list(state.get("route_history", [])),
            "pending_actions": list(state.get("pending_actions", [])),
            "completed_agents": list(state.get("completed_agents", [])),
            "runtime_metadata": dict(state.get("runtime_metadata", {})),
            "observation": state.get("observation"),
        }
        if self._context_checkpoint is not None:
            self._context_checkpoint(context)

    @staticmethod
    def _task_budget_expired(
        context: AnalysisContext,
    ) -> tuple[bool, str | None]:
        """Return whether the Task deadline is exhausted or invalid."""
        remaining_ms, error = remaining_task_deadline_ms(
            context.metadata.get("task_execution"),
        )
        return error is not None or remaining_ms == 0, error

    @staticmethod
    def _is_cooperative_cancel(route: AgentRoute, result: Any) -> bool:
        """Recognize structured cancellation outcomes from execution routes."""
        if route is AgentRoute.COURSE_TASK:
            for message in result.messages:
                if message.message_type is not AgentMessageType.TOOL_RESULT:
                    continue
                payload = message.payload.get("course_task_result")
                if (
                    isinstance(payload, dict)
                    and payload.get("execution_state") == "cancelled"
                ):
                    return True
            return False
        if route is not AgentRoute.FUZZ:
            return False
        for message in result.messages:
            if message.message_type is not AgentMessageType.FUZZ_RESULT:
                continue
            metadata = message.payload.get("metadata")
            if not isinstance(metadata, dict):
                continue
            stages = metadata.get("stages")
            cancellation = stages.get("cancellation") if isinstance(stages, dict) else None
            if isinstance(cancellation, dict) and cancellation.get("status") == "cancelled":
                return True
        return False

    def _guard_output(
        self, route: AgentRoute, result, context: AnalysisContext,
    ) -> tuple[Any, list]:
        """Apply the P0-2 structured-output guard to discovery products.

        Discovery agents keep schema-structured results; visible text is bounded
        only in a preview projection, never in the artifact itself.  Truncations
        are returned for trace metadata.
        """
        if route.value not in DISCOVERY_ROUTES:
            return result, [], []
        guard = OutputGuard(max_text_chars=self.policy.max_visible_text_chars)
        guarded = guard.guard(
            result,
            persisted_evidence_ids=frozenset(
                item.evidence_id for item in context.evidence
            ),
        )
        return guarded, list(guard.truncations), list(guard.previews)

    @staticmethod
    def _validate_finding_authority(route: AgentRoute, result, context: AnalysisContext) -> None:
        task = context.task
        for group in (result.messages, result.evidence, result.findings,
                      result.verifications, result.reports):
            if any(item.task_id != task.task_id for item in group):
                raise ModuleExecutionError("Agent result belongs to another task")
        if any(item.target_id != task.target.target_id for item in result.findings):
            raise ModuleExecutionError("Agent finding belongs to another target")
        if result.reports and route is not AgentRoute.REPORT:
            raise ModuleExecutionError("Only the report route may publish reports")
        if result.verifications and route is not AgentRoute.VERIFICATION:
            raise ModuleExecutionError("Only verification may publish verdicts")
        if route is not AgentRoute.VERIFICATION and any(
            item.data.get("kind") == "patch_certificate" for item in result.evidence
        ):
            raise ModuleExecutionError("Only verification may publish patch certificates")
        available = {e.evidence_id for e in (*context.evidence, *result.evidence)}
        for message in result.messages:
            if _MESSAGE_OWNERS.get(message.message_type, route) is not route:
                raise ModuleExecutionError("Agent message exceeds route authority")
            if message.sender != result.agent_name:
                raise ModuleExecutionError("Agent message sender mismatch")
            if not set(message.evidence_ids) <= available:
                raise ModuleExecutionError("Agent message references missing evidence")
        original = {item.vulnerability_id for item in context.findings}
        returned = {item.vulnerability_id for item in result.findings}
        if len(returned) != len(result.findings):
            raise ModuleExecutionError("Duplicate finding identity within stage")
        for item in result.findings:
            if not item.evidence_ids or not set(item.evidence_ids) <= available:
                raise ModuleExecutionError("Candidate lacks stored evidence")
        discovery = {
            AgentRoute.SOURCE_ANALYSIS,
            AgentRoute.BINARY_ANALYSIS,
            AgentRoute.FUZZ,
            AgentRoute.LLM_VULNERABILITY,
        }
        if route in discovery:
            if original & returned:
                raise ModuleExecutionError("Discovery cannot replace existing candidates")
            for finding in result.findings:
                if finding.status.value != "candidate":
                    raise ModuleExecutionError(f"Discovery agent cannot emit final status: {finding.status.value}")
            return
        if route is AgentRoute.VERIFICATION:
            if not returned <= original:
                raise ModuleExecutionError("Verification introduced an unknown candidate")
            # Require a fresh verdict for every survivor. Prior rounds cannot
            # authorize this round, even when they happened to agree.
            verdicts = {item.vulnerability_id: item for item in result.verifications}
            if len(verdicts) != len(result.verifications) or set(verdicts) != returned:
                raise ModuleExecutionError("Verification requires one verdict per survivor")
            for finding in result.findings:
                verdict = verdicts[finding.vulnerability_id]
                if verdict.status != finding.status:
                    raise ModuleExecutionError("Finding and verification disagree")
                if not set(verdict.evidence_ids) <= available:
                    raise ModuleExecutionError("Verification references missing evidence")
            allowed = {"confirmed", "rejected", "uncertain"}
            invalid = [item.status.value for item in result.findings if item.status.value not in allowed]
            if invalid:
                raise ModuleExecutionError(f"Verification returned non-final status: {invalid[0]}")
            return
        if result.findings:
            raise ModuleExecutionError(f"Agent is not authorized to write findings: {route.value}")

    @staticmethod
    def _request_message(task_id: str, route: AgentRoute, receiver: str, context: AnalysisContext) -> AgentMessage:
        message_type = {
            AgentRoute.PLANNER: AgentMessageType.TASK,
            AgentRoute.SOURCE_ANALYSIS: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.CODE_AUDIT: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.BINARY_ANALYSIS: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.PROGRAM_RESTORATION: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.CODE_DEOBFUSCATION: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.FUZZ: AgentMessageType.FUZZ_REQUEST,
            AgentRoute.LLM_VULNERABILITY: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.COURSE_TASK: AgentMessageType.REQUEST_ANALYSIS,
            AgentRoute.VERIFICATION: AgentMessageType.REQUEST_VERIFICATION,
            AgentRoute.REVIEWER: AgentMessageType.REVIEW_REQUEST,
            AgentRoute.REPORT: AgentMessageType.REPORT_REQUEST,
        }[route]
        evidence_ids = sorted({evidence_id for finding in context.findings for evidence_id in finding.evidence_ids})
        # P1-2 layer 3: attach the structured delegation contract (objective /
        # output format / tools and sources / boundaries) to every request.
        delegation = delegation_spec(route.value)
        payload: dict[str, Any] = {
            "route": route.value,
            "finding_count": len(context.findings),
        }
        if delegation is not None:
            payload.update(delegation.as_payload())
        if route is AgentRoute.FUZZ:
            plan = context.metadata.get("observation_loop")
            if isinstance(plan, dict) and isinstance(plan.get("next_target"), dict):
                payload["observation_target"] = plan["next_target"]
        return AgentMessage(
            message_id=new_message_id(),
            task_id=task_id,
            sender="supervisor",
            receiver=receiver,
            message_type=message_type,
            payload=payload,
            evidence_ids=evidence_ids,
        )

    def _emit_result_events(self, task_id: str, route: AgentRoute, result) -> None:
        discovery = {
            AgentRoute.SOURCE_ANALYSIS,
            AgentRoute.BINARY_ANALYSIS,
            AgentRoute.FUZZ,
            AgentRoute.LLM_VULNERABILITY,
        }
        for finding in result.findings:
            if route in discovery:
                self._emit(EventType.CANDIDATE_CREATED, task_id, result.agent_name, {"vulnerability_id": finding.vulnerability_id})
            if route is AgentRoute.VERIFICATION and finding.status.value == "confirmed":
                self._emit(EventType.VULNERABILITY_CONFIRMED, task_id, result.agent_name, {"vulnerability_id": finding.vulnerability_id})
            if route is AgentRoute.VERIFICATION and finding.status.value == "rejected":
                self._emit(EventType.VULNERABILITY_REJECTED, task_id, result.agent_name, {"vulnerability_id": finding.vulnerability_id})
        if route is AgentRoute.REVIEWER:
            self._emit(EventType.REVIEW_COMPLETED, task_id, result.agent_name)
        if route is AgentRoute.REPORT and result.reports:
            self._emit(EventType.REPORT_GENERATED, task_id, result.agent_name)

    def _emit(self, event_type: EventType, task_id: str, producer: str, payload: dict[str, object] | None = None) -> None:
        if self.publish_event is not None:
            self.publish_event(DomainEvent(event_type=event_type, task_id=task_id, producer=producer, payload=payload or {}))

    @staticmethod
    def _public_route_decision(
        decision: RouteDecision,
    ) -> RouteDecision:
        """Keep route reasons concise and metadata structurally public."""

        ensure_public_trace_payload(decision.metadata)

        reason = decision.reason
        if (
            not isinstance(reason, str)
            or len(reason) > 256
            or "\n" in reason
            or "\r" in reason
        ):
            reason = AgentRuntime._public_route_reason_summary(reason)

        return RouteDecision(
            route=decision.route,
            reason=reason,
            fallback_used=decision.fallback_used,
            execution_failed=decision.execution_failed,
            step_limit_reached=decision.step_limit_reached,
            metadata=dict(decision.metadata),
        )

    @staticmethod
    def _public_route_reason_summary(reason: object) -> str:
        """Keep a recognized infrastructure failure category without raw details."""

        if isinstance(reason, str):
            docker_error = re.search(
                r"\bdocker daemon error\s*\((\d{1,3})\)",
                reason,
                re.IGNORECASE,
            )
            if docker_error:
                status = re.search(
                    r"\brequest returned\s+(\d{3})\b",
                    reason,
                    re.IGNORECASE,
                )
                suffix = f", HTTP {status.group(1)}" if status else ""
                return f"Docker daemon error ({docker_error.group(1)}{suffix})"

        return "route reason omitted by public trace policy"

    @staticmethod
    def _task_status(route: AgentRoute) -> TaskStatus:
        return {
            AgentRoute.PLANNER: TaskStatus.PLANNING,
            AgentRoute.SOURCE_ANALYSIS: TaskStatus.ANALYZING,
            AgentRoute.CODE_AUDIT: TaskStatus.ANALYZING,
            AgentRoute.BINARY_ANALYSIS: TaskStatus.ANALYZING,
            AgentRoute.PROGRAM_RESTORATION: TaskStatus.ANALYZING,
            AgentRoute.CODE_DEOBFUSCATION: TaskStatus.ANALYZING,
            AgentRoute.FUZZ: TaskStatus.DYNAMIC_TESTING,
            AgentRoute.LLM_VULNERABILITY: TaskStatus.ANALYZING,
            AgentRoute.COURSE_TASK: TaskStatus.DYNAMIC_TESTING,
            AgentRoute.VERIFICATION: TaskStatus.VERIFYING,
            AgentRoute.REVIEWER: TaskStatus.VERIFYING,
            AgentRoute.REPORT: TaskStatus.REPORTING,
        }[route]
