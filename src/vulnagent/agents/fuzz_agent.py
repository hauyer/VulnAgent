"""Authorization-gated fuzz agent and crash-candidate adapter."""

import json
import re
from contextvars import ContextVar

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import (
    ANALYSIS_MODE_KEY,
    ANALYSIS_MODE_RESEARCH,
    AgentMessage,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    Evidence,
    EvidenceType,
    FuzzEngine,
    FuzzRequest,
    FuzzResult,
    SAFE_PRE_EXECUTION_REPLAY_CONTRACT,
    Task,
    VulnerabilityCandidate,
    VulnerabilityLocation,
)
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_evidence_id, new_message_id, new_vulnerability_id
from vulnagent.utils.task_progress import (
    persist_task_progress,
    task_progress_recorder_bound,
)
from vulnagent.utils.task_budget import remaining_task_deadline_ms

_MAX_CRASH_DESCRIPTORS = 256
_MAX_RECORDED_ADAPTER_ERRORS = 32
_COMPLETED_ENGINE_RESULT: ContextVar[FuzzResult | None] = ContextVar(
    "vulnagent_completed_fuzz_engine_result", default=None,
)


class FuzzAgent(BaseAgent):
    """Invoke the fuzz port and turn real crash evidence into candidates."""

    name = "fuzz"
    instructions = role_instructions("fuzz")

    def __init__(self, engine: FuzzEngine) -> None:
        self.engine = engine

    def cancel_task(self, task_id: str) -> bool:
        """Request cooperative cancellation from the injected engine, if supported."""
        cancel = getattr(self.engine, "cancel_task", None)
        return bool(cancel(task_id)) if callable(cancel) else False

    def recover_interrupted_task_resources(
        self,
        task: Task,
        *,
        run_id: str,
    ) -> dict[str, str]:
        """Reconcile only resources owned by this engine and Task run."""
        recover = getattr(
            self.engine, "recover_interrupted_task_resources", None,
        )
        if callable(recover):
            result = recover(
                task_id=task.task_id,
                run_id=run_id,
                image=str(task.target.metadata.get("image") or DEFAULT_RESEARCH_IMAGE),
            )
            if (
                isinstance(result, dict)
                and isinstance(result.get("status"), str)
                and isinstance(result.get("reason"), str)
            ):
                return {"status": result["status"], "reason": result["reason"]}
            return {"status": "blocked", "reason": "engine_recovery_result_invalid"}
        if getattr(self.engine, "resource_recovery_contract", None) == (
            "no-external-resources/1"
        ):
            return {"status": "not_required", "reason": "engine_has_no_external_resources"}
        return {"status": "unavailable", "reason": "engine_recovery_not_supported"}

    def supports_safe_pre_execution_recovery(
        self,
        task: Task,
        *,
        discovery_evidence: list[Evidence] | tuple[Evidence, ...] = (),
        run_id: str | None = None,
    ) -> bool:
        """Whether the engine validates this Task's exact replay boundary."""
        if not (
            task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_RESEARCH
            and getattr(self.engine, "pre_execution_recovery_contract", None)
            == SAFE_PRE_EXECUTION_REPLAY_CONTRACT
        ):
            return False
        validate = getattr(self.engine, "can_safely_replay_pre_execution", None)
        if callable(validate):
            return bool(validate(
                task_id=task.task_id,
                target_id=task.target.target_id,
                run_id=run_id or "",
                discovery_evidence=list(discovery_evidence),
            ))
        return not discovery_evidence

    def supports_longhaul_campaign_resume(
        self,
        task: Task,
        *,
        run_id: str,
        task_execution: dict[str, object],
        discovery_evidence: list[Evidence],
    ) -> bool:
        """Ask the injected engine to validate a same-Task chunk-boundary resume."""
        if not (
            task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_RESEARCH
            and task.target.metadata.get("execute") is True
            and task.target.metadata.get("local_authorized") is True
            and task.target.metadata.get("fuzz_authorized") is True
            and task.target.metadata.get("dynamic_validation") is True
        ):
            return False
        validate = getattr(
            self.engine,
            "can_safely_resume_completed_longhaul_campaign",
            None,
        )
        if not callable(validate):
            return False
        return bool(validate(
            task_id=task.task_id,
            target_id=task.target.target_id,
            run_id=run_id,
            image=str(task.target.metadata.get("image") or DEFAULT_RESEARCH_IMAGE),
            task_execution=task_execution,
            discovery_evidence=list(discovery_evidence),
        ))

    def restore_completed_longhaul_partial_result(
        self,
        task: Task,
        *,
        run_id: str,
        discovery_evidence: list[Evidence],
    ) -> FuzzResult:
        """Restore only sealed completed-chunk facts after a process exit.

        The injected engine owns its workspace and checkpoint format. This
        adapter enforces the Task's original dynamic authorization before
        accepting a reconstructed, explicitly failed partial result.
        """
        if not (
            task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_RESEARCH
            and task.target.metadata.get("execute") is True
            and task.target.metadata.get("local_authorized") is True
            and task.target.metadata.get("fuzz_authorized") is True
            and task.target.metadata.get("dynamic_validation") is True
        ):
            raise ValueError(
                "partial Longhaul recovery requires the Task's original dynamic authorization"
            )
        restore = getattr(
            self.engine, "restore_completed_longhaul_partial_result", None,
        )
        if not callable(restore):
            raise ValueError(
                "Fuzz engine does not support completed Longhaul result recovery"
            )
        result = restore(
            task_id=task.task_id,
            target_id=task.target.target_id,
            run_id=run_id,
            discovery_evidence=list(discovery_evidence),
        )
        partial_recovery = (
            result.metadata.get("partial_recovery")
            if isinstance(result, FuzzResult) else None
        )
        if (
            not isinstance(result, FuzzResult)
            or result.task_id != task.task_id
            or result.target_id != task.target.target_id
            or result.metadata.get("run_id") != run_id
            or result.metadata.get("failed") is not True
            or not isinstance(partial_recovery, dict)
            or partial_recovery.get("runner_reexecuted") is not False
            or partial_recovery.get("target_reexecuted") is not False
        ):
            raise ValueError("Fuzz engine returned an invalid partial recovery result")
        return result

    def restore_completed_initial_episode_partial_result(
        self,
        task: Task,
        *,
        run_id: str,
        discovery_evidence: list[Evidence],
    ) -> FuzzResult:
        """Restore a sealed initial Episode under the Task's original authority."""
        if not (
            task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_RESEARCH
            and task.target.metadata.get("execute") is True
            and task.target.metadata.get("local_authorized") is True
            and task.target.metadata.get("fuzz_authorized") is True
            and task.target.metadata.get("dynamic_validation") is True
        ):
            raise ValueError(
                "initial Episode recovery requires the Task's original dynamic authorization"
            )
        restore = getattr(
            self.engine,
            "restore_completed_initial_episode_partial_result",
            None,
        )
        if not callable(restore):
            raise ValueError("Fuzz engine cannot restore a completed initial Episode")
        result = restore(
            task_id=task.task_id,
            target_id=task.target.target_id,
            run_id=run_id,
            discovery_evidence=list(discovery_evidence),
        )
        partial_recovery = (
            result.metadata.get("partial_recovery")
            if isinstance(result, FuzzResult) else None
        )
        if (
            not isinstance(result, FuzzResult)
            or result.task_id != task.task_id
            or result.target_id != task.target.target_id
            or result.metadata.get("run_id") != run_id
            or result.metadata.get("failed") is not True
            or result.metadata.get("reason")
            != "process_interrupted_after_completed_initial_episode"
            or not isinstance(partial_recovery, dict)
            or partial_recovery.get("status")
            != "completed_initial_episode_boundary"
            or partial_recovery.get("runner_reexecuted") is not False
            or partial_recovery.get("target_reexecuted") is not False
        ):
            raise ValueError("Fuzz engine returned an invalid initial Episode recovery")
        return result

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        authorized = bool(task.target.metadata.get("fuzz_authorized", False))
        risk_hints, source_finding_ids = self._risk_guidance(context)
        # Input recipes may be explicitly supplied with the target or by an
        # earlier analysis stage. Discovery validates and scopes each value to
        # the stable callsite before materializing any input.
        target_input_constraints = context.metadata.get(
            "target_input_constraints")
        if target_input_constraints is None:
            target_input_constraints = task.target.metadata.get(
                "target_input_constraints")
        task_run_id, allowed_seconds, budget_snapshot, rounds = self._task_budget(
            task, context,
        )
        context.metadata["task_budget"] = budget_snapshot
        completed_engine_result = _COMPLETED_ENGINE_RESULT.get()
        if completed_engine_result is not None:
            if (
                completed_engine_result.task_id != task.task_id
                or completed_engine_result.target_id != task.target.target_id
                or completed_engine_result.metadata.get("run_id") != task_run_id
            ):
                raise ValueError(
                    "Completed Discovery result identity does not match Fuzz Task"
                )
            result = completed_engine_result
        elif allowed_seconds <= 0:
            reason = (
                str(budget_snapshot["problem"])
                if budget_snapshot.get("problem") in {
                    "invalid_task_deadline", "invalid_task_run_id",
                    "invalid_current_time",
                }
                else "task_budget_exhausted_before_fuzz"
            )
            result = FuzzResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                metadata={
                    "failed": True,
                    "reason": reason,
                    "task_run_id": task_run_id,
                    "task_budget": budget_snapshot,
                },
            )
        else:
            engine_metadata = {
                **task.target.metadata,
                "seed_dir": task.target.metadata.get("seed_dir"),
                "risk_hints": risk_hints,
                "guidance_source_finding_ids": source_finding_ids,
                "target_input_constraints": target_input_constraints,
                "task_run_id": task_run_id,
                "task_budget": budget_snapshot,
            }
            # These adapter-internal recovery fields must never be accepted
            # from target metadata. They are derived only from the validated
            # Orchestrator recovery record and durable Context Evidence.
            engine_metadata.pop("_safe_pre_execution_replay", None)
            engine_metadata.pop("_pre_execution_replay_budget_snapshot", None)
            engine_metadata.pop("_resume_longhaul_campaign", None)
            engine_metadata.pop("_longhaul_resume_evidence", None)
            # Observation-loop handoff: pass the planner's next target through
            # unchanged. It is read-only wiring for the engine's existing
            # strategy branches; absent targets leave every field untouched.
            _observation_loop = context.metadata.get("observation_loop")
            if isinstance(_observation_loop, dict):
                _observation_round = _observation_loop.get("round")
                if (
                    isinstance(_observation_round, int)
                    and not isinstance(_observation_round, bool)
                    and _observation_round > 0
                ):
                    # Extra observation-loop rounds share one run_id, so the
                    # engine must be able to keep their Evidence IDs apart.
                    engine_metadata["observation_round"] = _observation_round
                _next_target = _observation_loop.get("next_target")
                if isinstance(_next_target, dict) and _next_target:
                    engine_metadata["observation_target"] = dict(_next_target)
            recovery = context.metadata.get("last_recovery")
            recovery_mode = (
                recovery.get("mode") if isinstance(recovery, dict) else None
            )
            if recovery_mode in {
                "safe_pre_execution_fuzz_replay",
                "safe_pre_execution_discovery_replay",
            }:
                discovery_evidence = [
                    item for item in context.evidence
                    if item.source == "research.discovery"
                ]
                if not self.supports_safe_pre_execution_recovery(
                    task,
                    discovery_evidence=discovery_evidence,
                    run_id=task_run_id,
                ):
                    raise ValueError(
                        "pre-execution recovery boundary changed before Fuzz dispatch"
                    )
                engine_metadata["_safe_pre_execution_replay"] = True
                if recovery_mode == "safe_pre_execution_discovery_replay":
                    if (
                        len(discovery_evidence) != 1
                        or discovery_evidence[0].data.get("stage") != "model_policy"
                    ):
                        raise ValueError(
                            "pre-execution Discovery Evidence changed before dispatch"
                        )
                    previous_budget = discovery_evidence[0].data.get(
                        "task_budget_snapshot",
                    )
                    if not isinstance(previous_budget, dict):
                        raise ValueError(
                            "pre-execution Discovery budget snapshot is unavailable"
                        )
                    engine_metadata[
                        "_pre_execution_replay_budget_snapshot"
                    ] = previous_budget
            elif recovery_mode == "longhaul_campaign_resume":
                discovery_evidence = [
                    item for item in context.evidence
                    if item.source == "research.discovery"
                ]
                execution_identity = context.metadata.get("task_execution")
                if (
                    not isinstance(execution_identity, dict)
                    or not self.supports_longhaul_campaign_resume(
                        task,
                        run_id=task_run_id,
                        task_execution=execution_identity,
                        discovery_evidence=discovery_evidence,
                    )
                ):
                    raise ValueError(
                        "Longhaul Campaign resume boundary changed before Fuzz dispatch"
                    )
                engine_metadata["_resume_longhaul_campaign"] = True
                engine_metadata["_longhaul_resume_evidence"] = discovery_evidence
            engine_metadata.pop("task_execution", None)
            execution_identity = context.metadata.get("task_execution")
            if isinstance(execution_identity, dict):
                # Pass only the stable, non-secret execution envelope into
                # Discovery. It lets stage Evidence and Longhaul checkpoints
                # bind to the same Task deadline without copying arbitrary
                # Context metadata into the research workspace.
                engine_metadata["task_execution"] = {
                    "schema": "task-execution/2",
                    "task_id": task.task_id,
                    "run_id": task_run_id,
                    "budget_source": execution_identity.get("budget_source"),
                    "requested_budget_seconds": execution_identity.get(
                        "requested_budget_seconds",
                    ),
                    # AUD-18 D2: preparation has its own 600 s bound and is not
                    # charged to the campaign budget; Discovery re-validates it.
                    "preparation_budget_seconds": execution_identity.get(
                        "preparation_budget_seconds",
                    ),
                    "started_at": execution_identity.get("started_at"),
                    "deadline_at": execution_identity.get("deadline_at"),
                }
            if rounds is not None:
                engine_metadata["rounds"] = rounds
            result = await self.engine.run(
                FuzzRequest(
                    task_id=task.task_id,
                    target_id=task.target.target_id,
                    target_path=task.target.path,
                    authorized=authorized,
                    time_budget_seconds=allowed_seconds,
                    metadata=engine_metadata,
                )
            )
        evidence = list(result.evidence)
        is_mock = bool(result.metadata.get("mock"))
        # G3: carry the discovery-side remaining budget snapshot onto the shared
        # context so the independent VerificationAgent draws from the SAME pool.
        # This is a number snapshot, not a mutable budget object.
        reserve = result.metadata.get("verification_reserve_ms")
        if (
            reserve is not None
            and not isinstance(
                context.metadata.get("verification_budget_recovery"), dict,
            )
        ):
            context.metadata["verification_reserve_ms"] = reserve
        if not evidence:
            evidence.append(
                Evidence(
                    evidence_id=new_evidence_id(),
                    task_id=task.task_id,
                    evidence_type=EvidenceType.TOOL_RESULT,
                    source="mock_fuzzer" if is_mock else "controlled_fuzzer",
                    description=(
                        "Mock fuzz stage completed without executing the target."
                        if is_mock
                        else "Fuzz stage did not execute the target."
                    ),
                    data={
                        "mock": is_mock,
                        "authorized": authorized,
                        "executed": result.executed,
                        "crashes": result.crashes,
                        "reason": result.metadata.get("reason"),
                    },
                    reliability=0.3,
                    created_by=self.name,
                )
            )

        crash_ids = [
            item.evidence_id
            for item in evidence
            if item.evidence_type is EvidenceType.CRASH_LOG
        ]
        findings: list[VulnerabilityCandidate] = []
        descriptors = result.metadata.get("crash_candidates")
        if result.executed and isinstance(descriptors, list):
            # Provider-neutral descriptors keep each observed input and its
            # replay identity separate. Final status remains verification's.
            available = {item.evidence_id for item in evidence}
            rejected_count = 0
            adapter_errors: list[dict[str, object]] = []
            seen_candidate_ids: set[str] = set()

            def reject(index: int, reason: str) -> None:
                nonlocal rejected_count
                rejected_count += 1
                if len(adapter_errors) < _MAX_RECORDED_ADAPTER_ERRORS:
                    adapter_errors.append({
                        "descriptor_index": index,
                        "reason": reason,
                    })

            for index, descriptor in enumerate(
                    descriptors[:_MAX_CRASH_DESCRIPTORS]):
                if not isinstance(descriptor, dict):
                    reject(index, "descriptor_not_object")
                    continue
                raw_refs = descriptor.get("evidence_ids", [])
                if not isinstance(raw_refs, list):
                    reject(index, "evidence_ids_not_list")
                    continue
                refs = [eid for eid in raw_refs
                        if isinstance(eid, str) and eid in available]
                if not refs:
                    reject(index, "no_linked_evidence")
                    continue
                raw_location = descriptor.get("location") or {}
                raw_metadata = descriptor.get("metadata", {})
                if not isinstance(raw_location, dict):
                    reject(index, "location_not_object")
                    continue
                if not isinstance(raw_metadata, dict):
                    reject(index, "metadata_not_object")
                    continue
                try:
                    candidate_metadata = json.loads(json.dumps(
                        raw_metadata, ensure_ascii=False, allow_nan=False,
                    ))
                except (TypeError, ValueError):
                    reject(index, "metadata_not_json_serializable")
                    continue
                vulnerability_id = descriptor.get("vulnerability_id")
                if not isinstance(vulnerability_id, str) or not vulnerability_id.strip():
                    vulnerability_id = new_vulnerability_id()
                else:
                    vulnerability_id = vulnerability_id.strip()
                title = descriptor.get("title")
                if not isinstance(title, str) or not title.strip():
                    title = "Observed execution fault"
                cwe_id = descriptor.get("cwe_id")
                if not isinstance(cwe_id, str):
                    cwe_id = None
                try:
                    location = VulnerabilityLocation.model_validate(raw_location)
                    finding = VulnerabilityCandidate(
                        vulnerability_id=vulnerability_id,
                        task_id=task.task_id, target_id=task.target.target_id,
                        title=title, vulnerability_type="fuzz_crash",
                        cwe_id=cwe_id,
                        description=(
                            "Observed execution anomaly; independent verification "
                            "is required."),
                        location=location, source_agent=self.name,
                        source_type="dynamic", producer=type(self.engine).__name__,
                        confidence=0.5, evidence_ids=refs,
                        metadata={**candidate_metadata,
                                  "authorized": authorized, "mock": False},
                    )
                except (TypeError, ValueError):
                    reject(index, "candidate_contract_invalid")
                    continue
                if finding.vulnerability_id in seen_candidate_ids:
                    reject(index, "duplicate_vulnerability_id")
                    continue
                seen_candidate_ids.add(finding.vulnerability_id)
                findings.append(finding)

            truncated = max(0, len(descriptors) - _MAX_CRASH_DESCRIPTORS)
            if truncated:
                rejected_count += truncated
                if len(adapter_errors) < _MAX_RECORDED_ADAPTER_ERRORS:
                    adapter_errors.append({
                        "descriptor_index": _MAX_CRASH_DESCRIPTORS,
                        "reason": "descriptor_limit_reached",
                        "truncated_count": truncated,
                    })
            if rejected_count:
                evidence.append(Evidence(
                    evidence_id=new_evidence_id(),
                    task_id=task.task_id,
                    evidence_type=EvidenceType.TOOL_RESULT,
                    source="fuzz_candidate_adapter",
                    description=(
                        "Some crash candidate descriptors were rejected by "
                        "the adapter's evidence and schema checks."),
                    data={
                        "rejected_count": rejected_count,
                        "recorded_error_count": len(adapter_errors),
                        "errors": adapter_errors,
                        "descriptor_limit": _MAX_CRASH_DESCRIPTORS,
                        "truncated_count": truncated,
                    },
                    reliability=0.4,
                    created_by=self.name,
                ))
        elif result.executed and crash_ids:
            findings.append(
                VulnerabilityCandidate(
                    vulnerability_id=new_vulnerability_id(),
                    task_id=task.task_id,
                    title="Controlled fuzz execution detected an abnormal exit",
                    vulnerability_type="fuzz_crash",
                    cwe_id=None,
                    description=(
                        "A local, explicitly authorized fuzz run produced a "
                        "reproducible crash signature requiring independent review."
                    ),
                    target_id=task.target.target_id,
                    location=VulnerabilityLocation(module_name=task.target.path),
                    source_agent=self.name,
                    source_type="dynamic",
                    producer=type(self.engine).__name__,
                    confidence=0.9,
                    severity="HIGH",
                    evidence_ids=crash_ids,
                    metadata={
                        "mock": False,
                        "authorized": True,
                        "executions": result.metadata.get("executions", 0),
                        "mutation_strategy": result.metadata.get(
                            "mutation_strategy",
                            "generic",
                        ),
                        "guidance_risk_types": result.metadata.get(
                            "guidance_risk_types",
                            [],
                        ),
                    },
                )
            )

        message_payload = result.model_dump(mode="python", exclude={"evidence"})
        # Crash descriptors are already adapted into formal findings plus
        # Evidence. Duplicating unvalidated adapter payloads in the message
        # makes them a second candidate channel and can inflate stored traces.
        message_metadata = message_payload.get("metadata")
        if isinstance(message_metadata, dict):
            safe_metadata: dict[str, object] = {}
            omitted_fields = 0
            for key, value in message_metadata.items():
                if not isinstance(key, str) or key == "crash_candidates":
                    continue
                try:
                    safe_metadata[key] = json.loads(json.dumps(
                        value, ensure_ascii=False, allow_nan=False,
                    ))
                except (TypeError, ValueError):
                    omitted_fields += 1
            if omitted_fields:
                safe_metadata["serialization_omitted_field_count"] = omitted_fields
            message_payload["metadata"] = safe_metadata
        # Serialize only after removing the untrusted adapter channel.
        message_payload = json.loads(json.dumps(
            message_payload, ensure_ascii=False, allow_nan=False,
        ))
        message = AgentMessage(
            message_id=new_message_id(),
            task_id=task.task_id,
            sender=self.name,
            receiver="verification",
            message_type=AgentMessageType.FUZZ_RESULT,
            payload=message_payload,
            evidence_ids=[item.evidence_id for item in evidence],
        )
        agent_result = AgentResult(
            agent_name=self.name,
            success=result.metadata.get("failed") is not True,
            error=str(result.metadata.get("reason") or "") if result.metadata.get("failed") else None,
            messages=[message],
            findings=findings,
            evidence=evidence,
        )
        if task_progress_recorder_bound():
            # Persist every result Evidence before writing a compact completion
            # receipt. The receipt then lets Orchestrator recover the result if
            # the process dies after this Agent returns but before Runtime saves
            # its READY route cursor; it never authorizes rerunning Discovery.
            for item in agent_result.evidence:
                prior = next(
                    (saved for saved in context.evidence
                     if saved.evidence_id == item.evidence_id),
                    None,
                )
                if prior is None:
                    persist_task_progress(item)
                elif prior.model_dump(exclude={"created_at"}) != item.model_dump(
                    exclude={"created_at"},
                ):
                    raise ValueError(
                        "Fuzz result Evidence conflicts with its durable Task record"
                    )
            from vulnagent.agent_runtime.fuzz_recovery import (
                create_fuzz_agent_result_checkpoint,
            )

            run_id = task_run_id
            if isinstance(run_id, str) and re.fullmatch(r"[0-9a-f]{20}", run_id):
                request_message = next(
                    (
                        item for item in reversed(context.messages)
                        if (
                            item.task_id == task.task_id
                            and item.sender == "supervisor"
                            and item.receiver == self.name
                            and item.message_type is AgentMessageType.FUZZ_REQUEST
                        )
                    ),
                    None,
                )
                if request_message is not None:
                    receipt = create_fuzz_agent_result_checkpoint(
                        agent_result,
                        run_id=run_id,
                        request_id=request_message.message_id,
                    )
                    persist_task_progress(receipt)
                    agent_result.evidence.append(receipt)
        return agent_result

    async def adapt_completed_engine_result(
        self,
        task: Task,
        context: AnalysisContext,
        result: FuzzResult,
    ) -> AgentResult:
        """Rebuild the AgentResult from a validated persisted engine result.

        The context-local override ensures the ordinary FuzzAgent adapter and
        result receipt run while Discovery itself is not invoked again.
        """
        task_run_id, _allowed_seconds, _budget_snapshot, _rounds = self._task_budget(
            task, context,
        )
        if (
            result.task_id != task.task_id
            or result.target_id != task.target.target_id
            or result.metadata.get("run_id") != task_run_id
        ):
            raise ValueError(
                "Completed Discovery result identity does not match Fuzz Task"
            )
        token = _COMPLETED_ENGINE_RESULT.set(result)
        try:
            return await self.run(task, context)
        finally:
            _COMPLETED_ENGINE_RESULT.reset(token)

    @staticmethod
    def _risk_guidance(
        context: AnalysisContext,
    ) -> tuple[list[dict[str, object]], list[str]]:
        """Normalize prior candidates into bounded provider-neutral fuzz hints."""
        hints: list[dict[str, object]] = []
        finding_ids: list[str] = []
        seen: set[tuple[str, str | None, str | None]] = set()
        for finding in context.findings:
            if finding.source_agent == "fuzz":
                continue
            key = (
                finding.vulnerability_type,
                finding.cwe_id,
                str(finding.metadata.get("sink") or "") or None,
            )
            if key in seen:
                continue
            seen.add(key)
            hints.append(
                {
                    "vulnerability_type": key[0],
                    "cwe_id": key[1],
                    "sink": key[2],
                    "confidence": finding.confidence,
                }
            )
            finding_ids.append(finding.vulnerability_id)
            if len(hints) >= 16:
                break
        return hints, finding_ids

    @staticmethod
    def _task_budget(
        task: Task,
        context: AnalysisContext,
    ) -> tuple[str | None, int, dict[str, object], list[int] | None]:
        """Pass the Task run identity and unspent wall-clock budget to Fuzz."""
        metadata = task.target.metadata
        configured = metadata.get("time_budget_seconds")
        rounds_value = metadata.get("rounds")
        if isinstance(configured, int) and not isinstance(configured, bool) and configured >= 0:
            configured_seconds = configured
        elif (
            isinstance(rounds_value, (list, tuple))
            and all(
                isinstance(item, int) and not isinstance(item, bool) and item >= 0
                for item in rounds_value
            )
        ):
            configured_seconds = sum(rounds_value)
        else:
            configured_seconds = 1

        execution = context.metadata.get("task_execution")
        run_id = None
        remaining_seconds: int | None = None
        budget_problem: str | None = None
        if isinstance(execution, dict):
            candidate_run_id = execution.get("run_id")
            if (
                isinstance(candidate_run_id, str)
                and re.fullmatch(r"[0-9a-f]{20}", candidate_run_id)
            ):
                run_id = candidate_run_id
            else:
                budget_problem = "invalid_task_run_id"
            remaining_ms, deadline_problem = remaining_task_deadline_ms(execution)
            if deadline_problem:
                budget_problem = deadline_problem
            if remaining_ms is not None:
                remaining_seconds = remaining_ms // 1000

        allowed_seconds = configured_seconds
        if remaining_seconds is not None:
            allowed_seconds = min(allowed_seconds, remaining_seconds)
        if budget_problem:
            allowed_seconds = 0

        allocated_rounds: list[int] | None = None
        if isinstance(rounds_value, (list, tuple)) and all(
            isinstance(item, int) and not isinstance(item, bool) and item >= 0
            for item in rounds_value
        ):
            left = allowed_seconds
            allocated_rounds = []
            for item in rounds_value:
                allocation = min(item, left)
                if allocation > 0:
                    allocated_rounds.append(allocation)
                    left -= allocation

        snapshot: dict[str, object] = {
            "task_id": task.task_id,
            "run_id": run_id,
            "deadline_at": (
                execution.get("deadline_at")
                if isinstance(execution, dict)
                and isinstance(execution.get("deadline_at"), str)
                else None
            ),
            "budget_source": (
                execution.get("budget_source")
                if isinstance(execution, dict) else "target_configuration"
            ),
            "requested_budget_seconds": (
                execution.get("requested_budget_seconds")
                if isinstance(execution, dict) else configured_seconds
            ),
            "configured_fuzz_budget_seconds": configured_seconds,
            "remaining_task_budget_seconds": remaining_seconds,
            "allocated_fuzz_budget_seconds": allowed_seconds,
            "requested_rounds": (
                list(rounds_value)
                if isinstance(rounds_value, (list, tuple)) else None
            ),
            "allocated_rounds": (
                list(allocated_rounds) if allocated_rounds is not None else None
            ),
            "status": "exhausted" if allowed_seconds <= 0 else "available",
        }
        if budget_problem:
            snapshot["problem"] = budget_problem
        return run_id, allowed_seconds, snapshot, allocated_rounds
