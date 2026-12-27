"""Bounded, evidence-first observations for asynchronous formal Agents."""

from __future__ import annotations

import asyncio
import re
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from time import perf_counter
from typing import Any, Callable, Mapping

from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Task,
)
from vulnagent.llm.openai_compatible import LLMProviderError
from vulnagent.llm.model_io_audit import audit_text, write_model_io
from vulnagent.llm.observability import (
    ModelCallRecorder,
    new_model_call_id,
    seal_context_manifest,
    sha256_text,
    stable_json_sha256,
    utc_now_iso,
)
from vulnagent.llm.policy import (
    ModelDataPolicy,
    ModelGateway,
    ModelPolicy,
    ModelPurpose,
    ModelRequest,
    ModelRouteError,
)
from vulnagent.utils.ids import new_evidence_id
from vulnagent.utils.task_budget import remaining_task_deadline_ms
from vulnagent.utils.task_progress import (
    persist_task_progress,
    task_progress_recorder_bound,
)


@dataclass(frozen=True, slots=True)
class AgentModelCallOutcome:
    """Sanitized result and the Evidence created around one Agent call."""

    value: Any
    status: str
    call_id: str | None
    evidence: tuple[Evidence, ...]
    call_ref: Mapping[str, object] | None = None


class AgentModelCallObserver:
    """Persist call identity and consumer status using existing Task ports."""

    _FORBIDDEN_SOURCE_KEYS = frozenset({
        "text", "prompt", "response", "excerpt", "body", "content",
        "source_text", "prompt_text", "response_text",
    })

    def __init__(
        self,
        *,
        policy: ModelPolicy,
        recorder: ModelCallRecorder,
        artifact_root: str | Path,
    ) -> None:
        self.policy = policy
        self.recorder = recorder
        self.artifact_root = Path(artifact_root)

    async def call_and_consume(
        self,
        *,
        task: Task,
        context: AnalysisContext,
        agent_name: str,
        llm: Any,
        purpose: ModelPurpose,
        downstream_consumer: str,
        prompt: str,
        system_prompt: str,
        max_output_tokens: int,
        temperature: float,
        response_format: dict[str, Any],
        reasoning_effort_override: str | None,
        source_descriptors: tuple[dict[str, object], ...],
        source_evidence_ids: tuple[str, ...],
        parse_output: Callable[[str], tuple[Any, str, str]],
        deterministic_fallback: Callable[[str], Any],
    ) -> AgentModelCallOutcome:
        """Call the selected primary model and record only metadata + hashes.

        The context manifest and call-start Evidence are durably handed to the
        Orchestrator before provider I/O. A parser receives final text only in
        memory; neither the prompt nor response body is written to artifacts.
        """
        evidence: list[Evidence] = []
        call_id = new_model_call_id()
        started_at = utc_now_iso()
        started_clock = perf_counter()
        input_hash = sha256_text(prompt)
        task_execution = context.metadata.get("task_execution")
        run_id = (
            task_execution.get("run_id")
            if isinstance(task_execution, dict) else None
        )
        if (
            not task_progress_recorder_bound()
            or not isinstance(run_id, str)
            or re.fullmatch(r"[a-f0-9]{20}", run_id) is None
        ):
            return AgentModelCallOutcome(
                value=deterministic_fallback("observability_unavailable"),
                status="observability_unavailable",
                call_id=None,
                evidence=(),
            )

        remaining_ms, deadline_error = remaining_task_deadline_ms(
            task_execution,
        )
        if deadline_error or (remaining_ms is not None and remaining_ms <= 0):
            return AgentModelCallOutcome(
                value=deterministic_fallback("budget_exhausted"),
                status="budget_exhausted",
                call_id=None,
                evidence=(),
            )

        try:
            data_policy = ModelDataPolicy(
                str(task.target.metadata.get(
                    "model_data_policy", ModelDataPolicy.REMOTE_ALLOWED.value,
                )),
            )
            root = self.artifact_root.resolve()
            if self.artifact_root.is_symlink():
                raise ValueError("agent_model_artifact_root_symlink")
            task_key = sha256_text(task.task_id)[:32]
            task_dir = root / task_key
            if task_dir.exists() and task_dir.is_symlink():
                raise ValueError("agent_model_task_artifact_symlink")
            workspace = task_dir / run_id
            if workspace.exists() and workspace.is_symlink():
                raise ValueError("agent_model_run_artifact_symlink")
            workspace.mkdir(parents=True, exist_ok=True)
            workspace = workspace.resolve()
            if not workspace.is_relative_to(root):
                raise ValueError("agent_model_artifact_path_escape")

            safe_sources = self._project_sources(source_descriptors)
            source_event = self._evidence(
                task,
                stage="model_context_sources",
                data={
                    "run_id": run_id,
                    "agent": agent_name,
                    "purpose": purpose.value,
                    "input_sha256": input_hash,
                    "sources": safe_sources,
                    "source_evidence_refs": list(dict.fromkeys(
                        str(item) for item in source_evidence_ids[:64]
                        if isinstance(item, str) and item
                    )),
                },
            )
            evidence.append(source_event)
            persist_task_progress(source_event)

            budget_seconds = (
                remaining_ms / 1000 if remaining_ms is not None else None
            )
            request = ModelRequest(
                purpose=purpose,
                prompt=prompt,
                required_capabilities=("structured_json",),
                system_prompt=system_prompt,
                data_policy=data_policy,
                evidence_uncertainty="medium",
                remaining_budget_seconds=budget_seconds,
                max_output_tokens=max_output_tokens,
                temperature=temperature,
                response_format=response_format,
                allow_primary_fallback=False,
                reasoning_effort_override=reasoning_effort_override,
            )
            provider, route = self.policy.resolve(
                request,
                primary=llm,
                assistant=None,
                fact_extractor=None,
            )
            gateway = ModelGateway(
                self.policy,
                primary_client=None,
                assistant_client=None,
                primary=provider,
                assistant=None,
                fact_extractor=None,
            )
            manifest = seal_context_manifest({
                "schema": "agent_model_context/1",
                "task_id": task.task_id,
                "run_id": run_id,
                "target_id": task.target.target_id,
                "agent": agent_name,
                "purpose": purpose.value,
                "downstream_consumer": downstream_consumer,
                "data_policy": data_policy.value,
                "required_capabilities": list(request.required_capabilities),
                "response_format": "json_object",
                "evidence_uncertainty": request.evidence_uncertainty,
                "input_sha256": input_hash,
                "input_characters": len(prompt),
                "input_token_estimate": None,
                "input_token_estimation_status": "unknown",
                "output_token_budget": route.max_output_tokens,
                "reasoning_effort": route.reasoning_effort,
                "temperature": temperature,
                "sources": safe_sources,
                "source_evidence_refs": list(dict.fromkeys((
                    *request_source_ids(source_event),
                    source_event.evidence_id,
                ))),
                "source_excerpt_text_persisted": False,
                "prompt_text_persisted": False,
            })
            context_ref = self.recorder.write_context_manifest(
                workspace, manifest,
            )
            manifest_event = self._evidence(
                task,
                stage="model_context_manifest",
                data={
                    **context_ref,
                    "run_id": run_id,
                    "agent": agent_name,
                    "purpose": purpose.value,
                    "source_evidence_refs": manifest[
                        "source_evidence_refs"
                    ],
                },
                artifact=workspace / context_ref["path"],
            )
            evidence.append(manifest_event)
            persist_task_progress(manifest_event)

            call_started_at = utc_now_iso()
            call_record_base: dict[str, Any] = {
                "call_id": call_id,
                "task_id": task.task_id,
                "run_id": run_id,
                "purpose": purpose.value,
                "provider": route.provider,
                "model": route.model,
                "reasoning_effort": route.reasoning_effort,
                "max_output_tokens": route.max_output_tokens,
                "temperature": temperature,
                "response_format": "json_object",
                "attempt": 1,
                "status": "request_started",
                "started_at": call_started_at,
                "input_sha256": input_hash,
                "input_chars": len(prompt),
                "usage_status": "unknown",
                "usage": None,
                "request_id": None,
                "context_manifest_id": context_ref[
                    "context_manifest_id"
                ],
                "downstream_consumer": downstream_consumer,
                "validation_status": "pending_consumer_validation",
                "route_role": route.role,
                "route_fallback_status": route.fallback_status,
                "route_degradation": route.degradation,
                "route_timeout_seconds": route.timeout_seconds,
                "route_data_policy": route.data_policy,
                "route_evidence_uncertainty": route.evidence_uncertainty,
                "route_required": route.required,
                "route_cpu_threads": route.cpu_threads,
                "route_gpu_layers": route.gpu_layers,
            }
            started_event = self._evidence(
                task,
                stage="model_call_started",
                data={
                    "call_id": call_id,
                    "run_id": run_id,
                    "agent": agent_name,
                    "purpose": purpose.value,
                    "provider": route.provider,
                    "model": route.model,
                    "status": "request_started",
                    "started_at": call_started_at,
                    "input_sha256": input_hash,
                    "input_characters": len(prompt),
                    "context_manifest_id": context_ref[
                        "context_manifest_id"
                    ],
                    "provider_outcome": "unknown_until_call_recorded",
                },
            )
            evidence.append(started_event)
            persist_task_progress(started_event)
        except Exception as exc:
            category = _safe_error_category(exc)
            try:
                preflight_event = self._evidence(
                    task,
                    stage="model_call_preflight_failed",
                    data={
                        "call_id": call_id,
                        "run_id": run_id,
                        "agent": agent_name,
                        "purpose": purpose.value,
                        "error_category": category,
                        "input_sha256": input_hash,
                        "input_characters": len(prompt),
                        "provider_request_started": False,
                    },
                )
                persist_task_progress(preflight_event)
                evidence.append(preflight_event)
            except Exception:
                # Preserve the original safe fallback when the same Task
                # store is unavailable; never dispatch without the start gate.
                pass
            return AgentModelCallOutcome(
                value=deterministic_fallback(category),
                status="preflight_failed",
                call_id=None,
                evidence=tuple(evidence),
            )

        response = None
        failure: Exception | None = None
        validation_status = "not_run"
        consumer_status = "deterministic_fallback"
        fallback_action: str | None = None
        result_value: Any = None
        result_source = "model"
        status = "response_returned"
        was_cancelled = False
        try:
            current_remaining_ms, deadline_error = remaining_task_deadline_ms(
                task_execution,
            )
            if deadline_error or (
                current_remaining_ms is not None
                and current_remaining_ms <= 0
            ):
                raise ModelRouteError(
                    "Task deadline expired before the provider request",
                    category="budget_exhausted",
                )
            if current_remaining_ms is not None:
                request = replace(
                    request,
                    remaining_budget_seconds=current_remaining_ms / 1000,
                )
            response_result = await gateway.generate_async(request)
            route = response_result.route
            call_record_base["route_timeout_seconds"] = route.timeout_seconds
            response = response_result.response
            if response is None:
                raise RuntimeError("async_model_gateway_missing_response")
            if not response.content_is_final:
                status = "non_final_content"
                validation_status = "not_final"
                result_value = deterministic_fallback(status)
                result_source = "deterministic_fallback"
                fallback_action = "use_deterministic_fallback"
            else:
                try:
                    result_value, validation_status, consumer_status = (
                        parse_output(response.text)
                    )
                    if consumer_status != "accepted":
                        result_source = "deterministic_fallback"
                        fallback_action = "consumer_rejected_model_output"
                except Exception:
                    status = "invalid_structured_output"
                    validation_status = "invalid"
                    consumer_status = "deterministic_fallback"
                    result_value = deterministic_fallback(status)
                    result_source = "deterministic_fallback"
                    fallback_action = "use_deterministic_fallback"
        except Exception as exc:
            failure = exc
            status = (
                "budget_exhausted"
                if isinstance(exc, ModelRouteError)
                and exc.category == "budget_exhausted"
                else "provider_timeout"
                if isinstance(exc, TimeoutError)
                or isinstance(exc, LLMProviderError)
                and exc.category == "timeout"
                else "provider_error"
            )
            validation_status = "not_run"
            consumer_status = "deterministic_fallback"
            result_value = deterministic_fallback(_safe_error_category(exc))
            result_source = "deterministic_fallback"
            fallback_action = "use_deterministic_fallback"
        except asyncio.CancelledError:
            status = "cancelled"
            validation_status = "not_run"
            consumer_status = "deterministic_fallback"
            result_value = deterministic_fallback("cancelled")
            result_source = "deterministic_fallback"
            fallback_action = "cancelled"
            was_cancelled = True

        error = failure
        usage = getattr(response, "usage", None) if response is not None else None
        if usage is None and isinstance(error, LLMProviderError):
            usage = error.usage
        attempts = (
            list(getattr(response, "provider_attempts", ()) or ())
            if response is not None else
            list(getattr(error, "attempts", ()) or ())
        )
        output_text = response.text if response is not None else None
        final_content = bool(response.content_is_final) if response is not None else None
        call_record = {
            **call_record_base,
            "status": status,
            "ended_at": utc_now_iso(),
            "duration_ms": max(0, int((perf_counter() - started_clock) * 1000)),
            "output_sha256": (
                sha256_text(output_text)
                if output_text is not None and final_content else None
            ),
            "output_chars": (
                len(output_text)
                if output_text is not None and final_content else 0
            ),
            "content_is_final": final_content,
            "finish_reason": (
                response.finish_reason
                if response is not None else getattr(error, "finish_reason", None)
            ),
            "provider_response_received": response is not None or any(
                getattr(item, "status", None) == "response_received"
                or getattr(item, "status_code", None) == 200
                for item in attempts
            ),
            "provider_fingerprint": (
                response.provider_fingerprint
                if response is not None else None
            ),
            "request_id": (
                response.request_id
                if response is not None else getattr(error, "request_id", None)
            ),
            "provider_attempts": [
                asdict(item) if hasattr(item, "__dataclass_fields__")
                else item for item in attempts
            ],
            "usage": asdict(usage) if usage is not None else None,
            "usage_status": (
                "available" if usage is not None and usage.available else "unknown"
            ),
            "validation_status": validation_status,
            "fallback_action": fallback_action,
            "error_category": _safe_error_category(error) if error else None,
        }

        try:
            call_ref = self.recorder.record_call(workspace, call_record)
            call_event = self._evidence(
                task,
                stage="model_call",
                data={
                    "call_id": call_id,
                    "record_sha256": call_ref["record_sha256"],
                    "context_manifest_id": context_ref[
                        "context_manifest_id"
                    ],
                    "purpose": purpose.value,
                    "status": status,
                    "provider": route.provider,
                    "model": route.model,
                    "route_role": route.role,
                    "route_degradation": route.degradation,
                    "provider_response_received": call_record[
                        "provider_response_received"
                    ],
                    "content_is_final": final_content,
                    "usage_status": call_record["usage_status"],
                    "validation_status": validation_status,
                },
                artifact=workspace / str(call_ref["artifact_path"]),
            )
            evidence.append(call_event)
            persist_task_progress(call_event)
            consume_event = self._evidence(
                task,
                stage="model_call_consumed",
                data={
                    "call_ids": [call_id],
                    "model_call_evidence_ids": [call_event.evidence_id],
                    "context_manifest_ids": [
                        context_ref["context_manifest_id"]
                    ],
                    "purpose": purpose.value,
                    "downstream_consumer": downstream_consumer,
                    "consumer_status": consumer_status,
                    "result_source": result_source,
                    "output_sha256": stable_json_sha256(result_value),
                },
            )
            evidence.append(consume_event)
            persist_task_progress(consume_event)
            # Explicit decision audit: actual request/response bodies. Separate
            # from the metadata-only recorder; failures stay advisory.
            write_model_io(workspace, {
                "call_id": call_id,
                "task_id": task.task_id,
                "run_id": run_id,
                "purpose": purpose.value,
                "downstream_consumer": downstream_consumer,
                "provider": route.provider,
                "model": route.model,
                "route_role": route.role,
                "route_fallback_status": route.fallback_status,
                "route_degradation": route.degradation,
                "status": status,
                "validation_status": validation_status,
                "fallback_action": fallback_action,
                "consumer_status": consumer_status,
                "decision_source": (
                    "model" if result_source == "model"
                    else "deterministic_fallback"
                ),
                "prompt": audit_text(prompt),
                "system_prompt": audit_text(system_prompt),
                "response": audit_text(
                    output_text if final_content else None
                ),
                "started_at": call_started_at,
                "ended_at": call_record.get("ended_at"),
                "duration_ms": call_record.get("duration_ms"),
            })
        except Exception as exc:
            if was_cancelled:
                raise asyncio.CancelledError from exc
            return AgentModelCallOutcome(
                value=deterministic_fallback(
                    "model_result_evidence_unavailable",
                ),
                status="observability_unavailable",
                call_id=call_id,
                evidence=tuple(evidence),
                call_ref=None,
            )

        if was_cancelled:
            raise asyncio.CancelledError
        return AgentModelCallOutcome(
            value=result_value,
            status=(
                "accepted" if result_source == "model" and failure is None
                else status if status != "response_returned"
                else "deterministic_fallback"
            ),
            call_id=call_id,
            evidence=tuple(evidence),
            call_ref=call_ref,
        )

    @classmethod
    def _project_sources(
        cls, rows: tuple[dict[str, object], ...],
    ) -> list[dict[str, object]]:
        safe: list[dict[str, object]] = []
        for row in rows[:32]:
            projected: dict[str, object] = {}
            for key, value in row.items():
                normalized = str(key).casefold()
                if normalized in cls._FORBIDDEN_SOURCE_KEYS:
                    raise ValueError("source metadata contains a forbidden text field")
                if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", str(key)):
                    continue
                if isinstance(value, str):
                    projected[str(key)] = value[:512]
                elif value is None or type(value) in {bool, int, float}:
                    projected[str(key)] = value
            safe.append(projected)
        return safe

    @staticmethod
    def _evidence(
        task: Task,
        *,
        stage: str,
        data: dict[str, Any],
        artifact: Path | None = None,
    ) -> Evidence:
        return Evidence(
            evidence_id=new_evidence_id(),
            task_id=task.task_id,
            evidence_type=EvidenceType.MODEL_REASONING_SUMMARY,
            source="llm.agent_observability",
            description=f"Agent model observation: {stage}",
            artifact_path=str(artifact) if artifact is not None else None,
            data={"stage": stage, **data},
            reliability=0.8,
            created_by="llm.agent_observability",
        )


def request_source_ids(source_event: Evidence) -> tuple[str, ...]:
    """Return the bounded provenance IDs recorded by a source projection."""
    raw = source_event.data.get("source_evidence_refs")
    return tuple(raw[:64]) if isinstance(raw, list) else ()


def _safe_error_category(error: Exception | None) -> str:
    if error is None:
        return "unknown"
    if isinstance(error, ModelRouteError):
        return str(error.category)[:80]
    if isinstance(error, LLMProviderError):
        return str(error.category)[:80]
    return type(error).__name__[:80]


__all__ = ["AgentModelCallObserver", "AgentModelCallOutcome"]
