"""Stage ``pre_execution_direction_triage`` (station 4.1, Batch C-2).

Extracted from ``DiscoveryAgent._discover``. The body is the previously inlined
focused-libarchive direction ranking, kept in the same order with the same side
effects: fact projection -> memo cache -> bounded structured model call (with
the context-manifest / call-record chain) -> validation -> persisted stage and
decision trace. Nothing here builds, executes or judges a target.

Invariants preserved verbatim:

* only a *validated* structured ranking may set ``model_routes`` /
  ``core_reasoning`` to ``completed``; anything else stays ``degraded`` and
  ``triage.model_error`` is copied as-is;
* ``--provider deepseek`` (``metadata.core_reasoning_required``) still blocks
  dynamic execution when no validated ranking exists -- the caller turns
  ``blocked_reason`` into its existing failed terminal result;
* the zip exclusion allowlist lives in the seed stage; this stage never emits a
  direction outside :data:`AUTONOMOUS_DIRECTIONS`;
* a static ranking only re-orders the pilot order. Real crash/coverage
  observations still override it downstream (``decision_boundary`` says so in
  the artifact itself).

``--ablate direction_triage`` skips the fact projection, the cache, the model
call and the pilot re-ordering: the run keeps the fixed default direction order
and the stage is published with ``status="ablated"``.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from vulnagent.automation.provider_telemetry import (
    provider_attempt_trace,
    provider_backend_fingerprint,
    provider_request_id,
    safe_call_error_category,
)
from vulnagent.automation.stages.ablation import ablated_payload, is_ablated
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.contracts import StageArtifact
from vulnagent.llm.base import llm_provider_identity
from vulnagent.llm.observability import (
    new_model_call_id,
    seal_context_manifest,
    sha256_text,
    utc_now_iso,
)
from vulnagent.llm.policy import ModelPurpose, ModelRequest
from vulnagent.research.direction_selection import DIRECTIONS as AUTONOMOUS_DIRECTIONS
from vulnagent.research.direction_triage import (
    build_direction_facts,
    triage_directions,
)
from vulnagent.research.direction_triage_memory import (
    cache_validated_triage,
    direction_triage_memo_key,
    find_legacy_direction_triage,
    restore_validated_triage,
)

__all__ = [
    "STAGE_DIRECTION_TRIAGE",
    "DirectionTriageOutcome",
    "DirectionTriagePorts",
    "run_direction_triage",
]

STAGE_DIRECTION_TRIAGE = "pre_execution_direction_triage"
STAGE_CORE_REASONING = "core_reasoning"


@dataclass(frozen=True, slots=True)
class DirectionTriagePorts:
    """The engine-owned collaborators this stage needs (injected, not rebuilt)."""

    client: Any
    primary_model: Any
    model_policy: Any
    fact_extractor_llm: Any
    memo_cache: Any
    model_call_recorder: Any
    model_gateway: Any
    task_data_policy: Any
    preparation_remaining_seconds: Callable[[], float]
    trace: Any


@dataclass(frozen=True, slots=True)
class DirectionTriageOutcome:
    """What the caller needs after the ranking (and whether the run is blocked)."""

    preferred_direction_order: tuple[str, ...]
    observation_target_record: dict[str, Any] | None
    model_call_count: int
    route_details: dict[str, list[dict[str, object]]]
    stage: dict[str, Any]
    #: ``None`` when the stage did not apply (non focused-libarchive target):
    #: the historical run published no artifact at all in that case.
    artifact: StageArtifact | None = None
    blocked_reason: str | None = None


def _ablated_outcome(
    ctx: DiscoveryContext,
    *,
    preferred_direction_order: tuple[str, ...],
    observation_target_record: dict[str, Any] | None,
    workspace: Path,
) -> DirectionTriageOutcome:
    """``--ablate direction_triage``: fixed order, no facts, no model, no cache."""
    order = tuple(AUTONOMOUS_DIRECTIONS)
    payload = ablated_payload(
        STAGE_DIRECTION_TRIAGE,
        preferred_order=list(order),
        previous_order=list(preferred_direction_order),
        observation_target_ignored=observation_target_record is not None,
        selected_direction=None,
        scope=list(AUTONOMOUS_DIRECTIONS),
        decision_boundary=(
            "ablated: fixed default direction order; no pre-execution ranking, "
            "no pilot re-ordering; observations still drive the run"
        ),
    )
    path = workspace / "pre_execution_direction_triage.json"
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    artifact = ctx.publish(
        STAGE_DIRECTION_TRIAGE, payload, path=path, status="ablated",
    )
    return DirectionTriageOutcome(
        preferred_direction_order=order,
        observation_target_record=observation_target_record,
        model_call_count=0,
        route_details={"reasoning_summary": [], "structured_decision": []},
        stage=payload,
        artifact=artifact,
        blocked_reason=None,
    )


def run_direction_triage(
    ctx: DiscoveryContext,
    *,
    focused_libarchive: bool,
    src_dir: Path,
    program_index: Any,
    focused_seed_counts: Mapping[str, int],
    preferred_direction_order: tuple[str, ...],
    observation_target_record: dict[str, Any] | None,
    spec: Any,
    run_dir: Path,
    target_identity: Mapping[str, object],
    ports: DirectionTriagePorts,
) -> DirectionTriageOutcome:
    """Rank the parser directions before any build or execution.

    Returns the (possibly re-ordered) preferred direction order and, when the
    configured core reasoner produced no validated ranking while the run
    requires one, a ``blocked_reason`` the caller must turn into its existing
    failed terminal result. It never returns a vulnerability decision.
    """
    workspace = ctx.workspace
    request = ctx.request
    run_id = ctx.run_id
    metadata = ctx.metadata
    record = ctx.record
    task_budget = ctx.task_budget
    stages = ctx.stages
    client = ports.client
    primary_model = ports.primary_model
    direction_route_details: dict[str, list[dict[str, object]]] = {
        "reasoning_summary": [], "structured_decision": [],
    }
    if not focused_libarchive:
        # Nothing applies: no stage event, no artifact, no direction change --
        # exactly the historical behaviour for a non focused target.
        return DirectionTriageOutcome(
            preferred_direction_order=preferred_direction_order,
            observation_target_record=observation_target_record,
            model_call_count=0,
            route_details=direction_route_details,
            stage={},
            artifact=None,
            blocked_reason=None,
        )
    if is_ablated(ctx.ablated_stages, "direction_triage"):
        return _ablated_outcome(
            ctx,
            preferred_direction_order=preferred_direction_order,
            observation_target_record=observation_target_record,
            workspace=workspace,
        )

    direction_facts = build_direction_facts(
        src_dir, program_index, focused_seed_counts,
    )
    has_reasoner, _availability = client.is_available()
    triage_budget_before = task_budget.available
    primary_calls_before = client.calls
    model_routes = {
        "reasoning_summary": "deterministic_fact_projection",
        "structured_decision": "primary",
    }
    hypothesis_profile = ports.model_policy.profile(
        ModelPurpose.HYPOTHESIS_RANK,
    )
    triage_model_identity: dict[str, object] = {
        "primary_provider": llm_provider_identity(primary_model),
        "primary_model": str(getattr(primary_model, "model", "") or getattr(primary_model, "model_name", "")),
        "reasoning_effort": "off",
        "structuring_effort": hypothesis_profile["effort"],
        "temperature": 0.0,
        "structured_format": "json_object",
        "prompt_schema": "pre_execution_direction_triage/1",
        "fact_extractor_enabled": ports.fact_extractor_llm is not None,
        "fact_extractor_model": str(
            getattr(ports.fact_extractor_llm, "model", "")
        ) if ports.fact_extractor_llm else "disabled",
        "pre_execution_fact_projection": "deterministic/1",
        "data_policy": ports.task_data_policy.value,
        "route_policy_version": "research-purpose-policy/1",
    }
    triage_memo_key = direction_triage_memo_key(
        target_tree_hash=str(target_identity.get("tree_hash") or ""),
        facts=direction_facts,
        model_identity=triage_model_identity,
    )
    triage_cache_payload = (
        ports.memo_cache.get("direction-triage", triage_memo_key)
        if ports.memo_cache is not None and triage_memo_key else None
    )
    triage_cache_status = "miss"
    if (
        triage_cache_payload is None and triage_memo_key
        and ports.memo_cache is not None
    ):
        legacy_triage = find_legacy_direction_triage(
            artifacts_root=Path(__file__).resolve().parents[3] / "artifacts",
            target_tree_hash=str(target_identity.get("tree_hash") or ""),
            facts=direction_facts,
            model_identity=triage_model_identity,
        )
        if legacy_triage is not None:
            if ports.memo_cache.put(
                "direction-triage", triage_memo_key, legacy_triage,
                ttl_seconds=24 * 60 * 60,
            ):
                triage_cache_payload = legacy_triage
                triage_cache_status = "migrated_prior_run"
    triage = (
        restore_validated_triage(triage_cache_payload, direction_facts)
        if triage_cache_payload is not None else None
    )
    if triage is not None:
        model_routes = {
            "reasoning_summary": "exact_input_cache",
            "structured_decision": "exact_input_cache",
        }
        if triage_cache_status != "migrated_prior_run":
            triage_cache_status = "hit"
    triage_call_records: list[dict[str, object]] = []
    triage_context_manifest_refs: list[dict[str, str]] = []
    triage_model_call_refs: list[dict[str, Any]] = []
    triage_observability_errors: list[str] = []

    def _generate_direction_triage(prompt: str, stage: str) -> str:
        if stage == "reasoning":
            # This stage used to spend an extra model call on free text before
            # the structured ranking call. The facts already exist in this
            # immutable snapshot, so project them deterministically and reserve
            # model budget for the constrained ranking decision.
            direction_route_details["reasoning_summary"].append({
                "route": {"role": "deterministic", "provider": "local",
                          "model": "fact_projection/1"},
                "status": "completed",
            })
            return json.dumps(
                direction_facts, ensure_ascii=False, sort_keys=True,
            )
        if stage == "structuring":
            call_record: dict[str, object] = {
                "call_id": new_model_call_id(),
                "task_id": request.task_id,
                "run_id": run_id,
                "purpose": ModelPurpose.HYPOTHESIS_RANK.value,
                "provider": llm_provider_identity(primary_model),
                "model": str(getattr(primary_model, "model", "") or "unknown"),
                "attempt": len(triage_call_records) + 1,
                "status": "not_requested",
                "started_at": utc_now_iso(),
                "input_sha256": sha256_text(prompt),
                "input_chars": len(prompt),
                "usage_status": "unknown",
                "usage": None,
                "request_id": None,
                "reasoning_effort": str(hypothesis_profile["effort"]),
                "max_output_tokens": int(
                    hypothesis_profile["max_output_tokens"],
                ),
                "temperature": 0.0,
                "response_format": "json_object",
                "downstream_consumer": "triage_directions.validated_ranking",
            }
            context_id: str | None = None
            model_output: str | None = None
            call_started = time.perf_counter()
            client_calls_before = client.calls
            context_source_evidence = None
            context_manifest: dict[str, Any] | None = None
            context_evidence_closed = False
            try:
                direction_sources: list[dict[str, object]] = []
                for direction in AUTONOMOUS_DIRECTIONS:
                    facts_for_direction = direction_facts.get(direction, {})
                    if not isinstance(facts_for_direction, dict):
                        continue
                    sites: list[dict[str, object]] = []
                    for site in facts_for_direction.get("indexed_callsites", []):
                        if not isinstance(site, dict):
                            continue
                        site_id = str(site.get("callsite_id", ""))
                        ref = (
                            program_index.registry.lookup_by_id(site_id)
                            if site_id else None
                        )
                        identity_matches = bool(
                            ref is not None
                            and ref.source_snapshot_id
                            == program_index.source_snapshot_id
                        )
                        sites.append({
                            "callsite_id": site_id or None,
                            "file": ref.file if identity_matches else site.get("file"),
                            "file_hash_prefix": (
                                ref.file_hash[:16]
                                if identity_matches and ref.file_hash else None
                            ),
                            "line": ref.line if identity_matches else site.get("line"),
                            "enclosing_function": (
                                ref.enclosing_function
                                if identity_matches else site.get(
                                    "enclosing_function",
                                )
                            ),
                            "callee": (
                                ref.callee_name if identity_matches
                                else site.get("callee")
                            ),
                            "source_snapshot_id": (
                                ref.source_snapshot_id if identity_matches else None
                            ),
                            "resolution_status": (
                                ref.resolution_status if identity_matches
                                else "unresolved_or_identity_mismatch"
                            ),
                        })
                    direction_sources.append({
                        "direction": direction,
                        "seed_count": facts_for_direction.get("seed_count"),
                        "module_file_count": facts_for_direction.get(
                            "module_file_count",
                        ),
                        "module_files_in_prompt": list(
                            facts_for_direction.get("module_files", [])
                        ),
                        "indexed_callsite_count": facts_for_direction.get(
                            "indexed_dangerous_callsite_count",
                        ),
                        "callsites_in_prompt": sites,
                    })
                source_context = {
                    "task_id": request.task_id,
                    "run_id": run_id,
                    "purpose": ModelPurpose.HYPOTHESIS_RANK.value,
                    "source_snapshot_id": program_index.source_snapshot_id,
                    "target_tree_sha256": str(
                        target_identity.get("tree_hash") or ""
                    ),
                    "input_facts_sha256": sha256_text(json.dumps(
                        direction_facts, ensure_ascii=False,
                        sort_keys=True, separators=(",", ":"),
                    )),
                    "directions": direction_sources,
                }
                context_source_evidence = record(
                    "model_context_sources", source_context,
                )
                context_manifest = seal_context_manifest({
                    "schema": "pre_execution_direction_triage_context/1",
                    "task_id": request.task_id,
                    "run_id": run_id,
                    "target_id": request.target_id,
                    "purpose": ModelPurpose.HYPOTHESIS_RANK.value,
                    "data_policy": ports.task_data_policy.value,
                    "evidence_uncertainty": "high",
                    "source_snapshot_id": program_index.source_snapshot_id,
                    "target_tree_sha256": source_context[
                        "target_tree_sha256"
                    ],
                    "input_facts_sha256": source_context[
                        "input_facts_sha256"
                    ],
                    "prompt_sha256": sha256_text(prompt),
                    "prompt_characters": len(prompt),
                    "input_token_budget": None,
                    "input_token_estimate": None,
                    "input_token_estimation_status": "unknown",
                    "output_token_budget": int(
                        hypothesis_profile["max_output_tokens"],
                    ),
                    "reasoning_effort": str(hypothesis_profile["effort"]),
                    "structured_format": "json_object",
                    "source_context_evidence_refs": [
                        context_source_evidence.evidence_id,
                    ],
                    "source_excerpt_text_persisted": False,
                    "prompt_text_persisted": False,
                })
                context_ref = ports.model_call_recorder.write_context_manifest(
                    run_dir, context_manifest,
                )
                context_id = str(context_ref["context_manifest_id"])
                triage_context_manifest_refs.append(context_ref)
                record(
                    "model_context_manifest",
                    {
                        **context_ref,
                        "purpose": ModelPurpose.HYPOTHESIS_RANK.value,
                        "source_evidence_refs": [
                            context_source_evidence.evidence_id,
                        ],
                    },
                    run_dir / context_ref["path"],
                )
                context_evidence_closed = True
                call_record["started_at"] = utc_now_iso()
                call_started = time.perf_counter()
                try:
                    record(
                        "model_call_started",
                        {
                            "call_id": call_record["call_id"],
                            "task_id": request.task_id,
                            "run_id": run_id,
                            "purpose": ModelPurpose.HYPOTHESIS_RANK.value,
                            "provider": call_record["provider"],
                            "model": call_record["model"],
                            "attempt": call_record["attempt"],
                            "status": "request_started",
                            "started_at": call_record["started_at"],
                            "input_sha256": call_record["input_sha256"],
                            "input_chars": call_record["input_chars"],
                            "context_manifest_id": context_id,
                            "provider_outcome": "unknown_until_call_recorded",
                        },
                    )
                except Exception:
                    triage_observability_errors.append(
                        "call_start_evidence_unavailable",
                    )
                    call_record["error_category"] = (
                        "call_start_evidence_unavailable"
                    )
                    raise
                request_result = ports.model_gateway.generate(ModelRequest(
                    purpose=ModelPurpose.HYPOTHESIS_RANK,
                    prompt=prompt,
                    required_capabilities=("structured_json",),
                    data_policy=ports.task_data_policy,
                    evidence_uncertainty="high",
                    remaining_budget_seconds=ports.preparation_remaining_seconds(),
                    max_output_tokens=int(
                        hypothesis_profile["max_output_tokens"],
                    ),
                    temperature=0.0,
                    response_format={"type": "json_object"},
                ))
                model_output = request_result.text
                call_record.update({
                    "status": "response_returned",
                    "provider": request_result.route.provider,
                    "model": request_result.route.model,
                    "route_role": request_result.route.role,
                    "route_fallback_status": request_result.route.fallback_status,
                    "route_degradation": request_result.route.degradation,
                    "route_timeout_seconds": request_result.route.timeout_seconds,
                    "route_data_policy": request_result.route.data_policy,
                    "route_evidence_uncertainty": (
                        request_result.route.evidence_uncertainty
                    ),
                    "route_required": request_result.route.required,
                    "output_sha256": sha256_text(model_output),
                    "output_chars": len(model_output),
                    "context_manifest_id": context_id,
                })
                model_routes["structured_decision"] = request_result.route.role
                direction_route_details["structured_decision"].append({
                    "route": asdict(request_result.route),
                    "status": "completed",
                    "context_manifest_id": context_id,
                })
                return model_output
            except Exception as exc:
                call_record["status"] = (
                    "provider_error"
                    if client.calls > client_calls_before else "not_requested"
                )
                if context_id is None or not context_evidence_closed:
                    triage_observability_errors.append(
                        "context_manifest_or_evidence_unavailable",
                    )
                    call_record["error_category"] = (
                        "context_manifest_unavailable"
                    )
                elif call_record.get("error_category") == (
                    "call_start_evidence_unavailable"
                ):
                    pass
                else:
                    call_record["error_category"] = safe_call_error_category(exc)
                if context_id:
                    call_record["context_manifest_id"] = context_id
                raise
            finally:
                request_attempted = client.calls > client_calls_before
                response = client.last_response if request_attempted else None
                provider_attempts = (
                    provider_attempt_trace(client) if request_attempted else []
                )
                usage = getattr(response, "usage", None)
                if usage is None:
                    usage = getattr(
                        client.last_error if request_attempted else None,
                        "usage", None,
                    )
                if usage is not None:
                    usage_data = asdict(usage)
                    call_record["usage"] = usage_data
                    call_record["usage_status"] = (
                        "available" if getattr(usage, "available", False)
                        else "unknown"
                    )
                call_record["provider_response_received"] = (
                    response is not None
                    or any(
                        item.get("status") == "response_received"
                        or item.get("status_code") == 200
                        for item in provider_attempts
                    )
                )
                call_record["content_is_final"] = (
                    getattr(response, "content_is_final", None)
                )
                call_record["request_id"] = (
                    provider_request_id(client) if request_attempted else None
                )
                call_record["provider_fingerprint"] = (
                    provider_backend_fingerprint(client)
                    if request_attempted else None
                )
                call_record["provider_attempts"] = (
                    provider_attempts
                )
                call_record["finish_reason"] = getattr(
                    response, "finish_reason", None,
                )
                call_record["ended_at"] = utc_now_iso()
                call_record["duration_ms"] = max(
                    0, int((time.perf_counter() - call_started) * 1000),
                )
                call_record["context_manifest_id"] = context_id
                if model_output is not None:
                    call_record["validation_status"] = "pending"
                triage_call_records.append(call_record)
        raise ValueError(f"unknown direction triage stage: {stage}")

    if triage is None:
        triage = triage_directions(
            direction_facts,
            model_generate=(
                _generate_direction_triage if has_reasoner else None
            ),
        )
        cached_triage = cache_validated_triage(triage, direction_facts)
        if (
            cached_triage is not None
            and triage_memo_key
            and ports.memo_cache is not None
            and ports.memo_cache.put(
                "direction-triage", triage_memo_key, cached_triage,
                ttl_seconds=24 * 60 * 60,
            )
        ):
            triage_cache_status = "stored"
    for index, call_record in enumerate(triage_call_records):
        call_accepted = (
            triage.source == "configured_model"
            and index == len(triage_call_records) - 1
            and call_record.get("status") == "response_returned"
        )
        call_record["validation_status"] = (
            "accepted" if call_accepted
            else "rejected_or_not_validated"
        )
        call_record["fallback_action"] = (
            "none" if call_accepted else "deterministic_direction_ranking"
        )
        try:
            call_ref = ports.model_call_recorder.record_call(
                run_dir, call_record,
            )
            triage_model_call_refs.append(call_ref)
            model_call_evidence = record(
                "model_call",
                {
                    "call_id": call_ref["call_id"],
                    "record_sha256": call_ref["record_sha256"],
                    "context_manifest_id": call_record.get(
                        "context_manifest_id",
                    ),
                    "purpose": call_record.get("purpose"),
                    "status": call_record.get("status"),
                    "validation_status": call_record.get(
                        "validation_status",
                    ),
                    "provider": call_record.get("provider"),
                    "model": call_record.get("model"),
                    "fallback_action": call_record.get("fallback_action"),
                },
                run_dir / str(call_ref["artifact_path"]),
            )
            call_record["evidence_id"] = model_call_evidence.evidence_id
        except Exception as exc:
            triage_observability_errors.append(type(exc).__name__)
    primary_model_call_count = client.calls - primary_calls_before
    triage_payload = {
        **triage.to_dict(),
        "model_roles": {
            "primary": {
                "provider": type(primary_model).__name__ if primary_model else "unavailable",
                "model": str(getattr(primary_model, "model", "")),
                "calls": primary_model_call_count,
            },
            "local_fact_extractor": {
                "configured": ports.fact_extractor_llm is not None,
                "provider": type(ports.fact_extractor_llm).__name__ if ports.fact_extractor_llm else "disabled",
                "model": str(getattr(ports.fact_extractor_llm, "model", "")) if ports.fact_extractor_llm else "",
                "calls": 0,
                "pre_execution_role": "deterministic_fact_projection",
            },
            "routes": dict(model_routes),
            "route_details": direction_route_details,
        },
        "memo_cache": {
            "status": triage_cache_status,
            "key_prefix": triage_memo_key[:12] if triage_memo_key else None,
            "authoritative": False,
        },
        "model_observability": {
            "status": (
                "complete" if not triage_observability_errors
                and len(triage_model_call_refs) == len(triage_call_records)
                else "incomplete" if triage_call_records
                else "not_requested_or_cache_hit"
            ),
            "model_calls": triage_model_call_refs,
            "context_manifests": triage_context_manifest_refs,
            "persistence_errors": triage_observability_errors[:8],
        },
        "task_id": request.task_id,
        "run_id": run_id,
        "target_snapshot_id": spec.source_snapshot_id,
        "scope": list(AUTONOMOUS_DIRECTIONS),
        "facts": direction_facts,
        "decision_boundary": (
            "pre-execution ranking only; pilot and fuzz observations "
            "can change the order; no vulnerability verdict"
        ),
    }
    path = workspace / "pre_execution_direction_triage.json"
    path.write_text(
        json.dumps(triage_payload, ensure_ascii=False, indent=2,
                   sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    stages[STAGE_DIRECTION_TRIAGE] = triage_payload
    # ``publish`` performs the single stage evidence event (the historical
    # ``record`` call for this stage happened exactly once, here).
    artifact = ctx.publish(
        STAGE_DIRECTION_TRIAGE, triage_payload, path=path,
    )
    model_decision = triage.source in {
        "configured_model", "validated_model_cache",
    }
    ports.trace.record(
        action=STAGE_DIRECTION_TRIAGE,
        rationale=(
            f"{triage.source} ranked parser directions before build or "
            f"execution; selected {triage.selected_direction or 'none'} "
            "from immutable source facts and seed availability"
        ),
        budget_snapshot={
            "before": triage_budget_before,
            "after": task_budget.available,
        },
        gap_kind=STAGE_DIRECTION_TRIAGE,
    )
    if triage.ranked_directions:
        preferred_direction_order = tuple(
            str(item["direction"]) for item in triage.ranked_directions
        )
        if (
            observation_target_record is not None
            and observation_target_record.get("applied") is True
        ):
            observation_target_record["applied"] = False
            observation_target_record["override_reason"] = (
                "pre_execution_direction_triage_ranked_directions"
            )
            observation_target_record["overridden_by"] = triage.source
    if model_decision:
        summary_routes = direction_route_details[
            "reasoning_summary"
        ]
        decision_routes = direction_route_details[
            "structured_decision"
        ]
        summary_route = (
            summary_routes[-1].get("route", {}) if summary_routes
            else {}
        )
        decision_route = (
            decision_routes[-1].get("route", {}) if decision_routes
            else {}
        )
        stages[STAGE_CORE_REASONING] = {
            "status": "completed",
            "provider": decision_route.get("provider", "unknown"),
            "model": decision_route.get("model", "unknown"),
            "reasoning_effort": summary_route.get(
                "reasoning_effort", "unknown"
            ),
            "structuring_effort": decision_route.get(
                "reasoning_effort", "unknown"
            ),
            "routes": {
                "reasoning_summary": summary_routes,
                "structured_decision": decision_routes,
            },
            "artifact": str(path),
        }
    else:
        stages[STAGE_CORE_REASONING] = {
            "status": "degraded",
            "source": triage.source,
            "model_error": triage.model_error,
            "artifact": str(path),
        }
    blocked_reason: str | None = None
    if metadata.get("core_reasoning_required") is True and not model_decision:
        blocked_reason = (
            "configured core reasoning did not produce a validated "
            f"direction ranking ({triage.model_error or 'model unavailable'}); "
            "dynamic execution blocked"
        )
        stages["core_reasoning_gate"] = {
            "status": "blocked",
            "reason": blocked_reason,
            "required_provider": metadata.get("required_model_provider"),
        }
        record("core_reasoning_gate", stages["core_reasoning_gate"])
    return DirectionTriageOutcome(
        preferred_direction_order=preferred_direction_order,
        observation_target_record=observation_target_record,
        model_call_count=primary_model_call_count,
        route_details=direction_route_details,
        stage=triage_payload,
        artifact=artifact,
        blocked_reason=blocked_reason,
    )