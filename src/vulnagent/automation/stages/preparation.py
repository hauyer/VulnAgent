"""Stage 1: workspace admission, ingest, static prep, seeds, and harness preparation."""

from __future__ import annotations

from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE
from vulnagent.automation.discovery_helpers import *  # noqa: F401,F403
from vulnagent.automation.discovery_helpers import (
    _COVERAGE_BUILD_RESERVE_S,
    _COVERAGE_BUILD_TIMEOUT_S,
    _COVERAGE_EXPORT_RESERVE_S,
    _COVERAGE_EXPORT_TIMEOUT_S,
    _COVERAGE_FRESH_RESERVE_S,
    _COVERAGE_PROTECT_MIN_LONGHAUL_CHUNK_S,
    _COVERAGE_PROTECT_MIN_ROUND_S,
    _COVERAGE_REPLAY_RESERVE_S,
    _COVERAGE_REPLAY_TIMEOUT_S,
    _COVERAGE_RESERVE_NAME,
    _COVERAGE_REUSE_RESERVE_S,
    _FOCUS_FUNCTION_REJECTION_RE,
    _FUZZ_TARGET_ACTIONS,
    _HARNESS_PAIR_MIN_RESERVE_SECONDS,
    _HARNESS_PAIR_MIN_THROUGHPUT_RATIO,
    _HARNESS_PAIR_ROUND_SECONDS,
    _HARNESS_STDOUT_WRITE_RE,
    _HarnessModel,
    _LONGHAUL_RESUME_MIN_BUDGET_S,
    _ModelCallObservabilityError,
    _NonFinalModelResponseError,
    _PREPARATION_WALL_CAP_SECONDS,
    _REPO_ROOT,
    _ROOT_CAUSE_STACK_FRAME_EXTRACT_LIMIT,
    _ROUND_LOG_TRUNCATE_BYTES,
    _RUN_ARTIFACT_DIRS,
    _RootCausePromptContextMismatch,
    _SEED_PROBE_MAX_CORPUS_BYTES,
    _SEED_PROBE_MAX_CORPUS_FILES,
    _SEED_PROBE_ROUND_SECONDS,
    _SEED_PROBE_TASK_RESERVE_SECONDS,
    _SMOKE_OUTPUT_QUOTA_BYTES,
    _SMOKE_OUTPUT_SAMPLE_BYTES,
    _TURN_ACTION_READBACK_RESERVE_S,
    _TaskEvidencePersistenceError,
    _compare_harness_pair_throughput,
    _episode_file_inventory,
    _episode_record_payload,
    _extract_stack_frames,
    _harness_pair_execution_metrics,
    _is_libfuzzer_focus_function_rejection,
    _legal_sample_specs_from_metadata,
    _minimum_research_action_budget_s,
    _normalized_source_path,
    _parse_focus_action_response,
    _parse_focus_action_response_with_helper,
    _parse_libfuzzer_units,
    _persist_episode_manifest,
    _portable_runner_identity,
    _preparation_overrun,
    _preparation_stage,
    _provider_attempt_trace,
    _provider_backend_fingerprint,
    _provider_request_id,
    _reachable_unobserved_sinks,
    _read_lead_source_context,
    _read_verified_function_context,
    _request_focus_action_decision,
    _restore_run_artifacts,
    _runner_output_artifacts,
    _safe_call_error_category,
    _safe_provider_failure_category,
    _same_aware_timestamp,
    _seal_active_artifacts_once,
    _seal_chunk_episode,
    _seal_episode_record,
    _semantic_memory_callsite_ids,
    _sha256_file,
    _smoke_output_assessment,
    _smoke_output_diagnostic,
    _source_files,
    _truncate_round_logs,
    _validate_research_context_sources,
    _validated_task_execution_envelope,
    _workspace_host_path,
    _write_episode_record_manifest,
    _write_longhaul_episode_manifest,
)
from vulnagent.automation.stages.runtime_state import (
    DiscoveryRunState,
    StageEarlyReturn,
)


def run_preparation_phase(self: Any, state: DiscoveryRunState) -> None:
    request = state.request
    loop = state.loop
    cancel_event = state.cancel_event
    metadata = state.metadata
    run_id = state.run_id
    run_dir = state.run_dir
    workspace = state.workspace
    task_execution_identity = state.task_execution_identity
    research_random_seed = state.research_random_seed
    pre_execution_replay = state.pre_execution_replay
    task_budget = state.task_budget
    preparation_started_at = state.preparation_started_at
    execute = state.execute
    executed = state.executed
    task_data_policy = state.task_data_policy
    stages = state.stages
    evidence = state.evidence
    descriptors = state.descriptors
    preparation_remaining_seconds = state.helpers["preparation_remaining_seconds"]
    record = state.helpers["record"]
    record_required_task_event = state.helpers["record_required_task_event"]
    finish = state.helpers["finish"]
    TargetIngestor = state.hooks["TargetIngestor"]
    collect_image_digest = state.hooks["collect_image_digest"]
    persist_task_progress = state.hooks["persist_task_progress"]
    synthesize_grammar_seeds = state.hooks["synthesize_grammar_seeds"]
    _observation_target_direction_order = state.hooks["_observation_target_direction_order"]

    budgets = metadata.get("rounds", [60, 60, 90, 120])
    if not isinstance(budgets, (list, tuple)) or not 1 <= len(budgets) <= 8:
        raise ValueError("rounds must contain 1 to 8 integer budgets")
    if any(type(n) is not int or not 1 <= n <= 3600 for n in budgets):
        raise ValueError("each round budget must be an integer in 1..3600")
    if execute and sum(budgets) > request.time_budget_seconds:
        raise ValueError("rounds exceed the admitted execution budget")
    source = Path(request.target_path)
    if source.is_dir() and run_dir.is_relative_to(source.resolve()):
        raise ValueError("research workspace must be outside the input source directory")
    # A run directory is an immutable execution namespace. Reusing an
    # existing directory is permitted only for the validated
    # pre-execution recovery boundary, and only while it is empty; any
    # ingestion/build/runner artifact makes the old run non-replayable.
    # All other attempts claim the namespace exclusively.
    try:
        if pre_execution_replay and run_dir.exists():
            if (
                run_dir.is_symlink()
                or not run_dir.is_dir()
                or next(run_dir.iterdir(), None) is not None
            ):
                raise FileExistsError(run_dir)
        else:
            run_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        reason = "research_run_workspace_identity_collision"
        stages["workspace_admission"] = {
            "status": "blocked",
            "reason": reason,
            "run_id": run_id,
        }
        record("workspace_admission", stages["workspace_admission"])
        raise StageEarlyReturn(finish(reason=reason, failed=True))
    except OSError as exc:
        reason = f"research_run_workspace_unavailable:{type(exc).__name__}"
        stages["workspace_admission"] = {
            "status": "failed",
            "reason": reason,
            "run_id": run_id,
        }
        record("workspace_admission", stages["workspace_admission"])
        raise StageEarlyReturn(finish(reason=reason, failed=True))
    ingest_outcome = prepare_ingest(
        request=request,
        workspace=workspace,
        metadata=metadata,
        stages=stages,
        record=record,
    )
    ingest = ingest_outcome.ingest
    spec = ingest_outcome.spec
    src_dir = ingest_outcome.src_dir
    source_tree_sha256 = ingest_outcome.source_tree_sha256
    source_snapshot = ingest_outcome.source_snapshot
    source_tree_identity = ingest_outcome.source_tree_identity
    target_identity = ingest_outcome.target_identity

    # Station 4.1 (Batch A): the static preparation stages read their
    # stable inputs from one context instead of twelve closure locals.
    discovery_ctx = DiscoveryContext(
        request=request,
        workspace=workspace,
        metadata=metadata,
        run_id=run_id,
        record=record,
        stages=stages,
        task_budget=task_budget,
        spec=spec,
        ingest=ingest,
        src_dir=src_dir,
        # ``--ablate`` is validated once at the CLI boundary
        # (fail-closed whitelist); here it is copied, never re-guessed.
        ablated_stages=normalize_ablated_stages(
            metadata.get("ablated_stages"),
        ),
    )

    # --- W3: one ProgramIndex for the immutable source snapshot and one
    # production CampaignSession. ProgramIndex folds declared public
    # entries with concrete scanned call sites (NOT header-only). The
    # CampaignSession is the single per-Task object holding the shared
    # corpus, the whole-Task budget and the identity-scoped negative
    # memory. Neither is a second orchestrator; the episode loop below
    # still owns the run.
    index_outcome = build_program_index_stage(
        src_dir=src_dir, ingest=ingest, spec=spec, metadata=metadata,
        ctx=discovery_ctx,
    )
    program_index = index_outcome.program_index
    index_payload = index_outcome.stage
    program_index_evidence = index_outcome.evidence

    # AUD-18 D2: preparation (admission + index build + taint) ends
    # here. It has its own hard bound and is NOT charged to the fuzz
    # ``wall_cap``. A true overrun is fail-closed -- never "timeout as
    # success" and never a silent downgrade to an empty campaign.
    preparation_elapsed = max(
        0.0, time.monotonic() - preparation_started_at,
    )
    preparation_stage: dict = _preparation_stage(preparation_elapsed)
    if _preparation_overrun(preparation_elapsed):
        stages["preparation"] = preparation_stage
        record("preparation", preparation_stage)
        raise StageEarlyReturn(finish(
            reason=(
                "preparation_budget_exhausted: index build + taint took "
                f"{preparation_elapsed:.1f} s > "
                f"{_PREPARATION_WALL_CAP_SECONDS:g} s; "
                "no fuzz campaign was started"
            ),
            failed=True,
        ))
    # Preparation CONTINUES through taint, harness build, seed harvest
    # and direction triage. The fuzz clock starts only after all of them
    # (LONGHAUL-ROBUST T4): their cost must not eat the fuzz wall cap.
    preparation_stage["fuzz_budget_available_seconds"] = (
        task_budget.wall_cap
    )
    stages["preparation"] = preparation_stage
    record("preparation", preparation_stage)

    # W5: the ONE shared Task budget. build/model/probe/run/minimize/verify
    # all book against this cap; a retry / improvement / second block never
    # resets the balance (reserve before, settle after).
    session = CampaignSession(run_id=run_id, budget=task_budget)
    turn_events: list[dict] = []

    # Q6: reachability is one independent projection over the same
    # snapshot. It is recorded BEFORE any hypothesis so every lead can
    # cite the status, and it never filters a candidate.
    reachability_outcome = record_reachability_stage(
        program_index.reachability,
        ctx=discovery_ctx,
    )
    reachability_stage = reachability_outcome.stage

    # AUD-15 T7: taint is the second independent projection over the
    # same snapshot. It is recorded BEFORE any hypothesis so every lead
    # can cite it, and a budget hit keeps its raw status/reason instead
    # of becoming a verdict or a "no path" filter.
    program_index = apply_taint_projection(
        program_index, ctx=discovery_ctx,
    )
    taint_outcome = record_taint_stage(
        program_index.taint,
        ctx=discovery_ctx,
        source_dir=src_dir,
    )
    taint_stage = taint_outcome.stage

    # --- Stage C1: the bounded pre-execution candidate hypothesis set.
    # Built from ProgramIndex facts ONLY, BEFORE any harness generation,
    # build, seed or fuzz action, and persisted as the FIRST decision-
    # trace record. Each lead carries sink / input-control path /
    # preconditions / expected observation / falsification / evidence
    # refs / kept_unknown. It is a lead set, never a verdict.
    pre_hyp_outcome = establish_pre_execution_hypotheses(
        program_index, run_id=run_id, max_hypotheses=8,
        ctx=discovery_ctx,
    )
    pre_hyp_set = pre_hyp_outcome.hypotheses
    # Stage F (3.F.2): the evidence ledger folds EVERY post-action
    # observation (crash OR coverage growth OR unknown) into each lead's
    # support / oppose / unknown balance. It starts from the same
    # pre-execution set and never promotes anything.
    hypothesis_ledger = HypothesisLedger(pre_hyp_set.hypotheses)
    # The decision trace starts HERE, before the first action.
    trace = DecisionTrace(task_id=request.task_id, run_id=run_id)
    # P1: persist incrementally -- every record() flushes to disk so a
    # mid-run exit keeps the decisions already made.
    trace.persist_path = workspace / "decision_trace.json"
    trace.record(
        action="establish_pre_execution_hypotheses",
        rationale=(
            f"established {len(pre_hyp_set.hypotheses)} bounded candidate "
            f"hypotheses from program facts (snapshot="
            f"{program_index.source_snapshot_id}) before any build/fuzz/"
            "exec action; each lead carries falsification + evidence refs"
        ),
        budget_snapshot={"before": task_budget.available,
                         "after": task_budget.available},
        gap_kind="pre_execution",
        candidate_id=(
            pre_hyp_set.hypotheses[0].hypothesis_id
            if pre_hyp_set.hypotheses else None),
    )

    client = _HarnessModel(
        self.llm if (
            metadata.get("generate_harness") is True
            or metadata.get("core_reasoning_required") is True
        ) else None,
        loop, task_budget,
    )
    critic_client = (
        _HarnessModel(self.critic_llm, loop, task_budget)
        if self.critic_llm is not None else None
    )
    fact_client = (
        _HarnessModel(self.fact_extractor_llm, loop, task_budget)
        if self.fact_extractor_llm is not None else None
    )
    model_gateway = ModelGateway(
        self.model_policy,
        primary_client=client,
        assistant_client=critic_client,
        fact_client=fact_client,
        primary=self.llm,
        assistant=self.critic_llm,
        fact_extractor=self.fact_extractor_llm,
    )

    legacy_model_call_summaries: list[dict[str, object]] = []

    def _generate_observed_model_output(
        prompt: str,
        *,
        purpose: ModelPurpose,
        downstream_consumer: str,
        source_descriptors: tuple[dict[str, object], ...] = (),
        source_evidence_ids: tuple[str, ...] = (),
        max_output_tokens: int | None = None,
    ) -> str:
        """Run a legacy text consumer through the formal model/evidence path."""
        profile = self.model_policy.profile(purpose)
        output_limit = min(
            int(profile["max_output_tokens"]),
            max_output_tokens or int(profile["max_output_tokens"]),
        )
        call_id = new_model_call_id()
        call_started_at = utc_now_iso()
        call_started = time.perf_counter()
        calls_before = client.calls
        context_manifest_id: str | None = None
        context_manifest_ref: dict[str, str] | None = None
        source_evidence: Evidence | None = None
        route: ModelRoute | None = None
        response = None
        output: str | None = None
        failure: Exception | None = None
        failure_phase = "context_manifest"
        status = "not_requested"
        error_category = ""
        call_record: dict[str, object] = {
            "call_id": call_id,
            "task_id": request.task_id,
            "run_id": run_id,
            "purpose": purpose.value,
            "provider": str(
                getattr(self.llm, "provider", "")
                or type(self.llm).__name__
            ),
            "model": str(getattr(self.llm, "model", "") or "unknown"),
            "reasoning_effort": str(profile["effort"]),
            "max_output_tokens": output_limit,
            "temperature": 0.2,
            "response_format": "text",
            "attempt": 1,
            "status": status,
            "started_at": call_started_at,
            "input_sha256": sha256_text(prompt),
            "input_chars": len(prompt),
            "usage_status": "unknown",
            "usage": None,
            "request_id": None,
            "context_manifest_id": None,
            "downstream_consumer": downstream_consumer,
            "validation_status": "pending_consumer_validation",
        }
        try:
            source_evidence = record(
                "model_context_sources",
                {
                    "purpose": purpose.value,
                    "downstream_consumer": downstream_consumer,
                    "source_snapshot_id": program_index.source_snapshot_id,
                    "input_sha256": call_record["input_sha256"],
                    "sources": list(source_descriptors),
                    "source_evidence_refs": list(source_evidence_ids),
                },
            )
            source_refs = list(dict.fromkeys((
                program_index_evidence.evidence_id,
                *source_evidence_ids,
                source_evidence.evidence_id,
            )))
            context_manifest = seal_context_manifest({
                "schema": "discovery_legacy_model_context/1",
                "task_id": request.task_id,
                "run_id": run_id,
                "target_id": request.target_id,
                "purpose": purpose.value,
                "downstream_consumer": downstream_consumer,
                "data_policy": task_data_policy.value,
                "evidence_uncertainty": "high",
                "source_snapshot_id": program_index.source_snapshot_id,
                "source_evidence_refs": source_refs,
                "input_sha256": call_record["input_sha256"],
                "input_characters": len(prompt),
                "input_token_estimate": None,
                "input_token_estimation_status": "unknown",
                "output_token_budget": output_limit,
                "reasoning_effort": profile["effort"],
                "temperature": 0.2,
                "sources": list(source_descriptors),
                "source_excerpt_text_persisted": False,
                "prompt_text_persisted": False,
            })
            context_manifest_ref = (
                self.model_call_recorder.write_context_manifest(
                    run_dir, context_manifest,
                )
            )
            context_manifest_id = str(
                context_manifest_ref["context_manifest_id"]
            )
            call_record["context_manifest_id"] = context_manifest_id
            record(
                "model_context_manifest",
                {
                    **context_manifest_ref,
                    "purpose": purpose.value,
                    "source_evidence_refs": source_refs,
                },
                run_dir / context_manifest_ref["path"],
            )
            failure_phase = "call_start_evidence"
            call_record["started_at"] = utc_now_iso()
            call_started = time.perf_counter()
            record(
                "model_call_started",
                {
                    "call_id": call_id,
                    "task_id": request.task_id,
                    "run_id": run_id,
                    "purpose": purpose.value,
                    "provider": call_record["provider"],
                    "model": call_record["model"],
                    "attempt": 1,
                    "status": "request_started",
                    "started_at": call_record["started_at"],
                    "input_sha256": call_record["input_sha256"],
                    "input_chars": call_record["input_chars"],
                    "context_manifest_id": context_manifest_id,
                    "provider_outcome": "unknown_until_call_recorded",
                },
            )
            failure_phase = "provider"
            result = model_gateway.generate(ModelRequest(
                purpose=purpose,
                prompt=prompt,
                data_policy=task_data_policy,
                evidence_uncertainty="high",
                remaining_budget_seconds=preparation_remaining_seconds(),
                max_output_tokens=output_limit,
                temperature=0.2,
                allow_primary_fallback=False,
            ))
            route = result.route
            output = result.text
            status = "response_returned"
            call_record["output_sha256"] = sha256_text(output)
            call_record["output_chars"] = len(output)
        except Exception as exc:
            failure = exc
            if failure_phase == "context_manifest":
                status = "context_unavailable"
                error_category = "model_context_evidence_unavailable"
            elif failure_phase == "call_start_evidence":
                status = "observability_unavailable"
                error_category = "model_call_start_evidence_unavailable"
            else:
                status = (
                    "provider_error"
                    if client.calls > calls_before else "not_requested"
                )
                error_category = _safe_call_error_category(exc)
        finally:
            provider_requested = client.calls > calls_before
            route = route or (client.last_route if provider_requested else None)
            if route is not None:
                call_record.update({
                    "provider": route.provider,
                    "model": route.model,
                    "reasoning_effort": route.reasoning_effort,
                    "max_output_tokens": route.max_output_tokens,
                    "route_role": route.role,
                    "route_fallback_status": route.fallback_status,
                    "route_degradation": route.degradation,
                    "route_timeout_seconds": route.timeout_seconds,
                    "route_data_policy": route.data_policy,
                    "route_evidence_uncertainty": (
                        route.evidence_uncertainty
                    ),
                    "route_required": route.required,
                    "route_cpu_threads": route.cpu_threads,
                    "route_gpu_layers": route.gpu_layers,
                })
            response = client.last_response if provider_requested else None
            attempts = (
                _provider_attempt_trace(client) if provider_requested else []
            )
            usage = getattr(response, "usage", None)
            if usage is None and provider_requested:
                usage = getattr(client.last_error, "usage", None)
            if usage is not None:
                call_record["usage"] = asdict(usage)
                call_record["usage_status"] = (
                    "available" if usage.available else "unknown"
                )
            call_record["provider_attempts"] = attempts
            call_record["request_id"] = (
                _provider_request_id(client) if provider_requested else None
            )
            call_record["provider_fingerprint"] = (
                _provider_backend_fingerprint(client)
                if provider_requested else None
            )
            call_record["provider_response_received"] = (
                response is not None or any(
                    item.get("status") == "response_received"
                    or item.get("status_code") == 200
                    for item in attempts
                )
            )
            call_record["content_is_final"] = (
                bool(response.content_is_final)
                if response is not None else None
            )
            call_record["finish_reason"] = getattr(
                response, "finish_reason", None,
            )
            call_record["status"] = status
            call_record["ended_at"] = utc_now_iso()
            call_record["duration_ms"] = max(
                0, int((time.perf_counter() - call_started) * 1000),
            )
            if error_category:
                call_record["error_category"] = error_category
            if output is not None:
                call_record["validation_status"] = (
                    "pending_consumer_validation"
                )
            else:
                call_record["validation_status"] = "unavailable"
            try:
                call_ref = self.model_call_recorder.record_call(
                    run_dir, call_record,
                )
                model_call_evidence = record(
                    "model_call",
                    {
                        "call_id": call_id,
                        "record_sha256": call_ref["record_sha256"],
                        "context_manifest_id": context_manifest_id,
                        "purpose": purpose.value,
                        "status": status,
                        "provider": call_record["provider"],
                        "model": call_record["model"],
                        "route_role": call_record.get("route_role"),
                        "route_degradation": call_record.get(
                            "route_degradation",
                        ),
                        "provider_response_received": call_record[
                            "provider_response_received"
                        ],
                        "content_is_final": call_record[
                            "content_is_final"
                        ],
                        "usage_status": call_record["usage_status"],
                    },
                    run_dir / str(call_ref["artifact_path"]),
                )
                # Explicit decision audit: the actual request/response
                # bodies behind this call. Separate from the
                # metadata-only recorder; failure is advisory only.
                write_model_io(run_dir, {
                    "call_id": call_id,
                    "task_id": request.task_id,
                    "run_id": run_id,
                    "purpose": purpose.value,
                    "downstream_consumer": downstream_consumer,
                    "provider": call_record.get("provider"),
                    "model": call_record.get("model"),
                    "route_role": call_record.get("route_role"),
                    "route_fallback_status": call_record.get(
                        "route_fallback_status",
                    ),
                    "route_degradation": call_record.get(
                        "route_degradation",
                    ),
                    "status": status,
                    "validation_status": call_record.get(
                        "validation_status",
                    ),
                    "fallback_action": call_record.get(
                        "fallback_action",
                    ),
                    "decision_source": (
                        "model"
                        if output is not None
                        and status == "response_returned"
                        else "deterministic_fallback"
                    ),
                    "prompt": audit_text(prompt),
                    "response": audit_text(output),
                    "started_at": call_record.get("started_at"),
                    "ended_at": call_record.get("ended_at"),
                    "duration_ms": call_record.get("duration_ms"),
                })
                legacy_model_call_summaries.append({
                    "call_id": call_id,
                    "purpose": purpose.value,
                    "status": status,
                    "context_manifest_id": context_manifest_id,
                    "call_ref": call_ref,
                    "evidence_id": model_call_evidence.evidence_id,
                    "output_sha256": call_record.get("output_sha256"),
                    "downstream_consumer": downstream_consumer,
                })
            except Exception as persist_exc:
                if failure is None:
                    failure = persist_exc
                    error_category = "model_call_result_evidence_unavailable"
        if failure is not None:
            reason = error_category or _safe_call_error_category(failure)
            raise ValueError(
                f"observed model call failed safely: {reason}"
            ) from None
        if output is None:
            raise ValueError("observed model call returned no final text")
        return output

    def _observed_model_call_refs(
        summaries: list[dict[str, object]],
    ) -> list[dict[str, object]]:
        refs: list[dict[str, object]] = []
        for summary in summaries:
            call_ref = summary.get("call_ref")
            if not isinstance(call_ref, dict):
                continue
            refs.append({
                "call_id": summary.get("call_id"),
                "purpose": summary.get("purpose"),
                "status": summary.get("status"),
                "context_manifest_id": summary.get(
                    "context_manifest_id",
                ),
                "evidence_id": summary.get("evidence_id"),
                "artifact_path": call_ref.get("artifact_path"),
                "record_sha256": call_ref.get("record_sha256"),
            })
        return refs

    def _record_model_call_consumption(
        summaries: list[dict[str, object]],
        *,
        purpose: ModelPurpose,
        downstream_consumer: str,
        consumer_status: str,
        output_sha256: str | None,
        output_artifact: Path | None = None,
    ) -> Evidence | None:
        if not summaries:
            return None
        refs = _observed_model_call_refs(summaries)
        return record_required_task_event(
            "model_call_consumed",
            {
                "purpose": purpose.value,
                "downstream_consumer": downstream_consumer,
                "consumer_status": consumer_status,
                "call_ids": [item.get("call_id") for item in refs],
                "model_call_evidence_ids": [
                    item.get("evidence_id") for item in refs
                ],
                "context_manifest_ids": list(dict.fromkeys(
                    item.get("context_manifest_id") for item in refs
                    if item.get("context_manifest_id")
                )),
                "output_sha256": output_sha256,
            },
            output_artifact,
        )

    # --- Closed loop (8): variant-analysis entry from an optional fix patch ---
    variant_patch_path = metadata.get("variant_patch_path")
    if variant_patch_path:
        vp = Path(variant_patch_path)
        if vp.is_file():
            variant_call_summary_start = len(
                legacy_model_call_summaries
            )
            try:
                diff_text = vp.read_text(encoding="utf-8", errors="replace")
                head_entries = [e.name for e in spec.entry_functions]
                llm_gen = (
                    lambda p: _generate_observed_model_output(
                        p,
                        purpose=ModelPurpose.VARIANT_ANALYSIS,
                        downstream_consumer="analyze_fix_patch",
                        source_descriptors=({
                            "kind": "fix_patch",
                            "name": vp.name,
                            "sha256": sha256_text(diff_text),
                            "characters": len(diff_text),
                        },),
                        source_evidence_ids=(
                            program_index_evidence.evidence_id,
                        ),
                    )
                ) if client.is_available()[0] else None
                hint = analyze_fix_patch(llm_generate=llm_gen, diff_text=diff_text,
                                         head_entry_functions=head_entries)
                variant_call_summaries = legacy_model_call_summaries[
                    variant_call_summary_start:
                ]
                variant_call_refs = _observed_model_call_refs(
                    variant_call_summaries,
                )
                variant_consumption = _record_model_call_consumption(
                    variant_call_summaries,
                    purpose=ModelPurpose.VARIANT_ANALYSIS,
                    downstream_consumer="analyze_fix_patch",
                    consumer_status=(
                        "accepted" if hint.source == "llm"
                        else "deterministic_fallback"
                    ),
                    output_sha256=sha256_text(json.dumps(
                        asdict(hint), ensure_ascii=False, sort_keys=True,
                    )),
                )
                stages["variant"] = {
                    **asdict(hint),
                    "model_call_refs": variant_call_refs,
                    "model_call_consumption_evidence_id": (
                        variant_consumption.evidence_id
                        if variant_consumption else None
                    ),
                }
                descriptors.append({
                    "vulnerability_id": f"cand-{run_id}-variant-hypothesis",
                    "cwe_id": hint.cwe_id,
                    "title": f"Variant hypothesis from fix patch in {hint.patched_file}",
                    "evidence_ids": [],
                    "location": {"file_path": hint.patched_file,
                                 "function_name": hint.patched_function,
                                 "line_start": None},
                    "metadata": {"variant_hypothesis": asdict(hint),
                                 "authorized": True, "run_id": run_id},
                })
                record("variant", {"status": "hypothesis_recorded",
                                  "patched_file": hint.patched_file,
                                  "source": hint.source,
                                  "model_call_evidence_ids": [
                                      item["evidence_id"]
                                      for item in variant_call_refs
                                      if item.get("evidence_id")
                                  ]})
            except Exception as exc:  # never let variant analysis kill ingest
                logger.warning("variant patch analysis failed: %s", exc)
                variant_call_summaries = legacy_model_call_summaries[
                    variant_call_summary_start:
                ]
                variant_call_refs = _observed_model_call_refs(
                    variant_call_summaries,
                )
                variant_consumption = _record_model_call_consumption(
                    variant_call_summaries,
                    purpose=ModelPurpose.VARIANT_ANALYSIS,
                    downstream_consumer="analyze_fix_patch",
                    consumer_status="deterministic_fallback_after_error",
                    output_sha256=None,
                )
                stages["variant"] = {
                    "error": str(exc),
                    "model_call_refs": variant_call_refs,
                    "model_call_consumption_evidence_id": (
                        variant_consumption.evidence_id
                        if variant_consumption else None
                    ),
                }
        else:
            logger.warning("variant_patch_path %s is not a file; skipping", vp)

    # Model calls are charged by _HarnessModel, at the provider
    # boundary, so all generation paths share the same deadline.
    harness_outcome = prepare_harness(
        discovery_ctx,
        spec=spec,
        metadata=metadata,
        client=client,
        llm=self.llm,
        hooks=ModelLedgerHooks(
            generate=_generate_observed_model_output,
            refs=_observed_model_call_refs,
            consumption=_record_model_call_consumption,
            call_count=lambda: client.calls,
            model_available=client.is_available,
            summaries=legacy_model_call_summaries,
        ),
        program_index_evidence=program_index_evidence,
    )
    artifact = harness_outcome.artifact
    files = harness_outcome.files
    harness_versions = harness_outcome.harness_versions
    active_version = harness_outcome.active_version
    vdir = harness_outcome.vdir
    vhashes = harness_outcome.vhashes
    focused_libarchive = harness_outcome.focused_libarchive
    focus_symbols = harness_outcome.focus_symbols
    excluded_symbols = harness_outcome.excluded_symbols
    corpus = harness_outcome.corpus
    harness_model_call_count = harness_outcome.model_call_count
    # --- Phase-3: format-aware seed corpus (not only the 64B zero blob).
    # Station 4.1 (Batch B): format/grammar seeds, LLM-guided seeds, dict
    # sanitisation, the focused-libarchive harvest (zip exclusion included)
    # and the opt-in custom mutator live in ``stages/seed_corpus.py``.
    # The model-call ledger (ids, dedupe, consumption) stays owned HERE and
    # is injected, so no second ledger can appear.
    seed_outcome = prepare_seed_corpus(
        discovery_ctx,
        corpus=corpus,
        vdir=vdir,
        spec=spec,
        focused_libarchive=focused_libarchive,
        program_index=program_index,
        program_index_evidence=program_index_evidence,
        hooks=ModelLedgerHooks(
            generate=_generate_observed_model_output,
            refs=_observed_model_call_refs,
            consumption=_record_model_call_consumption,
            call_count=lambda: client.calls,
            model_available=client.is_available,
            summaries=legacy_model_call_summaries,
        ),
    )
    fmt = seed_outcome.fmt
    max_len = seed_outcome.max_len
    seed_candidates = seed_outcome.seed_candidates
    llm_seeds = seed_outcome.llm_seeds
    llm_seed_cost = seed_outcome.llm_seed_cost
    llm_seed_generation_enabled = seed_outcome.llm_seed_generation_enabled
    llm_seed_generation_call_count = (
        seed_outcome.llm_seed_generation_call_count
    )
    dict_container_path = seed_outcome.dict_container_path
    promoted_dict = seed_outcome.promoted_dict_path
    seed_corpus_dir = seed_outcome.seed_corpus_dir
    format_seed_dirs = seed_outcome.format_seed_dirs
    harvest_total = seed_outcome.harvest_total
    focused_seed_counts = seed_outcome.focused_seed_counts
    preferred_direction_order = tuple(AUTONOMOUS_DIRECTIONS)
    observation_target_order, observation_target_record = (
        _observation_target_direction_order(metadata)
    )
    if observation_target_order is not None:
        preferred_direction_order = observation_target_order
    if observation_target_record is not None:
        stages["observation_target"] = observation_target_record
    core_reasoning_model_call_count = 0
    direction_triage_model_call_count = 0
    direction_route_details: dict[str, list[dict[str, object]]] = {
        "reasoning_summary": [], "structured_decision": [],
    }
    focus_reasoning_route_records: list[dict[str, object]] = []
    focus_reasoning_model_calls = {
        "primary": 0, "local_fact": 0, "local_critic": 0,
    }
    # Station 4.1 (Batch C-2): the focused-libarchive direction ranking
    # lives in ``stages/direction_triage.py``. The engine injects its
    # model gateway, recorder, memo cache and budget clock; the stage
    # returns the (possibly re-ordered) direction order and, when the
    # configured reasoner produced no validated ranking although the run
    # requires one, a blocked reason this caller turns into its existing
    # failed terminal result.
    triage_outcome = run_direction_triage(
        discovery_ctx,
        focused_libarchive=focused_libarchive,
        src_dir=src_dir,
        program_index=program_index,
        focused_seed_counts=focused_seed_counts,
        preferred_direction_order=preferred_direction_order,
        observation_target_record=observation_target_record,
        spec=spec,
        run_dir=run_dir,
        target_identity=target_identity,
        ports=DirectionTriagePorts(
            client=client,
            primary_model=self.llm,
            model_policy=self.model_policy,
            fact_extractor_llm=self.fact_extractor_llm,
            memo_cache=self._memo_cache,
            model_call_recorder=self.model_call_recorder,
            model_gateway=model_gateway,
            task_data_policy=task_data_policy,
            preparation_remaining_seconds=preparation_remaining_seconds,
            trace=trace,
        ),
    )
    preferred_direction_order = triage_outcome.preferred_direction_order
    observation_target_record = triage_outcome.observation_target_record
    core_reasoning_model_call_count = triage_outcome.model_call_count
    direction_triage_model_call_count = triage_outcome.model_call_count
    direction_route_details = triage_outcome.route_details
    if triage_outcome.blocked_reason is not None:
        raise StageEarlyReturn(finish(reason=triage_outcome.blocked_reason, failed=True))
    # --- Stage B1: pull the optional seed_sources manifest and build the
    # read-only seed-dir MOUNT manifest (station 4.1 Batch B). Every file
    # gets a sha256 so the fuzz command, the docker mount, the log and this
    # manifest agree on exactly what is mounted read-only.
    seed_mount_outcome = record_seed_mount(
        discovery_ctx,
        seed_corpus_dir=seed_corpus_dir,
        harvest_total=harvest_total,
    )
    seed_mount = seed_mount_outcome.seed_mount
    seed_manifest = seed_mount_outcome.seed_manifest
    record_harness_stage(
        discovery_ctx,
        harness_outcome,
        spec=spec,
        hooks=ModelLedgerHooks(
            generate=_generate_observed_model_output,
            refs=_observed_model_call_refs,
            consumption=_record_model_call_consumption,
            call_count=lambda: client.calls,
            model_available=client.is_available,
            summaries=legacy_model_call_summaries,
        ),
    )
    # W0: even a prepare-only (deferred) run records its identity; the
    # executed path below overwrites this with the final active version.
    try:
        llm_model = (
            getattr(self.llm, "model", "")
            or getattr(self.llm, "model_name", "")
            or ""
        )
        llm_provider = llm_provider_identity(self.llm)
        model_generation_enabled = client.calls > 0
        model_template_parts: list[str] = []
        model_params: dict[str, object] = {}
        if direction_triage_model_call_count > 0:
            model_template_parts.append("pre_execution_direction_triage/1")
            model_params["reasoning"] = {
                "routes": direction_route_details["reasoning_summary"],
                "temperature": 0.0,
            }
            model_params["structuring"] = {
                "routes": direction_route_details["structured_decision"],
                "temperature": 0.0,
                "response_format": "json_object",
            }
        if llm_seed_cost["calls"] > 0:
            model_template_parts.append("llm_guided_seeds")
            model_params["seed_generation"] = {
                "calls": llm_seed_cost["calls"],
                "temperature": 0.2,
                "max_tokens": 1024,
            }
        if harness_model_call_count > 0:
            model_template_parts.append("harness_llm_generate")
            model_params["harness_generation"] = {
                "temperature": 0.2,
                "max_tokens": 1024,
            }
        model_template = "+".join(model_template_parts) or "no_model_template"
        model_identity = (
            collect_model_identity(
                tag=str(llm_model),
                provider=llm_provider,
                params=model_params,
                template=model_template,
                invocation="automation.discovery.AutomationDiscoveryEngine.run",
            )
            if model_generation_enabled else {}
        )
        image_name = str(metadata.get("image") or DEFAULT_RESEARCH_IMAGE)
        image_digest = collect_image_digest(image_name)
        input_constraints_identity = (
            collect_target_input_constraints_identity(
                metadata.get("target_input_constraints"),
            )
        )
        bootstrap_seed = workspace / "corpus" / "bootstrap"
        _id0 = build_research_run_record(
            run_id=run_id,
            target_hash=(
                f"sha256:{source_tree_sha256}"
                if source_tree_sha256
                else str(spec.source_snapshot_id or "")
            ),
            harness_hash=vhashes.get(f"{spec.name}_fuzzer.c", ""),
            build_config="harness-v0", sanitizer="address,undefined,fuzzer",
            seed_corpus_hash=(
                _sha256_file(bootstrap_seed) if bootstrap_seed.is_file() else ""
            ),
            target_name=spec.name,
            image=image_name,
            image_digest=image_digest,
            llm_model=str(llm_model),
            llm_provider=llm_provider,
            analysis_mode=str(metadata.get("analysis_mode") or "research"),
            profile="research", execute_enabled=execute,
            model_generation_enabled=model_generation_enabled,
            harness_generation_requested=(
                metadata.get("generate_harness") is True
            ),
            harness_model_call_count=harness_model_call_count,
            llm_seed_generation_enabled=llm_seed_generation_enabled,
            llm_seed_generation_call_count=llm_seed_generation_call_count,
            authorization_source=str(
                metadata.get("authorization_source")
                or ("explicit_local_dynamic_authorization" if execute
                    else "static_prepare_only")
            ), repo_root=_REPO_ROOT,
            target_archive_path=str(target_identity.get("archive_path") or ""),
            target_commit=str(target_identity.get("commit") or ""),
            target_commit_known=bool(target_identity.get("commit_known")),
            target_tree_hash=str(target_identity.get("tree_hash") or ""),
            target_repo_root=str(target_identity.get("repo_root") or ""),
            target_dirty=bool(target_identity.get("dirty")),
            vuln_sources_sha256=dict(source_snapshot["files"]),
            vuln_source_identity_status=str(source_snapshot["status"]),
            vuln_source_identity_reason=str(source_snapshot["reason"]),
            model_digest=str(model_identity.get("digest") or ""),
            model_params=dict(model_identity.get("params") or {}),
            model_template=str(model_identity.get("template") or ""),
            model_invocation=str(model_identity.get("invocation") or ""),
            research_random_seed=research_random_seed,
            task_id=str(task_execution_identity["task_id"]),
            task_execution_schema=str(task_execution_identity["schema"]),
            task_execution_started_at=(
                str(task_execution_identity["started_at"])
                if task_execution_identity["started_at"] is not None else ""
            ),
            task_deadline_at=(
                str(task_execution_identity["deadline_at"])
                if task_execution_identity["deadline_at"] is not None else ""
            ),
            requested_task_budget_seconds=(
                task_execution_identity["requested_budget_seconds"]
                if type(task_execution_identity["requested_budget_seconds"]) is int
                else None
            ),
            target_input_constraints_status=(
                input_constraints_identity["status"]
            ),
            target_input_constraints_sha256=(
                input_constraints_identity["sha256"]
            ),
        )
        write_run_identity_json(run_dir / "run_identity.json", _id0)
    except Exception as exc:
        logger.warning("initial run identity record failed: %s", exc)
    if not execute:
        stages["build"] = {"status": "deferred"}
        stages["episodes"] = {"status": "deferred (pass --execute to run docker)"}
        record("execution", {"status": "deferred", "executed": False})
        raise StageEarlyReturn(finish(reason="target prepared; execution not requested"))

    cmake_probe_memos: dict[str, dict[str, Any]] = {}

    _phase_locals = locals()
    if "_generate_observed_model_output" in _phase_locals: state.vars["_generate_observed_model_output"] = _phase_locals["_generate_observed_model_output"]
    if "_observed_model_call_refs" in _phase_locals: state.vars["_observed_model_call_refs"] = _phase_locals["_observed_model_call_refs"]
    if "_record_model_call_consumption" in _phase_locals: state.vars["_record_model_call_consumption"] = _phase_locals["_record_model_call_consumption"]
    if "active_version" in _phase_locals: state.vars["active_version"] = _phase_locals["active_version"]
    if "artifact" in _phase_locals: state.vars["artifact"] = _phase_locals["artifact"]
    if "budgets" in _phase_locals: state.vars["budgets"] = _phase_locals["budgets"]
    if "client" in _phase_locals: state.vars["client"] = _phase_locals["client"]
    if "cmake_probe_memos" in _phase_locals: state.vars["cmake_probe_memos"] = _phase_locals["cmake_probe_memos"]
    if "core_reasoning_model_call_count" in _phase_locals: state.vars["core_reasoning_model_call_count"] = _phase_locals["core_reasoning_model_call_count"]
    if "critic_client" in _phase_locals: state.vars["critic_client"] = _phase_locals["critic_client"]
    if "dict_container_path" in _phase_locals: state.vars["dict_container_path"] = _phase_locals["dict_container_path"]
    if "direction_route_details" in _phase_locals: state.vars["direction_route_details"] = _phase_locals["direction_route_details"]
    if "direction_triage_model_call_count" in _phase_locals: state.vars["direction_triage_model_call_count"] = _phase_locals["direction_triage_model_call_count"]
    if "discovery_ctx" in _phase_locals: state.vars["discovery_ctx"] = _phase_locals["discovery_ctx"]
    if "excluded_symbols" in _phase_locals: state.vars["excluded_symbols"] = _phase_locals["excluded_symbols"]
    if "fact_client" in _phase_locals: state.vars["fact_client"] = _phase_locals["fact_client"]
    if "files" in _phase_locals: state.vars["files"] = _phase_locals["files"]
    if "fmt" in _phase_locals: state.vars["fmt"] = _phase_locals["fmt"]
    if "focus_reasoning_model_calls" in _phase_locals: state.vars["focus_reasoning_model_calls"] = _phase_locals["focus_reasoning_model_calls"]
    if "focus_reasoning_route_records" in _phase_locals: state.vars["focus_reasoning_route_records"] = _phase_locals["focus_reasoning_route_records"]
    if "focus_symbols" in _phase_locals: state.vars["focus_symbols"] = _phase_locals["focus_symbols"]
    state.focused_profile = bool(focused_libarchive)
    if "focused_seed_counts" in _phase_locals: state.vars["focused_seed_counts"] = _phase_locals["focused_seed_counts"]
    if "format_seed_dirs" in _phase_locals: state.vars["format_seed_dirs"] = _phase_locals["format_seed_dirs"]
    if "harness_model_call_count" in _phase_locals: state.vars["harness_model_call_count"] = _phase_locals["harness_model_call_count"]
    if "harness_versions" in _phase_locals: state.vars["harness_versions"] = _phase_locals["harness_versions"]
    if "hypothesis_ledger" in _phase_locals: state.vars["hypothesis_ledger"] = _phase_locals["hypothesis_ledger"]
    if "image_digest" in _phase_locals: state.vars["image_digest"] = _phase_locals["image_digest"]
    if "legacy_model_call_summaries" in _phase_locals: state.vars["legacy_model_call_summaries"] = _phase_locals["legacy_model_call_summaries"]
    if "llm_seed_cost" in _phase_locals: state.vars["llm_seed_cost"] = _phase_locals["llm_seed_cost"]
    if "llm_seed_generation_call_count" in _phase_locals: state.vars["llm_seed_generation_call_count"] = _phase_locals["llm_seed_generation_call_count"]
    if "max_len" in _phase_locals: state.vars["max_len"] = _phase_locals["max_len"]
    if "model_gateway" in _phase_locals: state.vars["model_gateway"] = _phase_locals["model_gateway"]
    if "model_generation_enabled" in _phase_locals: state.vars["model_generation_enabled"] = _phase_locals["model_generation_enabled"]
    if "pre_hyp_set" in _phase_locals: state.vars["pre_hyp_set"] = _phase_locals["pre_hyp_set"]
    if "preferred_direction_order" in _phase_locals: state.vars["preferred_direction_order"] = _phase_locals["preferred_direction_order"]
    if "program_index" in _phase_locals: state.vars["program_index"] = _phase_locals["program_index"]
    if "program_index_evidence" in _phase_locals: state.vars["program_index_evidence"] = _phase_locals["program_index_evidence"]
    if "promoted_dict" in _phase_locals: state.vars["promoted_dict"] = _phase_locals["promoted_dict"]
    if "seed_corpus_dir" in _phase_locals: state.vars["seed_corpus_dir"] = _phase_locals["seed_corpus_dir"]
    if "seed_manifest" in _phase_locals: state.vars["seed_manifest"] = _phase_locals["seed_manifest"]
    if "seed_mount" in _phase_locals: state.vars["seed_mount"] = _phase_locals["seed_mount"]
    if "session" in _phase_locals: state.vars["session"] = _phase_locals["session"]
    if "source_tree_sha256" in _phase_locals: state.vars["source_tree_sha256"] = _phase_locals["source_tree_sha256"]
    if "spec" in _phase_locals: state.vars["spec"] = _phase_locals["spec"]
    if "src_dir" in _phase_locals: state.vars["src_dir"] = _phase_locals["src_dir"]
    if "target_identity" in _phase_locals: state.vars["target_identity"] = _phase_locals["target_identity"]
    if "trace" in _phase_locals: state.vars["trace"] = _phase_locals["trace"]
