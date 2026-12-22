"""Stage 3: longhaul campaign or initial episode, seed scheduler, and initial coverage layers."""

from __future__ import annotations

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
    _restore_longhaul_episode_record,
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


def run_campaign_execution_phase(self: Any, state: DiscoveryRunState) -> None:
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
    record = state.helpers["record"]
    record_required_task_event = state.helpers["record_required_task_event"]
    runner_output_manifest_refs = state.helpers["runner_output_manifest_refs"]
    episode_workspace_export_refs = state.helpers["episode_workspace_export_refs"]
    finish = state.helpers["finish"]
    persist_task_progress = state.hooks["persist_task_progress"]
    recompute_round_layers = state.hooks["recompute_round_layers"]
    _build_id_of = state.vars.get("_build_id_of")
    _host_directory_available = state.vars.get("_host_directory_available")
    _host_readback_path = state.vars.get("_host_readback_path")
    _make_episode_runner = state.vars.get("_make_episode_runner")
    _measure_build_identity = state.vars.get("_measure_build_identity")
    _run_recorded_runner_action = state.vars.get("_run_recorded_runner_action")
    active_version = state.vars.get("active_version")
    actual_action = state.vars.get("actual_action")
    already_built = state.vars.get("already_built")
    binary_name = state.vars.get("binary_name")
    budgets = state.vars.get("budgets")
    build_log_text = state.vars.get("build_log_text")
    build_records = state.vars.get("build_records")
    client = state.vars.get("client")
    cov_binary_name = state.vars.get("cov_binary_name")
    coverage_reserve_state = state.vars.get("coverage_reserve_state")
    episode_records = state.vars.get("episode_records")
    harness_path = state.vars.get("harness_path")
    harness_validity = state.vars.get("harness_validity")
    harness_versions = state.vars.get("harness_versions")
    image_digest = state.vars.get("image_digest")
    longhaul = state.vars.get("longhaul")
    longhaul_plan = state.vars.get("longhaul_plan")
    operation_id = state.vars.get("operation_id")
    program_index = state.vars.get("program_index")
    provider = state.vars.get("provider")
    result_evidence = state.vars.get("result_evidence")
    runner = state.vars.get("runner")
    seed_mount = state.vars.get("seed_mount")
    session = state.vars.get("session")
    smoke_actual_action = state.vars.get("smoke_actual_action")
    smoke_capture = state.vars.get("smoke_capture")
    smoke_res = state.vars.get("smoke_res")
    smoke_state = state.vars.get("smoke_state")
    source_tree_sha256 = state.vars.get("source_tree_sha256")
    spec = state.vars.get("spec")

    # --- Stage B2: when a long-haul plan exists (budget >= threshold)
    longhaul_chunk_results: list = []
    longhaul_observed_results: list[ChunkResult] = []
    longhaul_checkpoint_receipts: list[dict[str, object]] = []
    longhaul_action_started = False
    if longhaul_plan is not None and execute and not already_built:
        # The legacy EpisodeRunner can build as part of its bounded
        # run, but Longhaul starts the binary directly. Do not let the
        # checkpointed path bypass the build and smoke gates when
        # Harness generation (and its explicit pre-build stage) is
        # disabled. Fall through to the existing build-owning short
        # path and preserve the requested Longhaul as deferred.
        defer_reason = (
            "checkpointed Longhaul requires a built and smoke-validated "
            "Harness; this Task has no pre-build Harness generation stage"
        )
        longhaul.update({"status": "deferred", "reason": defer_reason})
        stages["longhaul"] = longhaul
        record("longhaul", longhaul)
        longhaul_plan = None

    if longhaul_plan is not None and execute:
        from vulnagent.fuzz.longhaul import plan_chunks
        try:
            if not source_tree_sha256:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "source snapshot content identity is unavailable; "
                    "checkpointed Longhaul cannot start safely",
                )
            remaining_budget = task_budget.available
            if remaining_budget is not None:
                reserve_required = (
                    _COVERAGE_FRESH_RESERVE_S
                    if not state.coverage_built_family
                    else _COVERAGE_REUSE_RESERVE_S
                )
                if (
                    remaining_budget
                    >= reserve_required + _COVERAGE_PROTECT_MIN_LONGHAUL_CHUNK_S
                ):
                    protected = runner.protect_reserve(
                        _COVERAGE_RESERVE_NAME, reserve_required,
                    )
                else:
                    protected = 0.0
                coverage_reserve_state.update({
                    "status": (
                        "protected"
                        if protected >= reserve_required
                        else "insufficient_budget_to_protect"
                    ),
                    "requested_seconds": reserve_required,
                    "protected_seconds": round(protected, 3),
                    "available_before_protection_seconds": round(
                        remaining_budget, 3),
                })
                stages["coverage_budget_reserve"] = dict(
                    coverage_reserve_state)
            # Allocate longhaul only from spendable balance. The
            # protected source-coverage reserve stays in the Task ledger
            # but is unavailable to fuzz chunks.
            remaining_budget = runner.available
            if remaining_budget is not None:
                allocated_seconds = min(
                    longhaul_plan.total_seconds, max(0, int(remaining_budget)),
                )
                if allocated_seconds <= 0:
                    raise EpisodeExecutionError(
                        RunVerdict.BUDGET_EXHAUSTED,
                        "whole-Task budget exhausted before longhaul execution",
                    )
                longhaul_plan = replace(
                    longhaul_plan,
                    total_seconds=allocated_seconds,
                    chunk_seconds=min(longhaul_plan.chunk_seconds, allocated_seconds),
                )
                longhaul.update({
                    "status": "executing",
                    "total_seconds": allocated_seconds,
                    "remaining_task_budget_at_start": round(remaining_budget, 3),
                    "seed_corpus_dir": longhaul_plan.seed_corpus_dir,
                    "dual_dir_command": build_libfuzzer_cmd(
                        longhaul_plan,
                        binary=f"/workspace/build/{binary_name}",
                        seed_corpus_dir=longhaul_plan.seed_corpus_dir,
                        working_corpus_dir=longhaul_plan.working_corpus_dir,
                        crash_dir=longhaul_plan.crash_dir,
                        seed=longhaul_plan.random_seed,
                    ),
                })
            seed_identity_path = _workspace_host_path(
                workspace, longhaul_plan.seed_corpus_dir,
            )
            build_readback_dir = _host_readback_path(
                f"build-v{active_version}",
            )
            campaign_build_dir = (
                build_readback_dir
                if _host_directory_available(build_readback_dir)
                else workspace / "build"
            )
            identity = identity_from_paths(
                run_id=run_id,
                target_hash=f"sha256:{source_tree_sha256}",
                harness_dir=workspace / "harness",
                build_dir=campaign_build_dir,
                build_binary_path=campaign_build_dir / binary_name,
                working_corpus_dir=workspace / "corpus",
                seed_corpus_dir=seed_identity_path,
                image_digest=image_digest,
                task_id=request.task_id,
                task_execution_started_at=(
                    str(task_execution_identity["started_at"])
                    if task_execution_identity["started_at"] is not None
                    else None
                ),
                task_deadline_at=(
                    str(task_execution_identity["deadline_at"])
                    if task_execution_identity["deadline_at"] is not None
                    else None
                ),
                requested_task_budget_seconds=(
                    task_execution_identity["requested_budget_seconds"]
                    if type(task_execution_identity["requested_budget_seconds"]) is int
                    else None
                ),
                preparation_budget_seconds=(
                    task_execution_identity.get("preparation_budget_seconds")
                    if type(task_execution_identity.get("preparation_budget_seconds")) is int
                    else None
                ),
            )
            # Opt-in (default off): Docker's default seccomp profile
            # blocks personality(ADDR_NO_RANDOMIZE), so a container
            # chunk cannot disable ASLR. The request is still recorded
            # verbatim; it just must never be emitted as a prefix that
            # makes every chunk exit 1 (observed 2026-11-06).
            disable_aslr = metadata.get("disable_aslr", False) is True
            aslr_prefix = (
                "setarch x86_64 -R" if disable_aslr else ""
            )
            lh_campaign = LonghaulCampaign(
                runner, binary_name, plan=longhaul_plan,
                working_corpus_dir="/workspace/corpus/",
                seed_corpus_dir=longhaul_plan.seed_corpus_dir,
                crash_dir="/workspace/crashes/",
                command_prefix=aslr_prefix,
                container_backed=True,
            )
            # Auditable launch record: the requested prefix, whether it
            # actually runs, and why. The prefix is appended to each
            # fuzz chunk only when supported, never to a merge.
            fuzz_launch_payload = {
                "schema": "fuzz-launch/1",
                "aslr_disabled": disable_aslr,
                "aslr_prefix": aslr_prefix,
                "aslr_applied": (
                    lh_campaign.command_prefix_status
                    == "applied"
                ),
                "aslr_status": lh_campaign.command_prefix_status,
                "applied_to": (
                    "fuzz_chunks"
                    if lh_campaign.command_prefix else "none"
                ),
                "image": metadata.get("image"),
                "fork_jobs": longhaul_plan.jobs,
            }
            stages["fuzz_launch"] = dict(fuzz_launch_payload)
            longhaul.update({
                "aslr_disabled": disable_aslr,
                "aslr_prefix": aslr_prefix,
                "aslr_applied": fuzz_launch_payload["aslr_applied"],
                "aslr_status": lh_campaign.command_prefix_status,
            })
            launch_path: Path | None = workspace / "launch.json"
            try:
                launch_path.parent.mkdir(parents=True, exist_ok=True)
                launch_path.write_text(
                    json.dumps(fuzz_launch_payload, ensure_ascii=False,
                               indent=2, sort_keys=True),
                    encoding="utf-8", newline="\n",
                )
            except OSError as exc:
                # The stage/evidence payload below still records the
                # decision; only the on-disk copy is unavailable.
                logger.warning(
                    "fuzz launch record could not be written: %s", exc)
                launch_path = None
            record(
                "fuzz_launch",
                fuzz_launch_payload,
                launch_path,
            )
            chunks = plan_chunks(
                longhaul_plan.total_seconds,
                longhaul_plan.chunk_seconds,
                merge_every=longhaul_plan.merge_every_chunks,
            )

            def _on_longhaul_chunk_decision(
                intent: dict[str, object],
            ) -> str:
                """Persist the bounded chunk decision before execution."""
                item = record_required_task_event(
                    "research_turn_decision",
                    {
                        "schema": "research-turn-event/2",
                        "operation_id": intent["operation_id"],
                        "round_no": intent["index"],
                        "requested_action": "longhaul_chunk",
                        "action": "longhaul_chunk",
                        "reason": "campaign plan selected this bounded chunk",
                    },
                )
                return item.evidence_id

            def _on_longhaul_chunk_start(
                intent: dict[str, object],
            ) -> None:
                """Gate Runner I/O on durable action-start Evidence."""
                nonlocal longhaul_action_started
                record_required_task_event(
                    "research_turn_action_started",
                    {
                        "schema": "research-turn-event/2",
                        "operation_id": intent["operation_id"],
                        "round_no": intent["index"],
                        "requested_action": "longhaul_chunk",
                        "adapter_action": "LonghaulCampaign.execute_chunk",
                        "actual_action": None,
                        "actual_action_status": "pending_adapter_result",
                        "decision_evidence_id": intent.get(
                            "decision_evidence_id",
                        ),
                    },
                )
                longhaul_action_started = True

            def _on_longhaul_chunk_failed(
                event: dict[str, object],
            ) -> None:
                """Record an exception as an unknown, possibly partial run."""
                actual_action = event.get("actual_action")
                try:
                    output_refs = runner_output_manifest_refs(actual_action)
                except ValueError as exc:
                    raise _TaskEvidencePersistenceError(
                        "failed Longhaul Runner output could not be identity-validated",
                    ) from exc
                failure_payload: dict[str, object] = {
                    "schema": "research-turn-event/2",
                    "operation_id": event["operation_id"],
                    "round_no": event["index"],
                    "requested_action": "longhaul_chunk",
                    "adapter_action": "LonghaulCampaign.execute_chunk",
                    "actual_action": actual_action,
                    "actual_action_status": event.get(
                        "actual_action_status", "possibly_partial",
                    ),
                    "failure_kind": (
                        f"longhaul_{event.get('failure_kind', 'unknown')}"
                    )[:96],
                    "decision_evidence_id": event.get(
                        "decision_evidence_id",
                    ),
                }
                if output_refs:
                    failure_payload["artifact_file_refs"] = output_refs
                manifest_path = (
                    Path(str(output_refs[0]["path"]))
                    if len(output_refs) == 1 else None
                )
                record_required_task_event(
                    "research_turn_action_failed",
                    failure_payload,
                    path=manifest_path,
                )

            def _on_longhaul_checkpoint(
                receipt: dict[str, object],
            ) -> None:
                """Link each atomic Longhaul checkpoint to Task Evidence."""
                if (
                    receipt.get("schema") != "longhaul-checkpoint-receipt/1"
                    or receipt.get("run_id") != run_id
                    or not isinstance(receipt.get("checkpoint_sha256"), str)
                    or re.fullmatch(
                        r"[0-9a-f]{64}",
                        str(receipt.get("checkpoint_sha256")),
                    ) is None
                ):
                    raise ValueError(
                        "Longhaul checkpoint receipt failed identity validation",
                    )
                record_required_task_event("longhaul_checkpoint", receipt)
                longhaul_checkpoint_receipts.append(dict(receipt))

            def _on_longhaul_chunk(result: ChunkResult) -> None:
                """Seal ONE chunk as its own EpisodeRecord the moment
                its ChunkResult arrives -- BEFORE the next chunk
                overwrites the active rounds/crashes dirs, then
                immediately persist its compact observation as Task
                Evidence. Sealing I/O faults are logged, but a failure
                to persist Task Evidence propagates so the campaign
                cannot run another chunk with an unrecorded result."""
                if result.status == CHUNK_DEFERRED_BUDGET:
                    # This is a plan/checkpoint fact, not an executed
                    # action. Do not allocate an attempt or create a
                    # synthetic EpisodeRecord with a zero-second log.
                    record_required_task_event(
                        "longhaul_chunk_deferred",
                        {
                            "run_id": result.run_id,
                            "chunk_id": result.chunk_id,
                            "chunk_index": result.index,
                            "episode_id": result.episode_id,
                            "status": result.status,
                            "reason": result.reason[:512],
                            "execution_state": "deferred_before_action",
                            "budget_consumed_seconds": (
                                result.budget_consumed_seconds
                            ),
                            "budget_remaining_seconds": (
                                result.budget_remaining_seconds
                            ),
                            "corpus_hash_before": (
                                result.corpus_hash_before
                            ),
                        },
                    )
                    return
                state.action_seq += 1
                try:
                    attempt = next_attempt_id(workspace / ".identities")
                except OSError as exc:
                    logger.error("attempt counter write failed for "
                                 "longhaul chunk %d: %s", result.index, exc)
                    attempt = -1
                try:
                    brec = _measure_build_identity(active_version)
                except Exception:  # pragma: no cover - defensive
                    brec = build_records.get(active_version)
                if result.status == CHUNK_TARGET_CRASH:
                    chunk_crashes = tuple(
                        CrashRecord(
                            input_name=name, round_index=result.index,
                            fault_kind=(result.reason.split("|", 1)[0]
                                        .strip() or "unknown"),
                            root_cause_key=result.reason,
                            input_sha256=sha,
                            episode_id=result.episode_id)
                        for name, sha in zip(
                            result.new_crash_names, result.new_crash_sha256))
                else:
                    chunk_crashes = tuple(
                        CrashRecord(
                            input_name=name, round_index=result.index,
                            fault_kind="unknown",
                            root_cause_key="unattributed",
                            input_sha256=sha,
                            episode_id=result.episode_id)
                        for name, sha in zip(
                            result.new_crash_names, result.new_crash_sha256))
                chunk_rounds_source = workspace / "rounds"
                chunk_crashes_source = workspace / "crashes"
                if getattr(runner, "supports_workspace_exports", False):
                    readback_root = (
                        ".vulnagent-host-readback/longhaul/"
                        f"{result.episode_id}"
                    )
                    export_paths: dict[str, str] = {}
                    if result.log_sha256:
                        log_name = f"chunk_{result.index}.log"
                        export_paths[
                            f"/workspace/rounds/{log_name}"
                        ] = f"{readback_root}/rounds/{log_name}"
                    for crash_name in result.new_crash_names:
                        if (
                            not isinstance(crash_name, str)
                            or not crash_name.startswith("crash-")
                            or crash_name in {"crash-", "crash-.", "crash-.."}
                            or "/" in crash_name
                            or "\\" in crash_name
                            or len(crash_name) > 256
                        ):
                            raise _TaskEvidencePersistenceError(
                                "Longhaul crash name cannot be safely copied to the host"
                            )
                        export_paths[
                            f"/workspace/crashes/{crash_name}"
                        ] = f"{readback_root}/crashes/{crash_name}"
                    if len(export_paths) > 32:
                        raise _TaskEvidencePersistenceError(
                            "Longhaul chunk produced more artifacts than the "
                            "bounded host readback can seal in one action"
                        )
                    chunk_rounds_source = workspace / readback_root / "rounds"
                    chunk_crashes_source = workspace / readback_root / "crashes"
                    if export_paths:
                        command = "true"
                        try:
                            readback = _run_recorded_runner_action(
                                action="longhaul_artifact_readback",
                                adapter_action="Discovery.export_longhaul_artifacts",
                                command=command,
                                timeout_s=120,
                                result_stage="longhaul_artifact_readback_result",
                                result_schema="longhaul-artifact-readback/1",
                                decision_reason=(
                                    "copy only this completed chunk's log and "
                                    "new crash inputs before the next chunk"
                                ),
                                workspace_exports=export_paths,
                            )
                            copied_sources = {
                                str(item.get("container_path"))
                                for item in getattr(
                                    readback, "workspace_exports", (),
                                )
                                if isinstance(item, dict)
                            }
                            if copied_sources != set(export_paths):
                                raise ValueError(
                                    "Runner returned an incomplete Longhaul artifact export"
                                )
                        except RequiredEvidencePersistenceError:
                            raise
                        except Exception as exc:
                            raise _TaskEvidencePersistenceError(
                                "completed Longhaul artifacts could not be copied and sealed"
                            ) from exc
                rec = None
                try:
                    rec = _seal_chunk_episode(
                        workspace, result=result, attempt_id=attempt,
                        action_seq=state.action_seq, version=active_version,
                        brec=brec, crashes=chunk_crashes,
                        rounds_source=chunk_rounds_source,
                        crashes_source=chunk_crashes_source,
                    )
                except Exception as exc:
                    logger.error("failed to seal longhaul chunk %d: %s",
                                 result.index, exc)
                if rec is None:
                    raise _TaskEvidencePersistenceError(
                        "completed Longhaul chunk could not be sealed as an EpisodeRecord",
                    )
                try:
                    episode_manifest_path, episode_manifest_sha256 = (
                        _write_longhaul_episode_manifest(
                            workspace,
                            record=rec,
                            result=result,
                            task_id=request.task_id,
                            target_id=request.target_id,
                        )
                    )
                except Exception as exc:
                    logger.exception(
                        "failed to durably manifest Longhaul chunk %d",
                        result.index,
                    )
                    raise _TaskEvidencePersistenceError(
                        "completed Longhaul EpisodeRecord could not be durably manifested",
                    ) from exc

                # Persist each completed chunk while the shared Task is
                # still in_progress. This is deliberately a summary:
                # the sealed log and crash files remain the source
                # artifacts, while hashes and bounded descriptors make
                # them discoverable without copying corpus contents into
                # Task context.
                crash_observations = [
                    {"name": name, "sha256": sha}
                    for idx, (name, sha) in enumerate(zip(
                        result.new_crash_names,
                        result.new_crash_sha256,
                    ))
                    if idx < 32
                ]
                log_artifact = (
                    Path(rec.rounds_dir) / f"chunk_{result.index}.log"
                    if rec is not None else None
                )
                if log_artifact is not None and not log_artifact.is_file():
                    log_artifact = None
                chunk_evidence = record_required_task_event(
                    "longhaul_chunk",
                    {
                        "run_id": result.run_id,
                        "chunk_id": result.chunk_id,
                        "operation_id": result.operation_id,
                        "decision_evidence_id": result.decision_evidence_id,
                        "episode_id": result.episode_id,
                        "chunk_index": result.index,
                        "random_seed": (
                            (longhaul_plan.random_seed + result.index)
                            & 0x7FFFFFFF
                            if longhaul_plan.random_seed is not None else None
                        ),
                        "status": result.status,
                        "reason": result.reason[:512],
                        "log_sha256": result.log_sha256,
                        "exit_code": result.exit_code,
                        "spent_seconds": result.spent_seconds,
                        "ft_before": result.ft_before,
                        "ft_after": result.ft_after,
                        "cov_before": result.cov_before,
                        "cov_after": result.cov_after,
                        "corpus_hash_before": result.corpus_hash_before,
                        "corpus_hash_after": result.corpus_hash_after,
                        "executed_units": result.executed_units,
                        "executed_units_source": result.executed_units_source,
                        "executed_units_complete": result.executed_units_complete,
                        "execs_per_sec": result.execs_per_sec,
                        "budget_consumed_seconds": result.budget_consumed_seconds,
                        "budget_remaining_seconds": result.budget_remaining_seconds,
                        "crash_listing_status": result.crash_listing_status,
                        "crash_listing_error": result.crash_listing_error[:512],
                        "new_crash_count": len(result.new_crash_names),
                        "new_crashes_truncated": (
                            len(result.new_crash_names) > len(crash_observations)
                        ),
                        "new_crashes": crash_observations,
                        "episode_artifact_dir": (
                            str(Path(rec.rounds_dir).parent)
                            if rec is not None else None
                        ),
                        "artifact_file_refs": [{
                            "role": "episode_record",
                            "path": str(episode_manifest_path),
                            "sha256": episode_manifest_sha256,
                            "validate_inventory": True,
                        }],
                    },
                    path=log_artifact,
                )
                try:
                    restored_rec = _restore_longhaul_episode_record(
                        workspace, chunk_evidence,
                    )
                    if restored_rec != rec:
                        raise ValueError("restored episode differs from sealed record")
                    episode_records.append(restored_rec)
                except Exception as exc:
                    raise _TaskEvidencePersistenceError(
                        "completed Longhaul EpisodeRecord failed readback validation",
                    ) from exc
                if result.operation_id and result.decision_evidence_id:
                    runner_observation = result.runner_invocations
                    runner_call_count = (
                        runner_observation.get("call_count", 0)
                        if isinstance(runner_observation, dict) else 0
                    )
                    record_required_task_event(
                        "research_turn_observation",
                        {
                            "schema": "research-turn-event/2",
                            "operation_id": result.operation_id,
                            "run_id": result.run_id,
                            "round_no": result.index,
                            "requested_action": "longhaul_chunk",
                            "adapter_action": (
                                "LonghaulCampaign.execute_chunk"
                            ),
                            "actual_action": runner_observation,
                            "actual_action_status": (
                                "runner_invocations_recorded"
                                if isinstance(runner_call_count, int)
                                and runner_call_count > 0
                                else "unknown"
                            ),
                            "result_evidence_id": chunk_evidence.evidence_id,
                            "result_status": result.status,
                            "result_reason": result.reason[:512],
                            "decision_evidence_id": (
                                result.decision_evidence_id
                            ),
                        },
                    )
                longhaul_observed_results.append(result)

            interrupted_reason = ""
            try:
                longhaul_chunk_results = lh_campaign.run_campaign(
                    identity=identity,
                    checkpoint_dir=run_dir / "longhaul",
                    chunks=chunks,
                    resume=False,
                    on_chunk=_on_longhaul_chunk,
                    on_chunk_decision=_on_longhaul_chunk_decision,
                    on_chunk_start=_on_longhaul_chunk_start,
                    on_chunk_failed=_on_longhaul_chunk_failed,
                    on_checkpoint=_on_longhaul_checkpoint,
                )
            except Exception as exc:
                if (isinstance(exc, _TaskEvidencePersistenceError)
                        or (isinstance(exc, EpisodeExecutionError)
                            and exc.failure_kind == RunVerdict.CANCELLED)
                        or not longhaul_action_started
                        or not longhaul_observed_results):
                    raise
                interrupted_reason = f"longhaul_chunk_outcome_unknown:{type(exc).__name__}"
                longhaul_chunk_results = list(longhaul_observed_results)
                longhaul.update({
                    "status": "partial",
                    "execution_outcome": "unknown_or_partial",
                    "reason": interrupted_reason,
                    "preserved_completed_chunks": len(longhaul_chunk_results),
                })
                record("longhaul", longhaul)
            checkpoint_receipt_problems = (
                [] if interrupted_reason else validate_checkpoint_receipt_chain(
                    longhaul_checkpoint_receipts,
                    run_dir / "longhaul" / "longhaul_checkpoint.json",
                    expected_run_id=run_id,
                    task_evidence=evidence,
                    expected_task_id=request.task_id,
                )
            )
            if checkpoint_receipt_problems:
                raise _TaskEvidencePersistenceError(
                    "Longhaul checkpoint receipt chain validation failed: "
                    + ", ".join(checkpoint_receipt_problems),
                )
            # Build a synthetic EpisodeReport from chunk results so the
            # downstream crash-handling / seed-gate / turn-loop path
            # consumes them unchanged.  Robustness: an abnormal chunk
            # (timeout / signal / no_log / failed) is projected onto its
            # OWN RunVerdict -- never silently onto CLEAN.
            _LH_VERDICT = {
                "clean": RunVerdict.CLEAN,
                "target_crash": RunVerdict.TARGET_CRASH,
                "timeout": RunVerdict.TIMEOUT,
                "signal_exit": RunVerdict.ENV_FAILURE,
                "no_log": RunVerdict.ENV_FAILURE,
                "failed": RunVerdict.ENV_FAILURE,
                CHUNK_DEFERRED_BUDGET: RunVerdict.BUDGET_EXHAUSTED,
            }
            rounds = tuple(
                RoundResult(
                    round_index=r.index, secs=r.spent_seconds,
                    cov=r.cov_after, ft=r.ft_after,
                    initial_ft=r.ft_before,
                    executed=r.executed_units, new_units=None,
                    crashed=(r.status == "target_crash"),
                    ignore_crashes=False,
                    verdict=_LH_VERDICT.get(r.status, RunVerdict.ENV_FAILURE),
                    execution_count_source=r.executed_units_source,
                    execution_count_complete=r.executed_units_complete,
                    execs_per_sec=r.execs_per_sec,
                )
                for r in longhaul_chunk_results
                if r.status != CHUNK_DEFERRED_BUDGET
            )
            crash_records = tuple(
                CrashRecord(
                    input_name=name, round_index=r.index,
                    fault_kind=r.reason.split("|", 1)[0].strip()
                    if r.status == "target_crash" else "unknown",
                    root_cause_key=r.reason if r.status == "target_crash" else "unattributed",
                    input_sha256=sha, episode_id=r.episode_id,
                )
                for r in longhaul_chunk_results
                for name, sha in zip(r.new_crash_names, r.new_crash_sha256)
            )
            planned_total = (
                longhaul_chunk_results[-1].budget_consumed_seconds
                if longhaul_chunk_results else 0)
            deferred_chunks = [
                r for r in longhaul_chunk_results
                if r.status == CHUNK_DEFERRED_BUDGET
            ]
            attempted_chunks = [
                r for r in longhaul_chunk_results
                if r.status != CHUNK_DEFERRED_BUDGET
            ]
            successful_chunks = [
                r for r in attempted_chunks
                if r.status in ("clean", CHUNK_TARGET_CRASH)
            ]
            failed_chunks = [
                r for r in attempted_chunks
                if r.status in (
                    CHUNK_TIMEOUT, CHUNK_SIGNAL_EXIT,
                    CHUNK_NO_LOG, CHUNK_FAILED,
                )
            ]
            terminal_chunk = failed_chunks[-1] if failed_chunks else None
            observed_unit_counts = [
                r.executed_units for r in attempted_chunks
                if r.executed_units is not None
            ]
            longhaul_metrics = {
                "attempted_chunks": len(attempted_chunks),
                "deferred_chunks": len(deferred_chunks),
                "observed_fuzz_units": (
                    sum(observed_unit_counts)
                    if observed_unit_counts else None
                ),
                "fuzz_units_complete": bool(attempted_chunks)
                and len(observed_unit_counts) == len(attempted_chunks)
                and all(r.executed_units_complete for r in attempted_chunks),
                "unit_count_sources": sorted({
                    r.executed_units_source for r in attempted_chunks
                    if r.executed_units_source
                }),
            }
            failure_kind = (
                RunVerdict.ENV_FAILURE if interrupted_reason
                else RunVerdict.BUDGET_EXHAUSTED if deferred_chunks
                else RunVerdict.TIMEOUT if terminal_chunk is not None
                and terminal_chunk.status == CHUNK_TIMEOUT
                else RunVerdict.ENV_FAILURE if terminal_chunk is not None
                else None
            )
            failure_reason = (
                interrupted_reason if interrupted_reason
                else deferred_chunks[-1].reason if deferred_chunks
                else terminal_chunk.reason if terminal_chunk is not None
                else ""
            )
            episode = EpisodeReport(
                rounds=rounds,
                plateau_stop=False,
                plateau_reason=(
                    "budget_exhausted" if deferred_chunks
                    else "longhaul_chunked"
                ),
                plateau_flat_rounds=0,
                gap_ratio=0.0,
                blocker_class="none",
                crashes=crash_records,
                runner=runner.runner_name,
                coverage_status="unavailable",
                spent_seconds=sum(r.spent_seconds for r in longhaul_chunk_results),
                remaining_seconds=max(
                    0, longhaul_plan.total_seconds - planned_total),
                seed_dirs_mounted=(seed_mount,),
                seed_touched_sha256=(),
                failure_kind=failure_kind,
                failure_reason=failure_reason,
            )
            longhaul["status"] = (
                "partial" if interrupted_reason
                else "deferred_by_budget" if not attempted_chunks and deferred_chunks
                else "failed" if terminal_chunk is not None and not successful_chunks
                else "partial" if deferred_chunks or terminal_chunk is not None
                else "executed"
            )
            longhaul["execution_metrics"] = longhaul_metrics
            # Every scheduled merge and its attribution is public
            # evidence: a seed-attributed write is recorded, not hidden.
            longhaul["merges"] = list(lh_campaign.merge_history)
            longhaul["stop_reason"] = lh_campaign.stop_reason
            # Which planned chunks were shortened by the runner's
            # available wall clock, and which never started because the
            # plan budget ran out. Both are measured facts; a reader
            # must not have to infer them from a start/stop code.
            longhaul["truncated_chunks"] = list(
                getattr(lh_campaign, "truncated_chunks", []) or [])
            truncated_indices = set(longhaul["truncated_chunks"])
            longhaul["deferred_chunks"] = list(
                getattr(lh_campaign, "deferred_chunks", []) or [])
            longhaul["chunks"] = [
                {"index": r.index, "episode_id": r.episode_id,
                 "chunk_id": r.chunk_id,
                 "random_seed": (
                     (longhaul_plan.random_seed + r.index) & 0x7FFFFFFF
                     if longhaul_plan.random_seed is not None else None
                 ),
                 "log_path": r.log_path, "log_sha256": r.log_sha256,
                 "exit_code": r.exit_code,
                 "spent_seconds": r.spent_seconds, "ft": r.ft_after,
                 "executed_units": r.executed_units,
                 "executed_units_source": r.executed_units_source,
                 "executed_units_complete": r.executed_units_complete,
                 "execs_per_sec": r.execs_per_sec,
                 "status": r.status, "reason": r.reason,
                 "truncated": r.index in truncated_indices,
                 "budget_consumed_seconds": r.budget_consumed_seconds,
                 "budget_remaining_seconds": r.budget_remaining_seconds,
                 "corpus_hash_before": r.corpus_hash_before,
                 "corpus_hash_after": r.corpus_hash_after,
                 "new_crashes": list(r.new_crash_names)}
                for r in longhaul_chunk_results
            ]
            # Preserve established report fields while making the
            # formal-path boundary explicit and deterministic.
            longhaul["resumed"] = False
            longhaul["prior_planned_seconds"] = 0
        except Exception as exc:  # longhaul must not silently vanish
            logger.warning("longhaul chunked execution failed: %s", exc)
            longhaul["status"] = "failed"
            longhaul["reason"] = str(exc)
            stages["longhaul"] = longhaul
            if isinstance(exc, _TaskEvidencePersistenceError):
                # Losing the lifecycle ledger removes the basis for a
                # safe fallback action. The outer Task failure path
                # must stop the run rather than launch another Runner.
                raise
            if (
                isinstance(exc, EpisodeExecutionError)
                and exc.failure_kind == RunVerdict.CANCELLED
            ):
                longhaul["status"] = "cancelled"
                longhaul["reason"] = "task_cancelled"
                stages["longhaul"] = longhaul
                record("longhaul", longhaul)
                # Do not fall through to the short EpisodeRunner after
                # cancellation; the outer Task boundary records the
                # terminal cancellation and emits its report.
                raise
            if longhaul_action_started:
                # A chunk may have changed corpus or crash state. Its
                # exception cannot safely trigger another fuzz action.
                longhaul["execution_outcome"] = "unknown_or_partial"
                record("longhaul", longhaul)
                raise
            record("longhaul", longhaul)
            # Fall through to the short smoke block so the campaign still
            # produces ep1; the longhaul failure is recorded honestly.
            longhaul_plan = None

    if longhaul_plan is None:
        operation_id = f"op-{uuid.uuid4().hex}"
        decision = record_required_task_event(
            "research_turn_decision",
            {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": "initial_episode",
                "action": "initial_episode",
                "reason": "initial bounded EpisodeRunner execution after admission",
            },
        )
        record_required_task_event(
            "research_turn_action_started",
            {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": "initial_episode",
                "adapter_action": "EpisodeRunner.run_episodes",
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": decision.evidence_id,
            },
        )
        # Rounds start before coverage is measured, so protect the
        # measured cost of the coverage sequence here; otherwise fuzz
        # spends the budget the measurement needs and every short
        # campaign reports source coverage as deferred.
        reserve_required = (
            _COVERAGE_FRESH_RESERVE_S
            if not state.coverage_built_family
            else _COVERAGE_REUSE_RESERVE_S
        )
        if (
            execute and task_budget.available is not None
            and task_budget.available
            >= reserve_required + _COVERAGE_PROTECT_MIN_ROUND_S
        ):
            protected = runner.protect_reserve(
                _COVERAGE_RESERVE_NAME, reserve_required,
            )
            coverage_reserve_state.update({
                "status": (
                    "protected"
                    if protected >= reserve_required
                    else "insufficient_budget_to_protect"
                ),
                "requested_seconds": reserve_required,
                "protected_seconds": round(protected, 3),
                "available_before_protection_seconds": round(
                    task_budget.available, 3),
            })
            stages["coverage_budget_reserve"] = dict(
                coverage_reserve_state)
        episode_failure_kind: str | None = None
        try:
            with bind_research_operation(operation_id) as operation_capture:
                episode = _make_episode_runner(
                    already_built=already_built,
                    random_seed=research_random_seed,
                ).run_episodes(
                    budgets,
                    total_budget_s=float(request.time_budget_seconds),
                )
        except EpisodeExecutionError as exc:
            actual_action = operation_capture.snapshot()
            try:
                episode_output_refs = runner_output_manifest_refs(actual_action)
            except ValueError:
                episode_output_refs = []
            actual_action_status = (
                "runner_invocations_recorded"
                if actual_action["call_count"] else "unknown"
            )
            if exc.partial_report is not None:
                episode = exc.partial_report
                episode_failure_kind = str(exc.failure_kind)[:96]
            else:
                failure_payload: dict[str, object] = {
                    "schema": "research-turn-event/2",
                    "operation_id": operation_id,
                    "round_no": 0,
                    "requested_action": "initial_episode",
                    "adapter_action": "EpisodeRunner.run_episodes",
                    "actual_action": actual_action,
                    "actual_action_status": actual_action_status,
                    "failure_kind": f"episode_{exc.failure_kind}"[:96],
                    "decision_evidence_id": decision.evidence_id,
                }
                if episode_output_refs:
                    failure_payload["artifact_file_refs"] = episode_output_refs
                output_manifest_path = getattr(
                    exc, "output_manifest_path", None,
                )
                record_required_task_event(
                    "research_turn_action_failed",
                    failure_payload,
                    path=(
                        output_manifest_path
                        if isinstance(output_manifest_path, Path) else None
                    ),
                )
            # build_failed / target_missing / env_failure / timeout / oom are
            # recorded as their OWN verdict, never collapsed to a generic
            # failure and never treated as a 0-vuln success. Resource /
            # build / environment terminations MUST NOT confirm a bug.
            if exc.partial_report is None:
                record("build", {"status": "failed", "verdict": exc.failure_kind,
                                 "binary": binary_name, "reason": str(exc)})
                raise StageEarlyReturn(finish(reason=f"{exc.failure_kind}: {exc}", failed=True))
        except Exception as exc:
            actual_action = operation_capture.snapshot()
            try:
                failed_output_refs = runner_output_manifest_refs(actual_action)
            except ValueError:
                failed_output_refs = []
            failed_payload: dict[str, object] = {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": "initial_episode",
                "adapter_action": "EpisodeRunner.run_episodes",
                "actual_action": actual_action,
                "actual_action_status": (
                    "runner_invocations_recorded"
                    if actual_action["call_count"] else "unknown"
                ),
                "failure_kind": f"episode_{type(exc).__name__}"[:96],
                "decision_evidence_id": decision.evidence_id,
            }
            if failed_output_refs:
                failed_payload["artifact_file_refs"] = failed_output_refs
            record_required_task_event(
                "research_turn_action_failed",
                failed_payload,
            )
            raise
        else:
            actual_action = operation_capture.snapshot()

        episode_output_refs = runner_output_manifest_refs(actual_action)
        try:
            episode_artifact_refs = episode_workspace_export_refs(
                episode.artifact_exports,
            )
        except ValueError as exc:
            raise _TaskEvidencePersistenceError(
                "Episode artifact export failed identity validation",
            ) from exc

        episode_status = (
            "partial" if episode_failure_kind
            else str(episode.failure_kind or "completed")[:96]
        )
        result_evidence = record_required_task_event(
            "episode_execution_result",
            {
                "schema": "episode-execution-result/1",
                "operation_id": operation_id,
                "run_id": run_id,
                "decision_evidence_id": decision.evidence_id,
                "status": episode_status,
                "failure_kind": (
                    episode_failure_kind
                    or (str(episode.failure_kind)[:96]
                        if episode.failure_kind else None)
                ),
                "completed_round_count": len(episode.rounds),
                "crash_count": len(episode.crashes),
                "spent_seconds": max(0, int(episode.spent_seconds)),
                "remaining_seconds": max(0, int(episode.remaining_seconds)),
                "coverage_status": str(episode.coverage_status)[:64],
                "workspace_exports_status": (
                    "complete" if episode_artifact_refs
                    else "failed" if episode.artifact_export_error
                    else "unavailable"
                ),
                **({"workspace_exports": episode_artifact_refs}
                   if episode_artifact_refs else {}),
                **({"workspace_export_error": episode.artifact_export_error}
                   if episode.artifact_export_error else {}),
                **({"artifact_file_refs": episode_output_refs}
                   if episode_output_refs else {}),
            },
        )
        record_required_task_event(
            "research_turn_observation",
            {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": "initial_episode",
                "adapter_action": "EpisodeRunner.run_episodes",
                "actual_action": actual_action,
                "actual_action_status": (
                    "runner_invocations_recorded"
                    if actual_action["call_count"] else "unknown"
                ),
                "decision_evidence_id": decision.evidence_id,
                "result_evidence_id": result_evidence.evidence_id,
                "result_status": episode_status,
            },
        )
        if (
            cancel_event.is_set()
            or episode_failure_kind == RunVerdict.CANCELLED
            or episode.failure_kind == RunVerdict.CANCELLED
        ):
            if not cancel_event.is_set():
                stages["cancellation"] = {
                    "status": "cancelled",
                    "active_task_resources_stopped": True,
                    "source": "episode_runner",
                }
                record("cancellation", stages["cancellation"])
            raise StageEarlyReturn(finish(
                reason=(
                    "cancelled: initial EpisodeRunner action stopped"
                ),
                failed=True,
            ))
    executed = state.executed or bool(episode.rounds)
    state.executed = executed
    # R2/P0-B: capture ep1 (the first, authoritative episode block) so a
    # later harness improvement can neither delete its findings nor replace
    # them with ep2.  ep1's artifacts are sealed before any improvement.
    ep1 = episode
    ep1_version = active_version

    def _seal_block(ep: EpisodeReport, kind: str, version: int,
                    *, log_pattern: str = "round",
                    operation_id: str | None = None,
                    result_evidence_id: str | None = None,
                    observation_status: str | None = None,
                    observation_failure_kind: str | None = None) -> None:
        """Seal the just-finished block's active rounds/crashes into its
        own EpisodeRecord BEFORE the next block overwrites them."""
        if (not ep.rounds and not ep.crashes
                and ep.failure_kind == RunVerdict.BUDGET_EXHAUSTED):
            # No runner action completed, so there are no episode
            # artifacts to seal. The deferred decision remains in the
            # campaign and episodes summaries.
            return
        state.action_seq += 1
        attempt = next_attempt_id(workspace / ".identities")
        episode_id = new_episode_id()
        rounds_source = workspace / "rounds"
        crashes_source = workspace / "crashes"
        if getattr(runner, "supports_workspace_exports", False):
            readback_root = (
                f".vulnagent-host-readback/episodes/{episode_id}"
            )
            try:
                readback = _run_recorded_runner_action(
                    action="episode_artifact_readback",
                    adapter_action="Discovery.export_episode_artifacts",
                    command=(
                        "mkdir -p /workspace/rounds /workspace/crashes"
                    ),
                    timeout_s=120,
                    result_stage="episode_artifact_readback_result",
                    result_schema="episode-artifact-readback/1",
                    decision_reason=(
                        "copy completed Episode artifacts into a host-readable, "
                        "identity-bound workspace view before sealing"
                    ),
                    workspace_exports={
                        "/workspace/rounds": f"{readback_root}/rounds",
                        "/workspace/crashes": f"{readback_root}/crashes",
                    },
                )
                exported = {
                    str(item.get("container_path")): item
                    for item in getattr(readback, "workspace_exports", ())
                    if isinstance(item, dict)
                }
                if set(exported) != {
                    "/workspace/rounds", "/workspace/crashes",
                }:
                    raise ValueError(
                        "Runner did not return both Episode artifact exports"
                    )
                rounds_source = workspace / str(
                    exported["/workspace/rounds"]["workspace_path"]
                )
                crashes_source = workspace / str(
                    exported["/workspace/crashes"]["workspace_path"]
                )
            except RequiredEvidencePersistenceError:
                raise
            except Exception as exc:
                raise _TaskEvidencePersistenceError(
                    "completed Episode artifacts could not be copied and sealed"
                ) from exc
        # Measure (or reuse) the BuildRecord for this block's version so
        # the record references the SAME build identity as every later
        # consumer -- binary sha + materials, not a compile-log tail.
        try:
            brec = _measure_build_identity(version)
        except Exception:  # pragma: no cover - defensive
            brec = build_records.get(version)
        hdir = Path(harness_versions.get(version, {}).get("dir", ""))
        hfiles: dict = {}
        if hdir.is_dir():
            hfiles = {p.name: sha256_hex(p)
                      for p in sorted(hdir.iterdir()) if p.is_file()}
        rec = _seal_episode_record(
            workspace,
            episode_id=episode_id,
            attempt_id=attempt,
            kind=kind, action_seq=state.action_seq,
            harness_version=version,
            build_id=build_records.get(version).build_id
            if version in build_records else _build_id_of(version),
            log_name_pattern=log_pattern,
            crashes=ep.crashes,
            verdict=(ep.failure_kind or (
                RunVerdict.TARGET_CRASH if ep.crashes else RunVerdict.CLEAN
            )),
            spent_seconds=float(ep.spent_seconds),
            coverage_status=ep.coverage_status,
            harness_dir=str(hdir) if str(hdir) else "",
            harness_files_sha256=hfiles,
            binary_sha256=brec.binary_sha256 if brec else "",
            build_command=brec.build_command if brec else "",
            source_snapshot_id=brec.source_snapshot_id if brec else "",
            rounds_source=rounds_source,
            crashes_source=crashes_source,
        )
        try:
            episode_manifest_path, episode_manifest_sha256 = (
                _write_episode_record_manifest(
                    workspace,
                    record=rec,
                    task_id=request.task_id,
                    run_id=run_id,
                    target_id=request.target_id,
                    observation={
                        "status": observation_status or (
                            "partial" if ep.failure_kind else
                            str(ep.failure_kind or "completed")[:96]
                        ),
                        "failure_kind": (
                            observation_failure_kind[:96]
                            if observation_failure_kind else
                            str(ep.failure_kind)[:96]
                            if ep.failure_kind else None
                        ),
                        "round_count": len(ep.rounds),
                        "crash_count": len(ep.crashes),
                        "spent_seconds": max(0, int(ep.spent_seconds)),
                        "remaining_seconds": max(0, int(ep.remaining_seconds)),
                        "coverage_status": str(ep.coverage_status)[:64],
                        "rounds": [
                            asdict(round_result) for round_result in ep.rounds
                        ],
                        **({"operation_id": operation_id}
                           if operation_id is not None else {}),
                        **({"result_evidence_id": result_evidence_id}
                           if result_evidence_id is not None else {}),
                    },
                )
            )
            record_data: dict[str, object] = {
                "schema": "episode-record-evidence/1",
                "run_id": run_id,
                "target_id": request.target_id,
                "episode_id": rec.episode_id,
                "action_seq": rec.action_seq,
                "kind": rec.kind,
                "record_sha256": episode_manifest_sha256,
                "artifact_file_refs": [{
                    "role": "episode_record",
                    "path": str(episode_manifest_path),
                    "sha256": episode_manifest_sha256,
                    "validate_inventory": True,
                }],
            }
            if operation_id is not None:
                record_data["operation_id"] = operation_id
            if result_evidence_id is not None:
                record_data["result_evidence_id"] = result_evidence_id
            record_required_task_event(
                "episode_record",
                record_data,
            )
        except Exception as exc:
            raise _TaskEvidencePersistenceError(
                "completed EpisodeRecord could not be durably manifested",
            ) from exc
        episode_records.append(rec)

    # Seal ep1 immediately: a later improvement/probe/fuzz block must
    # never be able to overwrite ep1's logs before the hand-off reads
    # them.  EXCEPT when longhaul executed: there ``ep1`` is the
    # SYNTHETIC aggregate of every chunk, and each chunk was already
    # sealed on the spot by _on_longhaul_chunk.  Guide 3.B: the
    # aggregated chunk logs must NOT be re-registered as "initial".
    longhaul_executed = any(
        result.status != CHUNK_DEFERRED_BUDGET
        for result in longhaul_chunk_results
    )
    if longhaul_executed:
        logger.info("longhaul executed: %d chunk(s) already sealed as "
                    "their own EpisodeRecords; skipping synthetic "
                    "aggregate seal", len(longhaul_chunk_results))
    else:
        _seal_block(
            ep1, "initial", ep1_version,
            operation_id=(operation_id if longhaul_plan is None else None),
            result_evidence_id=(
                result_evidence.evidence_id
                if longhaul_plan is None else None
            ),
            observation_status=(
                episode_status if longhaul_plan is None else None
            ),
            observation_failure_kind=(
                episode_failure_kind or (
                    str(ep1.failure_kind) if ep1.failure_kind else None
                ) if longhaul_plan is None else None
            ),
        )
    # Container commands are charged individually by the shared
    # deadline adapter; EpisodeReport.spent_seconds remains the fuzz
    # schedule's measurement, not a second ledger booking.
    stages["build"] = {
        "ok": episode.failure_kind is None,
        "status": "built" if episode.failure_kind is None else "partial_failed",
        "binary": binary_name, "cov_binary": cov_binary_name,
        "failure_kind": episode.failure_kind,
        "failure_reason": episode.failure_reason,
    }
    record("build", stages["build"])

    # --- Stage B4: SeedScheduler real-consumption demonstration.
    # We build SeedRecords from the ACTUAL episode round history (ft =
    # feature count = coverage_delta per round), run the deterministic
    # scheduler, and record promote/keep/retire/minimize decisions with
    # reasons. This is traceable decision output.
    #
    # HONEST PROTOTYPE LABEL (AGENTS.md / task B4): libFuzzer manages its
    # OWN internal input-energy queue; we cannot yet rewrite which input
    # libFuzzer picks per round -- we can only hand it the on-disk corpus.
    # The scheduler decisions below are recorded for evidence and a
    # before/after input-selection comparison, but they do NOT yet drive
    # the live fuzz loop. Therefore this stage is explicitly `prototype`,
    # NOT production, until a custom fuzz loop or a corpus-pre-stage
    # enforces the decisions.
    try:
        from vulnagent.research.seed_scheduler import (
            SeedRecord, SeedScheduler,
        )
        prev_ft = 0
        sched_records: list[SeedRecord] = []
        for i, rnd in enumerate(episode.rounds):
            ft = rnd.ft if rnd.ft is not None else 0
            delta = max(0, ft - prev_ft)
            sched_records.append(SeedRecord(
                input_hash=f"round-{rnd.round_index}",
                coverage_delta=delta,
                exec_us=max(1, rnd.secs * 1_000_000),
                age_rounds=len(episode.rounds) - i,
                round_added=i,
                has_crash=rnd.crashed,
                mutation_method="episode_round",
            ))
            prev_ft = ft
        decisions = SeedScheduler().schedule(sched_records)
        promote = [d.input_hash for d in decisions if d.action == "promote"]
        retire = [d.input_hash for d in decisions if d.action == "retire"]
        sched_stage = {
            "status": "prototype",
            "note": ("decisions recorded for evidence; not yet enforced on "
                     "libFuzzer's internal input-energy queue. Real "
                     "consumer requires a custom fuzz loop."),
            "fields_read": ["coverage_delta", "exec_us", "age_rounds",
                            "has_crash", "round_added"],
            "budget_source": "episode.rounds (ft series, secs)",
            "rounds_consumed": len(sched_records),
            "promote": promote,
            "retire": retire,
            "decisions": [
                {"input": d.input_hash, "action": d.action,
                 "score": round(d.score, 3), "reasons": list(d.reasons)}
                for d in decisions
            ],
            # before/after comparison: default corpus order is the round
            # order; the promoted set is the scheduler's proposed next-round
            # input emphasis.
            "before_input_order": [r.input_hash for r in sched_records],
            "after_proposed_priority": promote,
        }
        stages["seed_scheduler"] = sched_stage
        record("seed_scheduler", sched_stage)
    except Exception as exc:  # scheduler must never kill the campaign
        logger.warning("seed_scheduler prototype run failed: %s", exc)
        stages["seed_scheduler"] = {"status": "prototype",
                                   "error": str(exc)}

    # R3 / P0-C: the no-model / template-degraded path builds the harness
    # INSIDE run_episodes, so the pre-episodes W1 smoke + blocking-
    # diagnostics gate never ran.  Run the SAME legality checks here on
    # the built binary so EVERY generation path (lifecycle template / LLM
    # / no-model fallback / compile repair) is held to the same bar.  A
    # smoke that cannot run is recorded with a STRUCTURED reason, never
    # silently left SMOKE_UNKNOWN.
    if (
        not already_built and not client.is_available()[0]
        and episode.failure_kind is None
    ):
        smoke_rc: int | None = None
        smoke_units: int | None = None
        smoke_log = ""
        smoke_unavailable_reason = ""
        smoke_operation_id = f"op-{uuid.uuid4().hex}"
        smoke_decision = record_required_task_event(
            "research_turn_decision",
            {
                "schema": "research-turn-event/2",
                "operation_id": smoke_operation_id,
                "round_no": 0,
                "requested_action": "harness_smoke",
                "action": "harness_smoke",
                "reason": (
                    "validate the no-model harness on the isolated bootstrap seed"
                ),
                "gate_path": "no_model_post_episodes",
            },
        )
        record_required_task_event(
            "research_turn_action_started",
            {
                "schema": "research-turn-event/2",
                "operation_id": smoke_operation_id,
                "round_no": 0,
                "requested_action": "harness_smoke",
                "adapter_action": "Discovery.run_harness_smoke",
                "gate_path": "no_model_post_episodes",
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": smoke_decision.evidence_id,
            },
        )
        smoke_action_failed = False
        smoke_output: dict[str, object] = {"status": "not_measured"}
        try:
            with bind_research_operation(smoke_operation_id) as smoke_capture:
                smoke_res = runner.run_shell(
                    f'/workspace/build/{binary_name} /workspace/corpus/bootstrap '
                    f'-runs=1 -max_len=4096',
                    timeout_s=90,
                )
            smoke_log = (smoke_res.stdout or "") + (smoke_res.stderr or "")
            smoke_rc = smoke_res.returncode
            smoke_units = _parse_libfuzzer_units(smoke_log)
            smoke_output = _smoke_output_assessment(
                smoke_log,
                harness_path.read_text(
                    encoding="utf-8", errors="replace",
                ),
            )
            smoke_state = classify_smoke(
                smoke_log,
                executed_units=smoke_units if smoke_units is not None else 0,
                exit_code=smoke_rc,
            )
            if smoke_output["status"] == "quota_exceeded":
                smoke_state = "smoke_output_quota_exceeded"
        except Exception as exc:
            smoke_action_failed = True
            smoke_unavailable_reason = f"no-model smoke run failed: {exc}"
            smoke_state = SMOKE_UNKNOWN
            smoke_actual_action = smoke_capture.snapshot()
            record_required_task_event(
                "research_turn_action_failed",
                {
                    "schema": "research-turn-event/2",
                    "operation_id": smoke_operation_id,
                    "round_no": 0,
                    "requested_action": "harness_smoke",
                    "adapter_action": "Discovery.run_harness_smoke",
                    "gate_path": "no_model_post_episodes",
                    "actual_action": smoke_actual_action,
                    "actual_action_status": (
                        "runner_invocations_recorded"
                        if smoke_actual_action["call_count"] else "unknown"
                    ),
                    "artifact_file_refs": runner_output_manifest_refs(
                        smoke_actual_action,
                    ),
                    "failure_kind": (
                        f"no_model_harness_smoke_{type(exc).__name__}"
                    )[:96],
                    "decision_evidence_id": smoke_decision.evidence_id,
                },
            )
            logger.warning("no-model smoke run failed: %s", exc)
            if cancel_event.is_set():
                raise
        else:
            smoke_actual_action = smoke_capture.snapshot()
        if not smoke_action_failed:
            smoke_result_evidence = record_required_task_event(
                "harness_smoke_result",
                {
                    "schema": "harness-smoke-result/1",
                    "operation_id": smoke_operation_id,
                    "run_id": run_id,
                    "decision_evidence_id": smoke_decision.evidence_id,
                    "gate_path": "no_model_post_episodes",
                    "status": str(smoke_state)[:96],
                    "exit_code": smoke_rc,
                    "executed_units": smoke_units,
                    "output_quota": smoke_output,
                    "artifact_file_refs": runner_output_manifest_refs(
                        smoke_actual_action,
                    ),
                },
            )
            record_required_task_event(
                "research_turn_observation",
                {
                    "schema": "research-turn-event/2",
                    "operation_id": smoke_operation_id,
                    "round_no": 0,
                    "requested_action": "harness_smoke",
                    "adapter_action": "Discovery.run_harness_smoke",
                    "gate_path": "no_model_post_episodes",
                    "actual_action": smoke_actual_action,
                    "actual_action_status": (
                        "runner_invocations_recorded"
                        if smoke_actual_action["call_count"] else "unknown"
                    ),
                    "decision_evidence_id": smoke_decision.evidence_id,
                    "result_evidence_id": smoke_result_evidence.evidence_id,
                    "result_status": str(smoke_state)[:96],
                },
            )
        # Recompute blocking diagnostics from whatever build log we can
        # read back from disk (the no-model path built inside episodes).
        try:
            build_log_disk = workspace / f"build-v{active_version}.log"
            if build_log_disk.is_file():
                build_log_text = build_log_disk.read_text(
                    encoding="utf-8", errors="replace")
        except OSError:
            pass
        bad_harness_diags = blocking_harness_diagnostics(
            build_log_text, f"{spec.name}_fuzzer.c")
        if smoke_output["status"] == "quota_exceeded":
            bad_harness_diags.append(
                _smoke_output_diagnostic(smoke_output))
        stages["harness_validity"] = {
            "build_valid": harness_validity.build_valid,
            "preconditions_ok": harness_validity.preconditions_ok,
            "input_reached_entry": harness_validity.input_reached_entry,
            "input_reach_state": harness_validity.input_reach_state,
            "type_origin": harness_validity.type_origin,
            "lifecycle_profile": harness_validity.lifecycle_profile,
            "reasons": list(harness_validity.reasons),
            "blocking_harness_diagnostics": bad_harness_diags,
            "smoke": smoke_state,
            "smoke_exit_code": smoke_rc,
            "smoke_executed_units": smoke_units,
            "smoke_output": smoke_output,
            "smoke_tail_display": (smoke_log or "")[-2048:],
            "gate_path": "no_model_post_episodes",
            "smoke_unavailable_reason": smoke_unavailable_reason,
        }
        record("harness_validity", stages["harness_validity"])

    # --- Closed loop (4): seed-value gate on round-0 ft ---
    # W4.3: the gate compares the SAME build / existing corpus baseline
    # (round-0 ft) against the accumulated ft, not a fixed baseline=0.
    # baseline=0 could never measure a real seed gain.
    round0_ft = episode.rounds[0].ft if episode.rounds else None
    running_ft = episode.rounds[-1].ft if episode.rounds else None
    seed_gate = gate_seed_value(baseline_ft=round0_ft, probe_ft=running_ft)
    stages["seed_gate"] = {
        "status": seed_gate.reason, "detail": seed_gate.detail,
        "baseline_ft": round0_ft, "probe_ft": running_ft,
        "comparison": "same_build_same_budget_existing_corpus",
    }
    # E: a no-gain outcome is remembered against this target identity so a
    # later round / rerun does not repeat the dead-end. Budget / env
    # failures are inconclusive, NOT refuted hypotheses.
    # R6: use the REAL CampaignSession.remember_failure contract
    # (sink, cwe, reason, *, target/source_hash/harness_hash/config).
    # The old call used non-existent kind=/detail= kwargs and raised
    # TypeError, which was swallowed to a warning -- so the negative
    # memory was never actually written and no later turn read it.
    negative_memory_notes: list[str] = []
    if not getattr(seed_gate, "accepted", True):
        try:
            # Stage C6: remember the failure under the five-key identity.
            # The ep1 seed-gate no-gain binds the initial corpus digest
            # (not an individual probe seed); a later probe runs its own
            # seed identity and is NOT over-blocked by this record.
            session.remember_failure(
                "seed_corpus", "",
                f"seed gate {seed_gate.reason}: {seed_gate.detail}",
                target=spec.name,
                source_hash=str(spec.source_snapshot_id or ""),
                harness_hash=harness_versions[active_version]["harness_sha256"],
                seed_hash=session.store.digest(),
                action_type="initial_seed_gate",
                failure_category="seed_gate_no_gain",
            )
            negative_memory_notes.append("seed_no_coverage_gain")
        except Exception as exc:
            logger.warning("negative memory write failed: %s", exc)

    # --- Closed loop (2a): coverage-adaptive strategy decision ---
    # Use coverage_adapt.decide_strategy (the deterministic policy) to
    # decide whether the campaign is stalled before asking the LLM to
    # rewrite the harness. Without this call the policy module was an
    # orphan never imported by production code.
    strat_decision = None
    if client.is_available()[0] and episode.rounds:
        fts = [r.ft for r in episode.rounds if r.ft is not None]
        if len(fts) >= 2:
            strat_decision = decide_strategy(fts[0], fts[-1])
            stages["coverage_adapt"] = {
                "prev_ft": fts[0], "current_ft": fts[-1],
                "should_switch_mutator": strat_decision.should_switch_mutator,
                "reason": strat_decision.reason,
            }

    # --- W4/W3: three-layer coverage + shared corpus bookkeeping ---
    # Computed BEFORE the turn loop so each observation can carry the
    # real target_effectively_tested flag.
    # G1 static-reachability semantics: a function that merely
    # ENCLOSES a dangerous call, or a declared entry, is NOT proof of
    # an entry->callsite path.  Only call_sites with a resolved
    # entry_to_callsite_path count as statically reachable.  When no
    # resolved path exists, static_reachable is unknown (empty set) --
    # the declared entries and enclosing functions are kept as
    # declared/candidate facts, not as a reachable denominator.
    _resolved_reachable = {
        ref.enclosing_function
        for ref in program_index.call_sites
        if getattr(ref, "path_resolved", False) and ref.enclosing_function
    }
    static_reachable_names: set[str] = set(_resolved_reachable)
    declared_entry_names = set(program_index.entry_api_names or ())
    # Record the declared/candidate facts separately for stages /
    # hypotheses; they must not inflate the static-reachable denominator.
    stages["static_reachability"] = {
        "static_reachable": sorted(static_reachable_names),
        "declared_entries": sorted(declared_entry_names),
        "candidate_enclosing_functions": sorted({
            ref.enclosing_function for ref in program_index.call_sites
            if ref.enclosing_function
        }),
        "path_resolved_count": sum(
            1 for ref in program_index.call_sites
            if getattr(ref, "path_resolved", False)
        ),
        "total_call_sites": len(program_index.call_sites),
    }
    harness_file_name = f"{spec.name}_fuzzer.c"

    def _layers_from_coverage(cov_blob: dict):
        return recompute_round_layers(
            cov_blob,
            static_reachable=static_reachable_names,
            harness_file_names=frozenset({harness_file_name}),
            target_file_roots=frozenset({"src/"}),
            expected_identity=state.coverage_expected_identity,
        )

    def _coverage_observed_detail(cov_blob: dict) -> list[dict] | None:
        detail = cov_blob.get("observed_detail") if isinstance(cov_blob, dict) else None
        return [item for item in detail if isinstance(item, dict)] if isinstance(
            detail, list,
        ) else None

    if episode.failure_kind:
        cov_blob = {"status": "unavailable", "reason": "episode_execution_stopped"}
    else:
        try:
            cov_blob = json.loads(provider() or "{}")
        except Exception:
            cov_blob = {}
    layers = _layers_from_coverage(cov_blob)
    coverage_observed_detail = _coverage_observed_detail(cov_blob)
    stages["coverage_layers"] = layers.to_dict()
    stages["coverage_layers_initial"] = layers.to_dict()
    record("coverage_layers_initial", stages["coverage_layers_initial"])

    # Shared corpus: load the libFuzzer-produced units into the
    # accumulating CampaignSession store (dedup by sha256, parent =
    # bootstrap). Accepted units become the next round's mutation
    # parents, so a seed can be traced parent -> gate -> store -> next use.
    bootstrap_path = workspace / "corpus" / "bootstrap"
    parent_hash = ""
    if bootstrap_path.is_file():
        parent_hash = hashlib.sha256(bootstrap_path.read_bytes()).hexdigest()
    accepted_seeds = 0
    corpus_dir = workspace / "corpus"
    if corpus_dir.is_dir():
        for unit in sorted(corpus_dir.iterdir()):
            if not unit.is_file() or unit.name == "bootstrap":
                continue
            try:
                data = unit.read_bytes()
            except OSError:
                continue
            if session.store.add_candidate(
                data, parent_hash=parent_hash or None, round_no=1,
                productive=True, coverage_after=frozenset(),
            ):
                accepted_seeds += 1
    stages["shared_corpus"] = {
        "inputs": len(session.store),
        "accepted_new_units": accepted_seeds,
        "digest": session.store.digest(),
    }

    _phase_locals = locals()
    if "_coverage_observed_detail" in _phase_locals: state.vars["_coverage_observed_detail"] = _phase_locals["_coverage_observed_detail"]
    if "_layers_from_coverage" in _phase_locals: state.vars["_layers_from_coverage"] = _phase_locals["_layers_from_coverage"]
    if "_seal_block" in _phase_locals: state.vars["_seal_block"] = _phase_locals["_seal_block"]
    if "bad_harness_diags" in _phase_locals: state.vars["bad_harness_diags"] = _phase_locals["bad_harness_diags"]
    if "corpus_dir" in _phase_locals: state.vars["corpus_dir"] = _phase_locals["corpus_dir"]
    if "coverage_observed_detail" in _phase_locals: state.vars["coverage_observed_detail"] = _phase_locals["coverage_observed_detail"]
    if "episode" in _phase_locals: state.vars["episode"] = _phase_locals["episode"]
    if "layers" in _phase_locals: state.vars["layers"] = _phase_locals["layers"]
    if "negative_memory_notes" in _phase_locals: state.vars["negative_memory_notes"] = _phase_locals["negative_memory_notes"]
    if "parent_hash" in _phase_locals: state.vars["parent_hash"] = _phase_locals["parent_hash"]
    if "smoke_state" in _phase_locals: state.vars["smoke_state"] = _phase_locals["smoke_state"]
    if "static_reachable_names" in _phase_locals: state.vars["static_reachable_names"] = _phase_locals["static_reachable_names"]
