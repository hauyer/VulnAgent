"""Project preparation/execution adapter for the canonical FuzzEngine port.

This module owns no Task lifecycle, verification decision or report. Both the
CLI and API use the existing Orchestrator and receive the same public records.
Execution phases live in dedicated stage modules under ``automation/stages/``;
this module owns the public ``AutomationDiscoveryEngine`` contract and top-level
stage orchestration.
"""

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
    _FUZZ_RESULT_CHECKPOINT_MAX_BYTES,
    _FUZZ_RESULT_CHECKPOINT_SCHEMA,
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
    _WRAPPED_PROVIDER_CATEGORY_RE,
    _compare_harness_pair_throughput,
    _episode_file_inventory,
    _episode_record_payload,
    _extract_stack_frames,
    _harness_pair_execution_metrics,
    _is_libfuzzer_focus_function_rejection,
    _legal_sample_specs_from_metadata,
    _materialize_container_harness,
    _minimum_research_action_budget_s,
    _normalized_source_path,
    _osv_http_post,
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
    _write_harness_manifest,
    _write_harness_snapshot,
    _write_longhaul_episode_manifest,
)
from vulnagent.automation.discovery_resume import DiscoveryResumeMixin
from vulnagent.automation.stages.build_and_smoke import run_build_and_smoke_phase
from vulnagent.automation.stages.campaign_execution import run_campaign_execution_phase
from vulnagent.automation.stages.crash_handoff import run_crash_handoff_phase
from vulnagent.automation.stages.preparation import run_preparation_phase
from vulnagent.automation.stages.research_turns import run_research_turns_phase
from vulnagent.automation.stages.runtime_state import (
    DiscoveryRunState,
    StageEarlyReturn,
)


def _taint_context_for_location(
    summary: TaintSummary | None,
    *,
    file: str,
    line: int,
    type_origin: str = "",
    harness_validated: bool = True,
) -> dict[str, object] | None:
    """Return path-backed taint context for a candidate location, or ``None``.

    Association is by the sink callsite's own ``file:line``. A candidate that
    cannot be tied to a concrete sink callsite gets no context (never a
    fabricated one); ``budget_exhausted`` / ``unknown`` summaries are not paths.

    E2/E3: the *annotation* confidence is capped (``min``) when
    ``type_origin=undetermined`` or the harness was not validated. The
    underlying path/status are untouched; this is the same information, only
    rated no higher than ``low``.
    """
    if summary is None or summary.status != "path_found" or not file or not line:
        return None
    target = _normalized_source_path(file)
    if not target:
        return None
    matches = []
    for taint_path in summary.paths:
        sink_file = _normalized_source_path(taint_path.sink.file)
        if taint_path.sink.line != line:
            continue
        if (
            sink_file == target
            or sink_file.endswith("/" + target)
            or target.endswith("/" + sink_file)
        ):
            matches.append(taint_path)
    if not matches:
        return None
    best = min(matches, key=lambda item: (
        SINK_TIER_ORDER.index(item.sink.tier)
        if item.sink.tier in SINK_TIER_ORDER else len(SINK_TIER_ORDER),
        item.path_len,
        item.path_id,
    ))
    return {
        "taint_status": "path_found",
        "path_id": best.path_id,
        "callsite_id": best.sink.callsite_id,
        "source_kind": best.source.kind,
        "sink_tier": best.sink.tier,
        "sink_subtype": best.sink.subtype,
        "confidence": cap_taint_confidence(
            best.confidence,
            type_origin=type_origin,
            harness_validated=harness_validated,
        ),
    }




def _observation_target_direction_order(
    metadata: dict[str, object],
) -> tuple[tuple[str, ...] | None, dict[str, object] | None]:
    """Translate one observation target into an existing direction branch.

    The observation loop publishes its ``next_target`` as
    ``observation_target`` so a later round can change strategy.  Only
    branches that already exist in this engine are selected here: reordering
    the focused-libarchive direction probes, which decides the seed corpus
    mounted for execution.  Anything the planner asks for that has no
    existing branch is degraded explicitly and recorded, never silently
    replaced by the default order.

    ``(None, None)`` means the request carried no target at all, so callers
    add no new stage and keep the legacy order unchanged.
    """
    if "observation_target" not in metadata:
        return None, None
    target = metadata.get("observation_target")
    base = tuple(AUTONOMOUS_DIRECTIONS)
    record: dict[str, object] = {
        "applied": False,
        "reason": "observation_target_malformed",
        "base_order": list(base),
    }
    if not isinstance(target, dict):
        return None, record

    action = target.get("action")
    action_name = action if isinstance(action, str) else ""
    target_id = str(target.get("target_id") or "")
    source_ids = [
        str(item) for item in target.get("source_observation_ids") or ()
        if isinstance(item, str) and item
    ]
    record.update({
        "target_id": target_id,
        "gap_kind": str(target.get("gap_kind") or ""),
        "action": action_name,
        "evidence_refs": {
            "target_id": target_id,
            "source_observation_ids": source_ids,
        },
    })

    if action_name not in _FUZZ_TARGET_ACTIONS:
        record["reason"] = f"unsupported_action:{action_name or 'missing'}"
        return None, record

    parameters = target.get("parameters")
    delta = parameters.get("strategy_delta") if isinstance(parameters, dict) else None
    if not isinstance(delta, dict) or not delta:
        record["reason"] = "strategy_delta_absent"
        return None, record

    excluded = delta.get("preferred_direction_exclude")
    if isinstance(excluded, (list, tuple)):
        names = {str(item) for item in excluded if isinstance(item, str)}
        mapped = tuple(direction for direction in base if direction in names)
        if mapped:
            order = (
                tuple(direction for direction in base if direction not in names)
                + mapped
            )
            record.update({
                "applied": True,
                "reason": "preferred_direction_exclude",
                "preferred_direction_order": list(order),
                "excluded_directions": list(mapped),
            })
            return order, record
        record["reason"] = "preferred_direction_exclude_not_directions"
        record["unmapped_exclude"] = sorted(names)[:16]
        return None, record

    if delta.get("mutation_strategy") == "rotate":
        order = base[1:] + base[:1]
        record.update({
            "applied": True,
            "reason": "mutation_strategy_rotate",
            "preferred_direction_order": list(order),
        })
        return order, record

    record["reason"] = "strategy_delta_unsupported"
    record["strategy_delta_keys"] = sorted(str(key) for key in delta)
    return None, record


class AutomationDiscoveryEngine(DiscoveryResumeMixin, FuzzEngine):
    __checkpoint_transient_fields__ = (
        "_cancel_lock", "_cancel_events", "_active_runners",
    )
    resource_recovery_contract = "owned-container-marker-recovery/1"

    def __init__(self, *, workspace_root: Path, fallback: FuzzEngine,
                 llm: BaseLLM | None = None,
                 critic_llm: BaseLLM | None = None,
                 fact_extractor_llm: BaseLLM | None = None,
                 critic_enabled: bool = False,
                 model_policy: ModelPolicy | None = None,
                 runner_factory: Callable[[Path, str], ContainerRunner] | None = None,
                 verifier=None,
                 research_memory: ResearchMemoryRepository | None = None,
                 memo_cache: ResearchMemoCache | None = None,
                 model_call_recorder: ModelCallRecorder | None = None) -> None:
        self.workspace_root = Path(workspace_root)
        # _discover durably records model_policy before target ingestion,
        # model generation, builds, or Runner I/O. Orchestrator may replay this
        # exact first-Evidence boundary only when the run workspace is absent
        # or empty; later unknown outcomes remain non-replayable.
        self.pre_execution_recovery_contract = SAFE_PRE_EXECUTION_REPLAY_CONTRACT
        self.fallback = fallback
        self.llm = llm
        self.critic_llm = critic_llm
        self.fact_extractor_llm = fact_extractor_llm
        self.critic_enabled = critic_enabled
        self.model_policy = model_policy or ModelPolicy()
        self.runner_factory = runner_factory or (
            lambda workspace, image: SubprocessDockerRunner(workspace, image=image)
        )
        #: Optional verification-layer verifier. When injected AND a crash AND a
        #: fixed source tree are present, discovery hands the identity-bound
        #: candidate over for the independent vuln-vs-fixed replay immediately
        #: after the episodes. Status writes stay inside the verifier; discovery
        #: never promotes a candidate to CONFIRMED itself.
        self.verifier = verifier
        self._research_memory = research_memory
        self._memo_cache = memo_cache
        self.model_call_recorder = model_call_recorder or ModelCallRecorder()
        self._cancel_lock = threading.Lock()
        self._cancel_events: dict[str, threading.Event] = {}
        self._active_runners: dict[str, TaskBudgetedContainerRunner] = {}


    def bind_research_memory(self, memory: ResearchMemoryRepository) -> None:
        """Bind the shared repository-backed memory adapter at composition time."""
        self._research_memory = memory

    def bind_model_policy(self, policy: ModelPolicy) -> None:
        """Bind the bootstrap-owned purpose policy before Tasks are accepted."""
        self.model_policy = policy

    def bind_primary_llm(self, llm: BaseLLM) -> None:
        """Bind the composition-root primary model before Tasks are accepted."""
        self.llm = llm

    def bind_model_helpers(
        self, *, critic: BaseLLM | None, fact_extractor: BaseLLM | None,
        critic_enabled: bool = False,
    ) -> None:
        """Bind optional local helpers from the single bootstrap composition root."""
        self.critic_llm = critic
        self.fact_extractor_llm = fact_extractor
        self.critic_enabled = critic_enabled

    async def run(self, request: FuzzRequest) -> FuzzResult:
        """Discover only; confirmation remains in the existing verification stage."""
        if request.metadata.get("analysis_mode") != "research":
            return await self.fallback.run(request)
        loop = asyncio.get_running_loop()
        cancel_event = threading.Event()
        with self._cancel_lock:
            if request.task_id in self._cancel_events:
                raise RuntimeError(f"research task already active: {request.task_id}")
            self._cancel_events[request.task_id] = cancel_event
        worker = asyncio.create_task(
            asyncio.to_thread(self._discover, request, loop, cancel_event)
        )
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            # Cancelling an asyncio wrapper does not stop its worker thread.
            # Signal the registered execution adapter and wait for its bounded
            # cleanup. Return the structured failed result so FuzzAgent and the
            # Orchestrator can persist partial Evidence and reach a terminal
            # Task state; cancellation must not discard the worker's result.
            self.cancel_task(request.task_id)
            try:
                result = await asyncio.shield(worker)
            except Exception as exc:
                logger.info("cancelled discovery worker finished with: %s", exc)
                raise
            return result
        finally:
            with self._cancel_lock:
                self._cancel_events.pop(request.task_id, None)
                self._active_runners.pop(request.task_id, None)

    def cancel_task(self, task_id: str) -> bool:
        """Stop active research execution for one Task, if it is running."""
        with self._cancel_lock:
            event = self._cancel_events.get(task_id)
            runner = self._active_runners.get(task_id)
            if event is None:
                return False
            event.set()
        if runner is not None:
            try:
                runner.cancel()
            except Exception:
                # The event still prevents subsequent actions. A runner that
                # failed active cancellation remains bounded by its own action
                # timeout, and the failure is visible in logs.
                logger.exception("Unable to cancel active runner for Task %s", task_id)
        return True

    def _verify_hand_off(self, request: FuzzRequest, hand_off: list[dict], loop) -> list:
        """Hand identity-bound crash candidates to the verification layer.

        Called only when crashes were observed, a fixed source tree was supplied
        and a verifier was injected. The verification layer owns the verdict;
        discovery never promotes a candidate to CONFIRMED itself.
        """
        verdicts = []
        vctx = VerificationContext(task_id=request.task_id, evidence=())
        for item in hand_off:
            location = VulnerabilityLocation(**(item["location"] or {"file_path": None}))
            candidate = VulnerabilityCandidate(
                vulnerability_id=item["vulnerability_id"],
                task_id=request.task_id, target_id=request.target_id,
                title=item["title"], vulnerability_type="fuzz_crash",
                cwe_id=item.get("cwe_id"),
                description="Observed fuzz crash; independent vuln-vs-fixed replay.",
                location=location, source_agent="research.discovery",
                source_type="dynamic", producer=type(self).__name__, confidence=0.5,
                evidence_ids=item["evidence_ids"], metadata=item["metadata"],
            )
            future = asyncio.run_coroutine_threadsafe(
                self.verifier.verify(candidate, vctx), loop,
            )
            verdicts.append(future.result(timeout=1800))
        return verdicts

    def _discover(
        self, request: FuzzRequest, loop: asyncio.AbstractEventLoop,
        cancel_event: threading.Event | None = None,
    ) -> FuzzResult:
        cancel_event = cancel_event or threading.Event()
        metadata = request.metadata
        requested_run_id = metadata.get("task_run_id")
        if requested_run_id is None:
            run_id = uuid.uuid4().hex[:20]
        elif (
            isinstance(requested_run_id, str)
            and re.fullmatch(r"[0-9a-f]{20}", requested_run_id)
        ):
            run_id = requested_run_id
        else:
            return FuzzResult(
                task_id=request.task_id,
                target_id=request.target_id,
                metadata={
                    "failed": True,
                    "reason": "task_run_id_invalid",
                    "run_id": None,
                },
            )
        task_execution_identity, task_execution_problem = (
            _validated_task_execution_envelope(
                metadata.get("task_execution"),
                task_id=request.task_id,
                run_id=run_id,
            )
        )
        if task_execution_problem is None:
            task_budget_metadata = metadata.get("task_budget")
            if task_budget_metadata is not None:
                if (
                    not isinstance(task_budget_metadata, dict)
                    or task_budget_metadata.get("task_id") != request.task_id
                    or task_budget_metadata.get("run_id") != run_id
                    or task_budget_metadata.get("allocated_fuzz_budget_seconds")
                    != request.time_budget_seconds
                    or (
                        task_execution_identity["status"] == "verified"
                        and (
                            task_budget_metadata.get("requested_budget_seconds")
                            != task_execution_identity["requested_budget_seconds"]
                            or not _same_aware_timestamp(
                                task_budget_metadata.get("deadline_at"),
                                task_execution_identity["deadline_at"],
                            )
                        )
                    )
                ):
                    task_execution_problem = "task_budget_identity_mismatch"
        if task_execution_problem is not None:
            return FuzzResult(
                task_id=request.task_id,
                target_id=request.target_id,
                metadata={
                    "failed": True,
                    "reason": task_execution_problem,
                    "run_id": run_id,
                    "task_execution_identity": task_execution_identity,
                },
            )
        if metadata.get("_resume_longhaul_campaign") is True:
            resume_evidence = metadata.get("_longhaul_resume_evidence")
            task_execution = metadata.get("task_execution")
            if (
                request.authorized is not True
                or metadata.get("execute") is not True
                or metadata.get("local_authorized") is not True
                or metadata.get("fuzz_authorized") is not True
                or metadata.get("dynamic_validation") is not True
                or not isinstance(resume_evidence, list)
                or any(not isinstance(item, Evidence) for item in resume_evidence)
                or not isinstance(task_execution, dict)
            ):
                raise ValueError(
                    "Longhaul resume requires the original Task authorization and verified Evidence"
                )
            return self._resume_completed_longhaul_campaign(
                request,
                run_id=run_id,
                task_execution=task_execution,
                discovery_evidence=resume_evidence,
                loop=loop,
                cancel_event=cancel_event,
            )
        requested_seed = metadata.get("research_random_seed")
        if requested_seed is None:
            research_random_seed: int | None = None
        elif (
            isinstance(requested_seed, int)
            and not isinstance(requested_seed, bool)
            and 0 <= requested_seed <= 0x7FFFFFFF
        ):
            research_random_seed = requested_seed
        else:
            return FuzzResult(
                task_id=request.task_id,
                target_id=request.target_id,
                metadata={
                    "failed": True,
                    "reason": "research_random_seed_invalid",
                    "run_id": run_id,
                },
            )
        observation_round = metadata.get("observation_round")
        round_suffix = (
            f"-r{observation_round}"
            if isinstance(observation_round, int)
            and not isinstance(observation_round, bool)
            and observation_round > 0
            else ""
        )
        # Extra observation-loop rounds share the Task's run_id, but a run
        # directory is an immutable execution namespace. Give each round its
        # own directory while the public run identity stays unchanged.
        run_dir = self.workspace_root.resolve() / f"{run_id}{round_suffix}"
        workspace = run_dir / "workspace"
        # Start the shared research budget before admission/ingestion/indexing
        # work. Its monotonic clock charges preparation time even when no
        # runner or model call has started yet.
        pre_execution_replay = metadata.get("_safe_pre_execution_replay") is True
        replay_budget_snapshot = metadata.get(
            "_pre_execution_replay_budget_snapshot",
        )
        if pre_execution_replay and replay_budget_snapshot is not None:
            if not isinstance(replay_budget_snapshot, dict):
                raise ValueError("pre-execution recovery budget snapshot is malformed")
            task_budget = RunBudget.restore_from_task_snapshot(
                replay_budget_snapshot,
                task_id=request.task_id,
                run_id=run_id,
                execution_identity=task_execution_identity,
                expected_wall_cap=replay_budget_snapshot.get("wall_cap"),
            )
        else:
            task_budget = RunBudget(wall_cap=float(request.time_budget_seconds))
        # AUD-18 D2: preparation is timed on its own clock. Index build + taint +
        # admission must finish inside ``_PREPARATION_WALL_CAP_SECONDS`` and is
        # never charged to the fuzz ``wall_cap`` below.
        preparation_started_at = time.monotonic()
        state = DiscoveryRunState(
            request=request,
            loop=loop,
            cancel_event=cancel_event,
            metadata=metadata,
            run_id=run_id,
            run_dir=run_dir,
            workspace=workspace,
            task_execution_identity=task_execution_identity,
            research_random_seed=research_random_seed,
            pre_execution_replay=pre_execution_replay,
            replay_budget_snapshot=replay_budget_snapshot,
            task_budget=task_budget,
            preparation_started_at=preparation_started_at,
            hooks={
                "TargetIngestor": TargetIngestor,
                "build_experiment_spec": build_experiment_spec,
                "build_root_cause_prompt_with_context": build_root_cause_prompt_with_context,
                "collect_image_digest": collect_image_digest,
                "persist_task_progress": persist_task_progress,
                "recompute_round_layers": recompute_round_layers,
                "run_spec": run_spec,
                "run_research_turns": run_research_turns,
                "synthesize_grammar_seeds": synthesize_grammar_seeds,
                "task_progress_recorder_bound": task_progress_recorder_bound,
                "_osv_http_post": _osv_http_post,
                "_taint_context_for_location": _taint_context_for_location,
                "_observation_target_direction_order": _observation_target_direction_order,
            },
        )
        state.bind_helpers()
        stages = state.stages
        evidence = state.evidence
        descriptors = state.descriptors
        record = state.helpers["record"]
        finish = state.helpers["finish"]
        execute = False
        try:
            task_data_policy = ModelDataPolicy(
                str(metadata.get("model_data_policy", "remote_allowed"))
                .strip().casefold()
            )
        except ValueError:
            reason = "invalid model_data_policy; expected remote_allowed or local_only"
            stages["model_policy"] = {"status": "blocked", "reason": reason}
            record("model_policy", stages["model_policy"])
            return finish(reason=reason, failed=True)
        stages["model_policy"] = {
            "status": "active",
            "version": "research-purpose-policy/2",
            "data_policy": task_data_policy.value,
            "configured_roles": {
                "primary": {
                    "provider": str(
                        getattr(self.llm, "provider", "")
                        or type(self.llm).__name__
                    ) if self.llm else "unavailable",
                    "model": str(getattr(self.llm, "model", "") or "unknown")
                    if self.llm else "",
                },
                "fact_extractor": {
                    "enabled": self.fact_extractor_llm is not None,
                    "provider": str(
                        getattr(self.fact_extractor_llm, "provider", "")
                        or type(self.fact_extractor_llm).__name__
                    ) if self.fact_extractor_llm else "disabled",
                    "model": str(
                        getattr(self.fact_extractor_llm, "model", "") or ""
                    ) if self.fact_extractor_llm else "",
                    "local_only": bool(
                        self.fact_extractor_llm
                        and self.fact_extractor_llm.capabilities.local_only is True
                    ),
                    "timeout_seconds": getattr(
                        getattr(self.fact_extractor_llm, "client", None),
                        "timeout_seconds", None,
                    ),
                    "cpu_threads": getattr(self.fact_extractor_llm, "num_thread", None),
                    "gpu_layers": getattr(self.fact_extractor_llm, "num_gpu", None),
                },
                "critic": {
                    "enabled": self.critic_enabled and self.critic_llm is not None,
                    "provider": str(
                        getattr(self.critic_llm, "provider", "")
                        or type(self.critic_llm).__name__
                    ) if self.critic_llm else "disabled",
                    "model": str(
                        getattr(self.critic_llm, "model", "") or ""
                    ) if self.critic_llm else "",
                    "local_only": bool(
                        self.critic_llm
                        and self.critic_llm.capabilities.local_only is True
                    ),
                    "timeout_seconds": getattr(
                        getattr(self.critic_llm, "client", None),
                        "timeout_seconds", None,
                    ),
                    "cpu_threads": getattr(self.critic_llm, "num_thread", None),
                    "gpu_layers": getattr(self.critic_llm, "num_gpu", None),
                },
            },
            "profiles": {
                purpose.value: self.model_policy.profile(purpose)
                for purpose in ModelPurpose
            },
        }
        record("model_policy", stages["model_policy"])

        execute = metadata.get("execute") is True
        if execute and not (request.authorized and metadata.get("local_authorized") is True
                            and metadata.get("dynamic_validation") is True):
            record("admission", {"status": "blocked", "reason": "explicit local dynamic authorization required"})
            return finish(reason="explicit local dynamic authorization required", failed=True)
        resume_run_id = str(metadata.get("resume_run_id") or "").strip()
        if metadata.get("longhaul_resume") is True or resume_run_id:
            reason = (
                "Longhaul resume is unsupported by the current Discovery path; "
                "request rejected before target ingestion, build, or execution"
            )
            stages["longhaul_resume"] = {
                "status": "blocked", "reason": reason,
                "resume_run_id": resume_run_id or None,
            }
            record("longhaul_resume", stages["longhaul_resume"])
            return finish(reason=reason, failed=True)
        state.execute = execute
        state.task_data_policy = task_data_policy
        try:
            run_preparation_phase(self, state)
            run_build_and_smoke_phase(self, state)
            run_campaign_execution_phase(self, state)
            run_research_turns_phase(self, state)
            return run_crash_handoff_phase(self, state)
        except StageEarlyReturn as early:
            return early.result
        except Exception as exc:
            try:
                record("failure", {"status": "failed", "reason": str(exc)})
            except Exception:
                pass
            return finish(reason=str(exc), failed=True)
