"""Stage 5: artifact snapshots, run identity, crash clustering, RCA, minimization, OSV, and handoff."""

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


def run_crash_handoff_phase(self: Any, state: DiscoveryRunState) -> FuzzResult:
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
    finish = state.helpers["finish"]
    _osv_http_post = state.hooks["_osv_http_post"]
    _taint_context_for_location = state.hooks["_taint_context_for_location"]
    build_root_cause_prompt_with_context = state.hooks["build_root_cause_prompt_with_context"]
    collect_image_digest = state.hooks["collect_image_digest"]
    persist_task_progress = state.hooks["persist_task_progress"]
    _host_directory_available = state.vars.get("_host_directory_available")
    _host_readback_path = state.vars.get("_host_readback_path")
    _run_recorded_runner_action = state.vars.get("_run_recorded_runner_action")
    active_version = state.vars.get("active_version")
    bad_harness_diags = state.vars.get("bad_harness_diags")
    binary_name = state.vars.get("binary_name")
    build_records = state.vars.get("build_records")
    client = state.vars.get("client")
    direction_route_details = state.vars.get("direction_route_details")
    direction_triage_model_call_count = state.vars.get("direction_triage_model_call_count")
    episode = state.vars.get("episode")
    episode_records = state.vars.get("episode_records")
    focus_reasoning_model_calls = state.vars.get("focus_reasoning_model_calls")
    focus_reasoning_route_records = state.vars.get("focus_reasoning_route_records")
    harness_model_call_count = state.vars.get("harness_model_call_count")
    harness_validity = state.vars.get("harness_validity")
    harness_versions = state.vars.get("harness_versions")
    llm_seed_cost = state.vars.get("llm_seed_cost")
    llm_seed_generation_call_count = state.vars.get("llm_seed_generation_call_count")
    model_gateway = state.vars.get("model_gateway")
    model_generation_enabled = state.vars.get("model_generation_enabled")
    program_index = state.vars.get("program_index")
    runner = state.vars.get("runner")
    smoke_state = state.vars.get("smoke_state")
    spec = state.vars.get("spec")

    build_readback_dir = _host_readback_path(f"build-v{active_version}")
    build_dir = (
        build_readback_dir
        if _host_directory_available(build_readback_dir)
        else workspace / "build"
    )
    snapshot_status: dict[str, object] = {}
    for label, source_dir, snapshot_name in (
        ("build", build_dir, f"build-v{active_version}"),
        ("rounds", workspace / "rounds", f"rounds-v{active_version}"),
        ("crashes", workspace / "crashes", f"crashes-v{active_version}"),
    ):
        try:
            present = source_dir.is_dir()
            if not present:
                snapshot_status[label] = {
                    "status": "unavailable",
                    "reason": "source_directory_missing_or_host_unreadable",
                }
                continue
            seal_directory(source_dir, workspace / snapshot_name)
            snapshot_status[label] = {"status": "sealed"}
        except SealConflictError:
            snapshot_status[label] = {
                "status": "conflict",
                "reason": "immutable_snapshot_content_conflict",
            }
            logger.error("%s seal conflict at v%d", label, active_version)
        except OSError as exc:
            snapshot_status[label] = {
                "status": "unavailable",
                "reason": f"host_artifact_readback_{type(exc).__name__}",
            }
            logger.info(
                "%s snapshot unavailable on host for version %d: %s",
                label, active_version, type(exc).__name__,
            )
    stages["artifact_snapshots"] = snapshot_status
    record("artifact_snapshots", snapshot_status)

    # Stage B / guide 3.B: longhaul chunks are sealed as their OWN
    # EpisodeRecords ON THE SPOT by _on_longhaul_chunk (inside
    # run_campaign) -- each into ``episodes/<chunk episode_id>/`` with
    # only that chunk's own log + crash inputs.  The previous
    # post-hoc loop (re-deriving every chunk from the active
    # rounds-v{active_version} snapshot and re-registering the
    # aggregate) was removed: it could not tell which chunk wrote which
    # log and would have mixed all chunks into one snapshot.

    # --- W0: write the per-run identity record (code commit + dirty
    # tree hash, target, image, LLM identity, mode/profile, auth switches).
    # Secrets/URLs are never written.  Missing fields degrade to unavailable.
    try:
        bootstrap_seed = workspace / "corpus" / "bootstrap"
        seed_hash = _sha256_file(bootstrap_seed) if bootstrap_seed.is_file() else ""
        llm_model = getattr(self.llm, "model", "") or getattr(self.llm, "model_name", "") or ""
        llm_provider = llm_provider_identity(self.llm)
        image_name = str(metadata.get("image") or DEFAULT_RESEARCH_IMAGE)
        # Best-effort environment probes: image digest from host docker,
        # toolchain version from inside the container.  Fail -> "unavailable:…".
        image_digest = collect_image_digest(image_name)
        toolchain: tuple[str, ...] = ("unknown",)
        try:
            tv = _run_recorded_runner_action(
                action="toolchain_identity_probe",
                adapter_action="Discovery.probe_toolchain_identity",
                command="clang --version 2>/dev/null | head -n1",
                timeout_s=30,
                result_stage="toolchain_probe_result",
                result_schema="toolchain-probe/1",
                decision_reason=(
                    "record the compiler identity associated with this research run"
                ),
                result_fields=lambda result: {
                    "compiler_identity": (
                        result.stdout.strip().splitlines()[0][:256]
                        if result.returncode == 0 and result.stdout.strip()
                        else None
                    ),
                },
            )
            if tv.returncode == 0 and tv.stdout.strip():
                toolchain = ("clang", tv.stdout.strip().splitlines()[0].strip())
        except RequiredEvidencePersistenceError:
            raise
        except Exception as exc:  # pragma: no cover - defensive
            toolchain = ("unavailable", type(exc).__name__)
        # R9/P1-F: bind the COMPLETE target content manifest (incl.
        # untracked files) + target commit + model identity.  The
        # manifest is written into THIS run's artifact dir (never the
        # source tree).  Every probe is best-effort: no git / no ollama /
        # unreadable target degrades the field to unknown/unavailable and
        # NEVER aborts the campaign.
        code_manifest_path = ""
        code_manifest_tree_hash = ""
        target_archive_path = ""
        target_commit_known = True
        target_commit = ""
        target_tree_hash = ""
        target_repo_root = ""
        target_dirty = False
        model_digest = ""
        model_params: dict = {}
        model_template = ""
        model_invocation = ""
        try:
            target_src = Path(request.target_path).resolve()
            if not target_src.is_dir():
                target_src = target_src.parent
            if target_src.is_dir():
                manifest_out = run_dir / "artifacts" / "code_manifest.json"
                manifest = write_content_manifest(target_src, manifest_out)
                code_manifest_path = str(manifest_out)
                code_manifest_tree_hash = str(manifest.get("tree_hash") or "")
                tarchive = metadata.get("source_archive")
                tgt_id = collect_target_identity(
                    target_src, source_archive=tarchive)
                target_archive_path = str(tgt_id.get("archive_path") or "")
                target_commit_known = bool(tgt_id.get("commit_known"))
                target_commit = str(tgt_id.get("commit") or "")
                target_tree_hash = str(tgt_id.get("tree_hash") or "")
                target_repo_root = str(tgt_id.get("repo_root") or "")
                target_dirty = bool(tgt_id.get("dirty"))
        except Exception as exc:  # identity must never kill the run
            logger.info("target content manifest unavailable: %s", exc)
        try:
            model_generation_enabled = client.calls > 0
            model_template_parts: list[str] = []
            model_params: dict[str, object] = {}
            if direction_triage_model_call_count > 0:
                model_template_parts.append("pre_execution_direction_triage/1")
                model_params["reasoning"] = {
                    "routes": direction_route_details[
                        "reasoning_summary"
                    ],
                    "temperature": 0.0,
                }
                model_params["structuring"] = {
                    "routes": direction_route_details[
                        "structured_decision"
                    ],
                    "temperature": 0.0,
                    "response_format": "json_object",
                }
            if sum(focus_reasoning_model_calls.values()) > 0:
                model_template_parts.append("reasoned_focus_action/1")
                model_params["focus_action_reasoning"] = {
                    "requested_profile": self.model_policy.profile(
                        ModelPurpose.ACTION_SELECT,
                    ),
                    "routes": [
                        {
                            key: call.get(key)
                            for key in (
                                "provider", "model", "reasoning_effort",
                                "max_output_tokens", "route_role",
                                "route_fallback_status", "route_degradation",
                                "route_timeout_seconds", "route_data_policy",
                                "route_cpu_threads", "route_gpu_layers",
                            )
                        }
                        for call in focus_reasoning_route_records
                        if "route_role" in call
                    ],
                    "temperature": 0.0,
                    "response_format": "json_object",
                    "calls": dict(focus_reasoning_model_calls),
                    "local_fact_model": str(
                        getattr(self.fact_extractor_llm, "model", "") or ""
                    ) if focus_reasoning_model_calls["local_fact"] else "",
                    "local_critic_model": str(
                        getattr(self.critic_llm, "model", "") or ""
                    ) if focus_reasoning_model_calls["local_critic"] else "",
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
            m_id = collect_model_identity(
                tag=str(llm_model or ""),
                provider=str(llm_provider or ""),
                params=model_params,
                template=model_template,
                invocation="automation.discovery.AutomationDiscoveryEngine.run",
            )
            model_digest = str(m_id.get("digest") or "unknown")
            model_params = dict(m_id.get("params") or {})
            model_template = str(m_id.get("template") or model_template)
            model_invocation = str(m_id.get("invocation") or "")
        except Exception as exc:  # identity must never kill the run
            logger.info("model identity unavailable: %s", exc)
        runner_identity_status = "unavailable"
        runner_identity: dict[str, Any] = {}
        runner_identity_sha256 = ""
        try:
            stable_runner_identity = _portable_runner_identity(runner)
            if stable_runner_identity is not None:
                runner_identity = stable_runner_identity
                runner_identity_sha256 = hashlib.sha256(json.dumps(
                    runner_identity,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).encode("utf-8")).hexdigest()
                runner_identity_status = "available"
        except Exception as exc:  # identity must never kill the run
            logger.info(
                "runner configuration identity unavailable: %s",
                type(exc).__name__,
            )
        input_constraints_identity = (
            collect_target_input_constraints_identity(
                metadata.get("target_input_constraints"),
            )
        )
        run_record = build_research_run_record(
            run_id=run_id,
            target_hash=str(spec.source_snapshot_id or ""),
            harness_hash=harness_versions[active_version]["harness_sha256"],
            build_config=f"harness-v{active_version}",
            sanitizer="address,undefined,fuzzer",
            seed_corpus_hash=seed_hash,
            target_name=spec.name,
            target_version=str(getattr(spec, "version", "") or ""),
            target_url=str(request.target_path),
            target_commit=target_commit,
            toolchain=toolchain,
            image=image_name,
            image_digest=image_digest,
            llm_model=str(llm_model),
            llm_provider=str(llm_provider),
            analysis_mode=str(metadata.get("analysis_mode") or "research"),
            profile="research",
            execute_enabled=execute,
            model_generation_enabled=model_generation_enabled,
            harness_generation_requested=(
                metadata.get("generate_harness") is True
            ),
            harness_model_call_count=harness_model_call_count,
            llm_seed_generation_enabled=(
                metadata.get("llm_seed_generation_enabled") is not False
            ),
            llm_seed_generation_call_count=llm_seed_generation_call_count,
            network_enabled=False,
            authorization_source=str(
                metadata.get("authorization_source")
                or ("explicit_local_dynamic_authorization" if execute else "static_prepare_only")),
            repo_root=_REPO_ROOT,
            code_manifest_path=code_manifest_path,
            code_manifest_tree_hash=code_manifest_tree_hash,
            target_archive_path=target_archive_path,
            target_commit_known=target_commit_known,
            target_tree_hash=target_tree_hash,
            target_repo_root=target_repo_root,
            target_dirty=target_dirty,
            model_digest=model_digest,
            model_params=model_params,
            model_template=model_template,
            model_invocation=model_invocation,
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
            runner_identity_status=runner_identity_status,
            runner_identity=runner_identity,
            runner_identity_sha256=runner_identity_sha256,
            target_input_constraints_status=(
                input_constraints_identity["status"]
            ),
            target_input_constraints_sha256=(
                input_constraints_identity["sha256"]
            ),
        )
        identity_path = write_run_identity_json(run_dir / "run_identity.json", run_record)
        record("run_identity", {"status": "written", "active_harness_version": active_version,
                               "code_commit": run_record.code_commit,
                               "code_dirty": run_record.code_dirty,
                               "harness_versions": sorted(harness_versions),
                               "runner_identity_status": runner_identity_status,
                               "runner_identity_sha256": runner_identity_sha256 or None},
               identity_path)
    except Exception as exc:  # identity must never kill the run
        logger.warning("run identity record failed: %s", exc)

    # --- Closed loop (5): crash clustering by LCS fingerprint ---
    # Group crashes by crash_state_fingerprint so identical root causes
    # are reported once. Falls back to root_cause_key grouping if the
    # stack cannot be parsed. The existing ClusterFuzz root_cause_key is
    # PRESERVED on every record; this is an additional dedup layer.
    # P0: the crash universe is the APPEND-ONLY union of every sealed
    # EpisodeRecord.  Previously only ep1 + (accepted) ep2 fed
    # clustering, probe/fuzz crashes were dropped entirely, and ep1's
    # logs were re-read from the then-active rounds/ dir which a later
    # block had already overwritten.  Input file names are NOT a global
    # key: two blocks may both write ``crash-<N>`` -- the sealed
    # per-record dirs keep the two artifacts apart.
    crash_units: list[tuple[EpisodeRecord, CrashRecord]] = []
    for rec in episode_records:
        for c in rec.crashes:
            crash_units.append((rec, c))

    def _log_path_for(rec: EpisodeRecord, crash: CrashRecord) -> Path:
        """Raw discovery log for one crash, under THAT crash's own sealed
        episode dir (``round_{i}.log`` for short blocks,
        ``chunk_{i}.log`` for longhaul chunks)."""
        return (Path(rec.rounds_dir)
                / f"{rec.log_name_pattern}_{crash.round_index}.log")

    def _enrich_unit(rec: EpisodeRecord, crash: CrashRecord) -> CrashRecord:
        lp = _log_path_for(rec, crash)
        log_sha = sha256_hex(lp) if lp.is_file() else ""
        fingerprint = crash.crash_fingerprint
        fingerprint_kind = crash.fingerprint_kind
        if not crash_signature.valid_crash_fingerprint(
            fingerprint, fingerprint_kind,
        ):
            fingerprint = ""
            fingerprint_kind = ""
        if lp.is_file() and not fingerprint:
            log_text = lp.read_text(encoding="utf-8", errors="replace")
            if crash_signature.count_sanitizer_traces(log_text) == 1:
                stack_identity = crash_signature.classify_crash_log(
                    log_text, fault_kind=crash.fault_kind,
                )
                if stack_identity.frames:
                    if (crash.root_cause_key != "unattributed"
                            and crash.root_cause_key == stack_identity.root_cause_key):
                        fingerprint = stack_identity.root_cause_fingerprint
                        fingerprint_kind = "root_cause"
                    else:
                        fingerprint = stack_identity.event_fingerprint
                        fingerprint_kind = "crash_event"
        return replace(
            crash,
            harness_version=rec.harness_version,
            build_id=rec.build_id,
            log_sha256=log_sha,
            episode_id=rec.episode_id,
            crash_fingerprint=fingerprint,
            fingerprint_kind=fingerprint_kind,
        )

    # Fingerprint every unit, then pick the first unit (execution order)
    # of each cluster as its representative.
    groups: dict[str, list] = {}
    for rec, c in crash_units:
        ec = _enrich_unit(rec, c)
        lp = _log_path_for(rec, c)
        log_text = (lp.read_text(encoding="utf-8", errors="replace")
                    if lp.is_file() else "")
        # The runner and this compatibility path both use the canonical
        # crash_signature classifier. Root cause and event fingerprints
        # are explicitly typed; missing identity remains a separate
        # record rather than collapsing all unknown crashes together.
        fp = ec.crash_fingerprint
        if not fp:
            input_identity = ec.input_sha256 or ec.input_name
            fp = (f"unattributed::{rec.episode_id}::{ec.round_index}::"
                  f"{input_identity}")
        groups.setdefault(fp, []).append((rec, ec))
    rep_units: list[tuple[EpisodeRecord, CrashRecord]] = []
    related_by_id: dict[int, list] = {}
    for fp, units in groups.items():
        units_sorted = sorted(
            units, key=lambda u: (u[0].action_seq, u[1].round_index))
        rep_rec, rep_crash = units_sorted[0]
        rep_units.append((rep_rec, rep_crash))
        related_by_id[id(rep_crash)] = [
            {"input_name": ec.input_name, "root_cause_key": ec.root_cause_key,
             "crash_fingerprint": ec.crash_fingerprint,
             "fingerprint_kind": ec.fingerprint_kind,
             "episode_id": rec.episode_id}
            for rec, ec in units_sorted[1:]
        ]
    stages["crash_clustering"] = {
        "total": len(crash_units), "clusters": len(groups),
        "representatives": [ec.input_name for _, ec in rep_units],
        "episode_records": len(episode_records),
    }

    # W2 / Stage A: each representative crash binds the IMMUTABLE
    # harness-v{N} snapshot that PRODUCED it -- ep1 crashes bind
    # ep1_version, ep2 crashes bind active_version.  The harness/source
    # list and the ReplayJob are built PER CRASH inside the loop from that
    # crash's own sealed manifest, never from the then-active harness.
    fixed_root = Path(metadata["fixed_source_path"]).resolve() if metadata.get("fixed_source_path") else None
    fixed_sources = _source_files(fixed_root / "src" if (fixed_root / "src").is_dir() else fixed_root) if fixed_root else []
    build_flags_str = "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined,fuzzer"
    hand_off: list[dict] = []
    for index, (rec, crash) in enumerate(rep_units):
        cdir = Path(rec.crashes_dir)
        input_path = cdir / crash.input_name
        log_path = _log_path_for(rec, crash)
        if not input_path.is_file() or not log_path.is_file():
            record(f"incomplete-{index}", {"status": "insufficient_evidence", "input": crash.input_name,
                                           "episode_id": rec.episode_id})
            continue
        log = log_path.read_text(encoding="utf-8", errors="replace")
        # --- W1 crash attribution: a crash the harness itself induced
        # (uninitialized handle / died on the bootstrap seed) stops here
        # as harness_invalid and is NEVER promoted to a target candidate.
        # This discovery side still only produces CANDIDATEs; the
        # independent VerificationAgent owns confirmation.
        attribution = attribute_crash(
            crash_log=log, validity=harness_validity, smoke=smoke_state)
        # R3 / P0-C: harness-OWNED fatal build diagnostics (the harness's
        # own incompatible-pointer-types / implicit-function-declaration /
        # pointer-integer mismatch) block promotion outright -- they are a
        # harness defect, never a target fault, regardless of smoke.
        if bad_harness_diags:
            attribution = "harness_invalid"
        # AUD-15 / T8: observable only. These annotations explain the
        # gate outcome for reports and debugging; they are never read
        # by the keep/drop conditions below (see
        # tests/architecture/test_taint_is_annotation_only.py).
        gate_annotation = gate_annotations(
            harness_validity, smoke=smoke_state)
        gate_status = crash_gate_status(
            attribution,
            input_reach_undetermined=(
                harness_validity.input_reach == INPUT_REACH_UNDETERMINED
            ),
        )
        if gate_status == GATE_HARNESS_INVALID:
            record(f"harness-rejected-{index}", {
                "status": "harness_invalid", "input": crash.input_name,
                "root_cause_key": crash.root_cause_key,
                "reasons": list(harness_validity.reasons),
                "blocking_diagnostics": bad_harness_diags,
                "gate_annotations": gate_annotation,
            })
            stages["harness_rejected_crashes"] = stages.get("harness_rejected_crashes", 0) + 1
            logger.info(
                "crash %s attributed to harness_invalid: not promoted to candidate",
                crash.input_name)
            continue
        if gate_status == GATE_INPUT_REACH_UNDETERMINED:
            # AUD-14 follow-up: unproven input reach is missing
            # information, not a proven harness defect.  It is NOT
            # promoted to a target candidate (failure-closed, same as
            # the previous harness_invalid blocking), but it is also
            # NOT mislabelled "harness_invalid".
            record(f"harness-reach-unproven-{index}", {
                "status": "input_reach_undetermined",
                "input": crash.input_name,
                "root_cause_key": crash.root_cause_key,
                "reasons": list(harness_validity.reasons),
                "gate_annotations": gate_annotation,
            })
            stages["harness_reach_unproven_crashes"] = (
                stages.get("harness_reach_unproven_crashes", 0) + 1
            )
            logger.info(
                "crash %s has unproven input reach: not promoted to candidate",
                crash.input_name)
            continue
        candidate_metadata: dict = {"authorized": True, "run_id": run_id,
                                    "root_cause_key": crash.root_cause_key,
                                    "crash_fingerprint": crash.crash_fingerprint or None,
                                    "fingerprint_kind": crash.fingerprint_kind or "unavailable",
                                    "input_sha256": crash.input_sha256,
                                    "w1_attribution": attribution}
        # AUD-15 / T8: annotate the kept candidate with the same read-
        # only gate projection; no consumer may use it to decide.
        candidate_metadata["gate_annotations"] = gate_annotation
        signature = detect_signature(log)
        input_ev = record(f"input-{index}", {"status": "observed"}, input_path, EvidenceType.FUZZ_INPUT)
        crash_ev = record(f"crash-{index}", {
            "status": "observed",
            "root_cause_key": crash.root_cause_key,
            "crash_fingerprint": crash.crash_fingerprint or None,
            "fingerprint_kind": crash.fingerprint_kind or "unavailable",
        },
                          log_path, EvidenceType.CRASH_LOG)
        candidate_evidence_ids = [input_ev.evidence_id, crash_ev.evidence_id]
        vid = f"cand-{run_id}-{index}"
        recorded_input_sha256 = (
            crash.input_sha256
            if re.fullmatch(r"[0-9a-f]{64}", crash.input_sha256 or "")
            else None
        )
        observed_input_sha256 = input_ev.data.get("artifact_sha256")
        candidate_metadata["crash_lifecycle"] = build_crash_lifecycle(
            run_id=run_id,
            crash=crash,
            raw_sample_status=classify_raw_sample(
                recorded_input_sha256, observed_input_sha256),
            recorded_input_sha256=recorded_input_sha256,
            observed_input_sha256=observed_input_sha256,
            input_evidence_id=input_ev.evidence_id,
            crash_log_evidence_id=crash_ev.evidence_id,
            related_crash_count=len(related_by_id.get(id(crash), [])),
        )
        # Sibling crashes in the same cluster.
        if related_by_id.get(id(crash)):
            candidate_metadata["related_crashes"] = related_by_id[id(crash)]
        # --- Closed loop (3): LLM root-cause hypothesis in metadata ---
        try:
            top_frames = _extract_stack_frames(
                log, limit=_ROOT_CAUSE_STACK_FRAME_EXTRACT_LIMIT,
            )
            rca_call: dict[str, object] | None = None

            def _generate_root_cause(prompt_text: str) -> str:
                nonlocal rca_call
                expected_prompt, prompt_context = (
                    build_root_cause_prompt_with_context(log, top_frames)
                )
                context_issues: list[str] = []
                if prompt_text != expected_prompt:
                    context_issues.append("prompt_content_mismatch")
                if prompt_context.get("prompt_sha256") != sha256_text(
                    prompt_text,
                ):
                    context_issues.append("prompt_hash_mismatch")
                prompt_inputs = prompt_context.get("inputs")
                log_context = (
                    prompt_inputs.get("sanitizer_log_tail")
                    if isinstance(prompt_inputs, dict) else None
                )
                crash_evidence_sha256 = crash_ev.data.get(
                    "artifact_sha256"
                )
                crash_evidence_text_sha256: str | None = None
                crash_evidence_artifact_sha256: str | None = None
                try:
                    crash_evidence_path = Path(crash_ev.artifact_path)
                    crash_evidence_artifact_sha256 = _sha256_file(
                        crash_evidence_path,
                    )
                    crash_evidence_text = crash_evidence_path.read_text(
                        encoding="utf-8", errors="replace",
                    )
                    crash_evidence_text_sha256 = sha256_text(
                        crash_evidence_text,
                    )
                except (OSError, TypeError, ValueError):
                    context_issues.append("crash_evidence_unavailable")
                if not isinstance(log_context, dict):
                    context_issues.append("crash_prompt_input_missing")
                else:
                    if log_context.get("source_text_sha256") != sha256_text(log):
                        context_issues.append("crash_prompt_source_text_mismatch")
                    if (
                        crash_evidence_text_sha256 is not None
                        and log_context.get("source_text_sha256")
                        != crash_evidence_text_sha256
                    ):
                        context_issues.append("crash_evidence_text_mismatch")
                    if (not isinstance(crash_evidence_sha256, str)
                            or crash_evidence_artifact_sha256
                            != crash_evidence_sha256):
                        context_issues.append(
                            "crash_evidence_hash_mismatch",
                        )
                    elif crash_evidence_artifact_sha256:
                        log_context["source_artifact_sha256"] = (
                            crash_evidence_artifact_sha256
                        )
                prompt_context_matches = not context_issues
                root_cause_profile = self.model_policy.profile(
                    ModelPurpose.ROOT_CAUSE,
                )
                started_at = utc_now_iso()
                started = time.perf_counter()
                route: ModelRoute | None = None
                provider_requested = False
                client_calls_before = client.calls
                previous_response = client.last_response
                call_record: dict[str, object] = {
                    "call_id": new_model_call_id(),
                    "task_id": request.task_id,
                    "run_id": run_id,
                    "purpose": ModelPurpose.ROOT_CAUSE.value,
                    "provider": str(
                        getattr(self.llm, "provider", "")
                        or type(self.llm).__name__
                    ),
                    "model": str(
                        getattr(self.llm, "model", "") or "unknown"
                    ),
                    "reasoning_effort": "off",
                    "max_output_tokens": int(
                        root_cause_profile["max_output_tokens"]
                    ),
                    "temperature": 0.0,
                    "response_format": "json_object",
                    "attempt": 1,
                    "status": "not_requested",
                    "started_at": started_at,
                    "input_sha256": sha256_text(prompt_text),
                    "input_chars": len(prompt_text),
                    "usage_status": "unknown",
                    "usage": None,
                    "request_id": None,
                    "downstream_consumer": "candidate.llm_root_cause",
                }
                context_manifest_id: str | None = None
                try:
                    context_manifest = seal_context_manifest({
                        "task_id": request.task_id,
                        "run_id": run_id,
                        "target_id": request.target_id,
                        "purpose": ModelPurpose.ROOT_CAUSE.value,
                        "data_policy": task_data_policy.value,
                        "evidence_uncertainty": "high",
                        "candidate_id": vid,
                        "source_snapshot_id": (
                            program_index.source_snapshot_id
                        ),
                        "source_evidence_refs": [
                            input_ev.evidence_id, crash_ev.evidence_id,
                        ],
                        "prompt_evidence_refs": [crash_ev.evidence_id],
                        "input_sha256": call_record["input_sha256"],
                        "input_chars": call_record["input_chars"],
                        "model_input_context": {
                            **prompt_context,
                            "stack_frame_extraction": {
                                "source": "sanitizer_log",
                                "selection": "first_matching_frames",
                                "match_rule": (
                                    "trimmed_line_starts_with_hash_and_contains_0x"
                                ),
                                "max_frames": (
                                    _ROOT_CAUSE_STACK_FRAME_EXTRACT_LIMIT
                                ),
                                "selected_count": len(top_frames),
                                "truncation_status": (
                                    "limit_reached_additional_count_unknown"
                                    if len(top_frames)
                                    >= _ROOT_CAUSE_STACK_FRAME_EXTRACT_LIMIT
                                    else "all_matching_frames_included"
                                ),
                                "additional_matching_count": (
                                    None if len(top_frames)
                                    >= _ROOT_CAUSE_STACK_FRAME_EXTRACT_LIMIT
                                    else 0
                                ),
                            },
                            "context_match_status": (
                                "verified" if prompt_context_matches
                                else "mismatch"
                            ),
                            "context_match_issues": context_issues,
                            "prompt_evidence_refs": [
                                crash_ev.evidence_id,
                            ],
                        },
                        "input_token_budget": None,
                        "input_token_estimate": None,
                        "input_token_estimation_status": "unknown",
                        "output_token_budget": call_record[
                            "max_output_tokens"
                        ],
                        "raw_prompt_persisted": False,
                    })
                    context_ref = self.model_call_recorder.write_context_manifest(
                        run_dir, context_manifest,
                    )
                    context_manifest_id = str(
                        context_ref["context_manifest_id"]
                    )
                    call_record["context_manifest_id"] = context_manifest_id
                    context_path = run_dir / str(context_ref["path"])
                    record(
                        "model_context_manifest",
                        {
                            **context_ref,
                            "purpose": ModelPurpose.ROOT_CAUSE.value,
                            "data_policy": task_data_policy.value,
                            "source_evidence_refs": [
                                input_ev.evidence_id, crash_ev.evidence_id,
                            ],
                        },
                        context_path,
                    )
                    if not prompt_context_matches:
                        raise _RootCausePromptContextMismatch(
                            "root_cause_prompt_context_mismatch",
                        )
                    call_record["started_at"] = utc_now_iso()
                    started = time.perf_counter()
                    try:
                        record(
                            "model_call_started",
                            {
                                "call_id": call_record["call_id"],
                                "task_id": request.task_id,
                                "run_id": run_id,
                                "purpose": ModelPurpose.ROOT_CAUSE.value,
                                "provider": call_record["provider"],
                                "model": call_record["model"],
                                "attempt": call_record["attempt"],
                                "status": "request_started",
                                "started_at": call_record["started_at"],
                                "input_sha256": call_record["input_sha256"],
                                "input_chars": call_record["input_chars"],
                                "context_manifest_id": context_manifest_id,
                                "provider_outcome": (
                                    "unknown_until_call_recorded"
                                ),
                            },
                        )
                    except Exception as exc:
                        raise _ModelCallObservabilityError(
                            "model_call_start_evidence_unavailable",
                        ) from exc
                    call_record["status"] = "provider_error"
                    generated = model_gateway.generate(ModelRequest(
                        purpose=ModelPurpose.ROOT_CAUSE,
                        prompt=prompt_text,
                        required_capabilities=("structured_json",),
                        data_policy=task_data_policy,
                        evidence_uncertainty="high",
                        remaining_budget_seconds=task_budget.available,
                        max_output_tokens=int(
                            root_cause_profile["max_output_tokens"]
                        ),
                        temperature=0.0,
                        response_format={"type": "json_object"},
                        allow_primary_fallback=False,
                    ))
                    provider_requested = client.calls > client_calls_before
                    route = generated.route
                    call_record["output_sha256"] = sha256_text(
                        generated.text,
                    )
                    call_record["output_chars"] = len(generated.text)
                    call_record["content_is_final"] = True
                    call_record["status"] = "response_received"
                    return generated.text
                except Exception as exc:
                    provider_requested = (
                        client.calls > client_calls_before
                    )
                    category = getattr(exc, "category", None)
                    call_record["error_category"] = (
                        category if isinstance(category, str)
                        and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", category)
                        else _safe_call_error_category(exc)
                    )
                    if context_manifest_id is None:
                        call_record["error_category"] = (
                            "model_context_evidence_unavailable"
                        )
                    if not provider_requested:
                        call_record["status"] = (
                            "context_rejected"
                            if category == "prompt_context_mismatch"
                            else "context_unavailable"
                            if context_manifest_id is None
                            else "observability_unavailable"
                            if category == (
                                "model_call_start_evidence_unavailable"
                            )
                            else "context_evidence_error"
                        )
                    raise
                finally:
                    provider_requested = (
                        client.calls > client_calls_before
                    )
                    if provider_requested:
                        route = route or client.last_route
                    if route is not None:
                        for field_name, value in {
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
                        }.items():
                            call_record[field_name] = value
                    response = (
                        client.last_response if provider_requested else None
                    )
                    if response is previous_response:
                        response = None
                    if response is not None:
                        provider_fingerprint = (
                            _provider_backend_fingerprint(client)
                        )
                        if provider_fingerprint:
                            call_record["provider_fingerprint"] = (
                                provider_fingerprint
                            )
                        call_record["content_is_final"] = bool(
                            response.content_is_final
                        )
                        usage = response.usage
                        call_record["usage"] = asdict(usage)
                        call_record["usage_status"] = (
                            "available" if usage.available else "unknown"
                        )
                        if not response.content_is_final:
                            call_record["status"] = "non_final_response"
                            call_record["error_category"] = (
                                "provider_empty_final_content"
                            )
                    provider_attempts = (
                        _provider_attempt_trace(client)
                        if provider_requested else []
                    )
                    call_record["provider_response_received"] = (
                        response is not None or any(
                            item.get("status") == "response_received"
                            or item.get("status_code") == 200
                            for item in provider_attempts
                        )
                    )
                    call_record["finish_reason"] = getattr(
                        response, "finish_reason", None,
                    )
                    call_record["provider_attempts"] = (
                        provider_attempts
                    )
                    call_record["request_id"] = (
                        _provider_request_id(client)
                        if provider_requested else None
                    )
                    call_record["ended_at"] = utc_now_iso()
                    call_record["duration_ms"] = max(
                        0, int((time.perf_counter() - started) * 1000),
                    )
                    rca_call = call_record

            llm_gen = (
                _generate_root_cause if client.is_available()[0] else None
            )
            rca = analyze_crash_root_cause(
                llm_generate=llm_gen,
                crash_log=log,
                top_frames=top_frames,
            )
            candidate_metadata["llm_root_cause"] = {
                "cwe_id": rca.cwe_id, "location": rca.location,
                "mechanism": rca.mechanism, "confidence": rca.confidence,
                "source": rca.source,
            }
            if rca_call is not None:
                if rca.source == "llm":
                    rca_call["status"] = "validated_success"
                    rca_call["validation_status"] = "valid"
                elif rca_call.get("status") == "response_received":
                    rca_call["status"] = "invalid_structured_output"
                    rca_call["validation_status"] = "invalid"
                else:
                    rca_call["validation_status"] = "unavailable"
                call_ref = self.model_call_recorder.record_call(
                    run_dir, rca_call,
                )
                call_evidence = record(
                    "model_call",
                    {
                        "call_id": call_ref["call_id"],
                        "record_sha256": call_ref["record_sha256"],
                        "context_manifest_id": rca_call.get(
                            "context_manifest_id"
                        ),
                        "purpose": rca_call.get("purpose"),
                        "status": rca_call.get("status"),
                        "provider": rca_call.get("provider"),
                        "model": rca_call.get("model"),
                        "reasoning_effort": rca_call.get(
                            "reasoning_effort"
                        ),
                        "route_role": rca_call.get("route_role"),
                        "route_degradation": rca_call.get(
                            "route_degradation"
                        ),
                        "route_data_policy": rca_call.get(
                            "route_data_policy"
                        ),
                    },
                    run_dir / str(call_ref["artifact_path"]),
                )
                candidate_metadata["llm_root_cause_call"] = {
                    "call_id": call_ref["call_id"],
                    "evidence_id": call_evidence.evidence_id,
                    "context_manifest_id": rca_call.get(
                        "context_manifest_id"
                    ),
                    "status": rca_call.get("status"),
                    "validation_status": rca_call.get(
                        "validation_status"
                    ),
                }
        except Exception as exc:
            logger.warning("llm root-cause failed for %s: %s", crash.input_name, exc)
        # --- Closed loop (6): minimized PoC (enhancement, not a gate) ---
        # Every minimizer subprocess is metered by the same runner
        # adapter; if no budget remains, its first action is rejected.
        try:
            input_identity = recorded_input_sha256 or sha256_hex(input_path)
            minimized_name = (
                f"minimized-{index}-{input_identity[:16]}.bin"
            )
            minimized_container_path = f"/workspace/pocs/{minimized_name}"
            minimized_local_path = workspace / "pocs" / minimized_name
            if episode.failure_kind:
                ok_min, note_min = False, "deferred_after_execution_failure"
            else:
                ok_min, note_min = minimize_crash(
                    runner=runner, binary_name=binary_name,
                    crash_input_name=crash.input_name, timeout_s=120.0,
                    output_path=minimized_container_path,
                )
            minimized_sha256 = (
                sha256_hex(minimized_local_path)
                if ok_min and minimized_local_path.is_file() else ""
            )
            minimized_evidence = None
            if minimized_sha256:
                minimized_evidence = record(
                    f"minimized-input-{index}",
                    {"status": "minimized",
                     "source_input_sha256": input_identity,
                     "minimized_input_sha256": minimized_sha256,
                     "source_crash_evidence": input_ev.evidence_id},
                    minimized_local_path,
                    EvidenceType.FUZZ_INPUT,
                )
                candidate_evidence_ids.append(minimized_evidence.evidence_id)
            candidate_metadata["minimized_poc"] = {
                "available": ok_min,
                "path": minimized_container_path if ok_min else None,
                "source_input_sha256": input_identity,
                "artifact_sha256": minimized_sha256 or None,
                "identity_status": (
                    "verified" if minimized_sha256 else
                    "container_exists_hash_unavailable" if ok_min else
                    "unavailable"
                ),
                "evidence_id": (
                    minimized_evidence.evidence_id if minimized_evidence else None
                ),
                "note": note_min,
            }
            candidate_metadata["crash_lifecycle"]["stages"]["minimization"] = {
                "status": (
                    "verified" if minimized_sha256 and minimized_evidence
                    else "identity_incomplete" if ok_min
                    else "deferred" if episode.failure_kind else "failed"
                ),
                "source_input_sha256": input_identity,
                "minimized_input_sha256": minimized_sha256 or None,
                "evidence_id": (
                    minimized_evidence.evidence_id if minimized_evidence else None
                ),
                "note": note_min,
            }
        except Exception as exc:
            candidate_metadata["minimized_poc"] = {"available": False, "note": f"error: {exc}"}
            candidate_metadata["crash_lifecycle"]["stages"]["minimization"] = {
                "status": "failed",
                "reason": type(exc).__name__,
            }
        # --- Closed loop (7): upstream CVE / issue audit via real OSV ---
        # W9 four-state: structural match uses version + crash location
        # (file/function) so a product with *any* advisory is NOT
        # automatically known, and an empty result is NOT a 0day.
        try:
            fn0, file0, line0 = parse_top_frame(log)
            _loc0 = f"{file0}:{line0}" if file0 and line0 else (fn0 or "")
            audit = audit_crash(
                product=spec.name, cwe_id=signature[1] if signature else None,
                crash_signature=crash.root_cause_key, http_post=_osv_http_post,
                version=getattr(spec, "version", None),
                crash_location=_loc0 or None)
            candidate_metadata["upstream_audit"] = {
                "known": audit.known, "novel": audit.novel,
                "cves": list(audit.cves), "source": audit.source,
                "note": audit.note,
                "match_state": audit.match_state,
                "match_basis": audit.match_basis,
                "candidates": [dict(c) for c in audit.candidates],
                "zero_day_claim": audit.is_zero_day_claim(),
            }
        except Exception as exc:
            candidate_metadata["upstream_audit"] = {"known": False, "novel": False,
                                                  "cves": [], "source": "error", "note": str(exc),
                                                  "match_state": "lookup_unavailable",
                                                  "match_basis": str(exc),
                                                  "candidates": [], "zero_day_claim": False}
        fn, file, line = parse_top_frame(log)
        location = f"{file}:{line}" if file and line else (fn or "")
        taint_context = _taint_context_for_location(
            program_index.taint, file=file, line=line,
            type_origin=harness_validity.type_origin,
            harness_validated=bool(
                gate_annotation.get("harness_validated")
            ),
        )
        if taint_context is not None:
            candidate_metadata["taint_context"] = taint_context
        if signature and crash.root_cause_key != "unattributed":
            # Independent vulnerable-build replay is useful even when
            # the user has not supplied a fixed tree.  The formal
            # VerificationAgent can then record whether the same
            # identity-bound input reproduces; without a fixed tree the
            # repair comparison remains explicitly unvalidated.
            if fixed_root is None or fixed_root.is_dir():
                # Stage A: bind THIS crash to the harness/build that
                # produced it.  Every crash now carries its own sealed
                # EpisodeRecord identity; nothing is rebound to the
                # then-active harness.
                hver = rec.harness_version
                build_record = build_records.get(hver)
                hdir = Path(
                    rec.harness_dir
                    or (build_record.harness_dir if build_record else "")
                    or harness_versions.get(hver, {}).get("dir", "")
                )
                sources = _source_files(workspace / "src") + [
                    str((hdir / f"{spec.name}_fuzzer.c").resolve()),
                    str((hdir / "build.sh").resolve())]
                source_files_sha = {
                    str(Path(source).resolve()): sha256_hex(source)
                    for source in sources
                }
                # Preserve the per-file identity measured when this
                # EpisodeRecord was sealed. Rehashing the snapshot here
                # could silently bless later drift as discovery state.
                hfiles_sha = {
                    str(name): str(digest)
                    for name, digest in (rec.harness_files_sha256 or {}).items()
                }
                identity = CrashIdentity(
                    run_id=run_id,
                    episode_id=crash.episode_id or f"{run_id}-ep{hver}",
                    # G5: use the EpisodeRecord's own attempt_id, not the
                    # harness version.  Multiple actions with the same
                    # harness version must not share an attempt id.
                    attempt_id=rec.attempt_id,
                    harness_version=hver,
                    harness_sha256=(
                        build_record.harness_sha256 if build_record else ""
                    ),
                    harness_dir=str(hdir.relative_to(workspace)),
                    harness_files_sha256=hfiles_sha,
                    build_id=rec.build_id,
                    input_name=crash.input_name,
                    input_sha256=crash.input_sha256,
                    input_relpath=str(input_path.relative_to(workspace)),
                    log_sha256=crash.log_sha256,
                    log_relpath=str(log_path.relative_to(workspace)),
                    source_snapshot_id=(
                        build_record.source_snapshot_id
                        if build_record else rec.source_snapshot_id
                    ),
                    fault_kind=crash.fault_kind,
                    root_cause_key=crash.root_cause_key,
                    crash_fingerprint=crash.crash_fingerprint,
                    fingerprint_kind=crash.fingerprint_kind,
                    source_files_sha256=source_files_sha,
                    binary_sha256=(build_record.binary_sha256 if build_record else ""),
                    build_log_sha256=(build_record.build_log_sha256 if build_record else ""),
                    build_command=(build_record.build_command if build_record else ""),
                    sealed_at=datetime.now(timezone.utc).isoformat(),
                )
                # Keep this auxiliary record beside, but outside, the
                # raw crash-input inventory.  It has a separate Task
                # Evidence identity and cannot mutate sealed Episode
                # inventory after the crash action has completed.
                manifest_dir = cdir.parent / f".identity-{crash.input_name}"
                manifest_path = write_crash_manifest(manifest_dir, identity)
                identity_evidence = record_required_task_event(
                    "crash_identity_manifest",
                    {
                        "status": "sealed",
                        "episode_id": rec.episode_id,
                        "input_name": crash.input_name,
                        "input_sha256": crash.input_sha256,
                        "build_id": rec.build_id,
                        "source_snapshot_id": rec.source_snapshot_id,
                    },
                    path=manifest_path,
                )
                candidate_evidence_ids.append(identity_evidence.evidence_id)
                candidate_metadata["crash_identity_evidence_id"] = (
                    identity_evidence.evidence_id
                )
                # Stage C: the target's declared legal behavioral-regression
                # spec is threaded THROUGH the builder (not hand-stuffed
                # onto replay_context afterwards), so every ReplayJob
                # producer -- not just this discovery path -- reaches the
                # independent runner with the same functional gate.
                legal_samples = _legal_sample_specs_from_metadata(metadata)
                minimized_replay = candidate_metadata.get("minimized_poc")
                minimized_replay = (
                    minimized_replay
                    if isinstance(minimized_replay, dict) else {}
                )
                minimized_replay_path = ""
                if minimized_replay.get("identity_status") == "verified":
                    container_path = str(minimized_replay.get("path") or "")
                    minimized_replay_path = str(
                        workspace / "pocs" / Path(container_path).name
                    )
                job = build_replay_job_from_crash_manifest(
                    manifest_path=manifest_dir, workspace=workspace,
                    task_id=request.task_id, vulnerability_id=vid,
                    target_id=request.target_id, vuln_sources=sources,
                    fixed_sources=fixed_sources,
                    expected_signature=signature[0],
                    expected_location=location,
                    expected_access=parse_access_class(log) or "",
                    discovery_run_id=run_id,
                    build_flags=build_flags_str,
                    legal_samples=legal_samples,
                    behavior_oracles=metadata.get("behavior_oracles") or [],
                    replay_input_path=minimized_replay_path,
                    replay_input_sha256=str(
                        minimized_replay.get("artifact_sha256") or ""
                    ) if minimized_replay_path else "",
                    replay_input_evidence_id=str(
                        minimized_replay.get("evidence_id") or ""
                    ) if minimized_replay_path else "",
                    replay_input_source_sha256=str(
                        minimized_replay.get("source_input_sha256") or ""
                    ) if minimized_replay_path else "",
                )
                candidate_metadata["replay_context"] = job.to_replay_context_dict()
                # R3 / P0-C: hand the FORMAL verifier the harness
                # validity, real smoke result and discovery-side
                # attribution.  Unknown stays UNCERTAIN -- nothing here
                # defaults preconditions to True.
                candidate_metadata["replay_context"]["harness_validity"] = (
                    stages.get("harness_validity", {}))
                candidate_metadata["replay_context"]["w1_attribution"] = attribution
                # behavior_oracles is now carried on the ReplayJob and
                # serialised by to_replay_context_dict(); no post-hoc
                # hand-stuffing here (other ReplayJob producers must not
                # have to remember it).
                candidate_metadata["project_replay"] = {
                    "workspace": str(workspace),
                    "binary_name": binary_name,
                    "image": str(metadata.get("image") or DEFAULT_RESEARCH_IMAGE),
                    "authorized": True,
                    **({"fixed_workspace": str(fixed_root)}
                       if fixed_root is not None else {}),
                }
                candidate_metadata["verification_handoff"] = (
                    verification_handoff_label(
                        fixed_root_provided=fixed_root is not None,
                        fixed_sources_present=bool(fixed_sources),
                    )
                )
                logger.info(
                    "crash candidate %s: armed independent vulnerable replay "
                    "(%d fixed files; fix_comparison=%s, input=%s sha256=%s)",
                    vid, len(fixed_sources),
                    "available" if fixed_sources else (
                        "not_provided" if fixed_root is None
                        else "no_source_files"
                    ),
                    crash.input_name, crash.input_sha256 or "unknown",
                )
                if fixed_sources:
                    hand_off.append(build_handoff_item(
                        vulnerability_id=vid,
                        cwe_id=signature[1],
                        target_name=spec.name,
                        evidence_ids=candidate_evidence_ids,
                        location={"file_path": file, "function_name": fn,
                                  "line_start": line},
                        metadata=candidate_metadata,
                    ))
            else:
                # An explicitly supplied but missing fixed tree is an
                # identity/configuration failure.  Do not silently turn
                # it into a vulnerable-only replay and lose the user's
                # requested fix comparison.
                candidate_metadata["verification_handoff"] = (
                    HANDOFF_DEFERRED_INVALID_FIXED
                )
                logger.info(
                    "crash candidate %s deferred: configured fixed source "
                    "does not exist; no replay or fix verdict fabricated", vid,
                )
        descriptors.append({"vulnerability_id": vid, "cwe_id": signature[1] if signature else None,
                            "title": f"Observed fault in {spec.name}",
                            "evidence_ids": list(candidate_evidence_ids),
                            "location": {"file_path": file, "function_name": fn, "line_start": line},
                            "metadata": candidate_metadata})
    # This optional Discovery-local direct handoff remains limited to
    # explicit vulnerable-vs-fixed experiments.  The default formal
    # VerificationAgent consumes every descriptor's identity-bound
    # replay_context, including vulnerable-only jobs without a fix tree.
    # Keep these paths distinct until the experimental direct handoff
    # is retired; it must not replace the formal Agent boundary.
    # Stage C5: the independent verification handoff books as verify on
    # the shared ledger (reserved before, settled in finally).
    if self.verifier is not None and fixed_sources and hand_off and episode.failure_kind:
        stages["verification"] = {
            "status": "deferred", "reason": "episode_execution_failed",
            "count": 0,
        }
    elif self.verifier is not None and fixed_sources and hand_off:
        # P1: size from the GRANTED reservation; no budget -> defer
        # verification honestly instead of ignoring the ledger.
        # Stage A / guide 3.A item 6: the deferred branch MUST NOT fall
        # through to the verdict loop -- previously ``verdicts`` was
        # only bound in the else branch, so the no-budget path crashed
        # with UnboundLocalError instead of ending the task honestly.
        verify_granted = task_budget.reserve("verify", 3600.0)
        if verify_granted <= 0.0:
            stages["verification"] = {
                "status": "deferred", "reason": "budget_exhausted",
                "count": 0,
                "deferred_reason": (
                    "no verification budget reserved; candidates remain "
                    "CANDIDATE and are handed to the independent "
                    "VerificationAgent on the next run with budget"),
            }
            logger.info("verification handoff deferred: no budget remains")
        else:
            t_verify = time.monotonic()
            try:
                verdicts = self._verify_hand_off(request, hand_off, loop)
            finally:
                task_budget.settle(
                    "verify", wall_seconds=time.monotonic() - t_verify,
                    calls=max(1, len(hand_off)))
            for v in verdicts:
                verification_evidence = Evidence(
                    evidence_id=f"ev-{run_id}-verification-{v.vulnerability_id}",
                    task_id=request.task_id, evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="research.discovery",
                    description=f"Independent replay verdict: {v.status.value}",
                    artifact_path=None,
                    data={"vulnerability_id": v.vulnerability_id, "status": v.status.value,
                          "rationale": v.rationale, "confidence": v.confidence},
                    reliability=0.7, created_by="research.discovery")
                persist_task_progress(verification_evidence)
                evidence.append(verification_evidence)
            stages["verification"] = {"status": "executed", "count": len(verdicts)}
            logger.info("discovery auto-triggered %d independent replay verdict(s)", len(verdicts))
    if episode.failure_kind:
        failure_reason = episode.failure_reason or episode.failure_kind
        if episode.failure_kind == RunVerdict.BUDGET_EXHAUSTED:
            limit_record = {
                "status": "deferred_by_budget",
                "verdict": episode.failure_kind,
                "reason": failure_reason,
                "completed_rounds": len(episode.rounds),
                "preserved_crashes": len(episode.crashes),
            }
            stages["termination_reason"] = "budget_exhausted"
            record("execution_limit", limit_record)
            return finish(
                reason=f"budget_exhausted: {failure_reason}", failed=False,
            )
        record("failure", {
            "status": "partial_episode_preserved",
            "verdict": episode.failure_kind,
            "reason": failure_reason,
            "completed_rounds": len(episode.rounds),
            "preserved_crashes": len(episode.crashes),
        })
        return finish(
            reason=f"{episode.failure_kind}: {failure_reason}", failed=True,
        )
    return finish()
