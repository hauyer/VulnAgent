"""Stage 2: build with repair, custom mutator, harness validity, smoke gate, and direction pilot."""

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
    _materialize_container_harness,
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
    _write_harness_manifest,
    _write_harness_snapshot,
    _write_longhaul_episode_manifest,
)
from vulnagent.automation.stages.runtime_state import (
    DiscoveryRunState,
    StageEarlyReturn,
)


def run_build_and_smoke_phase(self: Any, state: DiscoveryRunState) -> None:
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
    runner_output_artifacts = state.helpers["runner_output_artifacts"]
    runner_output_manifest_refs = state.helpers["runner_output_manifest_refs"]
    finish = state.helpers["finish"]
    persist_task_progress = state.hooks["persist_task_progress"]
    _generate_observed_model_output = state.vars.get("_generate_observed_model_output")
    _observed_model_call_refs = state.vars.get("_observed_model_call_refs")
    _record_model_call_consumption = state.vars.get("_record_model_call_consumption")
    active_version = state.vars.get("active_version")
    artifact = state.vars.get("artifact")
    client = state.vars.get("client")
    cmake_probe_memos = state.vars.get("cmake_probe_memos")
    dict_container_path = state.vars.get("dict_container_path")
    files = state.vars.get("files")
    focused_libarchive = state.focused_profile
    focused_seed_counts = state.vars.get("focused_seed_counts")
    format_seed_dirs = state.vars.get("format_seed_dirs")
    harness_versions = state.vars.get("harness_versions")
    image_digest = state.vars.get("image_digest")
    legacy_model_call_summaries = state.vars.get("legacy_model_call_summaries")
    max_len = state.vars.get("max_len")
    preferred_direction_order = state.vars.get("preferred_direction_order")
    program_index_evidence = state.vars.get("program_index_evidence")
    promoted_dict = state.vars.get("promoted_dict")
    seed_corpus_dir = state.vars.get("seed_corpus_dir")
    seed_manifest = state.vars.get("seed_manifest")
    seed_mount = state.vars.get("seed_mount")
    spec = state.vars.get("spec")
    src_dir = state.vars.get("src_dir")
    target_identity = state.vars.get("target_identity")
    trace = state.vars.get("trace")

    def _prepare_cmake_probe_memo(mode: str, build_script: str) -> None:
        if self._memo_cache is None:
            cmake_probe_memos[mode] = {"status": "disabled"}
            return
        key = cmake_probe_memo_key(
            target_name=spec.name,
            target_tree_hash=str(target_identity.get("tree_hash") or ""),
            image_digest=image_digest,
            build_script=build_script,
            mode=mode,
        )
        if key is None:
            cmake_probe_memos[mode] = {"status": "identity_unavailable"}
            return
        payload = self._memo_cache.get("cmake-probes", key)
        status = "miss"
        if payload is None:
            probes = find_legacy_cmake_probe_values(
                artifacts_root=Path(__file__).resolve().parents[3] / "artifacts",
                target_name=spec.name,
                target_tree_hash=str(target_identity.get("tree_hash") or ""),
                image_digest=image_digest,
                build_script=build_script,
                mode=mode,
            )
            if probes:
                migrated = {
                    "schema": "cmake-probe-memo/2",
                    "variables": probes,
                }
                if self._memo_cache.put(
                    "cmake-probes", key, migrated,
                    ttl_seconds=90 * 24 * 60 * 60,
                ):
                    payload = migrated
                    status = "migrated_prior_run"
        variables = payload.get("variables") if isinstance(payload, dict) else None
        if isinstance(variables, dict):
            named_probe_names = {
                name for name in variables
                if isinstance(name, str) and not name.startswith((
                    "HAVE_", "CMAKE_HAVE_", "SIZEOF_",
                ))
            }
            safe_variables = parse_cmake_probe_cache(
                "\n".join(
                    f"{name}:INTERNAL={value}"
                    for name, value in variables.items()
                    if isinstance(name, str) and isinstance(value, str)
                ),
                allowed_probe_names=named_probe_names,
            )
            if safe_variables:
                init_path = workspace / f"cmake_probe_init_{mode}.cmake"
                try:
                    init_path.write_text(
                        render_cmake_probe_init(
                            safe_variables,
                            allowed_probe_names=named_probe_names,
                        ),
                        encoding="utf-8", newline="\n",
                    )
                except OSError:
                    cmake_probe_memos[mode] = {"status": "cache_write_unavailable"}
                    return
                cmake_probe_memos[mode] = {
                    "status": "hit" if status == "miss" else status,
                    "probe_count": len(safe_variables),
                    "cache_key_prefix": key[:12],
                    "authoritative": False,
                }
                return
        cmake_probe_memos[mode] = {
            "status": status,
            "probe_count": 0,
            "cache_key_prefix": key[:12],
            "authoritative": False,
        }

    def _host_readback_path(*parts: str) -> Path:
        return workspace / ".vulnagent-host-readback" / Path(*parts)

    def _host_directory_available(path: Path) -> bool:
        try:
            return path.is_dir()
        except OSError:
            return False

    def _capture_cmake_probe_memo(mode: str) -> None:
        memo = cmake_probe_memos.get(mode)
        if self._memo_cache is None or not isinstance(memo, dict):
            return
        key_prefix = memo.get("cache_key_prefix")
        # The exact key is kept in this closure only; artifacts expose
        # a short prefix so the cache remains auditable without leaking
        # source or environment details.
        key = cmake_probe_keys.get(mode)
        if not isinstance(key, str) or not key:
            return
        build_name = "cmbuild-cov" if mode == "coverage" else "cmbuild"
        readback_name = (
            f"build-cov-v{active_version}"
            if mode == "coverage"
            else f"build-v{active_version}"
        )
        readback_dir = _host_readback_path(readback_name)
        build_root = (
            readback_dir if _host_directory_available(readback_dir)
            else workspace / "build"
        )
        cache_path = build_root / build_name / "CMakeCache.txt"
        try:
            probes = read_completed_cmake_cache(cache_path)
        except OSError:
            probes = None
        if not probes:
            return
        stored = self._memo_cache.put(
            "cmake-probes", key,
            {"schema": "cmake-probe-memo/2", "variables": probes},
            ttl_seconds=90 * 24 * 60 * 60,
        )
        memo.update({
            "probe_count": len(probes),
            "store_status": "stored" if stored else "over_capacity_or_error",
            "authoritative": False,
        })
        stages.setdefault("cmake_probe_cache", {})[mode] = dict(memo)

    cmake_probe_keys: dict[str, str] = {}

    def _prepare_probe(mode: str, build_script: str) -> None:
        key = cmake_probe_memo_key(
            target_name=spec.name,
            target_tree_hash=str(target_identity.get("tree_hash") or ""),
            image_digest=image_digest,
            build_script=build_script,
            mode=mode,
        )
        if key:
            cmake_probe_keys[mode] = key
        _prepare_cmake_probe_memo(mode, build_script)

    _prepare_probe("build", artifact.build_sh)
    _prepare_probe("coverage", artifact.build_cov_sh)
    stages["cmake_probe_cache"] = {
        mode: dict(details) for mode, details in cmake_probe_memos.items()
    }

    runner = self.runner_factory(workspace, str(metadata.get("image") or DEFAULT_RESEARCH_IMAGE))
    # G5: the seed corpus dir must be mounted read-only in Docker so a
    # fuzz round cannot mutate the initial seed set by mistake.  The
    # whole /workspace is mounted rw; we overlay the seed dir with a
    # separate :ro mount so the argv carries the :ro flag.
    if isinstance(runner, SubprocessDockerRunner):
        runner = SubprocessDockerRunner(
            host_workspace=runner.host_workspace,
            image=runner.image,
            docker_bin=runner.docker_bin,
            cpus=runner.cpus,
            memory=runner.memory,
            pids_limit=runner.pids_limit,
            read_only_mounts=(
                *runner.read_only_mounts,
                (str(seed_corpus_dir), "/workspace/seed_corpus/"),
            ),
        )
    # Every container command (build, smoke, coverage, fuzz, file/log
    # readback, minimization) now reserves and settles against the
    # same Task ledger at the external-process boundary.
    runner = TaskBudgetedContainerRunner(
        runner, task_budget, cancel_event=cancel_event,
    )
    with self._cancel_lock:
        self._active_runners[request.task_id] = runner
        already_cancelled = cancel_event.is_set()
    if already_cancelled:
        runner.cancel()
    binary_name = f"{spec.name}_fuzzer"
    harness = workspace / "harness"
    harness_path = harness / f"{spec.name}_fuzzer.c"
    # The coverage binary is a FIXED, separate identity from the fuzz
    # binary; llvm-cov always reads the cov binary's profile. The
    # placeholder build_fixed.sh / apply_fix.py are NOT executed here and
    # never recorded as a real patch or fix verification.
    cov_binary_name = f"{spec.name}_fuzzer_cov"
    coverage_cache: dict[tuple[str, str], str] = {}
    state.coverage_built_family = ""
    state.coverage_expected_identity = None
    coverage_reserve_state: dict[str, object] = {
        "status": "not_reserved",
        "requested_seconds": 0.0,
        "protected_seconds": 0.0,
        "released_seconds": 0.0,
    }

    def _content_hash(root: Path, files: list[str]) -> str:
        digest = hashlib.sha256()
        count = 0
        for raw_path in sorted(files):
            path = Path(raw_path)
            try:
                relative = path.relative_to(root).as_posix()
                payload = path.read_bytes()
            except (OSError, ValueError):
                return ""
            digest.update(relative.encode("utf-8", errors="replace"))
            digest.update(b"\0")
            digest.update(hashlib.sha256(payload).digest())
            count += 1
        return digest.hexdigest() if count else ""

    def _corpus_identity(
        working_corpus_root: Path | None = None,
    ) -> tuple[str, int]:
        digest = hashlib.sha256()
        count = 0
        for label, root in (
            ("working", working_corpus_root or (workspace / "corpus")),
            ("readonly-seeds", seed_corpus_dir),
        ):
            if not root.is_dir():
                continue
            for path in sorted(p for p in root.rglob("*") if p.is_file()):
                try:
                    relative = path.relative_to(root).as_posix()
                    content_hash = _sha256_file(path)
                except OSError:
                    return "", 0
                digest.update(label.encode("utf-8"))
                digest.update(b"\0")
                digest.update(relative.encode("utf-8", errors="replace"))
                digest.update(b"\0")
                digest.update(content_hash.encode("ascii"))
                digest.update(b"\n")
                count += 1
        return (digest.hexdigest() if count else "", count)

    def _run_recorded_runner_action(
        *, action: str, adapter_action: str, command: str,
        timeout_s: float, result_stage: str, result_schema: str,
        decision_reason: str | None = None,
        result_fields: Callable[[ExecResult], dict[str, object]] | None = None,
        workspace_exports: dict[str, str] | None = None,
    ) -> ExecResult:
        """Run one bounded adapter action through Task Evidence lifecycle."""
        operation_id = f"op-{uuid.uuid4().hex}"
        decision = record_required_task_event(
            "research_turn_decision",
            {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": action,
                "action": action,
                "reason": (
                    decision_reason
                    or "source coverage measurement requires this bounded runner action"
                ),
            },
        )
        record_required_task_event(
            "research_turn_action_started",
            {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": action,
                "adapter_action": adapter_action,
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": decision.evidence_id,
            },
        )
        capture = None
        output_manifest_path: Path | None = None
        output_refs: list[dict[str, object]] = []
        export_payloads: list[dict[str, object]] = []
        try:
            with bind_research_operation(operation_id) as capture:
                if workspace_exports:
                    result = runner.run_shell_with_exports(
                        command, workspace_exports, timeout_s=timeout_s,
                    )
                else:
                    result = runner.run_shell(command, timeout_s=timeout_s)
            output_reference = getattr(
                result, "output_manifest_artifact", None,
            )
            if output_reference:
                output_manifest_path, output_refs = runner_output_artifacts(
                    output_reference,
                )
                if output_manifest_path is None:
                    raise ValueError(
                        "runner output artifact failed identity validation"
                    )
            raw_exports = getattr(result, "workspace_exports", ())
            if not isinstance(raw_exports, (tuple, list)) or len(raw_exports) > 32:
                raise ValueError("Runner workspace export result is malformed")
            for item in raw_exports:
                if not isinstance(item, dict):
                    raise ValueError("Runner workspace export entry is malformed")
                source = item.get("container_path")
                path = item.get("workspace_path")
                sha = item.get("sha256")
                size = item.get("bytes")
                count = item.get("file_count")
                if (
                    not isinstance(source, str)
                    or not source.startswith("/workspace/")
                    or not isinstance(path, str)
                    or Path(path).is_absolute()
                    or ".." in Path(path).parts
                    or not path.replace("\\", "/").startswith(
                        ".vulnagent-host-readback/",
                    )
                    or not isinstance(sha, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", sha)
                    or isinstance(size, bool)
                    or not isinstance(size, int)
                    or size < 0
                    or isinstance(count, bool)
                    or not isinstance(count, int)
                    or count < 0
                ):
                    raise ValueError("Runner workspace export identity is invalid")
                export_payloads.append({
                    "container_path": source,
                    "workspace_path": path.replace("\\", "/"),
                    "sha256": sha,
                    "bytes": size,
                    "file_count": count,
                })
            extra_result_fields = result_fields(result) if result_fields else {}
            if not isinstance(extra_result_fields, dict) or {
                "schema", "operation_id", "run_id", "requested_action",
                "decision_evidence_id", "exit_code", "stdout_sha256",
                "stdout_bytes", "stderr_sha256", "stderr_bytes",
                "artifact_file_refs", "workspace_exports",
            }.intersection(extra_result_fields):
                raise ValueError(
                    "runner action result projection contains invalid or reserved fields"
                )
        except Exception as exc:
            actual_action = capture.snapshot() if capture is not None else None
            output_manifest_path, output_refs = runner_output_artifacts(
                getattr(exc, "output_manifest_path", None),
            )
            failure_payload: dict[str, object] = {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": action,
                "adapter_action": adapter_action,
                "actual_action": actual_action,
                "actual_action_status": (
                    "runner_invocations_recorded"
                    if isinstance(actual_action, dict)
                    and actual_action.get("call_count", 0) > 0
                    else "unknown_or_not_started"
                ),
                "failure_kind": f"{action}_{type(exc).__name__}"[:96],
                "decision_evidence_id": decision.evidence_id,
            }
            if output_manifest_path is not None:
                failure_payload["artifact_file_refs"] = output_refs
            record_required_task_event(
                "research_turn_action_failed",
                failure_payload,
                path=output_manifest_path,
            )
            raise

        actual_action = capture.snapshot()
        stdout_payload = (result.stdout or "").encode(
            "utf-8", errors="replace",
        )
        stderr_payload = (result.stderr or "").encode(
            "utf-8", errors="replace",
        )
        result_payload = {
                "schema": result_schema,
                "operation_id": operation_id,
                "run_id": run_id,
                "requested_action": action,
                "decision_evidence_id": decision.evidence_id,
                "exit_code": result.returncode,
                "stdout_sha256": getattr(result, "stdout_sha256", "")
                or hashlib.sha256(stdout_payload).hexdigest(),
                "stdout_bytes": getattr(result, "stdout_bytes", None)
                if getattr(result, "stdout_sha256", "")
                and type(getattr(result, "stdout_bytes", None)) is int
                else len(stdout_payload),
                "stderr_sha256": getattr(result, "stderr_sha256", "")
                or hashlib.sha256(stderr_payload).hexdigest(),
                "stderr_bytes": getattr(result, "stderr_bytes", None)
                if getattr(result, "stderr_sha256", "")
                and type(getattr(result, "stderr_bytes", None)) is int
                else len(stderr_payload),
                "output_complete": not bool(getattr(
                    result, "output_truncated", False,
                )),
                "workspace_exports": export_payloads,
                **({"artifact_file_refs": output_refs}
                   if output_manifest_path is not None else {}),
                **extra_result_fields,
            }

        def record_persistence_failure(
            failure_kind: str,
            *,
            result_evidence_id: str | None = None,
        ) -> None:
            """Record that an adapter returned but its audit write failed."""
            try:
                record_required_task_event(
                    "research_turn_action_failed",
                    {
                        "schema": "research-turn-event/2",
                        "operation_id": operation_id,
                        "round_no": 0,
                        "requested_action": action,
                        "adapter_action": adapter_action,
                        "actual_action": actual_action,
                        "actual_action_status": (
                            "runner_invocations_recorded"
                            if actual_action.get("call_count", 0) > 0
                            else "adapter_returned"
                        ),
                        "failure_kind": failure_kind,
                        "observed_exit_code": result.returncode,
                        "observed_stdout_sha256": result_payload[
                            "stdout_sha256"
                        ],
                        "observed_stdout_bytes": result_payload[
                            "stdout_bytes"
                        ],
                        "observed_stderr_sha256": result_payload[
                            "stderr_sha256"
                        ],
                        "observed_stderr_bytes": result_payload[
                            "stderr_bytes"
                        ],
                        **({"artifact_file_refs": output_refs}
                           if output_manifest_path is not None else {}),
                        "result_evidence_id": result_evidence_id,
                        "decision_evidence_id": decision.evidence_id,
                    },
                    path=output_manifest_path,
                )
            except RequiredEvidencePersistenceError:
                logger.exception(
                    "Unable to persist runner action audit failure for %s",
                    operation_id,
                )

        try:
            result_evidence = record_required_task_event(
                result_stage, result_payload,
                path=output_manifest_path,
            )
        except RequiredEvidencePersistenceError:
            record_persistence_failure(
                f"{result_stage}_persistence_failed",
            )
            raise

        try:
            record_required_task_event(
                "research_turn_observation",
                {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": 0,
                "requested_action": action,
                "adapter_action": adapter_action,
                "actual_action": actual_action,
                "actual_action_status": (
                    "runner_invocations_recorded"
                    if actual_action.get("call_count", 0) > 0
                    else "adapter_returned"
                ),
                "result_evidence_id": result_evidence.evidence_id,
                "result_status": (
                    "ok" if result.returncode == 0 else "failed"
                ),
                "decision_evidence_id": decision.evidence_id,
                },
            )
        except RequiredEvidencePersistenceError:
            record_persistence_failure(
                "research_turn_observation_persistence_failed",
                result_evidence_id=result_evidence.evidence_id,
            )
            raise
        return result

    def provider(working_corpus_path: str = "/workspace/corpus") -> str:
        """Measure this exact harness/build against this exact corpus.

        The profile and result live under a unique measurement ID.
        Repeated readers reuse the same artifact only when both the
        build family and corpus contents match byte-for-byte.
        """
        container_corpus = PurePosixPath(working_corpus_path)
        if (not container_corpus.is_absolute()
                or container_corpus.parts[:2] != ("/", "workspace")
                or ".." in container_corpus.parts):
            return json.dumps({
                "status": "error",
                "reason": "coverage corpus path escapes /workspace",
            })
        host_corpus = workspace.joinpath(*container_corpus.parts[2:])
        if not host_corpus.is_relative_to(workspace):
            return json.dumps({
                "status": "error",
                "reason": "coverage corpus path escapes task workspace",
            })
        released_reserve = runner.release_reserve(_COVERAGE_RESERVE_NAME)
        if released_reserve:
            coverage_reserve_state.update({
                "status": "released_for_measurement",
                "released_seconds": round(released_reserve, 3),
            })
            stages["coverage_budget_reserve"] = dict(coverage_reserve_state)
        source_hash = _content_hash(src_dir, _source_files(src_dir))
        harness_hash = _sha256_file(harness_path) if harness_path.is_file() else ""
        build_script_hash = (
            _sha256_file(harness / "build.sh")
            if (harness / "build.sh").is_file() else ""
        )
        cov_script_hash = (
            _sha256_file(harness / "build_cov.sh")
            if (harness / "build_cov.sh").is_file() else ""
        )
        corpus_hash, corpus_count = _corpus_identity(host_corpus)
        image_name = str(metadata.get("image") or DEFAULT_RESEARCH_IMAGE)
        if not all((source_hash, harness_hash, build_script_hash,
                    cov_script_hash, corpus_hash)):
            return json.dumps({
                "status": "unavailable",
                "reason": "coverage identity or corpus snapshot is incomplete",
            })
        family_hash = hashlib.sha256(
            "|".join((source_hash, harness_hash, build_script_hash,
                      cov_script_hash, image_name)).encode("utf-8")
        ).hexdigest()
        corpus_id = corpus_hash[:16]
        expected = CoverageIdentity(
            build_hash=family_hash, source_hash=source_hash,
            harness_hash=harness_hash, corpus_id=corpus_id,
            corpus_hash=corpus_hash,
        )
        state.coverage_expected_identity = expected
        key = (family_hash, corpus_hash)
        if key in coverage_cache:
            return coverage_cache[key]

        # Coverage build + replay + export reserves the measured cost
        # (see _COVERAGE_BUILD_RESERVE_S); the longer per-step timeouts
        # remain safety ceilings, not the reservation. Do not start a
        # partial sequence near the deadline; keep the fuzz result and
        # its evidence intact, and report coverage as
        # deferred/unavailable for this run.
        coverage_budget_required = (
            _COVERAGE_FRESH_RESERVE_S
            if state.coverage_built_family != family_hash
            else _COVERAGE_REUSE_RESERVE_S
        )
        # Coverage measurement is a PREPARATION-stage cost, so it is
        # bounded by the preparation allowance, not the fuzz wall cap.
        coverage_budget_available = preparation_remaining_seconds()
        if (coverage_budget_available is not None
                and coverage_budget_available < coverage_budget_required):
            payload = {
                "status": "unavailable",
                "reason": (
                    "coverage measurement deferred: insufficient Task "
                    f"budget ({coverage_budget_available:.1f}s available; "
                    f"{coverage_budget_required:.0f}s required)"
                ),
                "identity": expected.to_dict(),
            }
            stages["coverage_deferred"] = {
                "status": "deferred",
                "available_seconds": round(coverage_budget_available, 3),
                "required_seconds": coverage_budget_required,
                "build_family": family_hash,
                "corpus_hash": corpus_hash,
            }
            coverage_cache[key] = json.dumps(payload, sort_keys=True)
            return coverage_cache[key]

        if state.coverage_built_family != family_hash:
            try:
                cov_build = _run_recorded_runner_action(
                    action="coverage_build",
                    adapter_action="Discovery.build_coverage",
                    command="sh /workspace/harness/build_cov.sh",
                    timeout_s=_COVERAGE_BUILD_TIMEOUT_S,
                    result_stage="coverage_runner_action_result",
                    result_schema="coverage-runner-result/1",
                    workspace_exports={
                        "/workspace/build": (
                            f".vulnagent-host-readback/build-cov-v{active_version}"
                        ),
                    },
                )
                _capture_cmake_probe_memo("coverage")
            except _TaskEvidencePersistenceError:
                raise
            except Exception as exc:
                if cancel_event.is_set():
                    raise
                payload = {"status": "error", "reason": f"coverage build failed: {exc}"}
                stages["cov_build"] = payload
                coverage_cache[key] = json.dumps(payload)
                return coverage_cache[key]
            stages["cov_build"] = {
                "status": "ok" if cov_build.returncode == 0 else "failed",
                "rc": cov_build.returncode,
                "build_family": family_hash,
                "tail": (cov_build.stdout or cov_build.stderr or "")[-300:],
            }
            if cov_build.returncode != 0:
                payload = {
                    "status": "error",
                    "reason": "coverage build returned nonzero",
                    "identity": expected.to_dict(),
                }
                coverage_cache[key] = json.dumps(payload)
                return coverage_cache[key]
            state.coverage_built_family = family_hash

        measurement_id = uuid.uuid4().hex[:16]
        identity_payload = {
            "build_hash": family_hash,
            "source_hash": source_hash,
            "harness_hash": harness_hash,
            "corpus_id": corpus_id,
            "corpus_hash": corpus_hash,
        }
        replay_command = build_cov_replay_cmd(
            cov_binary_name, measurement_id, max_len=max_len,
            working_corpus_path=container_corpus.as_posix())
        try:
            replay = _run_recorded_runner_action(
                action="coverage_replay",
                adapter_action="Discovery.replay_coverage",
                command=replay_command,
                timeout_s=_COVERAGE_REPLAY_TIMEOUT_S,
                result_stage="coverage_runner_action_result",
                result_schema="coverage-runner-result/1",
            )
        except _TaskEvidencePersistenceError:
            raise
        except Exception as exc:
            if cancel_event.is_set():
                raise
            replay = None
            replay_error = str(exc)
        else:
            replay_error = ""
        if replay is None or replay.returncode != 0:
            unavailable = (
                replay is not None and replay.returncode == 3
                and "empty corpus" in (replay.stderr or "")
            )
            payload = {
                "status": "unavailable" if unavailable else "error",
                "reason": replay_error or (
                    (replay.stderr or replay.stdout or "coverage replay failed")[-500:]
                    if replay is not None else "coverage replay failed"
                ),
                "identity": expected.to_dict(),
            }
        else:
            try:
                exported = _run_recorded_runner_action(
                    action="coverage_export",
                    adapter_action="Discovery.export_coverage",
                    command=build_cov_sets_cmd(
                        cov_binary_name, measurement_id=measurement_id,
                        identity=identity_payload,
                    ),
                    timeout_s=_COVERAGE_EXPORT_TIMEOUT_S,
                    result_stage="coverage_runner_action_result",
                    result_schema="coverage-runner-result/1",
                )
                payload = json.loads(exported.stdout or "{}")
            except _TaskEvidencePersistenceError:
                raise
            except Exception as exc:
                if cancel_event.is_set():
                    raise
                payload = {"status": "error", "reason": f"coverage export failed: {exc}"}
            if not isinstance(payload, dict):
                payload = {"status": "error", "reason": "coverage exporter returned non-object JSON"}
            if payload.get("status") not in ("ok", "unavailable", "error"):
                payload = {
                    "status": "unavailable",
                    "reason": "coverage exporter returned no measurement status",
                }
            if payload.get("status") == "ok":
                actual = identity_from_cov_blob(payload)
                identity_fields = payload.get("identity") or {}
                missing = [name for name, value in (
                    ("binary_hash", actual.binary_hash),
                    ("profile_hash", actual.profile_hash),
                    ("profraw_hash", identity_fields.get("profraw_hash")),
                    ("measurement_id", identity_fields.get("measurement_id")),
                ) if not value]
                if (missing or not actual.comparable_with(expected)
                        or actual.corpus_hash != corpus_hash
                        or actual.corpus_id != corpus_id
                        or identity_fields.get("measurement_id") != measurement_id):
                    payload = {
                        "status": "error",
                        "reason": "coverage measurement identity mismatch",
                        "missing_identity_fields": missing,
                        "expected_identity": expected.to_dict(),
                        "actual_identity": identity_fields,
                    }

        measurement_path = workspace / "coverage" / f"{measurement_id}.json"
        measurement_path.parent.mkdir(parents=True, exist_ok=True)
        measurement_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8", newline="\n",
        )
        measurement_summary = {
            "measurement_id": measurement_id,
            "status": payload.get("status", "error"),
            "input_count": corpus_count,
            "build_hash": family_hash,
            "source_hash": source_hash,
            "harness_hash": harness_hash,
            "corpus_hash": corpus_hash,
            "artifact": str(measurement_path),
            "reason": payload.get("reason", ""),
        }
        stages.setdefault("coverage_measurements", []).append(measurement_summary)
        record(f"coverage_{measurement_id}", measurement_summary, measurement_path)
        serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        coverage_cache[key] = serialized
        return serialized

    # --- Stage A / guide 3.A item 5: ONE execution-config factory.
    # seed corpus mount, dictionary, max_len and limits are decided
    # HERE, once, for every action (initial run, accepted/rejected
    # improvement, probe, fuzz block).  Previously the initial run
    # mounted the harvested seed corpus but the improvement / probe /
    # fuzz EpisodeRunner constructions silently dropped
    # ``read_only_seed_dirs`` -- so later blocks fuzzed without the
    # exact seed corpus ep1 ran on.  All blocks MUST go through this
    # factory; no direct EpisodeRunner construction anywhere below.
    def _make_episode_runner(
        *, already_built: bool,
        working_corpus_path: str = "/workspace/corpus",
        random_seed: int | None = None,
        focus_function: str = "",
        binary_name_override: str | None = None,
        build_log_version: int | None = None,
    ) -> EpisodeRunner:
        def _capture_build_log(result: ExecResult) -> None:
            version = active_version if build_log_version is None else build_log_version
            log_path = workspace / f"build-v{version}.log"
            log_path.write_text(
                (result.stdout or "") + "\n" + (result.stderr or ""),
                encoding="utf-8",
                errors="replace",
            )

        def _record_episode_build_action(
            command: str, timeout_s: float,
        ) -> ExecResult:
            if command == "sh /workspace/harness/build.sh":
                version = active_version if build_log_version is None else build_log_version
                return _run_recorded_runner_action(
                    action="harness_build",
                    adapter_action="Discovery.build_harness",
                    command=command,
                    timeout_s=timeout_s,
                    result_stage="harness_build_action_result",
                    result_schema="harness-build-result/1",
                    workspace_exports={
                        "/workspace/build": (
                            f".vulnagent-host-readback/build-v{version}"
                        ),
                    },
                )
            if command == f"test -x /workspace/build/{binary_name}":
                return _run_recorded_runner_action(
                    action="harness_binary_check",
                    adapter_action="Discovery.check_harness_binary",
                    command=command,
                    timeout_s=timeout_s,
                    result_stage="harness_binary_check_result",
                    result_schema="harness-binary-check/1",
                )
            raise ValueError(
                "EpisodeRunner requested an unregistered build action"
            )

        return EpisodeRunner(
            runner, binary_name_override or binary_name,
            cov_sets_provider=lambda: provider(working_corpus_path),
            cov_binary_name=cov_binary_name,
            already_built=already_built,
            dict_path=dict_container_path, max_len=max_len,
            read_only_seed_dirs=[seed_mount],
            working_corpus_path=working_corpus_path,
            random_seed=random_seed,
            focus_function=focus_function,
            build_log_sink=_capture_build_log,
            build_action=_record_episode_build_action,
        )

    # --- Stage B / guide 3.B: the append-only EpisodeRecord stream and
    # the per-version BuildRecord cache are initialized BEFORE the
    # longhaul block runs, so the on_chunk callback can seal each chunk
    # into its OWN EpisodeRecord DURING run_campaign -- instead of
    # re-deriving every chunk from the active rounds/ dirs afterwards.
    episode_records: list[EpisodeRecord] = []
    state.action_seq = 0
    # Stage A / guide 3.A item 3: ONE BuildRecord per successful build,
    # keyed by harness version.  Measured from the actual produced
    # binary + build materials; every EpisodeRecord of that build
    # references the SAME record.
    build_records: dict[int, BuildRecord] = {}

    def _measure_build_identity(version: int) -> BuildRecord:
        """Measure the produced binary + build materials for ``version``
        and cache the :class:`BuildRecord`.  Missing artifacts degrade
        to empty (never a fabricated digest); the sha256sum probe goes
        through the injected runner port so tests can fake it."""
        if version in build_records:
            return build_records[version]
        bin_sha = ""
        try:
            res = _run_recorded_runner_action(
                action="build_identity_probe",
                adapter_action="Discovery.measure_build_identity",
                command=f"sha256sum /workspace/build/{binary_name}",
                timeout_s=30,
                result_stage="build_identity_probe_result",
                result_schema="build-identity-probe/1",
                decision_reason=(
                    "measure the built binary bytes before binding its replay identity"
                ),
                result_fields=lambda result: {
                    "binary_sha256": (
                        (result.stdout or "").strip().split()[0].lower()
                        if re.fullmatch(
                            r"[0-9a-fA-F]{64}",
                            (result.stdout or "").strip().split()[0]
                            if (result.stdout or "").strip().split()
                            else "",
                        ) else None
                    ),
                },
            )
            out = (res.stdout or "").strip()
            candidate_sha = out.split()[0] if out.split() else ""
            bin_sha = (
                candidate_sha.lower()
                if re.fullmatch(r"[0-9a-fA-F]{64}", candidate_sha)
                else ""
            )
        except RequiredEvidencePersistenceError:
            raise
        except Exception as exc:  # identity measurement never kills run
            logger.info("binary sha probe for v%d failed: %s", version, exc)
        blog = workspace / f"build-v{version}.log"
        log_sha = _sha256_file(blog) if blog.is_file() else ""
        hsha = harness_versions.get(version, {}).get("harness_sha256", "")
        hdir = harness_versions.get(version, {}).get("dir", "")
        src_id = str(getattr(spec, "source_snapshot_id", "") or "")
        build_command = "sh /workspace/harness/build.sh"
        build_id = build_identity_id(
            binary_sha256=bin_sha,
            harness_sha256=hsha,
            build_log_sha256=log_sha,
            source_snapshot_id=src_id,
            build_command=build_command,
        )
        rec = BuildRecord(
            version=version, build_id=build_id, binary_sha256=bin_sha,
            build_command=build_command,
            build_log_sha256=log_sha, harness_dir=hdir,
            harness_sha256=hsha, source_snapshot_id=src_id)
        build_records[version] = rec
        return rec

    def _build_id_of(version: int) -> str:
        try:
            return _measure_build_identity(version).build_id
        except Exception:  # pragma: no cover - defensive fallback
            hsha = harness_versions.get(version, {}).get("harness_sha256", "")
            return hashlib.sha256(
                f"{hsha}|unmeasured".encode("utf-8")).hexdigest()[:16]

    # --- Stage-3b/C: hour+ long-haul campaign.  When the caller passes a
    # large time_budget (>longhaul threshold) we build a LonghaulPlan and
    # the dual-corpus libFuzzer command (writable working corpus FIRST,
    # read-only seed corpus SECOND, -use_value_profile=1, -fork=jobs,
    # -artifact_prefix=.../).  Short rounds (no big time budget) keep the
    # existing smoke EpisodeRunner path unchanged.
    longhaul: dict = {}
    longhaul_plan: LonghaulPlan | None = None
    try:
        budget_s = int(metadata.get("time_budget_seconds") or
                       request.time_budget_seconds or 0)
        longhaul_threshold = int(metadata.get("longhaul_threshold") or 3600)
        if budget_s >= longhaul_threshold:
            campaign_seed = (
                research_random_seed
                if research_random_seed is not None
                else int(run_id[:8], 16) & 0x7FFFFFFF
            )
            longhaul_plan = LonghaulPlan(
                total_seconds=budget_s,
                chunk_seconds=int(metadata.get("chunk_seconds") or 1800),
                working_corpus_dir="/workspace/corpus/",
                seed_corpus_dir="/workspace/seed_corpus/",
                crash_dir="/workspace/crashes/",
                jobs=int(metadata.get("fork_jobs") or 2),
                use_value_profile=True,
                entropic=bool(metadata.get("entropic") is True),
                max_len=max_len,
                dict_path=(dict_container_path
                           if promoted_dict.is_file() else None),
                random_seed=campaign_seed,
            )
            lh_cmd = build_libfuzzer_cmd(
                longhaul_plan,
                binary=f"/workspace/build/{binary_name}",
                seed_corpus_dir="/workspace/seed_corpus/",
                working_corpus_dir="/workspace/corpus/",
                crash_dir="/workspace/crashes/",
                seed=longhaul_plan.random_seed,
            )
            longhaul = {
                "status": "planned", "total_seconds": budget_s,
                "chunk_seconds": longhaul_plan.chunk_seconds,
                "random_seed": longhaul_plan.random_seed,
                "jobs": longhaul_plan.jobs,
                "use_value_profile": longhaul_plan.use_value_profile,
                "entropic": longhaul_plan.entropic,
                "resume": False,
                "dual_dir_command": lh_cmd,
            }
            stages["longhaul"] = longhaul
            record("longhaul", longhaul)
    except Exception as exc:  # longhaul plan must never break the smoke path
        logger.warning("longhaul plan build skipped: %s", exc)
        longhaul = {"status": "unavailable", "reason": str(exc)}
        stages["longhaul"] = longhaul

    # --- Closed loop (1): caller-controlled build with LLM harness repair ---
    # Dynamically executing Tasks always build and smoke-test before
    # fuzzing. Prepare-only Tasks may generate or inspect artifacts,
    # but must never invoke the target build or runner as a side effect.
    already_built = False
    # Prepare-only Tasks keep static facts but leave build/smoke unknown;
    # executing Tasks populate these fields from the real preflight.
    harness_validity = static_harness_validity(
        harness_path.read_text(encoding="utf-8"),
        known_entries=frozenset(e.name for e in spec.entry_functions),
        entry_signatures={e.name: e.signature for e in spec.entry_functions},
        lifecycle_profile=(
            artifact.generator[len("lifecycle:"):]
            if artifact.generator.startswith("lifecycle:") else ""
        ),
    )
    bad_harness_diags: list[str] = []
    smoke_state = SMOKE_UNKNOWN
    build_log_text = ""
    if execute:
        harness_repair_enabled = (
            metadata.get("generate_harness") is True
            and client.is_available()[0]
        )
        repair_attempts = 0
        repair_log_tail = ""
        harness_repair_call_summaries: list[dict[str, object]] = []
        build_ok = False
        for attempt in range(MAX_REPAIR_ATTEMPTS + 1):
            res = _run_recorded_runner_action(
                action="harness_build",
                adapter_action="Discovery.build_harness",
                command="sh /workspace/harness/build.sh",
                timeout_s=1800.0,
                result_stage="harness_build_action_result",
                result_schema="harness-build-result/1",
            )
            _capture_cmake_probe_memo("build")
            build_log_text = (res.stdout or "") + "\n" + (res.stderr or "")
            # W2: every build attempt keeps its own immutable log, including
            # the failed v0 build log (build-v{N}.log).
            (workspace / f"build-v{active_version}.log").write_text(
                build_log_text, encoding="utf-8", errors="replace")
            gate = gate_harness_build(build_returncode=res.returncode, build_log=build_log_text)
            if gate.accepted:
                check = _run_recorded_runner_action(
                    action="harness_binary_check",
                    adapter_action="Discovery.check_harness_binary",
                    command=f"test -x /workspace/build/{binary_name}",
                    timeout_s=30,
                    result_stage="harness_binary_check_result",
                    result_schema="harness-binary-check/1",
                )
                if check.returncode == 0:
                    build_ok = True
                    break
            # Build did not pass; attempt an LLM repair if budget remains.
            if not harness_repair_enabled or attempt >= MAX_REPAIR_ATTEMPTS:
                break
            if harness_repair_enabled:
                repair_call_summary_start = len(
                    legacy_model_call_summaries
                )
                try:
                    current_harness = harness_path.read_text(encoding="utf-8")
                    new_harness = repair_harness_once(
                        llm_generate=lambda p: (
                            _generate_observed_model_output(
                                p,
                                purpose=ModelPurpose.HARNESS_REPAIR,
                                downstream_consumer="repair_harness_once",
                                source_descriptors=(
                                    {
                                        "kind": "active_harness",
                                        "version": active_version,
                                        "sha256": sha256_text(
                                            current_harness,
                                        ),
                                        "characters": len(
                                            current_harness,
                                        ),
                                    },
                                    {
                                        "kind": "build_log",
                                        "sha256": sha256_text(
                                            build_log_text,
                                        ),
                                        "characters": len(
                                            build_log_text,
                                        ),
                                    },
                                ),
                                source_evidence_ids=(
                                    program_index_evidence.evidence_id,
                                ),
                            )
                        ),
                        spec=spec, current_harness=current_harness,
                        build_log=build_log_text,
                    )
                    # W2: the repaired harness becomes a NEW immutable
                    # harness-v{N+1} snapshot; v0 (and its failure log)
                    # are never overwritten.
                    active_version += 1
                    repaired_files = dict(files)
                    repaired_files[f"{spec.name}_fuzzer.c"] = new_harness
                    vdir, vhashes = _write_harness_snapshot(
                        workspace, active_version, repaired_files)
                    harness_versions[active_version] = {
                        "dir": str(vdir),
                        "harness_sha256": vhashes.get(f"{spec.name}_fuzzer.c", ""),
                    }
                    _materialize_container_harness(workspace, vdir)
                    _write_harness_manifest(workspace, active_version, harness_versions)
                    repair_attempts = attempt + 1
                    repair_log_tail = build_log_text[-400:]
                except (ValueError, OSError) as exc:
                    logger.warning("harness repair attempt %d failed: %s", attempt + 1, exc)
                    repair_log_tail = str(exc)
                    break
                finally:
                    harness_repair_call_summaries.extend(
                        legacy_model_call_summaries[
                            repair_call_summary_start:
                        ]
                    )
        harness_repair_call_refs = _observed_model_call_refs(
            harness_repair_call_summaries,
        )
        repair_output_path = (
            Path(harness_versions[active_version]["dir"])
            / f"{spec.name}_fuzzer.c"
        )
        repair_consumption = _record_model_call_consumption(
            harness_repair_call_summaries,
            purpose=ModelPurpose.HARNESS_REPAIR,
            downstream_consumer="repair_harness_once",
            consumer_status=(
                "accepted" if repair_attempts > 0
                else "rejected_or_fallback"
            ),
            output_sha256=harness_versions[active_version].get(
                "harness_sha256",
            ),
            output_artifact=repair_output_path,
        )
        stages["harness_repair"] = {"attempts": repair_attempts, "log_tail": repair_log_tail,
                                    "active_version": active_version,
                                    "model_call_refs": harness_repair_call_refs,
                                    "model_call_consumption_evidence_id": (
                                        repair_consumption.evidence_id
                                        if repair_consumption else None
                                    )}
        if not build_ok:
            record("build", {"status": "failed", "verdict": RunVerdict.BUILD_FAILED,
                             "binary": binary_name, "reason": "build gate rejected after repair loop",
                             "repair_attempts": repair_attempts,
                             "failed_version": active_version})
            raise StageEarlyReturn(finish(reason="build_failed: harness build did not pass gate", failed=True))
        already_built = True
        # --- Stage B3: read the custom-mutator build status that
        # build.sh wrote. We never silently claim a custom mutator is
        # linked when it isn't: enabled:symbol_present / unavailable:*
        # are recorded verbatim, with the compile-error log sha256 when
        # the mutator failed to compile (fallback = libFuzzer built-in).
        try:
            cm_res = _run_recorded_runner_action(
                action="inspect_custom_mutator_build",
                adapter_action="Discovery.inspect_custom_mutator",
                command=(
                    "cat /workspace/build/custom_mutator.status 2>/dev/null; "
                    "echo '---'; "
                    "sha256sum /workspace/build/custom_mutator_build.log 2>/dev/null || true; "
                    "echo '---'; "
                    "sha256sum /workspace/build/" + binary_name + " 2>/dev/null || true"
                ),
                timeout_s=30,
                result_stage="custom_mutator_probe_result",
                result_schema="custom-mutator-probe/1",
            )
            cm_lines = (cm_res.stdout or "").splitlines()
            cm_status = cm_lines[0].strip() if cm_lines else "unavailable:no_status_file"
            cm_log_sha = ""
            cm_bin_sha = ""
            for ln in cm_lines:
                if "custom_mutator_build.log" in ln:
                    cm_log_sha = ln.split()[0] if ln.split() else ""
                elif binary_name in ln and ln.split():
                    cm_bin_sha = ln.split()[0]
        except _TaskEvidencePersistenceError:
            raise
        except Exception as exc:  # status read must never kill fuzzing
            logger.warning("custom_mutator.status read failed: %s", exc)
            cm_status = "unavailable:status_read_failed"
            cm_log_sha = ""
            cm_bin_sha = ""
        stages["custom_mutator"] = {
            "status": cm_status,
            "enabled": cm_status.startswith("enabled"),
            "compile_error_log_sha256": cm_log_sha,
            "binary_sha256": cm_bin_sha,
            "fallback": "builtin_libfuzzer" if not cm_status.startswith("enabled") else "custom",
            # Stage B / guide 3.B item 5: `enabled:symbol_present` only
            # proves the symbol survived LINKING into the fuzz binary
            # (build.sh's nm check). It does NOT prove libFuzzer actually
            # LOADS and calls it at runtime. Until a real build + run
            # observes the custom mutator executing, this stays False and
            # the report must not claim an "online" custom mutator.
            "runtime_loading_proven": False,
        }
        record("custom_mutator", stages["custom_mutator"])

        # --- W1 harness-validity gates: static pre-flight + compile
        # diagnostics against the harness file + smoke on the bootstrap
        # seed. A harness that uses uninitialized handles, that never
        # passes fuzz bytes to a public entry, or that dies on the very
        # first seed is recorded as harness_invalid: its crashes stop
        # here and are never promoted to target candidates below.
        harness_source = harness_path.read_text(
            encoding="utf-8", errors="replace",
        )
        harness_validity = static_harness_validity(
            harness_source,
            known_entries=frozenset(e.name for e in spec.entry_functions),
            entry_signatures={e.name: e.signature for e in spec.entry_functions},
            lifecycle_profile=(
                artifact.generator[len("lifecycle:"):]
                if artifact.generator.startswith("lifecycle:") else ""
            ),
        )
        bad_harness_diags = blocking_harness_diagnostics(
            build_log_text, f"{spec.name}_fuzzer.c")
        # R3 / P0-C: the harness's OWN fatal build diagnostics
        # (incompatible-pointer-types / implicit-function-declaration /
        # pointer-integer mismatch) are a Harness defect that MUST block
        # dynamic execution rather than merely being logged. Third-party
        # library warnings are NOT in BLOCKING_DIAGNOSTICS and do not
        # fail the build.
        smoke_state = "smoke_unknown"
        smoke_rc: int | None = None
        smoke_units: int | None = None
        smoke_output: dict[str, object] = {"status": "not_measured"}
        # Runtime reach probe: only harnesses that materialize the fuzz
        # bytes to a path (the template exposes INPUT_PATH_ENV) can be
        # observed opening that file. A nonce name binds the evidence to
        # this smoke run; no trace means no promotion.
        reach_probe_path = ""
        reach_trace_path = "/workspace/smoke_reach_trace.log"
        uses_path_probe = INPUT_PATH_ENV in harness_source
        runtime_reach_evidence: dict | None = None
        smoke_operation_id = f"op-{uuid.uuid4().hex}"
        smoke_decision = record_required_task_event(
            "research_turn_decision",
            {
                "schema": "research-turn-event/2",
                "operation_id": smoke_operation_id,
                "round_no": 0,
                "requested_action": "harness_smoke",
                "action": "harness_smoke",
                "reason": "validate the built harness on the isolated bootstrap seed",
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
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": smoke_decision.evidence_id,
            },
        )
        smoke_action_failed = False
        try:
            # R3 / P0-C: do NOT pipe through `tail` -- that would hide
            # the real exit code. Run the binary directly, capture its
            # return code and full log; the tail is display-only.
            smoke_argv = (
                f'/workspace/build/{binary_name} /workspace/smoke_corpus '
                f'-runs=1 -max_len=4096 -print_final_stats=1'
            )
            if uses_path_probe:
                reach_probe_path = f"/tmp/vulnagent_reach_{uuid.uuid4().hex}"
                smoke_run = (
                    f'rm -f {reach_trace_path}; '
                    f'if command -v strace >/dev/null 2>&1; then '
                    # LeakSanitizer aborts under ptrace and would turn a
                    # clean smoke into exit 1 + an empty "crash"
                    # artifact; leak checks are not part of smoke.
                    f'ASAN_OPTIONS=detect_leaks=0 '
                    f'{INPUT_PATH_ENV}={reach_probe_path} strace -f -qq '
                    f'-e trace=openat,open,read,pread64,close '
                    f'-o {reach_trace_path} {smoke_argv}; '
                    f'else {INPUT_PATH_ENV}={reach_probe_path} {smoke_argv}; fi'
                )
            else:
                smoke_run = smoke_argv
            with bind_research_operation(smoke_operation_id) as smoke_capture:
                smoke_res = runner.run_shell(
                    # libFuzzer expects a corpus directory. `bootstrap` is
                    # one seed file, so stage it into an isolated directory
                    # instead of passing the file or mutating the campaign corpus.
                    f'mkdir -p /workspace/smoke_corpus && '
                    f'cp /workspace/corpus/bootstrap /workspace/smoke_corpus/bootstrap && '
                    f'{smoke_run}',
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
            if smoke_state == SMOKE_OK and (smoke_units or 0) > 0:
                executed = True
                state.executed = True
            if smoke_output["status"] == "quota_exceeded":
                # Measured on the real smoke stream, so a model harness
                # is covered too -- not just template entries filtered
                # by name. Both attributions fail closed, with distinct
                # repair guidance.
                bad_harness_diags.append(
                    _smoke_output_diagnostic(smoke_output))
                smoke_state = "smoke_output_quota_exceeded"
            if (
                uses_path_probe
                and smoke_state == SMOKE_OK
                and harness_validity.input_reach_state
                == INPUT_REACH_UNDETERMINED
            ):
                # Only observed file access may promote the tri-state;
                # a missing/empty trace keeps it fail-closed.
                try:
                    trace_text = runner.read_file(
                        reach_trace_path, timeout_s=30,
                    )
                except Exception as exc:
                    logger.warning(
                        "runtime reach trace read failed: %s", exc,
                    )
                    trace_text = ""
                if trace_text:
                    harness_validity, runtime_reach_evidence = (
                        apply_runtime_input_reach(
                            harness_validity, trace_text,
                            path=reach_probe_path,
                        )
                    )
        except Exception as exc:
            smoke_action_failed = True
            smoke_actual_action = smoke_capture.snapshot()
            record_required_task_event(
                "research_turn_action_failed",
                {
                    "schema": "research-turn-event/2",
                    "operation_id": smoke_operation_id,
                    "round_no": 0,
                    "requested_action": "harness_smoke",
                    "adapter_action": "Discovery.run_harness_smoke",
                    "actual_action": smoke_actual_action,
                    "actual_action_status": (
                        "runner_invocations_recorded"
                        if smoke_actual_action["call_count"] else "unknown"
                    ),
                    "artifact_file_refs": runner_output_manifest_refs(
                        smoke_actual_action,
                    ),
                    "failure_kind": f"harness_smoke_{type(exc).__name__}"[:96],
                    "decision_evidence_id": smoke_decision.evidence_id,
                },
            )
            logger.warning("w1 smoke run failed: %s", exc)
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
                    "gate_path": "pre_episode",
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
                    "actual_action": smoke_actual_action,
                    "actual_action_status": (
                        "runner_invocations_recorded"
                        if smoke_actual_action["call_count"] else "unknown"
                    ),
                    "gate_path": "pre_episode",
                    "decision_evidence_id": smoke_decision.evidence_id,
                    "result_evidence_id": smoke_result_evidence.evidence_id,
                    "result_status": str(smoke_state)[:96],
                },
            )
        stages["harness_validity"] = {
            "gate_path": "pre_episode",
            "build_valid": harness_validity.build_valid,
            "preconditions_ok": harness_validity.preconditions_ok,
            "input_reached_entry": harness_validity.input_reached_entry,
            "input_reach_state": harness_validity.input_reach_state,
            "type_origin": harness_validity.type_origin,
            "lifecycle_profile": harness_validity.lifecycle_profile,
            "reasons": list(harness_validity.reasons),
            # How the reach verdict was obtained: static analysis or the
            # smoke-run syscall observation (per-run nonce path).
            "input_reach_source": (
                "runtime"
                if runtime_reach_evidence
                and runtime_reach_evidence.get("consumed")
                else "static_gate"
            ),
            "input_reach_evidence": runtime_reach_evidence,
            "blocking_harness_diagnostics": bad_harness_diags,
            "smoke": smoke_state,
            "smoke_exit_code": smoke_rc,
            "smoke_executed_units": smoke_units,
            "smoke_output": smoke_output,
            "smoke_tail_display": (smoke_log or "")[-2048:],
        }
        record("harness_validity", stages["harness_validity"])

        # Every dynamic path requires a built harness that reaches a
        # real entry, has no harness-owned fatal diagnostics, and
        # passes the isolated smoke gate. A smoke crash on the seed is
        # retained for ordinary candidate attribution only when the
        # harness itself is otherwise statically admissible.
        smoke_admissible = smoke_state in {
            SMOKE_OK, SMOKE_CRASH_ON_SEED,
        }
        if execute and not (
            already_built
            and harness_validity.build_valid
            and harness_validity.preconditions_ok
            and harness_validity.input_reached_entry
            and not bad_harness_diags
            and smoke_admissible
        ):
            gate_reason = (
                "dynamic fuzzing blocked: the harness must build, reach a "
                "verified entry, pass smoke admission, and have no "
                "harness-owned fatal diagnostics"
            )
            stages["execution_gate"] = {
                "status": "blocked",
                "reason": gate_reason,
                "build_valid": harness_validity.build_valid,
                "blocking_harness_diagnostics": bad_harness_diags,
                "smoke": smoke_state,
                "smoke_exit_code": smoke_rc,
            }
            record("execution_gate", stages["execution_gate"])
            trace.record(
                action="block_dynamic_execution",
                rationale=gate_reason,
                budget_snapshot={
                    "before": task_budget.available,
                    "after": task_budget.available,
                },
                gap_kind="harness_preflight_not_passed",
            )
            raise StageEarlyReturn(finish(reason=gate_reason, failed=True))

    # Autonomous first-direction triage is part of this Task's existing
    # discovery path. It compares only the three user-authorized parser
    # areas, uses bounded pilots on isolated per-format corpora, and
    # hands the selected corpus to the normal initial/longhaul episode.
    # Pilot crash inputs are copied into that corpus for the ordinary
    # candidate -> independent verification handoff to replay.
    if (focused_libarchive and execute and already_built
            and harness_validity.build_valid and smoke_state == SMOKE_OK):
        direction_budget_before = task_budget.available
        probe_observations: list[DirectionProbeObservation] = []
        probe_memo_usage: dict[str, dict[str, Any]] = {}
        probe_seconds = metadata.get("direction_probe_seconds", 12)
        if isinstance(probe_seconds, bool) or not isinstance(probe_seconds, int):
            probe_seconds = 12
        probe_seconds = min(20, max(1, probe_seconds))
        probe_runs = metadata.get("direction_probe_runs", 256)
        if isinstance(probe_runs, bool) or not isinstance(probe_runs, int):
            probe_runs = 256
        probe_runs = min(1024, max(1, probe_runs))
        runner_identity = _portable_runner_identity(runner)
        for direction in preferred_direction_order:
            seed_count = int(focused_seed_counts.get(direction, 0) or 0)
            if seed_count <= 0:
                probe_observations.append(DirectionProbeObservation(
                    format=direction, seed_count=0, status="unavailable",
                    error="no authorized seed samples for this direction",
                ))
                probe_memo_usage[direction] = {"status": "not_applicable"}
                continue
            pilot_dir = workspace / "direction_probe" / direction
            crash_dir = pilot_dir / "crashes"
            seed_hash = directory_sha256(format_seed_dirs[direction])
            binary_sha256 = str(cm_bin_sha or "")
            harness_sha256 = str(
                harness_versions[active_version].get("harness_sha256") or ""
            )
            memo_key = direction_probe_memo_key(
                target_name=spec.name,
                target_tree_hash=str(target_identity.get("tree_hash") or ""),
                image_digest=image_digest,
                binary_sha256=binary_sha256,
                harness_sha256=harness_sha256,
                seed_corpus_sha256=seed_hash,
                direction=direction,
                seed_count=seed_count,
                runner_identity=runner_identity or {},
                runs=probe_runs,
                max_total_time_seconds=probe_seconds,
                max_len=max_len,
            )
            memo_payload = (
                self._memo_cache.get("direction-probe", memo_key)
                if self._memo_cache is not None and memo_key else None
            )
            memo_status = "miss"
            if memo_payload is None and self._memo_cache is not None and memo_key:
                memo_payload = find_legacy_direction_probe(
                    artifacts_root=Path(__file__).resolve().parents[3] / "artifacts",
                    target_name=spec.name,
                    target_tree_hash=str(target_identity.get("tree_hash") or ""),
                    image_digest=image_digest,
                    binary_sha256=binary_sha256,
                    harness_sha256=harness_sha256,
                    seed_directory=format_seed_dirs[direction],
                    direction=direction,
                    seed_count=seed_count,
                    runs=probe_runs,
                    max_total_time_seconds=probe_seconds,
                    max_len=max_len,
                )
                if memo_payload is not None:
                    memo_status = "migrated_prior_observation"
                    self._memo_cache.put(
                        "direction-probe", memo_key, memo_payload,
                        ttl_seconds=90 * 24 * 60 * 60,
                    )
            if memo_payload is not None:
                restored = restore_direction_probe(
                    memo_payload,
                    direction=direction,
                    seed_count=seed_count,
                    destination_crash_dir=crash_dir,
                    artifacts_root=(
                        Path(__file__).resolve().parents[3] / "artifacts",
                        self.workspace_root.resolve(),
                    ),
                    max_len=max_len,
                )
                if restored is not None:
                    observation, staged_crashes = restored
                    probe_observations.append(observation)
                    memo_status = (
                        memo_status if memo_status != "miss" else "hit"
                    )
                    probe_memo_usage[direction] = {
                        "status": memo_status,
                        "source": memo_payload.get("source"),
                        "source_run_id": memo_payload.get("source_run_id"),
                        "reproducibility": memo_payload.get("reproducibility", "identity_matched"),
                        "crash_inputs_staged": len(staged_crashes),
                        "authoritative": False,
                    }
                    # Rebind any crash references to this retained run
                    # directory so the bounded memo remains usable if
                    # the original artifact folder is later cleaned up.
                    rebound = store_direction_probe(
                        observation, source_run_id=str(
                            memo_payload.get("source_run_id") or run_id),
                        source_run_directory=run_dir,
                        source="reused_prior_observation",
                    )
                    if rebound is not None and self._memo_cache is not None and memo_key:
                        self._memo_cache.put(
                            "direction-probe", memo_key, rebound,
                            ttl_seconds=90 * 24 * 60 * 60,
                        )
                    memo_path = pilot_dir / "probe_memo.json"
                    memo_path.parent.mkdir(parents=True, exist_ok=True)
                    memo_path.write_text(
                        json.dumps(probe_memo_usage[direction], ensure_ascii=False,
                                   indent=2, sort_keys=True),
                        encoding="utf-8", newline="\n",
                    )
                    continue
            pilot_dir.mkdir(parents=True, exist_ok=True)
            crash_dir.mkdir(parents=True, exist_ok=True)
            probe_memo_usage[direction] = {
                "status": "miss" if memo_key else "identity_unavailable",
                "cache_key_prefix": memo_key[:12] if memo_key else None,
                "authoritative": False,
            }
            timeout_s = float(probe_seconds + 10)
            # Direction pilots are part of preparation: judge them
            # against the preparation allowance, not the fuzz cap.
            available = preparation_remaining_seconds()
            if available is not None and available < timeout_s:
                probe_observations.append(DirectionProbeObservation(
                    format=direction, seed_count=seed_count, status="unavailable",
                    error="pilot skipped because the shared task budget is insufficient",
                ))
                continue
            (pilot_dir / "working").mkdir(parents=True, exist_ok=True)
            started = time.monotonic()
            pilot_error = ""
            outer_exit: int | None = None
            pilot_operation_id = f"op-{uuid.uuid4().hex}"
            pilot_decision = record_required_task_event(
                "research_turn_decision",
                {
                    "schema": "research-turn-event/2",
                    "operation_id": pilot_operation_id,
                    "round_no": len(probe_observations),
                    "requested_action": "direction_pilot",
                    "action": "direction_pilot",
                    "direction": direction,
                    "reason": (
                        "authorized format seed selected for bounded pilot"
                    ),
                },
            )
            record_required_task_event(
                "research_turn_action_started",
                {
                    "schema": "research-turn-event/2",
                    "operation_id": pilot_operation_id,
                    "round_no": len(probe_observations),
                    "requested_action": "direction_pilot",
                    "adapter_action": "Discovery.run_direction_pilot",
                    "direction": direction,
                    "actual_action": None,
                    "actual_action_status": "pending_adapter_result",
                    "decision_evidence_id": pilot_decision.evidence_id,
                },
            )
            pilot_action_failed = False
            try:
                with bind_research_operation(pilot_operation_id) as pilot_capture:
                    pilot_result = runner.run_shell(
                        build_direction_probe_command(
                            binary_name, direction, runs=probe_runs,
                            max_total_time_seconds=probe_seconds,
                            max_len=max_len,
                        ),
                        timeout_s=timeout_s,
                    )
                outer_exit = pilot_result.returncode
                if outer_exit != 0:
                    pilot_error = (pilot_result.stderr or pilot_result.stdout or
                                   f"pilot runner exited {outer_exit}")[-500:]
            except Exception as exc:
                pilot_error = f"{type(exc).__name__}: {exc}"[:500]
                pilot_action_failed = True
                actual_action = pilot_capture.snapshot()
                record_required_task_event(
                    "research_turn_action_failed",
                    {
                        "schema": "research-turn-event/2",
                        "operation_id": pilot_operation_id,
                        "round_no": len(probe_observations),
                        "requested_action": "direction_pilot",
                        "adapter_action": "Discovery.run_direction_pilot",
                        "direction": direction,
                        "actual_action": actual_action,
                        "actual_action_status": (
                            "runner_invocations_recorded"
                            if actual_action["call_count"] else "unknown"
                        ),
                        "artifact_file_refs": runner_output_manifest_refs(
                            actual_action,
                        ),
                        "failure_kind": (
                            f"direction_pilot_{type(exc).__name__}"
                        )[:96],
                        "decision_evidence_id": pilot_decision.evidence_id,
                    },
                )
                if cancel_event.is_set():
                    raise
            else:
                actual_action = pilot_capture.snapshot()
            elapsed = time.monotonic() - started
            probe_log_path = pilot_dir / "probe.log"
            try:
                probe_log = (probe_log_path.read_text(
                    encoding="utf-8", errors="replace")
                    if probe_log_path.is_file() else "")
            except OSError as exc:
                probe_log = ""
                pilot_error = pilot_error or f"pilot log unavailable: {type(exc).__name__}"
            marker = re.search(r"^direction_probe_exit=(\d+)\s*$", probe_log, re.MULTILINE)
            target_exit = int(marker.group(1)) if marker else outer_exit
            try:
                crash_count = sum(
                    1 for item in (pilot_dir / "crashes").iterdir()
                    if item.is_file() and item.name.startswith("crash-")
                )
            except OSError:
                crash_count = 0
            observation = parse_direction_probe(
                direction,
                seed_count=seed_count,
                log=probe_log,
                exit_code=target_exit,
                crash_count=crash_count,
                elapsed_seconds=elapsed,
                error=pilot_error,
            )
            probe_observations.append(observation)
            if not pilot_action_failed:
                pilot_status = str(observation.status)[:96]
                pilot_result_evidence = record_required_task_event(
                    "direction_pilot_result",
                    {
                        "schema": "direction-pilot-result/1",
                        "operation_id": pilot_operation_id,
                        "run_id": run_id,
                        "decision_evidence_id": pilot_decision.evidence_id,
                        "direction": direction,
                        "status": pilot_status,
                        "seed_count": observation.seed_count,
                        "executed_units": observation.executed_units,
                        "coverage_edges": observation.coverage_edges,
                        "coverage_features": observation.coverage_features,
                        "crash_count": observation.crash_count,
                        "exit_code": observation.exit_code,
                        "elapsed_seconds": observation.elapsed_seconds,
                        "coverage_edges_gain": observation.coverage_edges_gain,
                        "coverage_features_gain": observation.coverage_features_gain,
                        "artifact_file_refs": runner_output_manifest_refs(
                            actual_action,
                        ),
                    },
                )
                record_required_task_event(
                    "research_turn_observation",
                    {
                        "schema": "research-turn-event/2",
                        "operation_id": pilot_operation_id,
                        "round_no": len(probe_observations) - 1,
                        "requested_action": "direction_pilot",
                        "adapter_action": "Discovery.run_direction_pilot",
                        "direction": direction,
                        "actual_action": actual_action,
                        "actual_action_status": (
                            "runner_invocations_recorded"
                            if actual_action["call_count"] else "unknown"
                        ),
                        "decision_evidence_id": pilot_decision.evidence_id,
                        "result_evidence_id": pilot_result_evidence.evidence_id,
                        "result_status": pilot_status,
                    },
                )
            reusable = store_direction_probe(
                observation, source_run_id=run_id,
                source_run_directory=run_dir,
            )
            if reusable is not None and self._memo_cache is not None and memo_key:
                stored = self._memo_cache.put(
                    "direction-probe", memo_key, reusable,
                    ttl_seconds=90 * 24 * 60 * 60,
                )
                probe_memo_usage[direction].update({
                    "store_status": "stored" if stored else "over_capacity_or_error",
                    "source_run_id": run_id,
                })

        model_selector = None
        direction_model_summary_start = len(
            legacy_model_call_summaries
        )
        # Do not let a direction-ranking call consume the whole
        # remaining campaign budget; the shared model adapter still
        # applies its own reservation and timeout.
        any_fresh_pilot = any(
            focused_seed_counts.get(direction, 0) > 0
            and probe_memo_usage.get(direction, {}).get("status")
            not in {"hit", "migrated_prior_observation"}
            for direction in preferred_direction_order
        )
        if any_fresh_pilot and client.is_available()[0] and (
            preparation_remaining_seconds() is None
            or preparation_remaining_seconds() >= 480.0
        ):
            model_selector = lambda prompt: (
                _generate_observed_model_output(
                    prompt,
                    purpose=ModelPurpose.DIRECTION_SELECTION,
                    downstream_consumer="select_direction",
                    source_descriptors=tuple(
                        {
                            "kind": "direction_pilot_observation",
                            "direction": row.format,
                            "status": row.status,
                            "seed_count": row.seed_count,
                            "executed_units": row.executed_units,
                            "coverage_edges": row.coverage_edges,
                            "coverage_features": row.coverage_features,
                            "crash_count": row.crash_count,
                            "elapsed_seconds": row.elapsed_seconds,
                            "exit_code": row.exit_code,
                            "coverage_edges_gain": row.coverage_edges_gain,
                            "coverage_features_gain": (
                                row.coverage_features_gain
                            ),
                        }
                        for row in probe_observations
                    ),
                    source_evidence_ids=tuple(
                        item.evidence_id for item in evidence
                        if item.data.get("stage")
                        == "direction_pilot_result"
                    ),
                )
            )
        direction_decision = select_direction(
            probe_observations,
            model_generate=model_selector,
            preferred_order=preferred_direction_order,
        )
        direction_model_call_summaries = legacy_model_call_summaries[
            direction_model_summary_start:
        ]
        direction_model_call_refs = _observed_model_call_refs(
            direction_model_call_summaries,
        )
        direction_model_consumption = _record_model_call_consumption(
            direction_model_call_summaries,
            purpose=ModelPurpose.DIRECTION_SELECTION,
            downstream_consumer="select_direction",
            consumer_status=(
                "accepted"
                if direction_decision.source == "configured_model"
                else "deterministic_fallback"
            ),
            output_sha256=sha256_text(json.dumps(
                direction_decision.to_dict(probe_observations),
                ensure_ascii=False, sort_keys=True,
            )),
        )
        if any(
            item.status in ("completed", "crash_signal")
            for item in probe_observations
        ):
            executed = True
            state.executed = True
        trace.record(
            action="select_research_direction",
            rationale=(
                f"selected {direction_decision.selected_format or 'none'} via "
                f"{direction_decision.source}: {direction_decision.rationale}"
            ),
            budget_snapshot={
                "before": direction_budget_before,
                "after": task_budget.available,
            },
            gap_kind="direction_triage",
        )
        selected_direction = direction_decision.selected_format
        selected_mount = None
        included_probe_crashes: list[dict[str, object]] = []
        if selected_direction in format_seed_dirs:
            selected_seed_dir = format_seed_dirs[selected_direction]
            selected_seed_dir.mkdir(parents=True, exist_ok=True)
            # Preserve crashes from every authorized pilot, not only
            # the direction selected for further fuzzing. A ranking
            # choice must not discard independent crash evidence.
            for crash_direction in AUTONOMOUS_DIRECTIONS:
                pilot_crashes = (
                    workspace / "direction_probe" / crash_direction / "crashes"
                )
                for crash_path in sorted(pilot_crashes.glob("crash-*")):
                    if not crash_path.is_file():
                        continue
                    try:
                        size = crash_path.stat().st_size
                        if size <= 0 or size > max_len:
                            continue
                        digest = _sha256_file(crash_path)
                        destination = selected_seed_dir / f"pilot-crash-{digest}.bin"
                        if not destination.exists():
                            shutil.copyfile(crash_path, destination)
                        included_probe_crashes.append({
                            "origin_format": crash_direction,
                            "sha256": digest, "size_bytes": size,
                            "source": str(crash_path), "seed_path": str(destination),
                        })
                    except OSError as exc:
                        logger.warning("pilot crash seed staging failed for %s: %s",
                                       crash_path.name, exc)
            selected_files: list[SeedFileEntry] = []
            for path in sorted(selected_seed_dir.iterdir()):
                if not path.is_file():
                    continue
                try:
                    selected_files.append(SeedFileEntry(
                        name=path.name, sha256=_sha256_file(path),
                        size_bytes=path.stat().st_size,
                    ))
                except OSError:
                    continue
            if selected_files:
                selected_mount = SeedDirMount(
                    container_path=f"/workspace/seed_corpus/by_format/{selected_direction}/",
                    source=f"autonomous-direction:{selected_direction}",
                    host_path=str(selected_seed_dir),
                    files=tuple(selected_files),
                )
                seed_mount = selected_mount
                seed_manifest["selected_direction"] = selected_direction
                seed_manifest["execution_seed_dirs"] = [{
                    "container_path": selected_mount.container_path,
                    "host_path": selected_mount.host_path,
                    "source": selected_mount.source,
                    "file_count": selected_mount.file_count,
                    "files": [
                        {"name": item.name, "sha256": item.sha256,
                         "size_bytes": item.size_bytes}
                        for item in selected_mount.files
                    ],
                }]
                (workspace / "seed_corpus_manifest.json").write_text(
                    json.dumps(seed_manifest, ensure_ascii=False, indent=2,
                               sort_keys=True),
                    encoding="utf-8", newline="\n",
                )
                if longhaul_plan is not None:
                    selected_container_dir = selected_mount.container_path
                    longhaul_plan = replace(
                        longhaul_plan, seed_corpus_dir=selected_container_dir,
                    )
                    longhaul["seed_corpus_dir"] = selected_container_dir
                    longhaul["dual_dir_command"] = build_libfuzzer_cmd(
                        longhaul_plan,
                        binary=f"/workspace/build/{binary_name}",
                        seed_corpus_dir=selected_container_dir,
                        working_corpus_dir=longhaul_plan.working_corpus_dir,
                        crash_dir=longhaul_plan.crash_dir,
                        seed=longhaul_plan.random_seed,
                    )
                stages["seed_corpus"]["selected_direction"] = selected_direction
                stages["seed_corpus"]["selected_seed_count"] = selected_mount.file_count
        direction_payload = direction_decision.to_dict(probe_observations)
        direction_payload.update({
            "task_id": request.task_id,
            "run_id": run_id,
            "target_snapshot_id": spec.source_snapshot_id,
            "scope": list(AUTONOMOUS_DIRECTIONS),
            "pre_execution_order": list(preferred_direction_order),
            "model_call_refs": direction_model_call_refs,
            "model_call_consumption_evidence_id": (
                direction_model_consumption.evidence_id
                if direction_model_consumption else None
            ),
            "pre_execution_triage_artifact": str(
                workspace / "pre_execution_direction_triage.json"
            ),
            "probe_budget": {
                "max_total_time_seconds_per_format": probe_seconds,
                "max_runs_per_format": probe_runs,
                "runner_timeout_seconds_per_format": probe_seconds + 10,
            },
            "probe_memo": probe_memo_usage,
            "pilot_crash_inputs_staged_for_replay": included_probe_crashes,
            "selection_applied": selected_mount is not None,
            "selection_apply_status": (
                "applied" if selected_mount is not None else
                "selected corpus unavailable; retained the existing corpus"
                if selected_direction else "no eligible direction; retained the existing corpus"
            ),
            "selected_seed_mount": (
                {"container_path": selected_mount.container_path,
                 "host_path": selected_mount.host_path,
                 "file_count": selected_mount.file_count}
                if selected_mount is not None else None
            ),
        })
        direction_path = workspace / "autonomous_direction.json"
        direction_path.write_text(
            json.dumps(direction_payload, ensure_ascii=False, indent=2,
                       sort_keys=True),
            encoding="utf-8", newline="\n",
        )
        stages["autonomous_direction"] = direction_payload
        stages["seed_corpus"]["direction_model_call_refs"] = (
            direction_model_call_refs
        )
        stages["seed_corpus"][
            "direction_model_call_consumption_evidence_id"
        ] = (
            direction_model_consumption.evidence_id
            if direction_model_consumption else None
        )
        record("autonomous_direction", direction_payload, direction_path)
    elif focused_libarchive and execute:
        defer_reason = "pilot requires a valid built harness and successful smoke gate"
        stages["autonomous_direction"] = {
            "status": "deferred",
            "reason": defer_reason,
            "scope": list(AUTONOMOUS_DIRECTIONS),
        }
        trace.record(
            action="defer_research_direction_selection",
            rationale=defer_reason,
            budget_snapshot={
                "before": task_budget.available,
                "after": task_budget.available,
            },
            gap_kind="direction_triage_deferred",
        )

    # LONGHAUL-ROBUST T4: preparation also covers harness build, seed
    # harvest and direction triage. The fuzz clock starts only after all
    # of them finished, so their measured cost never eats the fuzz
    # ``wall_cap``. A true overrun stays fail-closed: no campaign starts.
    preparation_elapsed = max(
        0.0, time.monotonic() - preparation_started_at,
    )
    preparation_stage = _preparation_stage(preparation_elapsed)
    preparation_stage["phases"] = {
        "admission_index_taint_seconds": (
            stages.get("preparation") or {}
        ).get("elapsed_seconds"),
        "build_and_direction_triage_included": True,
    }
    preparation_stage["fuzz_budget_available_seconds"] = (
        task_budget.wall_cap
    )
    stages["preparation"] = preparation_stage
    record("preparation_final", preparation_stage)
    if _preparation_overrun(preparation_elapsed):
        raise StageEarlyReturn(finish(
            reason=(
                "preparation_budget_exhausted: preparation + harness "
                "build + direction triage took "
                f"{preparation_elapsed:.1f} s > "
                f"{_PREPARATION_WALL_CAP_SECONDS:g} s; "
                "no fuzz campaign was started"
            ),
            failed=True,
        ))
    # The fuzz balance starts from zero consumption only now.
    task_budget.begin_campaign()

    _phase_locals = locals()
    if "_build_id_of" in _phase_locals: state.vars["_build_id_of"] = _phase_locals["_build_id_of"]
    if "_content_hash" in _phase_locals: state.vars["_content_hash"] = _phase_locals["_content_hash"]
    if "_corpus_identity" in _phase_locals: state.vars["_corpus_identity"] = _phase_locals["_corpus_identity"]
    if "_host_directory_available" in _phase_locals: state.vars["_host_directory_available"] = _phase_locals["_host_directory_available"]
    if "_host_readback_path" in _phase_locals: state.vars["_host_readback_path"] = _phase_locals["_host_readback_path"]
    if "_make_episode_runner" in _phase_locals: state.vars["_make_episode_runner"] = _phase_locals["_make_episode_runner"]
    if "_measure_build_identity" in _phase_locals: state.vars["_measure_build_identity"] = _phase_locals["_measure_build_identity"]
    if "_run_recorded_runner_action" in _phase_locals: state.vars["_run_recorded_runner_action"] = _phase_locals["_run_recorded_runner_action"]
    if "active_version" in _phase_locals: state.vars["active_version"] = _phase_locals["active_version"]
    if "actual_action" in _phase_locals: state.vars["actual_action"] = _phase_locals["actual_action"]
    if "already_built" in _phase_locals: state.vars["already_built"] = _phase_locals["already_built"]
    if "bad_harness_diags" in _phase_locals: state.vars["bad_harness_diags"] = _phase_locals["bad_harness_diags"]
    if "binary_name" in _phase_locals: state.vars["binary_name"] = _phase_locals["binary_name"]
    if "build_log_text" in _phase_locals: state.vars["build_log_text"] = _phase_locals["build_log_text"]
    if "build_records" in _phase_locals: state.vars["build_records"] = _phase_locals["build_records"]
    if "cov_binary_name" in _phase_locals: state.vars["cov_binary_name"] = _phase_locals["cov_binary_name"]
    if "coverage_reserve_state" in _phase_locals: state.vars["coverage_reserve_state"] = _phase_locals["coverage_reserve_state"]
    if "episode_records" in _phase_locals: state.vars["episode_records"] = _phase_locals["episode_records"]
    if "harness" in _phase_locals: state.vars["harness"] = _phase_locals["harness"]
    if "harness_path" in _phase_locals: state.vars["harness_path"] = _phase_locals["harness_path"]
    if "harness_validity" in _phase_locals: state.vars["harness_validity"] = _phase_locals["harness_validity"]
    if "longhaul" in _phase_locals: state.vars["longhaul"] = _phase_locals["longhaul"]
    if "longhaul_plan" in _phase_locals: state.vars["longhaul_plan"] = _phase_locals["longhaul_plan"]
    if "operation_id" in _phase_locals: state.vars["operation_id"] = _phase_locals["operation_id"]
    if "provider" in _phase_locals: state.vars["provider"] = _phase_locals["provider"]
    if "result_evidence" in _phase_locals: state.vars["result_evidence"] = _phase_locals["result_evidence"]
    if "runner" in _phase_locals: state.vars["runner"] = _phase_locals["runner"]
    if "seed_mount" in _phase_locals: state.vars["seed_mount"] = _phase_locals["seed_mount"]
    if "smoke_actual_action" in _phase_locals: state.vars["smoke_actual_action"] = _phase_locals["smoke_actual_action"]
    if "smoke_capture" in _phase_locals: state.vars["smoke_capture"] = _phase_locals["smoke_capture"]
    if "smoke_res" in _phase_locals: state.vars["smoke_res"] = _phase_locals["smoke_res"]
    if "smoke_state" in _phase_locals: state.vars["smoke_state"] = _phase_locals["smoke_state"]
