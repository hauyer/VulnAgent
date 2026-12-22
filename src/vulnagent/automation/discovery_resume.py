"""Longhaul resume and interrupted-campaign restoration mixin for discovery."""

from __future__ import annotations

import sys

from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE
from vulnagent.automation.discovery_helpers import *  # noqa: F401,F403
from vulnagent.automation.discovery_helpers import (
    _FUZZ_RESULT_CHECKPOINT_MAX_BYTES,
    _FUZZ_RESULT_CHECKPOINT_SCHEMA,
    _LONGHAUL_RESUME_MIN_BUDGET_S,
    _TaskEvidencePersistenceError,
    _episode_file_inventory,
    _episode_record_payload,
    _parse_libfuzzer_units,
    _portable_runner_identity,
    _restore_longhaul_episode_record,
    _restore_run_artifacts,
    _runner_output_artifacts,
    _same_aware_timestamp,
    _seal_active_artifacts_once,
    _seal_chunk_episode,
    _seal_episode_record,
    _sha256_file,
    _validated_task_execution_envelope,
    _workspace_host_path,
    _write_longhaul_episode_manifest,
)


class DiscoveryResumeMixin:
    """Resume completed longhaul campaigns and restore interrupted partial results."""

    def _resolve_engine_symbol(self, name: str, default: object) -> object:
        """Resolve patchable symbols from the concrete engine module (e.g., discovery)."""
        mod = sys.modules.get(type(self).__module__)
        if mod is not None and hasattr(mod, name):
            return getattr(mod, name)
        return default

    def can_safely_replay_pre_execution(
        self,
        *,
        task_id: str,
        target_id: str,
        run_id: str,
        discovery_evidence: list[Evidence],
    ) -> bool:
        """Validate the only persisted Discovery prefix safe to replay.

        The initial ``model_policy`` Evidence is durable before target
        ingestion, model generation, builds, or Runner I/O. A process may die
        immediately after saving it; replay is safe only when that is the
        complete Discovery ledger and the same run workspace is absent or
        still empty. Any later stage may represent completed side effects and
        therefore remains fail-closed.
        """
        if (
            self.pre_execution_recovery_contract
            != SAFE_PRE_EXECUTION_REPLAY_CONTRACT
            or not isinstance(task_id, str) or not task_id.strip()
            or not isinstance(target_id, str) or not target_id.strip()
            or not isinstance(run_id, str)
            or re.fullmatch(r"[0-9a-f]{20}", run_id) is None
        ):
            return False
        if discovery_evidence:
            if len(discovery_evidence) != 1:
                return False
            item = discovery_evidence[0]
            data = getattr(item, "data", None)
            if (
                getattr(item, "task_id", None) != task_id
                or getattr(item, "source", None) != "research.discovery"
                or getattr(item, "created_by", None) != "research.discovery"
                or getattr(item, "evidence_id", None)
                != f"ev-{run_id}-model_policy"
                or not isinstance(data, dict)
                or data.get("stage") != "model_policy"
                or data.get("stage_event_index") != 1
                or type(data.get("stage_sequence")) is not int
                or data.get("stage_sequence") != 1
                or data.get("run_id") != run_id
                or data.get("target_id") != target_id
            ):
                return False
            budget = data.get("task_budget_snapshot")
            if (
                not isinstance(budget, dict)
                or budget.get("schema") != "research-task-budget-snapshot/3"
                or budget.get("task_id") != task_id
                or budget.get("task_run_id") != run_id
                or budget.get("task_execution_identity_status") != "verified"
            ):
                return False

        try:
            root = self.workspace_root.resolve()
            run_dir = root / run_id
            if run_dir.is_symlink():
                return False
            if not run_dir.exists():
                return True
            return run_dir.is_dir() and next(run_dir.iterdir(), None) is None
        except OSError:
            return False

    def can_safely_resume_completed_longhaul_campaign(
        self,
        *,
        task_id: str,
        target_id: str,
        run_id: str,
        image: str,
        task_execution: dict[str, object],
        discovery_evidence: list[Evidence],
    ) -> bool:
        """Authorize continuation only from a fully sealed chunk boundary.

        This preflight performs no fuzz action. It validates the Task ledger,
        source-tree Evidence, checkpoint/receipt chain, restored whole-Task
        budget, runner configuration, and immutable build/harness/corpus
        identities. The execution path repeats the validation immediately
        before dispatch to close the preflight-to-run gap.
        """
        try:
            prepared = self._prepare_longhaul_campaign_resume(
                task_id=task_id,
                target_id=target_id,
                run_id=run_id,
                image=image,
                task_execution=task_execution,
                discovery_evidence=discovery_evidence,
                cancel_event=threading.Event(),
            )
            return prepared is not None
        except Exception:
            logger.info(
                "Longhaul campaign resume preflight refused for Task %s",
                task_id,
                exc_info=True,
            )
            return False

    def _prepare_longhaul_campaign_resume(
        self,
        *,
        task_id: str,
        target_id: str,
        run_id: str,
        image: str,
        task_execution: dict[str, object],
        discovery_evidence: list[Evidence],
        cancel_event: threading.Event,
    ) -> dict[str, object] | None:
        """Reconstruct and validate a resumable Longhaul execution envelope."""
        if (
            not isinstance(task_id, str) or not task_id.strip()
            or not isinstance(target_id, str) or not target_id.strip()
            or re.fullmatch(r"[0-9a-f]{20}", run_id or "") is None
            or not isinstance(image, str) or not image.strip()
            or not isinstance(task_execution, dict)
        ):
            return None

        from vulnagent.core.checkpoint import order_discovery_evidence
        from vulnagent.fuzz.longhaul import LonghaulPlan, plan_chunks

        ordered, sequence_problem = order_discovery_evidence(discovery_evidence)
        if sequence_problem is not None:
            return None
        if not ordered:
            return None
        latest_budget = next((
            item.data.get("task_budget_snapshot")
            for item in reversed(ordered)
            if isinstance(item.data.get("task_budget_snapshot"), dict)
        ), None)
        if not isinstance(latest_budget, dict):
            return None
        try:
            task_budget = RunBudget.restore_from_task_snapshot(
                latest_budget,
                task_id=task_id,
                run_id=run_id,
                execution_identity=task_execution,
                expected_wall_cap=latest_budget.get("wall_cap"),
            )
        except (TypeError, ValueError):
            return None

        # Rebuild all persisted chunk facts first. This validates Evidence
        # order, checkpoint receipts, source identity, and every sealed
        # Episode/log/crash artifact without touching the Runner.
        self.restore_completed_longhaul_partial_result(
            task_id=task_id,
            target_id=target_id,
            run_id=run_id,
            discovery_evidence=ordered,
        )

        root = self.workspace_root.resolve(strict=True)
        run_dir = root / run_id
        workspace = run_dir / "workspace"
        checkpoint_dir = run_dir / "longhaul"
        checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
        if (
            run_dir.is_symlink()
            or workspace.is_symlink()
            or checkpoint_dir.is_symlink()
            or checkpoint_path.is_symlink()
            or not workspace.is_dir()
            or not checkpoint_dir.is_dir()
            or not workspace.resolve(strict=True).is_relative_to(root)
        ):
            return None

        raw_source_hash = next((
            item.data.get("source_tree_sha256")
            for item in ordered
            if item.data.get("stage") == "source_tree_identity"
        ), None)
        if (
            not isinstance(raw_source_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", raw_source_hash) is None
        ):
            return None
        source_hash = f"sha256:{raw_source_hash}"

        # Read the checkpoint through Longhaul's bounded/canonical parser.
        probe_runner = self.runner_factory(workspace, image)
        seed_mount = (workspace / "seed_corpus").resolve(strict=True)
        if isinstance(probe_runner, SubprocessDockerRunner):
            existing_mounts = tuple(probe_runner.read_only_mounts)
            seed_mount_entry = (str(seed_mount), "/workspace/seed_corpus/")
            probe_runner = SubprocessDockerRunner(
                host_workspace=probe_runner.host_workspace,
                image=probe_runner.image,
                docker_bin=probe_runner.docker_bin,
                cpus=probe_runner.cpus,
                memory=probe_runner.memory,
                pids_limit=probe_runner.pids_limit,
                read_only_mounts=(
                    *existing_mounts,
                    *((seed_mount_entry,) if seed_mount_entry not in existing_mounts else ()),
                ),
            )
        budgeted_runner = TaskBudgetedContainerRunner(
            probe_runner, task_budget, cancel_event=cancel_event,
        )
        longhaul_cls = self._resolve_engine_symbol("LonghaulCampaign", LonghaulCampaign)
        checkpoint = longhaul_cls._read_checkpoint(checkpoint_dir)
        if not isinstance(checkpoint, dict):
            return None
        execution_config = checkpoint.get("execution_config")
        saved_identity = checkpoint.get("identity")
        if not isinstance(execution_config, dict) or not isinstance(saved_identity, dict):
            return None
        config_plan = execution_config.get("plan")
        effective_paths = execution_config.get("effective_paths")
        binary_name = execution_config.get("binary_name")
        if (
            execution_config.get("schema") != "libfuzzer-longhaul-config/1"
            or not isinstance(config_plan, dict)
            or not isinstance(effective_paths, dict)
            or not isinstance(binary_name, str)
            or saved_identity.get("target_hash") != source_hash
        ):
            return None
        try:
            plan_values = dict(config_plan)
            for key in (
                "working_corpus_dir", "seed_corpus_dir", "crash_dir",
            ):
                value = effective_paths.get(key)
                if not isinstance(value, str) or not value:
                    return None
                plan_values[key] = value
            saved_plan = LonghaulPlan(**plan_values)
        except (TypeError, ValueError):
            return None

        chunk_items = [
            item for item in ordered
            if item.data.get("stage") == "longhaul_chunk"
        ]
        if not chunk_items:
            return None
        last_chunk = max(
            chunk_items,
            key=lambda item: int(item.data.get("chunk_index", -1)),
        )
        last_episode = _restore_longhaul_episode_record(workspace, last_chunk)
        build_version = last_episode.harness_version
        build_dir = workspace / ".vulnagent-host-readback" / f"build-v{build_version}"
        try:
            if not build_dir.is_dir():
                build_dir = workspace / "build"
            seed_dir = _workspace_host_path(
                workspace,
                str(effective_paths["seed_corpus_dir"]),
            )
            id_from_paths = self._resolve_engine_symbol("identity_from_paths", identity_from_paths)
            collect_digest = self._resolve_engine_symbol("collect_image_digest", collect_image_digest)
            identity = id_from_paths(
                run_id=run_id,
                target_hash=source_hash,
                harness_dir=workspace / "harness",
                build_dir=build_dir,
                build_binary_path=build_dir / binary_name,
                working_corpus_dir=workspace / "corpus",
                seed_corpus_dir=seed_dir,
                image_digest=collect_digest(image),
                task_id=task_id,
                task_execution_started_at=task_execution.get("started_at")
                if isinstance(task_execution.get("started_at"), str) else None,
                task_deadline_at=task_execution.get("deadline_at")
                if isinstance(task_execution.get("deadline_at"), str) else None,
                requested_task_budget_seconds=task_execution.get(
                    "requested_budget_seconds",
                ) if type(task_execution.get("requested_budget_seconds")) is int else None,
                preparation_budget_seconds=task_execution.get(
                    "preparation_budget_seconds",
                ) if type(task_execution.get("preparation_budget_seconds")) is int else None,
            )
            campaign = longhaul_cls(
                budgeted_runner,
                binary_name,
                plan=saved_plan,
                working_corpus_dir=str(effective_paths["working_corpus_dir"]),
                seed_corpus_dir=str(effective_paths["seed_corpus_dir"]),
                crash_dir=str(effective_paths["crash_dir"]),
                max_len=saved_plan.max_len,
                dict_path=saved_plan.dict_path,
                run_id=run_id,
                # Resume must rebuild the exact execution configuration that
                # was checkpointed, including the effective ASLR prefix.
                command_prefix=str(
                    execution_config.get("command_prefix") or "",
                ),
                container_backed=True,
            )
            validated_checkpoint = campaign.load_and_verify(
                checkpoint_dir,
                identity,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(validated_checkpoint, dict):
            return None

        planned_seconds = validated_checkpoint.get("planned_seconds")
        available = budgeted_runner.available
        if (
            type(planned_seconds) is not int
            or planned_seconds < 0
            or available is None
            or available <= _LONGHAUL_RESUME_MIN_BUDGET_S
            or saved_plan.total_seconds <= planned_seconds
        ):
            return None
        total_seconds = min(
            saved_plan.total_seconds,
            planned_seconds + int(available),
        )
        if total_seconds <= planned_seconds:
            return None
        active_plan = replace(
            saved_plan,
            total_seconds=total_seconds,
            chunk_seconds=min(saved_plan.chunk_seconds, total_seconds),
        )
        campaign.plan = active_plan
        campaign_chunks = plan_chunks(
            active_plan.total_seconds,
            active_plan.chunk_seconds,
            merge_every=active_plan.merge_every_chunks,
        )
        return {
            "run_id": run_id,
            "run_dir": run_dir,
            "workspace": workspace,
            "checkpoint_dir": checkpoint_dir,
            "ordered_evidence": ordered,
            "task_budget": task_budget,
            "runner": budgeted_runner,
            "plan": active_plan,
            "identity": identity,
            "campaign": campaign,
            "chunks": campaign_chunks,
            "saved_checkpoint": validated_checkpoint,
            "last_episode_record": last_episode,
        }

    def _resume_completed_longhaul_campaign(
        self,
        request: FuzzRequest,
        *,
        run_id: str,
        task_execution: dict[str, object],
        discovery_evidence: list[Evidence],
        loop: asyncio.AbstractEventLoop,
        cancel_event: threading.Event,
    ) -> FuzzResult:
        """Continue a same-Task Longhaul campaign from a verified chunk boundary.

        The method only accepts the private recovery envelope injected by
        ``FuzzAgent`` after Orchestrator recovery validation. It repeats the
        full preflight immediately before execution, preserves the global
        Discovery Evidence cursor, and seals every newly completed chunk before
        allowing Longhaul to start the next one.
        """
        image = str(request.metadata.get("image") or DEFAULT_RESEARCH_IMAGE)
        prepared = self._prepare_longhaul_campaign_resume(
            task_id=request.task_id,
            target_id=request.target_id,
            run_id=run_id,
            image=image,
            task_execution=task_execution,
            discovery_evidence=discovery_evidence,
            cancel_event=cancel_event,
        )
        if prepared is None:
            raise ValueError(
                "Longhaul Campaign identity or Task budget changed before resume"
            )

        from types import SimpleNamespace
        from vulnagent.core.checkpoint import order_discovery_evidence

        ordered, sequence_problem = order_discovery_evidence(discovery_evidence)
        if sequence_problem is not None:
            raise ValueError("Longhaul Campaign Evidence cursor is invalid")
        task_budget = prepared["task_budget"]
        runner = prepared["runner"]
        campaign = prepared["campaign"]
        plan = prepared["plan"]
        identity = prepared["identity"]
        workspace = prepared["workspace"]
        run_dir = prepared["run_dir"]
        checkpoint_dir = prepared["checkpoint_dir"]
        last_episode: EpisodeRecord = prepared["last_episode_record"]
        new_evidence: list[Evidence] = []
        latest_sequence = max(
            (item.data["stage_sequence"] for item in ordered), default=0,
        )
        stage_indices: dict[str, int] = {}
        for item in ordered:
            stage = item.data.get("stage")
            index = item.data.get("stage_event_index")
            if isinstance(stage, str) and type(index) is int:
                stage_indices[stage] = max(stage_indices.get(stage, 0), index)

        def _budget_snapshot() -> dict[str, object]:
            state = task_budget.task_snapshot()
            return {
                "schema": "research-task-budget-snapshot/3",
                "task_id": request.task_id,
                "task_run_id": run_id,
                "task_execution_identity_status": "verified",
                "task_deadline_at": task_execution.get("deadline_at"),
                "requested_task_budget_seconds": task_execution.get(
                    "requested_budget_seconds",
                ),
                **state,
            }

        def _record(stage: str, data: dict[str, object], path: Path | None = None) -> Evidence:
            nonlocal latest_sequence
            latest_sequence += 1
            event_index = stage_indices.get(stage, 0) + 1
            stage_indices[stage] = event_index
            event_stage = stage if event_index == 1 else f"{stage}-{event_index}"
            payload: dict[str, object] = {
                "run_id": run_id,
                "target_id": request.target_id,
                "provenance": {
                    "engine": "research.discovery",
                    "run_id": run_id,
                    "independence_group": f"discovery:{run_id}",
                },
                "stage": stage,
                "stage_event_index": event_index,
                "stage_sequence": latest_sequence,
                **data,
                "task_budget_snapshot": _budget_snapshot(),
            }
            if path is not None:
                resolved = path.resolve(strict=True)
                if not resolved.is_relative_to(workspace.resolve(strict=True)):
                    raise ValueError("resume Evidence artifact escaped the Task workspace")
                payload["artifact_sha256"] = hashlib.sha256(
                    resolved.read_bytes(),
                ).hexdigest()
            item = Evidence(
                evidence_id=f"ev-{run_id}-{event_stage}",
                task_id=request.task_id,
                evidence_type=EvidenceType.TOOL_RESULT,
                source="research.discovery",
                description=f"Resumed Longhaul {stage}: {data.get('status', 'recorded')}",
                artifact_path=str(path) if path is not None else None,
                data=payload,
                reliability=0.8,
                created_by="research.discovery",
            )
            persist_fn = self._resolve_engine_symbol("persist_task_progress", persist_task_progress)
            persist_fn(item)
            new_evidence.append(item)
            return item

        def _required(stage: str, data: dict[str, object], path: Path | None = None) -> Evidence:
            try:
                return _record(stage, data, path)
            except Exception as exc:
                raise _TaskEvidencePersistenceError(
                    f"required Task Evidence write failed for resumed {stage}",
                ) from exc

        def _on_decision(intent: dict[str, object]) -> str:
            item = _required("research_turn_decision", {
                "schema": "research-turn-event/2",
                "operation_id": intent["operation_id"],
                "round_no": intent["index"],
                "requested_action": "longhaul_chunk",
                "action": "longhaul_chunk",
                "reason": "verified checkpoint has an uncompleted bounded chunk",
            })
            return item.evidence_id

        action_start_count = 0
        runner_invocation_observed = False

        def _on_start(intent: dict[str, object]) -> None:
            nonlocal action_start_count
            action_start_count += 1
            _required("research_turn_action_started", {
                "schema": "research-turn-event/2",
                "operation_id": intent["operation_id"],
                "round_no": intent["index"],
                "requested_action": "longhaul_chunk",
                "adapter_action": "LonghaulCampaign.execute_chunk",
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": intent.get("decision_evidence_id"),
            })

        def _on_failed(event: dict[str, object]) -> None:
            nonlocal runner_invocation_observed
            actual_action = event.get("actual_action")
            if (
                isinstance(actual_action, dict)
                and type(actual_action.get("call_count")) is int
                and actual_action["call_count"] > 0
            ):
                runner_invocation_observed = True
            _required("research_turn_action_failed", {
                "schema": "research-turn-event/2",
                "operation_id": event["operation_id"],
                "round_no": event["index"],
                "requested_action": "longhaul_chunk",
                "adapter_action": "LonghaulCampaign.execute_chunk",
                "actual_action": event.get("actual_action"),
                "actual_action_status": event.get(
                    "actual_action_status", "possibly_partial",
                ),
                "failure_kind": f"longhaul_{event.get('failure_kind', 'unknown')}"[:96],
                "decision_evidence_id": event.get("decision_evidence_id"),
            })

        checkpoint_receipts: list[dict[str, object]] = []

        def _on_checkpoint(receipt: dict[str, object]) -> None:
            if (
                receipt.get("schema") != "longhaul-checkpoint-receipt/1"
                or receipt.get("run_id") != run_id
                or not isinstance(receipt.get("checkpoint_sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("checkpoint_sha256"))) is None
            ):
                raise ValueError("resumed Longhaul checkpoint receipt identity is invalid")
            _required("longhaul_checkpoint", receipt)
            checkpoint_receipts.append(dict(receipt))

        def _export_chunk_artifacts(result: ChunkResult) -> tuple[Path, Path]:
            rounds_source = workspace / "rounds"
            crashes_source = workspace / "crashes"
            if not getattr(runner, "supports_workspace_exports", False):
                return rounds_source, crashes_source
            export_root = f".vulnagent-host-readback/longhaul/{result.episode_id}"
            exports: dict[str, str] = {}
            if result.log_sha256:
                name = f"chunk_{result.index}.log"
                exports[f"/workspace/rounds/{name}"] = f"{export_root}/rounds/{name}"
            for name in result.new_crash_names:
                if (
                    not isinstance(name, str)
                    or not re.fullmatch(r"crash-[A-Za-z0-9_.-]{1,240}", name)
                ):
                    raise _TaskEvidencePersistenceError(
                        "resumed Longhaul crash name is unsafe to export",
                    )
                exports[f"/workspace/crashes/{name}"] = f"{export_root}/crashes/{name}"
            if len(exports) > 32:
                raise _TaskEvidencePersistenceError(
                    "resumed Longhaul artifact export exceeds the per-chunk limit",
                )
            if not exports:
                return rounds_source, crashes_source

            operation_id = f"op-{uuid.uuid4().hex}"
            decision = _required("research_turn_decision", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": result.index,
                "requested_action": "longhaul_artifact_readback",
                "action": "longhaul_artifact_readback",
                "reason": "seal only the resumed chunk artifacts before another chunk",
            })
            _required("research_turn_action_started", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id,
                "round_no": result.index,
                "requested_action": "longhaul_artifact_readback",
                "adapter_action": "Discovery.export_longhaul_artifacts",
                "actual_action": None,
                "actual_action_status": "pending_adapter_result",
                "decision_evidence_id": decision.evidence_id,
            })
            capture = None
            try:
                with bind_research_operation(operation_id) as capture:
                    exported = runner.run_shell_with_exports(
                        "true", exports, timeout_s=120,
                    )
                actual = capture.snapshot()
                rows = getattr(exported, "workspace_exports", ())
                if not isinstance(rows, (list, tuple)):
                    raise ValueError("resumed artifact export receipt is malformed")
                actual_sources = {row.get("container_path") for row in rows if isinstance(row, dict)}
                if actual_sources != set(exports):
                    raise ValueError("resumed artifact export receipt is incomplete")
                for row in rows:
                    if not isinstance(row, dict):
                        raise ValueError("resumed artifact export row is malformed")
                    relative = row.get("workspace_path")
                    digest = row.get("sha256")
                    size = row.get("bytes")
                    file_count = row.get("file_count")
                    container_path = row.get("container_path")
                    if (
                        not isinstance(relative, str)
                        or Path(relative).is_absolute()
                        or ".." in Path(relative).parts
                        or not relative.replace("\\", "/").startswith(
                            ".vulnagent-host-readback/",
                        )
                        or not isinstance(digest, str)
                        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                        or type(size) is not int or size < 0
                        or type(file_count) is not int or file_count < 0
                        or not isinstance(container_path, str)
                        or not container_path.startswith("/workspace/")
                        or container_path.rsplit("/", 1)[-1] != Path(relative).name
                    ):
                        raise ValueError("resumed artifact export identity is invalid")
                    artifact = workspace.joinpath(*Path(relative.replace("\\", "/")).parts)
                    measured = (
                        describe_workspace_artifact(
                            artifact,
                            container_path=container_path,
                            max_bytes=MAX_RUNNER_EXPORT_BYTES_PER_ACTION,
                            max_files=MAX_RUNNER_EXPORT_FILES_PER_ACTION,
                        )
                        if artifact.is_file() and not artifact.is_symlink()
                        else None
                    )
                    if (
                        measured is None
                        or not artifact.resolve(strict=True).is_relative_to(workspace.resolve(strict=True))
                        or artifact.stat().st_size != size
                        or measured.bytes != size
                        or measured.file_count != file_count
                        or measured.sha256 != digest
                    ):
                        raise ValueError("resumed artifact export content does not match its receipt")
                result_evidence = _required("longhaul_artifact_readback_result", {
                    "schema": "longhaul-artifact-readback/1",
                    "operation_id": operation_id,
                    "run_id": run_id,
                    "requested_action": "longhaul_artifact_readback",
                    "decision_evidence_id": decision.evidence_id,
                    "exit_code": getattr(exported, "returncode", 0),
                    "workspace_exports": [dict(row) for row in rows if isinstance(row, dict)],
                    "actual_action": actual,
                })
                _required("research_turn_observation", {
                    "schema": "research-turn-event/2",
                    "operation_id": operation_id,
                    "run_id": run_id,
                    "round_no": result.index,
                    "requested_action": "longhaul_artifact_readback",
                    "adapter_action": "Discovery.export_longhaul_artifacts",
                    "actual_action": actual,
                    "actual_action_status": "runner_invocations_recorded",
                    "result_evidence_id": result_evidence.evidence_id,
                    "result_status": "completed",
                    "decision_evidence_id": decision.evidence_id,
                })
            except Exception as exc:
                actual = capture.snapshot() if capture is not None else None
                _required("research_turn_action_failed", {
                    "schema": "research-turn-event/2",
                    "operation_id": operation_id,
                    "round_no": result.index,
                    "requested_action": "longhaul_artifact_readback",
                    "adapter_action": "Discovery.export_longhaul_artifacts",
                    "actual_action": actual,
                    "actual_action_status": (
                        "runner_invocations_recorded"
                        if isinstance(actual, dict) and actual.get("call_count", 0) > 0
                        else "unknown_or_not_started"
                    ),
                    "failure_kind": f"longhaul_artifact_readback_{type(exc).__name__}"[:96],
                    "decision_evidence_id": decision.evidence_id,
                })
                raise
            base = workspace / export_root
            return base / "rounds", base / "crashes"

        action_sequence = last_episode.action_seq
        attempted: list[ChunkResult] = []

        def _on_chunk(result: ChunkResult) -> None:
            nonlocal action_sequence, runner_invocation_observed
            if result.status == CHUNK_DEFERRED_BUDGET:
                _required("longhaul_chunk_deferred", {
                    "run_id": result.run_id,
                    "chunk_id": result.chunk_id,
                    "chunk_index": result.index,
                    "episode_id": result.episode_id,
                    "status": result.status,
                    "reason": result.reason[:512],
                    "execution_state": "deferred_before_action",
                    "budget_consumed_seconds": result.budget_consumed_seconds,
                    "budget_remaining_seconds": result.budget_remaining_seconds,
                    "corpus_hash_before": result.corpus_hash_before,
                })
                return
            invocations = result.runner_invocations
            call_count = (
                invocations.get("call_count", 0)
                if isinstance(invocations, dict) else 0
            )
            if type(call_count) is int and call_count > 0:
                runner_invocation_observed = True
            action_sequence += 1
            attempt = next_attempt_id(workspace / ".identities")
            source_rounds, source_crashes = _export_chunk_artifacts(result)
            crashes = tuple(
                CrashRecord(
                    input_name=name,
                    round_index=result.index,
                    fault_kind=(result.reason.split("|", 1)[0].strip() or "unknown")
                    if result.status == CHUNK_TARGET_CRASH else "unknown",
                    root_cause_key=(result.reason if result.status == CHUNK_TARGET_CRASH
                                    else "unattributed"),
                    input_sha256=digest,
                    episode_id=result.episode_id,
                )
                for name, digest in zip(result.new_crash_names, result.new_crash_sha256)
            )
            if len(result.new_crash_names) != len(result.new_crash_sha256):
                raise _TaskEvidencePersistenceError(
                    "resumed Longhaul crash names and digests differ",
                )
            build_record = SimpleNamespace(
                build_id=last_episode.build_id,
                binary_sha256=last_episode.binary_sha256,
                build_command=last_episode.build_command,
                harness_dir=last_episode.harness_dir,
                source_snapshot_id=last_episode.source_snapshot_id,
            )
            record = _seal_chunk_episode(
                workspace,
                result=result,
                attempt_id=attempt,
                action_seq=action_sequence,
                version=last_episode.harness_version,
                brec=build_record,
                crashes=crashes,
                rounds_source=source_rounds,
                crashes_source=source_crashes,
            )
            manifest_path, manifest_sha = _write_longhaul_episode_manifest(
                workspace,
                record=record,
                result=result,
                task_id=request.task_id,
                target_id=request.target_id,
            )
            log_artifact = Path(record.rounds_dir) / f"chunk_{result.index}.log"
            if not log_artifact.is_file():
                log_artifact = None
            crash_rows = [
                {"name": name, "sha256": digest}
                for name, digest in list(zip(
                    result.new_crash_names, result.new_crash_sha256,
                ))[:32]
            ]
            chunk_evidence = _required("longhaul_chunk", {
                "run_id": result.run_id,
                "chunk_id": result.chunk_id,
                "operation_id": result.operation_id,
                "decision_evidence_id": result.decision_evidence_id,
                "episode_id": result.episode_id,
                "chunk_index": result.index,
                "action_seq": action_sequence,
                "attempt_id": attempt,
                "random_seed": (
                    (plan.random_seed + result.index) & 0x7FFFFFFF
                    if plan.random_seed is not None else None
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
                "new_crashes_truncated": len(result.new_crash_names) > len(crash_rows),
                "new_crashes": crash_rows,
                "episode_artifact_dir": str(Path(record.rounds_dir).parent),
                "artifact_file_refs": [{
                    "role": "episode_record",
                    "path": str(manifest_path),
                    "sha256": manifest_sha,
                    "validate_inventory": True,
                }],
            }, log_artifact)
            restored_record = _restore_longhaul_episode_record(workspace, chunk_evidence)
            if restored_record != record:
                raise _TaskEvidencePersistenceError(
                    "resumed Longhaul EpisodeRecord failed readback validation",
                )
            if result.operation_id and result.decision_evidence_id:
                _required("research_turn_observation", {
                    "schema": "research-turn-event/2",
                    "operation_id": result.operation_id,
                    "run_id": result.run_id,
                    "round_no": result.index,
                    "requested_action": "longhaul_chunk",
                    "adapter_action": "LonghaulCampaign.execute_chunk",
                    "actual_action": invocations,
                    "actual_action_status": (
                        "runner_invocations_recorded"
                        if type(call_count) is int and call_count > 0 else "unknown"
                    ),
                    "result_evidence_id": chunk_evidence.evidence_id,
                    "result_status": result.status,
                    "result_reason": result.reason[:512],
                    "decision_evidence_id": result.decision_evidence_id,
                })
            attempted.append(result)

        with self._cancel_lock:
            self._active_runners[request.task_id] = runner
            cancelled_before_start = cancel_event.is_set()
        if cancelled_before_start:
            runner.cancel()

        campaign_error: Exception | None = None
        try:
            campaign_results = campaign.run_campaign(
                identity=identity,
                checkpoint_dir=checkpoint_dir,
                chunks=prepared["chunks"],
                resume=True,
                on_chunk=_on_chunk,
                on_chunk_decision=_on_decision,
                on_chunk_start=_on_start,
                on_chunk_failed=_on_failed,
                on_checkpoint=_on_checkpoint,
            )
        except Exception as exc:
            campaign_error = exc
            campaign_results = list(attempted)
        finally:
            with self._cancel_lock:
                self._active_runners.pop(request.task_id, None)

        all_evidence = [*ordered, *new_evidence]
        try:
            validate_problems = validate_checkpoint_receipt_chain(
                [item.data for item in all_evidence
                 if item.data.get("stage") == "longhaul_checkpoint"],
                checkpoint_dir / "longhaul_checkpoint.json",
                expected_run_id=run_id,
                task_evidence=all_evidence,
                expected_task_id=request.task_id,
            )
            if validate_problems:
                problem_summary = ",".join(validate_problems[:16])[:1024]
                raise ValueError(
                    "resumed checkpoint receipt chain is invalid: "
                    f"{problem_summary or 'unknown_validation_failure'}"
                )
            restored = self.restore_completed_longhaul_partial_result(
                task_id=request.task_id,
                target_id=request.target_id,
                run_id=run_id,
                discovery_evidence=all_evidence,
            )
        except Exception:
            if campaign_error is not None:
                logger.warning(
                    "Longhaul resume stopped with an unsealed outcome for Task %s",
                    request.task_id,
                    exc_info=True,
                )
                return FuzzResult(
                    task_id=request.task_id,
                    target_id=request.target_id,
                    executed=runner_invocation_observed or bool(attempted),
                    evidence=new_evidence,
                    metadata={
                        "run_id": run_id,
                        "task_run_id": run_id,
                        "failed": True,
                        "reason": f"longhaul_resume_outcome_unknown:{type(campaign_error).__name__}",
                        "campaign_resume": {
                            "status": "outcome_unknown",
                            "failure_detail": str(campaign_error)[:512],
                            "runner_reexecuted": runner_invocation_observed,
                            "target_reexecuted": runner_invocation_observed,
                            "action_start_count": action_start_count,
                            "new_chunk_count": len(attempted),
                        },
                    },
                )
            raise

        executed_statuses = {
            "clean", CHUNK_TARGET_CRASH, "timeout", "signal_exit", "no_log", "failed",
        }
        abnormal = any(result.status in {"timeout", "signal_exit", "no_log", "failed"}
                       for result in campaign_results)
        deferred = any(result.status == CHUNK_DEFERRED_BUDGET for result in campaign_results)
        no_progress = not campaign_results and campaign_error is None
        restored.metadata.update({
            "failed": bool(abnormal or campaign_error or no_progress),
            "reason": (
                f"longhaul_resume_failed:{type(campaign_error).__name__}"
                if campaign_error is not None else
                "longhaul_resume_chunk_failed" if abnormal else
                "longhaul_resume_no_progress" if no_progress else
                "longhaul_resume_budget_deferred" if deferred else
                "longhaul_resume_completed"
            ),
            "campaign_resume": {
                "status": (
                    "stopped_at_verified_boundary" if campaign_error is not None else
                    "chunk_failed" if abnormal else
                    "no_progress" if no_progress else
                    "budget_deferred" if deferred else "completed"
                ),
                "prior_completed_chunk_count": len([
                    item for item in ordered
                    if item.data.get("stage") == "longhaul_chunk"
                ]),
                "new_chunk_count": len(campaign_results),
                "new_executed_chunk_count": sum(
                    result.status in executed_statuses for result in campaign_results
                ),
                "action_start_count": action_start_count,
                "runner_invocation_observed": runner_invocation_observed,
                "prior_chunks_reexecuted": False,
                "target_reexecuted": False,
                "runner_identity_revalidated": True,
                "source_identity_revalidated": True,
                **({"failure_detail": str(campaign_error)[:512]}
                   if campaign_error is not None else {}),
            },
        })
        restored.metadata.setdefault("stages", {})["longhaul"] = {
            "status": "resumed",
            "execution_outcome": (
                "continued_from_verified_chunk_boundary"
                if campaign_error is None else "stopped_at_verified_chunk_boundary"
            ),
            "new_chunk_count": len(campaign_results),
            "result_unknown": False,
        }
        for descriptor in restored.metadata.get("crash_candidates", []):
            if not isinstance(descriptor, dict):
                continue
            candidate_metadata = descriptor.get("metadata")
            if isinstance(candidate_metadata, dict):
                candidate_metadata["verification_handoff"] = (
                    "same_task_campaign_resume"
                )
        by_id: dict[str, Evidence] = {}
        for item in [*new_evidence, *restored.evidence]:
            existing = by_id.get(item.evidence_id)
            if existing is not None and existing != item:
                raise ValueError("resumed Longhaul Evidence ID conflicts with prior content")
            by_id[item.evidence_id] = item
        restored.evidence = list(by_id.values())
        return restored

    def recover_interrupted_task_resources(
        self,
        *,
        task_id: str,
        run_id: str,
        image: str,
    ) -> dict[str, str]:
        """Clean only a verified orphan belonging to this Task workspace.

        This method is called after Orchestrator has validated the durable Task
        identity and runtime checkpoint. It never launches a container. A live
        launcher is distinguished so the caller can wait for its lease/process
        to settle instead of finalizing a competing recovery attempt.
        """
        if (
            not isinstance(task_id, str) or not task_id.strip()
            or not isinstance(run_id, str)
            or re.fullmatch(r"[0-9a-f]{20}", run_id) is None
            or not isinstance(image, str) or not image.strip()
        ):
            return {"status": "blocked", "reason": "recovery_identity_invalid"}
        try:
            root = self.workspace_root.resolve(strict=True)
            run_dir = root / run_id
            workspace = run_dir / "workspace"
            if (
                run_dir.is_symlink()
                or workspace.is_symlink()
                or not workspace.is_dir()
                or not workspace.resolve(strict=True).is_relative_to(root)
            ):
                return {"status": "blocked", "reason": "workspace_identity_unavailable"}
        except (OSError, RuntimeError, ValueError):
            return {"status": "blocked", "reason": "workspace_identity_unavailable"}

        try:
            runner = self.runner_factory(workspace, image)
            recover = getattr(runner, "recover_orphaned_resources", None)
            if not callable(recover):
                return {"status": "unavailable", "reason": "runner_recovery_not_supported"}
            outcome = recover()
        except ActiveContainerRecoveryBusy:
            return {"status": "active", "reason": "launcher_process_still_alive"}
        except EpisodeExecutionError as exc:
            return {
                "status": "blocked",
                "reason": f"runner_recovery_{str(exc.failure_kind)[:64]}",
            }
        except Exception as exc:
            return {
                "status": "blocked",
                "reason": f"runner_recovery_{type(exc).__name__[:64]}",
            }
        if outcome not in {
            "no_orphan", "stale_marker_removed", "orphan_container_removed",
        }:
            return {"status": "blocked", "reason": "runner_recovery_outcome_invalid"}
        return {"status": outcome, "reason": "verified"}

    def restore_completed_initial_episode_partial_result(
        self,
        *,
        task_id: str,
        target_id: str,
        run_id: str,
        discovery_evidence: list[Evidence],
    ) -> FuzzResult:
        """Recover one sealed initial Episode without replaying its action.

        Recovery is admitted only when the initial Runner action, its result,
        its observation, and the EpisodeRecord form one ordered Evidence chain.
        One structurally valid next-action decision may follow the record if
        no action-start or other event follows it. Any executed/unknown later
        action, incomplete ledger, or artifact mismatch fails closed.
        """
        from vulnagent.core.checkpoint import (
            restore_verification_reserve_ms,
            validate_evidence_artifact_identities,
        )

        if (
            not isinstance(task_id, str) or not task_id.strip()
            or not isinstance(target_id, str) or not target_id.strip()
            or not isinstance(run_id, str)
            or re.fullmatch(r"[0-9a-f]{20}", run_id) is None
        ):
            raise ValueError("initial Episode recovery identity is invalid")
        root = self.workspace_root.resolve(strict=True)
        run_dir = root / run_id
        workspace = run_dir / "workspace"
        if (
            run_dir.is_symlink() or not run_dir.is_dir()
            or workspace.is_symlink() or not workspace.is_dir()
            or not workspace.resolve(strict=True).is_relative_to(root)
        ):
            raise ValueError("initial Episode recovery workspace is unavailable")

        by_id: dict[str, Evidence] = {}
        ordered: list[tuple[int, Evidence]] = []
        for item in discovery_evidence:
            if (
                item.task_id != task_id
                or item.source != "research.discovery"
                or item.created_by != "research.discovery"
                or item.evidence_id in by_id
                or item.data.get("run_id") != run_id
                or item.data.get("target_id") != target_id
            ):
                raise ValueError("initial Episode recovery Evidence identity mismatch")
            sequence = item.data.get("stage_sequence")
            if type(sequence) is not int or sequence < 1:
                raise ValueError("initial Episode recovery event sequence is unavailable")
            by_id[item.evidence_id] = item
            ordered.append((sequence, item))
        ordered.sort(key=lambda pair: pair[0])
        if (
            not ordered
            or [sequence for sequence, _ in ordered]
            != list(range(1, len(ordered) + 1))
        ):
            raise ValueError("initial Episode recovery event sequence has a gap")

        episode_items = [
            item for _, item in ordered
            if item.data.get("stage") == "episode_record"
        ]
        if len(episode_items) != 1:
            raise ValueError("initial Episode recovery requires one sealed EpisodeRecord")
        record_evidence = episode_items[0]
        record_sequence = record_evidence.data.get("stage_sequence")
        if type(record_sequence) is not int or record_sequence < 1:
            raise ValueError("initial Episode recovery record sequence is invalid")
        trailing_events = [
            (sequence, item) for sequence, item in ordered
            if sequence > record_sequence
        ]
        if (
            record_evidence.data.get("schema") != "episode-record-evidence/1"
            or record_evidence.data.get("kind") != "initial"
            or any(
                item.data.get("stage") in {"longhaul_chunk", "longhaul_checkpoint"}
                for _, item in ordered
            )
        ):
            raise ValueError(
                "initial Episode recovery is not a supported completed action boundary"
            )
        operation_id = record_evidence.data.get("operation_id")
        result_evidence_id = record_evidence.data.get("result_evidence_id")
        if (
            not isinstance(operation_id, str)
            or re.fullmatch(r"op-[0-9a-f]{32}", operation_id) is None
            or not isinstance(result_evidence_id, str)
        ):
            raise ValueError("initial Episode recovery action link is missing")

        if trailing_events:
            if len(trailing_events) != 1:
                raise ValueError(
                    "initial Episode recovery has unsupported events after its record"
                )
            trailing_decision = trailing_events[0][1]
            decision_data = trailing_decision.data
            decision_operation_id = decision_data.get("operation_id")
            if (
                decision_data.get("stage") != "research_turn_decision"
                or decision_data.get("schema") != "research-turn-event/2"
                or not isinstance(decision_operation_id, str)
                or re.fullmatch(r"op-[0-9a-f]{32}", decision_operation_id) is None
                or decision_operation_id == operation_id
                or not isinstance(decision_data.get("action"), str)
                or not decision_data["action"].strip()
                or not isinstance(decision_data.get("requested_action"), str)
                or not decision_data["requested_action"].strip()
                or type(decision_data.get("round_no")) is not int
                or decision_data["round_no"] < 0
            ):
                raise ValueError(
                    "initial Episode recovery trailing decision is invalid"
                )

        def one(stage: str) -> Evidence:
            matches = [
                item for _, item in ordered
                if item.data.get("stage") == stage
                and item.data.get("operation_id") == operation_id
            ]
            if len(matches) != 1:
                raise ValueError(
                    f"initial Episode recovery requires one {stage} event"
                )
            return matches[0]

        decision = one("research_turn_decision")
        started = one("research_turn_action_started")
        result = by_id.get(result_evidence_id)
        observation = one("research_turn_observation")
        result_matches = [
            item for _, item in ordered
            if item.data.get("stage") == "episode_execution_result"
            and item.data.get("operation_id") == operation_id
        ]
        if (
            result is None
            or len(result_matches) != 1
            or result_matches[0] != result
            or decision.data.get("schema") != "research-turn-event/2"
            or started.data.get("schema") != "research-turn-event/2"
            or result.data.get("schema") != "episode-execution-result/1"
            or observation.data.get("schema") != "research-turn-event/2"
            or result.data.get("stage") != "episode_execution_result"
            or result.data.get("operation_id") != operation_id
            or result.data.get("run_id") != run_id
            or observation.data.get("result_evidence_id") != result_evidence_id
            or decision.data.get("action") != "initial_episode"
            or started.data.get("requested_action") != "initial_episode"
            or started.data.get("adapter_action") != "EpisodeRunner.run_episodes"
            or started.data.get("decision_evidence_id") != decision.evidence_id
            or result.data.get("decision_evidence_id") != decision.evidence_id
            or observation.data.get("decision_evidence_id") != decision.evidence_id
            or observation.data.get("actual_action_status")
            != "runner_invocations_recorded"
            or not isinstance(observation.data.get("actual_action"), dict)
            or type(observation.data["actual_action"].get("call_count")) is not int
            or observation.data["actual_action"].get("call_count") < 1
            or not (
                decision.data.get("stage_sequence")
                < started.data.get("stage_sequence")
                < result.data.get("stage_sequence")
                < observation.data.get("stage_sequence")
                < record_evidence.data.get("stage_sequence")
            )
            or any(
                item.data.get("stage") == "research_turn_action_failed"
                and item.data.get("operation_id") == operation_id
                for _, item in ordered
            )
        ):
            raise ValueError("initial Episode recovery action chain is inconsistent")

        refs = record_evidence.data.get("artifact_file_refs")
        if (
            not isinstance(refs, list) or len(refs) != 1
            or validate_evidence_artifact_identities([record_evidence])
        ):
            raise ValueError("initial Episode manifest Evidence is invalid")
        ref = refs[0]
        if (
            not isinstance(ref, dict)
            or ref.get("role") != "episode_record"
            or ref.get("validate_inventory") is not True
            or ref.get("sha256") != record_evidence.data.get("record_sha256")
        ):
            raise ValueError("initial Episode manifest reference is invalid")
        manifest_path = Path(str(ref.get("path", "")))
        raw = manifest_path.read_bytes()
        if (
            len(raw) > 1024 * 1024
            or hashlib.sha256(raw).hexdigest() != ref.get("sha256")
        ):
            raise ValueError("initial Episode manifest changed during recovery")
        manifest = json.loads(raw)
        if (
            not isinstance(manifest, dict)
            or manifest.get("schema") != "discovery-episode-record/1"
            or manifest.get("file_inventory_schema") != "content-file-inventory/2"
            or manifest.get("task_id") != task_id
            or manifest.get("run_id") != run_id
            or manifest.get("target_id") != target_id
            or not isinstance(manifest.get("episode_record"), dict)
        ):
            raise ValueError("initial Episode manifest identity is invalid")
        observation_payload = manifest.get("episode_observation")
        if (
            not isinstance(observation_payload, dict)
            or observation_payload.get("operation_id") != operation_id
            or observation_payload.get("result_evidence_id") != result_evidence_id
            or observation_payload.get("status") != result.data.get("status")
            or observation_payload.get("failure_kind")
            != result.data.get("failure_kind")
            or observation_payload.get("round_count")
            != result.data.get("completed_round_count")
            or observation_payload.get("crash_count") != result.data.get("crash_count")
            or observation_payload.get("coverage_status")
            != result.data.get("coverage_status")
            or observation_payload.get("spent_seconds")
            != result.data.get("spent_seconds")
            or observation_payload.get("remaining_seconds")
            != result.data.get("remaining_seconds")
        ):
            raise ValueError("initial Episode manifest and action result differ")

        episode_fields = dict(manifest["episode_record"])
        crash_rows = episode_fields.get("crashes")
        if not isinstance(crash_rows, list) or len(crash_rows) > 10_000:
            raise ValueError("initial Episode crash records are invalid")
        try:
            episode_fields["crashes"] = tuple(
                CrashRecord(**row) for row in crash_rows
                if isinstance(row, dict)
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("initial Episode crash records are malformed") from exc
        if len(episode_fields["crashes"]) != len(crash_rows):
            raise ValueError("initial Episode crash records are malformed")
        for key in ("rounds_dir", "crashes_dir", "harness_dir"):
            value = episode_fields.get(key)
            if not isinstance(value, str):
                raise ValueError("initial Episode artifact path is malformed")
            if value:
                relative = PurePosixPath(value)
                if (
                    relative.is_absolute() or "\\" in value
                    or any(part in {".", ".."} for part in relative.parts)
                ):
                    raise ValueError("initial Episode artifact path escaped workspace")
                resolved = workspace.resolve(strict=True).joinpath(
                    *relative.parts,
                ).resolve(strict=False)
                if not resolved.is_relative_to(workspace.resolve(strict=True)):
                    raise ValueError("initial Episode artifact path escaped workspace")
                episode_fields[key] = str(resolved)
        record = EpisodeRecord(**episode_fields)
        if (
            record.kind != "initial"
            or record.episode_id != record_evidence.data.get("episode_id")
            or record.action_seq != record_evidence.data.get("action_seq")
            or record.log_name_pattern != "round"
            or record_evidence.data.get("stage_sequence") != record_sequence
        ):
            raise ValueError("initial Episode record identity mismatch")
        episodes_root = (workspace / "episodes").resolve(strict=True)
        episode_dir = episodes_root / record.episode_id
        if (
            episode_dir.is_symlink()
            or episode_dir.resolve(strict=True).parent != episodes_root
            or manifest_path.resolve(strict=True).parent != episode_dir.resolve(strict=True)
            or Path(record.rounds_dir) != episode_dir / "rounds"
            or Path(record.crashes_dir) != episode_dir / "crashes"
        ):
            raise ValueError("initial Episode artifact location mismatch")

        round_rows = observation_payload.get("rounds")
        if (
            not isinstance(round_rows, list)
            or len(round_rows) > 64
            or len(round_rows) != result.data.get("completed_round_count")
        ):
            raise ValueError("initial Episode round inventory is invalid")
        round_indices: set[int] = set()
        for row in round_rows:
            if not isinstance(row, dict) or type(row.get("round_index")) is not int:
                raise ValueError("initial Episode round identity is invalid")
            index = row["round_index"]
            if index in round_indices:
                raise ValueError("initial Episode has duplicate round indices")
            round_indices.add(index)
            log_path = Path(record.rounds_dir) / f"round_{index}.log"
            if (
                log_path.is_symlink() or not log_path.is_file()
                or not log_path.resolve(strict=True).is_relative_to(workspace)
            ):
                raise ValueError("initial Episode round log is unavailable")
        if len(record.crashes) != result.data.get("crash_count"):
            raise ValueError("initial Episode crash inventory differs from result")

        recovery_evidence: list[Evidence] = [
            decision, started, result, observation, record_evidence,
        ]
        descriptors: list[dict[str, object]] = []
        total_crashes = len(record.crashes)
        omitted_candidates = 0
        seen_crash_keys: set[tuple[str, int, str]] = set()
        for crash in record.crashes:
            name = crash.input_name
            if (
                not name or Path(name).name != name or name in {".", ".."}
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,240}", name)
                or crash.round_index not in round_indices
            ):
                raise ValueError("initial Episode crash identity is invalid")
            key = (name, crash.round_index, crash.input_sha256)
            if key in seen_crash_keys:
                raise ValueError("initial Episode has duplicate crash records")
            seen_crash_keys.add(key)
            input_path = Path(record.crashes_dir) / name
            log_path = Path(record.rounds_dir) / f"round_{crash.round_index}.log"
            if (
                input_path.is_symlink() or not input_path.is_file()
                or not input_path.resolve(strict=True).is_relative_to(workspace)
                or log_path.is_symlink() or not log_path.is_file()
                or not log_path.resolve(strict=True).is_relative_to(workspace)
            ):
                raise ValueError("initial Episode crash artifacts are unavailable")
            input_digest = sha256_hex(input_path)
            log_digest = sha256_hex(log_path)
            if (
                not crash.input_sha256
                or input_digest != crash.input_sha256
                or (crash.log_sha256 and log_digest != crash.log_sha256)
            ):
                raise ValueError("initial Episode crash artifact digest mismatch")
            if len(descriptors) >= 64:
                omitted_candidates += 1
                continue
            stable_key = hashlib.sha256(
                f"{record.episode_id}\0{crash.round_index}\0{name}\0{input_digest}".encode(
                    "utf-8",
                ),
            ).hexdigest()[:20]
            input_evidence_id = f"ev-{run_id}-initial-input-{stable_key}"
            crash_evidence_id = f"ev-{run_id}-initial-log-{stable_key}"
            recovery_evidence.extend([
                Evidence(
                    evidence_id=input_evidence_id,
                    task_id=task_id,
                    evidence_type=EvidenceType.FUZZ_INPUT,
                    source="research.discovery.partial_recovery",
                    description=(
                        "Sealed initial Episode crash input recovered after "
                        "process interruption."
                    ),
                    artifact_path=str(input_path),
                    data={
                        "status": "observed",
                        "artifact_sha256": input_digest,
                        "run_id": run_id,
                        "target_id": target_id,
                        "episode_id": record.episode_id,
                        "round_index": crash.round_index,
                    },
                    reliability=0.8,
                    created_by="research.discovery",
                ),
                Evidence(
                    evidence_id=crash_evidence_id,
                    task_id=task_id,
                    evidence_type=EvidenceType.CRASH_LOG,
                    source="research.discovery.partial_recovery",
                    description=(
                        "Sealed initial Episode crash log recovered after "
                        "process interruption."
                    ),
                    artifact_path=str(log_path),
                    data={
                        "status": "observed",
                        "artifact_sha256": log_digest,
                        "run_id": run_id,
                        "target_id": target_id,
                        "episode_id": record.episode_id,
                        "round_index": crash.round_index,
                        "root_cause_key": crash.root_cause_key,
                        "crash_fingerprint": crash.crash_fingerprint or None,
                        "fingerprint_kind": crash.fingerprint_kind or "unavailable",
                    },
                    reliability=0.8,
                    created_by="research.discovery",
                ),
            ])
            with log_path.open("r", encoding="utf-8", errors="replace") as stream:
                log_text = stream.read(2 * 1024 * 1024)
            signature = detect_signature(log_text)
            function, source_file, source_line = parse_top_frame(log_text)
            descriptors.append({
                "vulnerability_id": f"cand-{run_id}-initial-{len(descriptors)}",
                "cwe_id": signature[1] if signature else None,
                "title": "Observed fault in interrupted initial Episode",
                "evidence_ids": [input_evidence_id, crash_evidence_id],
                "location": {
                    "file_path": source_file,
                    "function_name": function,
                    "line_start": source_line,
                },
                "metadata": {
                    "authorized": True,
                    "run_id": run_id,
                    "recovered_from_completed_initial_episode": True,
                    "root_cause_key": crash.root_cause_key,
                    "crash_fingerprint": crash.crash_fingerprint or None,
                    "fingerprint_kind": crash.fingerprint_kind or "unavailable",
                    "input_sha256": input_digest,
                    "w1_attribution": "not_recomputed_after_interruption",
                    "verification_handoff": "partial_initial_episode_interruption",
                    "crash_lifecycle": {
                        "schema": "crash-lifecycle/1",
                        "completion_status": "incomplete",
                        "stages": {
                            "raw_sample": {
                                "status": "sealed",
                                "input_sha256": input_digest,
                                "artifact_sha256": input_digest,
                                "input_evidence_id": input_evidence_id,
                                "crash_log_evidence_id": crash_evidence_id,
                                "discovery_run_id": run_id,
                                "episode_id": record.episode_id,
                                "round_index": crash.round_index,
                                "build_id": record.build_id or None,
                            },
                            "dedup": {
                                "status": "not_recomputed_after_interruption",
                                "key": crash.crash_fingerprint or None,
                                "fingerprint_kind": crash.fingerprint_kind or None,
                                "identity_basis": "sealed_episode_input",
                            },
                            "minimization": {"status": "not_attempted_after_interruption"},
                            "independent_replay": {"status": "pending"},
                            "fixed_comparison": {"status": "pending"},
                        },
                    },
                },
            })

        latest_snapshot = next((
            item.data.get("task_budget_snapshot")
            for _, item in reversed(ordered)
            if isinstance(item.data.get("task_budget_snapshot"), dict)
        ), None)
        available = latest_snapshot.get("available") if isinstance(
            latest_snapshot, dict,
        ) else None
        recorded_reserve = (
            max(0, int(float(available) * 1000))
            if isinstance(available, (int, float))
            and not isinstance(available, bool)
            and math.isfinite(float(available))
            else 0
        )
        verification_reserve, budget_recovery = restore_verification_reserve_ms(
            [item for _, item in ordered],
            recorded_reserve,
        )
        return FuzzResult(
            task_id=task_id,
            target_id=target_id,
            executed=True,
            crashes=total_crashes,
            evidence=recovery_evidence,
            metadata={
                "run_id": run_id,
                "task_run_id": run_id,
                "failed": True,
                "reason": "process_interrupted_after_completed_initial_episode",
                "verification_reserve_ms": verification_reserve,
                "verification_budget_recovery": budget_recovery,
                "crash_candidates": descriptors,
                "partial_recovery": {
                    "status": "completed_initial_episode_boundary",
                    "episode_id": record.episode_id,
                    "unstarted_decision_count": len(trailing_events),
                    "crash_count": total_crashes,
                    "candidate_count": len(descriptors),
                    "omitted_candidate_count": omitted_candidates,
                    "omitted_candidates_reason": (
                        "candidate_cap_64" if omitted_candidates else None
                    ),
                    "runner_reexecuted": False,
                    "target_reexecuted": False,
                },
                "stages": {
                    "initial_episode": {
                        "status": "partial_recovered",
                        "execution_outcome": "process_interrupted_after_sealed_episode",
                        "result_unknown": False,
                        "episode_id": record.episode_id,
                    },
                },
            },
        )

    def restore_completed_longhaul_partial_result(
        self,
        *,
        task_id: str,
        target_id: str,
        run_id: str,
        discovery_evidence: list[Evidence],
    ) -> FuzzResult:
        """Rebuild a failed partial FuzzResult from fully sealed chunk boundaries.

        This path only reads already sealed EpisodeRecords, checkpoint receipts,
        logs and crash inputs. It never invokes a model, build, or Runner. An
        active/unknown chunk, inconsistent Task ledger, incomplete artifact
        inventory, or identity mismatch is rejected by the checkpoint and
        manifest validators before a result is returned.
        """
        if (
            not isinstance(task_id, str) or not task_id.strip()
            or not isinstance(target_id, str) or not target_id.strip()
            or not isinstance(run_id, str)
            or re.fullmatch(r"[0-9a-f]{20}", run_id) is None
        ):
            raise ValueError("partial Longhaul recovery identity is invalid")
        root = self.workspace_root.resolve(strict=True)
        run_dir = root / run_id
        workspace = run_dir / "workspace"
        if (
            run_dir.is_symlink() or not run_dir.is_dir()
            or workspace.is_symlink() or not workspace.is_dir()
            or not workspace.resolve(strict=True).is_relative_to(root)
        ):
            raise ValueError("partial Longhaul recovery workspace is unavailable")

        from vulnagent.core.checkpoint import order_discovery_evidence

        discovery_evidence, sequence_problem = order_discovery_evidence(
            discovery_evidence,
        )
        if sequence_problem is not None:
            raise ValueError(
                "partial Longhaul recovery Discovery sequence is invalid: "
                f"{sequence_problem}"
            )

        seen_ids: set[str] = set()
        for item in discovery_evidence:
            if (
                item.task_id != task_id
                or item.source != "research.discovery"
                or item.evidence_id in seen_ids
                or item.data.get("run_id") != run_id
                or item.data.get("target_id") != target_id
            ):
                raise ValueError("partial Longhaul recovery Evidence identity mismatch")
            seen_ids.add(item.evidence_id)

        chunk_items = [
            item for item in discovery_evidence
            if item.data.get("stage") == "longhaul_chunk"
        ]
        checkpoint_items = [
            item for item in discovery_evidence
            if item.data.get("stage") == "longhaul_checkpoint"
        ]
        if not chunk_items or not checkpoint_items:
            raise ValueError("partial Longhaul recovery has no completed chunk ledger")
        if len(chunk_items) > 4096 or len(checkpoint_items) > 8192:
            raise ValueError("partial Longhaul recovery ledger exceeds limits")

        checkpoint_path = run_dir / "longhaul" / "longhaul_checkpoint.json"
        problems = validate_checkpoint_receipt_chain(
            [item.data for item in checkpoint_items],
            checkpoint_path,
            expected_run_id=run_id,
            task_evidence=discovery_evidence,
            expected_task_id=task_id,
        )
        if problems:
            raise ValueError(
                "partial Longhaul checkpoint is not at a verified completed "
                "boundary: " + ", ".join(problems[:12])
            )

        # New Longhaul checkpoints bind the actual ingested source tree, not
        # only TargetIngestor's stable snapshot label (which identifies a
        # location/workspace pair, not file contents). The Task Evidence
        # artifact is the trust anchor; the on-disk tree and checkpoint must
        # independently agree with it before any crash facts are handed to
        # Verification.
        try:
            checkpoint_payload = json.loads(
                checkpoint_path.read_text(encoding="utf-8"),
            )
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                "partial Longhaul checkpoint identity cannot be read"
            ) from exc
        checkpoint_identity = (
            checkpoint_payload.get("identity")
            if isinstance(checkpoint_payload, dict) else None
        )
        target_hash = (
            checkpoint_identity.get("target_hash")
            if isinstance(checkpoint_identity, dict) else None
        )
        if isinstance(target_hash, str) and target_hash.startswith("sha256:"):
            expected_source_sha256 = target_hash.removeprefix("sha256:")
            if re.fullmatch(r"[0-9a-f]{64}", expected_source_sha256) is None:
                raise ValueError("partial Longhaul source identity is malformed")
            source_items = [
                item for item in discovery_evidence
                if item.data.get("stage") == "source_tree_identity"
            ]
            if len(source_items) != 1:
                raise ValueError(
                    "partial Longhaul source tree Evidence is missing or duplicated"
                )
            source_item = source_items[0]
            from vulnagent.core.checkpoint import (
                validate_evidence_artifact_identities,
            )

            artifact_problems = validate_evidence_artifact_identities(
                [source_item],
            )
            source_manifest_path = Path(source_item.artifact_path or "")
            try:
                resolved_manifest = source_manifest_path.resolve(strict=True)
                raw_manifest = resolved_manifest.read_bytes()
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(
                    "partial Longhaul source identity manifest is unavailable"
                ) from exc
            if (
                artifact_problems
                or source_manifest_path.is_symlink()
                or not resolved_manifest.is_relative_to(workspace.resolve(strict=True))
                or len(raw_manifest) > 16 * 1024
            ):
                raise ValueError(
                    "partial Longhaul source identity Evidence is invalid"
                )
            try:
                source_manifest = json.loads(raw_manifest.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise ValueError(
                    "partial Longhaul source identity manifest is malformed"
                ) from exc
            if (
                not isinstance(source_manifest, dict)
                or source_manifest.get("schema") not in {
                    "source-tree-identity/1",
                    "source-tree-identity/2",
                }
                or source_manifest.get("status") != "available"
                or source_manifest.get("source_tree_sha256")
                != expected_source_sha256
                or source_item.data.get("source_tree_sha256")
                != expected_source_sha256
                or source_manifest.get("source_snapshot_id")
                != source_item.data.get("source_snapshot_id")
                or source_item.data.get("run_id") != run_id
                or source_item.data.get("target_id") != target_id
            ):
                raise ValueError(
                    "partial Longhaul source identity Evidence conflicts with checkpoint"
                )
            actual_source_sha256 = longhaul_directory_sha256(
                workspace / "src",
            )
            if actual_source_sha256 != expected_source_sha256:
                raise ValueError(
                    "partial Longhaul ingested source tree changed since checkpoint"
                )

        ordered_chunks = sorted(
            chunk_items,
            key=lambda item: item.data.get("chunk_index", -1),
        )
        records: list[tuple[Evidence, EpisodeRecord]] = []
        for expected_index, item in enumerate(ordered_chunks):
            if item.data.get("chunk_index") != expected_index:
                raise ValueError("partial Longhaul chunk indices are not contiguous")
            record = _restore_longhaul_episode_record(workspace, item)
            observation = json.loads(
                Path(item.data["artifact_file_refs"][0]["path"]).read_text(
                    encoding="utf-8",
                ),
            )["chunk_observation"]
            crash_rows = observation.get("new_crashes")
            if not isinstance(crash_rows, list) or len(crash_rows) != len(record.crashes):
                raise ValueError("partial Longhaul crash records are incomplete")
            for crash, row in zip(record.crashes, crash_rows):
                if (
                    not isinstance(row, dict)
                    or row.get("name") != crash.input_name
                    or row.get("sha256") != crash.input_sha256
                ):
                    raise ValueError("partial Longhaul crash identity mismatch")
            records.append((item, record))

        result_evidence: list[Evidence] = list(ordered_chunks)
        descriptors: list[dict[str, object]] = []
        total_crashes = sum(len(record.crashes) for _, record in records)
        if total_crashes > 10_000:
            raise ValueError("partial Longhaul crash inventory exceeds recovery limit")
        omitted_candidates = 0
        for chunk_evidence, record in records:
            if len(descriptors) >= 64:
                omitted_candidates += len(record.crashes)
                continue
            chunk_data = chunk_evidence.data
            log_path = Path(record.rounds_dir) / f"chunk_{chunk_data['chunk_index']}.log"
            if (
                log_path.is_symlink() or not log_path.is_file()
                or not log_path.resolve(strict=True).is_relative_to(workspace)
            ):
                raise ValueError("partial Longhaul crash log is unavailable")
            normalized_log_digest = hashlib.sha256()
            with log_path.open(
                "r", encoding="utf-8", errors="surrogateescape",
            ) as stream:
                for text_chunk in iter(lambda: stream.read(65536), ""):
                    normalized_log_digest.update(
                        text_chunk.encode("utf-8", errors="surrogateescape"),
                    )
            log_digest = normalized_log_digest.hexdigest()
            if log_digest != chunk_data.get("log_sha256"):
                raise ValueError("partial Longhaul crash log digest mismatch")
            with log_path.open("r", encoding="utf-8", errors="replace") as stream:
                log_text = stream.read(2 * 1024 * 1024)

            for crash in record.crashes:
                name = crash.input_name
                if (
                    not name or Path(name).name != name or name in {".", ".."}
                    or not re.fullmatch(r"[A-Za-z0-9_.-]{1,240}", name)
                ):
                    raise ValueError("partial Longhaul crash filename is invalid")
                input_path = Path(record.crashes_dir) / name
                if (
                    input_path.is_symlink() or not input_path.is_file()
                    or not input_path.resolve(strict=True).is_relative_to(workspace)
                ):
                    raise ValueError("partial Longhaul crash input is unavailable")
                input_digest = sha256_hex(input_path)
                if (
                    not crash.input_sha256
                    or input_digest != crash.input_sha256
                    or not re.fullmatch(r"[0-9a-f]{64}", input_digest)
                ):
                    raise ValueError("partial Longhaul crash input digest mismatch")
                if len(descriptors) >= 64:
                    omitted_candidates += 1
                    continue

                stable_key = hashlib.sha256(
                    f"{record.episode_id}\0{crash.round_index}\0{name}\0{input_digest}".encode(
                        "utf-8",
                    ),
                ).hexdigest()[:20]
                input_evidence_id = f"ev-{run_id}-partial-input-{stable_key}"
                crash_evidence_id = f"ev-{run_id}-partial-log-{stable_key}"
                result_evidence.extend([
                    Evidence(
                        evidence_id=input_evidence_id,
                        task_id=task_id,
                        evidence_type=EvidenceType.FUZZ_INPUT,
                        source="research.discovery.partial_recovery",
                        description=(
                            "Sealed Longhaul crash input recovered from a "
                            "completed chunk after process interruption."
                        ),
                        artifact_path=str(input_path),
                        data={
                            "status": "observed",
                            "artifact_sha256": input_digest,
                            "run_id": run_id,
                            "target_id": target_id,
                            "episode_id": record.episode_id,
                            "chunk_index": chunk_data["chunk_index"],
                        },
                        reliability=0.8,
                        created_by="research.discovery",
                    ),
                    Evidence(
                        evidence_id=crash_evidence_id,
                        task_id=task_id,
                        evidence_type=EvidenceType.CRASH_LOG,
                        source="research.discovery.partial_recovery",
                        description=(
                            "Sealed Longhaul sanitizer log recovered from a "
                            "completed chunk after process interruption."
                        ),
                        artifact_path=str(log_path),
                        data={
                            "status": "observed",
                            "artifact_sha256": log_digest,
                            "run_id": run_id,
                            "target_id": target_id,
                            "episode_id": record.episode_id,
                            "chunk_index": chunk_data["chunk_index"],
                            "root_cause_key": crash.root_cause_key,
                            "crash_fingerprint": crash.crash_fingerprint or None,
                            "fingerprint_kind": crash.fingerprint_kind or "unavailable",
                        },
                        reliability=0.8,
                        created_by="research.discovery",
                    ),
                ])
                signature = detect_signature(log_text)
                function, source_file, source_line = parse_top_frame(log_text)
                location = {
                    "file_path": source_file,
                    "function_name": function,
                    "line_start": source_line,
                }
                descriptors.append({
                    "vulnerability_id": f"cand-{run_id}-partial-{len(descriptors)}",
                    "cwe_id": signature[1] if signature else None,
                    "title": "Observed fault in interrupted Longhaul campaign",
                    "evidence_ids": [input_evidence_id, crash_evidence_id],
                    "location": location,
                    "metadata": {
                        "authorized": True,
                        "run_id": run_id,
                        "recovered_from_completed_longhaul_chunk": True,
                        "root_cause_key": crash.root_cause_key,
                        "crash_fingerprint": crash.crash_fingerprint or None,
                        "fingerprint_kind": crash.fingerprint_kind or "unavailable",
                        "input_sha256": input_digest,
                        "w1_attribution": "not_recomputed_after_interruption",
                        "verification_handoff": "partial_campaign_interruption",
                        "crash_lifecycle": {
                            "schema": "crash-lifecycle/1",
                            "completion_status": "incomplete",
                            "stages": {
                                "raw_sample": {
                                    "status": "sealed",
                                    "input_sha256": input_digest,
                                    "artifact_sha256": input_digest,
                                    "input_evidence_id": input_evidence_id,
                                    "crash_log_evidence_id": crash_evidence_id,
                                    "discovery_run_id": run_id,
                                    "episode_id": record.episode_id,
                                    "round_index": crash.round_index,
                                    "build_id": record.build_id or None,
                                },
                                "dedup": {
                                    "status": "not_recomputed_after_interruption",
                                    "key": crash.crash_fingerprint or None,
                                    "fingerprint_kind": crash.fingerprint_kind or None,
                                    "identity_basis": "sealed_episode_input",
                                },
                                "minimization": {"status": "not_attempted_after_interruption"},
                                "independent_replay": {"status": "pending"},
                                "fixed_comparison": {"status": "pending"},
                            },
                        },
                    },
                })

        latest_snapshot = next((
            item.data.get("task_budget_snapshot")
            for item in reversed(discovery_evidence)
            if isinstance(item.data.get("task_budget_snapshot"), dict)
        ), None)
        available = (
            latest_snapshot.get("available")
            if isinstance(latest_snapshot, dict) else None
        )
        recorded_reserve = (
            max(0, int(float(available) * 1000))
            if isinstance(available, (int, float))
            and not isinstance(available, bool)
            and math.isfinite(float(available))
            else 0
        )
        from vulnagent.core.checkpoint import restore_verification_reserve_ms

        verification_reserve, budget_recovery = restore_verification_reserve_ms(
            discovery_evidence,
            recorded_reserve,
        )
        return FuzzResult(
            task_id=task_id,
            target_id=target_id,
            executed=True,
            crashes=total_crashes,
            evidence=result_evidence,
            metadata={
                "run_id": run_id,
                "task_run_id": run_id,
                "failed": True,
                "reason": "process_interrupted_after_completed_longhaul_chunk",
                "verification_reserve_ms": verification_reserve,
                "verification_budget_recovery": budget_recovery,
                "crash_candidates": descriptors,
                "partial_recovery": {
                    "status": "completed_chunk_boundary",
                    "completed_chunk_count": len(ordered_chunks),
                    "crash_count": total_crashes,
                    "candidate_count": len(descriptors),
                    "omitted_candidate_count": omitted_candidates,
                    "omitted_candidates_reason": (
                        "candidate_cap_64" if omitted_candidates else None
                    ),
                    "runner_reexecuted": False,
                    "target_reexecuted": False,
                },
                "stages": {
                    "longhaul": {
                        "status": "partial_recovered",
                        "execution_outcome": "process_interrupted_after_completed_boundary",
                        "completed_chunks": len(ordered_chunks),
                        "result_unknown": False,
                    },
                },
            },
        )

