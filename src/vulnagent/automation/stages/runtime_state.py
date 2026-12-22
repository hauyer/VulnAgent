"""Shared mutable run state and core runtime closures for decomposed discovery stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulnagent.automation.discovery_helpers import *  # noqa: F401,F403
from vulnagent.automation.discovery_helpers import (
    _FUZZ_RESULT_CHECKPOINT_MAX_BYTES,
    _FUZZ_RESULT_CHECKPOINT_SCHEMA,
    _PREPARATION_WALL_CAP_SECONDS,
    _TaskEvidencePersistenceError,
    _runner_output_artifacts,
    _sha256_file,
)


class StageEarlyReturn(Exception):
    """Signal an explicit bounded early exit from a discovery stage."""

    def __init__(self, result: FuzzResult) -> None:
        super().__init__('stage early return')
        self.result = result


@dataclass
class DiscoveryRunState:
    """Mutable per-run state threaded cleanly across discovery stages."""

    request: FuzzRequest
    loop: asyncio.AbstractEventLoop
    cancel_event: threading.Event
    metadata: dict[str, Any]
    run_id: str
    run_dir: Path
    workspace: Path
    task_execution_identity: dict[str, Any]
    research_random_seed: int | None
    pre_execution_replay: bool
    task_budget: RunBudget
    preparation_started_at: float
    replay_budget_snapshot: Any = None
    execute: bool = False
    executed: bool = False
    task_data_policy: Any = None
    focused_profile: bool = False
    campaign_payload: dict[str, Any] | None = None
    campaign_final_written: bool = False
    evidence_sequence: int = 0
    action_seq: int = 0
    coverage_built_family: str | None = None
    coverage_expected_identity: Any = None
    stages: dict[str, Any] = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)
    descriptors: list[dict[str, Any]] = field(default_factory=list)
    stage_event_counts: dict[str, int] = field(default_factory=dict)
    hooks: dict[str, Any] = field(default_factory=dict)
    helpers: dict[str, Any] = field(default_factory=dict)
    vars: dict[str, Any] = field(default_factory=dict)

    def bind_helpers(self) -> None:
        self.helpers = build_runtime_helpers(self)


def build_runtime_helpers(state: DiscoveryRunState) -> dict[str, Any]:
    """Construct the per-run evidence, budget, and finalization closures."""
    request = state.request
    metadata = state.metadata
    run_id = state.run_id
    run_dir = state.run_dir
    workspace = state.workspace
    cancel_event = state.cancel_event
    task_execution_identity = state.task_execution_identity
    task_budget = state.task_budget
    preparation_started_at = state.preparation_started_at
    stages = state.stages
    evidence = state.evidence
    descriptors = state.descriptors
    stage_event_counts = state.stage_event_counts
    persist_task_progress = state.hooks.get("persist_task_progress", globals()["persist_task_progress"])
    task_progress_recorder_bound = state.hooks.get("task_progress_recorder_bound", globals()["task_progress_recorder_bound"])

    def preparation_remaining_seconds() -> float | None:
        """Remaining PREPARATION allowance, never the fuzz wall cap.

        Before ``task_budget.begin_campaign()`` the shared ledger still
        measures the whole Task, so preparation-stage gates (coverage
        measurement, pilots, direction selection) must consult their own
        bound instead of the not-yet-started fuzz balance.
        """
        if task_budget.wall_cap is None:
            return None
        return max(
            0.0,
            _PREPARATION_WALL_CAP_SECONDS
            - (time.monotonic() - preparation_started_at),
        )

    if state.pre_execution_replay and state.replay_budget_snapshot is not None:
        state.stage_event_counts.setdefault("model_policy", 1)
        if state.evidence_sequence == 0:
            state.evidence_sequence = 1

    def current_task_budget_snapshot() -> dict[str, object] | None:
        try:
            budget_state = task_budget.task_snapshot()
        except NameError:
            return None
        return {
            "schema": "research-task-budget-snapshot/3",
            "task_id": task_execution_identity["task_id"],
            "task_run_id": task_execution_identity["run_id"],
            "task_execution_identity_status": task_execution_identity["status"],
            "task_deadline_at": task_execution_identity["deadline_at"],
            "requested_task_budget_seconds": (
                task_execution_identity["requested_budget_seconds"]
            ),
            **budget_state,
        }

    def record(stage: str, data: dict, path: Path | None = None,
               kind: EvidenceType = EvidenceType.TOOL_RESULT,
               budget_snapshot_override: dict[str, object] | None = None,
               ) -> Evidence:
        state.evidence_sequence += 1
        event_index = stage_event_counts.get(stage, 0) + 1
        stage_event_counts[stage] = event_index
        # Keep the historical id for the first event in each stage, while
        # assigning a distinct content slot to retries/state transitions.
        # Evidence repositories reject same-id/different-payload writes.
        event_stage = stage if event_index == 1 else f"{stage}-{event_index}"
        observation_round = metadata.get("observation_round")
        round_tag = (
            f"-r{observation_round}"
            if isinstance(observation_round, int)
            and not isinstance(observation_round, bool)
            and observation_round > 0
            else ""
        )
        eid = f"ev-{run_id}-{event_stage}{round_tag}"
        payload = {"run_id": run_id, "target_id": request.target_id,
                   "provenance": {"engine": "research.discovery", "run_id": run_id,
                                  "independence_group": f"discovery:{run_id}"},
                   "stage": stage, "stage_event_index": event_index,
                   "stage_sequence": state.evidence_sequence, **data}
        active_operation = current_research_operation()
        if active_operation is not None:
            operation_id, decision_evidence_id = active_operation
            payload.setdefault("operation_id", operation_id)
            if decision_evidence_id:
                payload.setdefault(
                    "decision_evidence_id", decision_evidence_id,
                )
        # Persist the current whole-Task ledger with every durable stage
        # event so interruption reports retain the last observed budget
        # state. This is telemetry only; it is not a resumable checkpoint.
        budget_snapshot = budget_snapshot_override
        if budget_snapshot is None:
            budget_snapshot = current_task_budget_snapshot()
        if budget_snapshot is not None:
            payload["task_budget_snapshot"] = budget_snapshot
        if path is not None:
            payload["artifact_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        item = Evidence(evidence_id=eid, task_id=request.task_id,
                        evidence_type=kind, source="research.discovery",
                        description=f"Research {stage}: {data.get('status', 'recorded')}",
                        artifact_path=str(path) if path else None, data=payload,
                        reliability=0.8, created_by="research.discovery")
        persist_task_progress(item)
        evidence.append(item)
        return item

    def record_required_task_event(
        stage: str, data: dict, path: Path | None = None,
    ) -> Evidence:
        """Stop execution when a required action Evidence write fails."""
        try:
            return record(stage, data, path)
        except Exception as exc:
            raise _TaskEvidencePersistenceError(
                f"required Task Evidence write failed for {stage}",
            ) from exc

    def runner_output_artifacts(
        reference: str | Path | None,
    ) -> tuple[Path | None, list[dict[str, object]]]:
        """Validate and bind complete or capped Runner console artifacts."""
        return _runner_output_artifacts(workspace, reference)

    def runner_output_manifest_refs(
        actual_action: object,
    ) -> list[dict[str, object]]:
        """Bind retained per-call outputs; the action records any capture truncation."""
        if not isinstance(actual_action, dict):
            return []
        calls = actual_action.get("calls")
        if not isinstance(calls, list):
            return []
        refs: list[dict[str, object]] = []
        for index, call in enumerate(calls[:32]):
            if not isinstance(call, dict):
                continue
            output = call.get("output")
            if not isinstance(output, dict):
                continue
            manifest_relative = output.get("manifest_artifact")
            expected = output.get("manifest_sha256")
            manifest_path, _stream_refs = runner_output_artifacts(
                manifest_relative if isinstance(manifest_relative, str) else None,
            )
            if (manifest_path is None or not isinstance(expected, str)
                    or re.fullmatch(r"[0-9a-f]{64}", expected) is None
                    or _sha256_file(manifest_path) != expected):
                raise ValueError(
                    "Runner output manifest failed operation Evidence validation"
                )
            refs.append({
                "role": f"runner_output_{index:02d}",
                "path": str(manifest_path),
                "sha256": expected,
                "validate_inventory": True,
            })
        return refs

    def episode_workspace_export_refs(
        raw_exports: object,
    ) -> list[dict[str, object]]:
        """Validate bounded Episode log receipts before Task Evidence use."""
        if not isinstance(raw_exports, (tuple, list)) or len(raw_exports) > 32:
            raise ValueError("Episode workspace export list is malformed")
        refs: list[dict[str, object]] = []
        for item in raw_exports:
            if not isinstance(item, dict):
                raise ValueError("Episode workspace export row is malformed")
            container_path = item.get("container_path")
            workspace_path = item.get("workspace_path")
            expected_sha = item.get("sha256")
            expected_bytes = item.get("bytes")
            expected_files = item.get("file_count")
            relative = (
                Path(workspace_path.replace("\\", "/"))
                if isinstance(workspace_path, str) else Path("invalid")
            )
            if (
                not isinstance(container_path, str)
                or not container_path.startswith("/workspace/")
                or not isinstance(workspace_path, str)
                or relative.is_absolute()
                or ".." in relative.parts
                or not workspace_path.replace("\\", "/").startswith(
                    ".vulnagent-host-readback/",
                )
                or not isinstance(expected_sha, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None
                or isinstance(expected_bytes, bool)
                or not isinstance(expected_bytes, int)
                or expected_bytes < 0
                or isinstance(expected_files, bool)
                or not isinstance(expected_files, int)
                or expected_files < 0
            ):
                raise ValueError("Episode workspace export identity is invalid")
            artifact = workspace.joinpath(*relative.parts)
            try:
                artifact.resolve(strict=True).relative_to(workspace.resolve(strict=True))
                measured = describe_workspace_artifact(
                    artifact,
                    container_path=container_path,
                    max_bytes=MAX_RUNNER_EXPORT_BYTES_PER_ACTION,
                    max_files=MAX_RUNNER_EXPORT_FILES_PER_ACTION,
                )
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(
                    "Episode workspace export failed host-side validation",
                ) from exc
            if (
                measured.sha256 != expected_sha
                or measured.bytes != expected_bytes
                or measured.file_count != expected_files
            ):
                raise ValueError(
                    "Episode workspace export content does not match its receipt",
                )
            refs.append({
                "container_path": container_path,
                "workspace_path": relative.as_posix(),
                "sha256": expected_sha,
                "bytes": expected_bytes,
                "file_count": expected_files,
            })
        return refs

    def record_helper_output(
        *, role: str, call_id: str, raw_output: str,
        normalized: dict[str, object] | None,
        input_evidence_refs: list[str], validation_status: str,
        error_category: str = "",
    ) -> Evidence:
        """Persist a bounded local response as explicitly advisory Evidence."""
        helper_dir = workspace / "model_helpers"
        helper_dir.mkdir(parents=True, exist_ok=True)
        raw_sha256 = sha256_text(raw_output)
        bounded = raw_output[:12_000]
        artifact = {
            "schema_version": 1,
            "call_id": call_id,
            "role": role,
            "authoritative": False,
            "validation_status": validation_status,
            "raw_output_sha256": raw_sha256,
            "raw_output_chars": len(raw_output),
            "raw_output_truncated": len(raw_output) > len(bounded),
            "raw_output": bounded,
        }
        output_path = helper_dir / f"{call_id}.json"
        temporary_path = helper_dir / f".{call_id}.tmp"
        temporary_path.write_text(
            json.dumps(artifact, ensure_ascii=False, sort_keys=True, indent=2)
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        temporary_path.replace(output_path)
        return record(
            "model_helper_output",
            {
                "status": validation_status,
                "helper_role": role,
                "authoritative": False,
                "call_id": call_id,
                "raw_output_sha256": raw_sha256,
                "raw_output_chars": len(raw_output),
                "raw_output_truncated": len(raw_output) > len(bounded),
                "normalized_advisory": normalized or {},
                "input_evidence_refs": list(dict.fromkeys(input_evidence_refs)),
                "error_category": error_category or None,
            },
            output_path,
            kind=EvidenceType.MODEL_REASONING_SUMMARY,
        )

    def finish(*, reason: str = "", failed: bool = False) -> FuzzResult:
        if cancel_event.is_set():
            reason = (
                f"cancelled: {reason}"
                if reason and not reason.casefold().startswith("cancelled:")
                else reason or "cancelled: active execution stopped"
            )
            failed = True
            stages["cancellation"] = {
                "status": "cancelled", "active_task_resources_stopped": True,
            }
            record("cancellation", stages["cancellation"])
        campaign_payload = state.campaign_payload
        if campaign_payload is not None and not state.campaign_final_written:
            state.campaign_final_written = True
            try:
                final_ledger = task_budget.task_snapshot()
                snapshot_path = workspace / "campaign_summary.json"
                snapshot_sha256 = (
                    _sha256_file(snapshot_path) if snapshot_path.is_file() else None
                )
                final_payload = {
                    **campaign_payload,
                    "schema": "research-campaign-summary-final/1",
                    "task_id": request.task_id,
                    "target_id": request.target_id,
                    "campaign_snapshot_sha256": snapshot_sha256,
                    "finalized_at": datetime.now(timezone.utc).isoformat(),
                    "final_status": "failed" if failed else "completed",
                    "final_reason": reason[:500] if reason else None,
                    "cost_ledger": final_ledger,
                    "execution_metrics": {
                        **(
                            campaign_payload.get("execution_metrics", {})
                            if isinstance(
                                campaign_payload.get("execution_metrics"), dict
                            ) else {}
                        ),
                        "final_task_stage_calls": dict(
                            final_ledger.get("stage_calls", {})
                        ),
                    },
                }
                final_path = workspace / "campaign_summary_final.json"
                resolved_run = run_dir.resolve(strict=True)
                resolved_workspace = workspace.resolve(strict=True)
                if (
                    workspace.is_symlink()
                    or resolved_workspace.parent != resolved_run
                    or os.path.lexists(final_path)
                ):
                    raise ValueError("final campaign artifact path is unsafe")
                descriptor, temporary_name = tempfile.mkstemp(
                    prefix=".campaign_summary_final.", suffix=".tmp",
                    dir=resolved_workspace,
                )
                try:
                    with os.fdopen(
                        descriptor, "w", encoding="utf-8", newline="\n",
                    ) as stream:
                        stream.write(json.dumps(
                            final_payload, ensure_ascii=False, indent=2,
                            sort_keys=True, allow_nan=False,
                        ) + "\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(temporary_name, final_path)
                except BaseException:
                    try:
                        os.unlink(temporary_name)
                    except OSError:
                        pass
                    raise
                stages["campaign_final"] = {
                    "status": "sealed",
                    "artifact": str(final_path),
                    "campaign_snapshot_sha256": snapshot_sha256,
                    "model_call_count": final_ledger.get("llm_calls"),
                }
                record("campaign_final", stages["campaign_final"], final_path)
            except Exception as exc:
                stages["campaign_final"] = {
                    "status": "persistence_failed",
                    "error_category": type(exc).__name__,
                }
                failed = True
                reason = reason or "final_campaign_summary_persistence_failed"
        # G3: hand the REMAINING task budget to the independent verifier as
        # a reserve (ms).  The public context stores only this snapshot;
        # the mutable budget stays inside the discovery engine.  Early
        # returns (admission blocked) run before task_budget exists ->
        # reserve stays None (unlimited, legacy).
        budget_snapshot = current_task_budget_snapshot()
        available = (
            budget_snapshot.get("available")
            if isinstance(budget_snapshot, dict) else None
        )
        reserve_ms = (
            max(0, int(float(available) * 1000))
            if (
                isinstance(available, (int, float))
                and not isinstance(available, bool)
                and math.isfinite(float(available))
            ) else None
        )
        result = FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            executed=state.executed,
            crashes=len(descriptors),
            evidence=evidence,
            metadata={
                "analysis_mode": "research",
                "run_id": run_id,
                "artifact_directory": str(run_dir),
                "stages": stages,
                "crash_candidates": descriptors,
                "reason": reason,
                "failed": failed,
                "mock": False,
                "verification_reserve_ms": reserve_ms,
            },
        )
        if task_progress_recorder_bound():
            checkpoint_data: dict[str, object] = {
                "schema": _FUZZ_RESULT_CHECKPOINT_SCHEMA,
                "status": "available",
                "task_id": request.task_id,
                "target_id": request.target_id,
                "run_id": run_id,
            }
            try:
                checkpoint_payload = {
                    "schema": _FUZZ_RESULT_CHECKPOINT_SCHEMA,
                    "task_id": request.task_id,
                    "target_id": request.target_id,
                    "run_id": run_id,
                    "result": result.model_dump(
                        mode="json", exclude={"evidence"},
                    ),
                    "evidence_refs": [
                        {
                            "evidence_id": item.evidence_id,
                            "sha256": hashlib.sha256(json.dumps(
                                item.model_dump(
                                    mode="json", exclude={"created_at"},
                                ),
                                ensure_ascii=False,
                                sort_keys=True,
                                separators=(",", ":"),
                                allow_nan=False,
                            ).encode("utf-8")).hexdigest(),
                        }
                        for item in evidence
                    ],
                }
                checkpoint_bytes = json.dumps(
                    checkpoint_payload,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
                if len(checkpoint_bytes) > _FUZZ_RESULT_CHECKPOINT_MAX_BYTES:
                    checkpoint_data.update({
                        "status": "unavailable",
                        "reason": "result_payload_size_limit",
                        "result_payload_bytes": len(checkpoint_bytes),
                    })
                else:
                    checkpoint_data.update({
                        "result_sha256": hashlib.sha256(
                            checkpoint_bytes,
                        ).hexdigest(),
                        "result_payload": checkpoint_payload,
                    })
            except (TypeError, ValueError, UnicodeError):
                checkpoint_data.update({
                    "status": "unavailable",
                    "reason": "result_payload_not_canonical_json",
                })
            checkpoint = record(
                "fuzz_result_checkpoint", checkpoint_data,
                budget_snapshot_override=budget_snapshot,
            )
            result.evidence.append(checkpoint)
        return result

    return {
        "preparation_remaining_seconds": preparation_remaining_seconds,
        "current_task_budget_snapshot": current_task_budget_snapshot,
        "record": record,
        "record_required_task_event": record_required_task_event,
        "runner_output_artifacts": runner_output_artifacts,
        "runner_output_manifest_refs": runner_output_manifest_refs,
        "episode_workspace_export_refs": episode_workspace_export_refs,
        "record_helper_output": record_helper_output,
        "finish": finish,
    }
