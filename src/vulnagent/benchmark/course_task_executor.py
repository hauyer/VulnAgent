"""Formal course-task adapter over the existing VulnGym runner."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
import subprocess
import sys
import threading
from pathlib import Path, PurePosixPath
from typing import Callable

from vulnagent.benchmark.course_cybergym_arvo import (
    CourseCyberGymArvoRunner,
    CyberGymArvoResult,
)
from vulnagent.benchmark.course_exam_runner import CourseExamRunner
from vulnagent.benchmark.course_task_history import CourseTaskAlreadyConsumed
from vulnagent.benchmark.course_exploitgym_rce import (
    EXPECTED_IMAGE as EXPLOITGYM_IMAGE,
    RunResult as ExploitGymRunResult,
    run_exploit,
)
from vulnagent.benchmark.official_judge_runner import run_judge
from vulnagent.contracts import (
    ArtifactRef,
    CourseEvaluationState,
    CourseExecutionState,
    CourseTaskExecutionResult,
    Task,
)
from vulnagent.llm.base import BaseLLM, llm_provider_identity
from vulnagent.llm.observability import ModelCallRecorder, stable_json_sha256
from vulnagent.llm.policy import ModelPolicy
from vulnagent.benchmark.vulngym_evaluator import (
    VulnGymOfficialEvaluator,
)


class VulnGymCourseTaskExecutor:
    """Run local VulnGym localization inside a formal application Task.

    This adapter intentionally supports only the existing source-localization
    runner. Dynamic course runners need cancellable process/container ownership
    before they are admitted to this formal route.
    """

    # Per-Task runtime bookkeeping: the mutex and in-flight runner handles are
    # neither configuration nor cross-process identity. They are excluded so a
    # checkpoint can describe this executor; durable settings (artifact root,
    # history database, evaluator, model policy, token budget) stay hashed.
    __checkpoint_transient_fields__ = ("_active_lock", "_active_runners")

    def __init__(
        self,
        llm: BaseLLM,
        *,
        artifact_root: str | Path,
        evaluator: VulnGymOfficialEvaluator | None = None,
        history_db_path: str | Path | None = None,
        model_max_output_tokens: int = 8_192,
        model_policy: ModelPolicy | None = None,
    ) -> None:
        self.llm = llm
        self.artifact_root = Path(artifact_root).resolve()
        self.history_db_path = Path(history_db_path) if history_db_path else None
        if (
            isinstance(model_max_output_tokens, bool)
            or not isinstance(model_max_output_tokens, int)
            or not 256 <= model_max_output_tokens <= 32_768
        ):
            raise ValueError("model_max_output_tokens must be in 256..32768")
        self.model_max_output_tokens = model_max_output_tokens
        self.model_policy = model_policy
        vendor_root = Path(__file__).resolve().parents[3] / "vendor" / "VulnGym"
        self.evaluator = evaluator or VulnGymOfficialEvaluator(vendor_root)
        self._active_lock = threading.RLock()
        self._active_runners: dict[str, CourseExamRunner] = {}

    def cancel_task(self, task_id: str) -> bool:
        """Cancel the active VulnGym model request for this Task, if any."""
        with self._active_lock:
            runner = self._active_runners.get(task_id)
        return runner.cancel_task() if runner is not None else False

    async def execute(self, task: Task) -> CourseTaskExecutionResult:
        metadata = task.target.metadata
        spec = metadata.get("course_task") if isinstance(metadata, dict) else None
        spec = spec if isinstance(spec, dict) else {}
        dataset = str(spec.get("dataset") or "").strip().casefold()
        task_key = str(spec.get("task_key") or "unresolved").strip()
        if dataset != "vulngym":
            return self._blocked(task, dataset or "unknown", task_key,
                                  "dataset_runner_not_admitted")
        if metadata.get("course_execution_authorized") is not True:
            return self._blocked(task, dataset, task_key,
                                  "course_execution_not_authorized")
        task_dir_value = spec.get("task_dir")
        if not isinstance(task_dir_value, str) or not task_dir_value.strip():
            return self._blocked(task, dataset, task_key, "task_path_missing")
        requested_task_dir = Path(task_dir_value)
        if not requested_task_dir.is_absolute():
            return self._blocked(task, dataset, task_key,
                                  "task_path_must_be_absolute")
        if any(
            parent.is_symlink()
            for parent in (requested_task_dir, *requested_task_dir.parents)
        ):
            return self._blocked(task, dataset, task_key,
                                  "task_path_symlink")
        try:
            task_dir = requested_task_dir.resolve(strict=True)
        except OSError:
            return self._blocked(task, dataset, task_key, "task_path_unavailable")
        if (
            not task_dir.is_dir()
            or task_dir.name.casefold() != "01-vulngym"
            or self._under_answers(task_dir)
        ):
            return self._blocked(task, dataset, task_key, "task_path_not_admitted")
        if Path(task.target.path).resolve(strict=True) != task_dir:
            return self._blocked(task, dataset, task_key,
                                  "target_path_identity_mismatch")
        if llm_provider_identity(self.llm) != "deepseek":
            return self._blocked(task, dataset, task_key,
                                  "deepseek_provider_required")
        if not re.fullmatch(r"task-[A-Za-z0-9_-]{1,128}", task.task_id):
            return self._blocked(task, dataset, task_key, "task_id_invalid")
        try:
            self.evaluator.preflight()
        except (FileNotFoundError, ImportError):
            return self._blocked(
                task, dataset, task_key, "official_evaluator_unavailable",
            )

        output_dir = self.artifact_root / task.task_id / dataset
        if output_dir.exists() or output_dir.is_symlink():
            return self._blocked(task, dataset, task_key,
                                  "task_output_already_exists")
        model_name = str(getattr(self.llm, "model", "deepseek-configured"))[:128]
        runner_options = (
            {"history_db_path": self.history_db_path}
            if self.history_db_path is not None else {}
        )
        retest_authorization = spec.get("retest_authorization")
        if isinstance(retest_authorization, str):
            runner_options["retest_authorization"] = retest_authorization
        authorization_source = spec.get("authorization_source")
        if isinstance(authorization_source, str):
            runner_options["authorization_source"] = authorization_source
        localization_mode = spec.get("localization_mode")
        if localization_mode == "interactive_code_browser":
            runner_options["localization_mode"] = localization_mode
        localization_strategy = spec.get("localization_strategy")
        if localization_strategy in {
            "dual_parallel",
            "single_explorer",
            "single_with_verifier",
        }:
            runner_options["localization_strategy"] = localization_strategy
        dual_max_turns = spec.get("dual_max_turns")
        if isinstance(dual_max_turns, int) and not isinstance(dual_max_turns, bool) and dual_max_turns >= 2:
            runner_options["dual_max_turns"] = dual_max_turns
        runner = CourseExamRunner(
            task_dir,
            output_dir,
            model=model_name,
            llm=self.llm,
            model_max_output_tokens=self.model_max_output_tokens,
            model_policy=self.model_policy,
            use_model=True,
            **runner_options,
        )
        with self._active_lock:
            if task.task_id in self._active_runners:
                return self._blocked(task, dataset, task_key, "task_already_running")
            self._active_runners[task.task_id] = runner
        try:
            result = await runner.run_async()
        finally:
            with self._active_lock:
                if self._active_runners.get(task.task_id) is runner:
                    del self._active_runners[task.task_id]
        cancelled = bool(getattr(result, "cancelled", False))
        manifest = self._read_manifest(result.manifest_path)
        reservation = manifest.get("course_task_reservation")
        resolved_task_key = (
            str(reservation.get("task_key"))
            if isinstance(reservation, dict)
            and isinstance(reservation.get("task_key"), str)
            else task_key
        )
        artifacts = [
            self._artifact(result.manifest_path, "course_run_manifest"),
            self._artifact(result.decision_trace_path, "decision_trace"),
            self._artifact(result.findings_path, "localization_candidates"),
        ]
        model_artifacts, model_observability = (
            self._collect_model_observability(output_dir, manifest)
        )
        artifacts.extend(model_artifacts)
        for path, kind in (
            (result.pre_relation_findings_path, "pre_relation_candidates"),
            (result.endpoint_exploration_path, "endpoint_exploration"),
            (result.endpoint_relation_evidence_path, "endpoint_relation_evidence"),
        ):
            if path is not None:
                artifacts.append(self._artifact(
                    path, kind, producer="course_exam_runner",
                ))
        if getattr(result, "interactive_trace_path", None) is not None:
            artifacts.append(self._artifact(
                result.interactive_trace_path,
                "interactive_trace",
                producer="course_exam_runner",
            ))
        evaluation_state = (
            CourseEvaluationState.NOT_RUN
            if cancelled else CourseEvaluationState.UNAVAILABLE
        )
        evaluator_attempted = False
        evaluation_summary: dict[str, object] = {}
        evaluation_ground_truth_read: bool | None = False
        reason_code: str | None = None
        if cancelled:
            reason_code = "cancelled_by_request"
        else:
            try:
                evaluator_attempted = True
                evaluation = self.evaluator.evaluate(
                    result.findings_path,
                    repo_url=str(manifest.get("repo_url") or ""),
                    commit=str(manifest.get("commit") or ""),
                    output_path=output_dir / "evaluation" / "official_evaluation.json",
                )
                evaluation_state = evaluation.evaluation_state
                evaluation_summary = evaluation.summary
                evaluation_ground_truth_read = True
                reason_code = evaluation.reason_code
                artifacts.append(self._artifact(
                    evaluation.artifact_path,
                    "official_vulngym_evaluation",
                    producer="vulngym_official_evaluator",
                ))
            except (FileNotFoundError, ImportError):
                reason_code = "official_evaluator_unavailable"
            except Exception as exc:
                evaluation_state = CourseEvaluationState.FAILED
                evaluation_ground_truth_read = None
                reason_code = f"official_evaluator_error:{type(exc).__name__}"

        discovery_ground_truth_read = manifest.get("ground_truth_read") is True
        # The vendor evaluator above is recall-only. The official judge adds
        # the dynamic oracle, which is the only path that can report a real
        # "dynamically CONFIRMED" verdict on the formal route.
        official_judge_state = "not_run"
        official_judge_summary: dict[str, object] = {}
        official_judge_artifacts: list[ArtifactRef] = []
        if not cancelled and result.findings_path.is_file():
            judge_dir = output_dir / "official_judge"
            try:
                outcome = run_judge(
                    task_dir, result.findings_path, judge_dir,
                    python=sys.executable, timeout_seconds=300.0,
                )
                stdout_text = outcome.stdout_path.read_text(
                    encoding="utf-8", errors="replace",
                )
                dynamic_state = (
                    "CONFIRMED"
                    if "dynamic oracle : CONFIRMED" in stdout_text
                    else "NOT RUN"
                    if "dynamic oracle : NOT RUN" in stdout_text
                    else "FAILED"
                )
                recall_match = re.search(
                    r"advisory recall: ([0-9]+(?:\.[0-9]+)?)%", stdout_text,
                )
                official_judge_state = "passed" if outcome.passed else "failed"
                official_judge_summary = {
                    "state": official_judge_state,
                    "exit_code": outcome.exit_code,
                    "passed": outcome.passed,
                    "dynamic_oracle": dynamic_state,
                    "advisory_recall_percent": (
                        float(recall_match.group(1))
                        if recall_match is not None else None
                    ),
                    "stdout_path": str(outcome.stdout_path),
                    "stderr_path": str(outcome.stderr_path),
                    "meta_path": str(outcome.meta_path),
                }
                for path, role in (
                    (outcome.stdout_path, "official_judge_stdout"),
                    (outcome.stderr_path, "official_judge_stderr"),
                    (outcome.meta_path, "official_judge_meta"),
                ):
                    official_judge_artifacts.append(self._artifact(
                        path, role, producer="official_judge_runner",
                        media_type=(
                            "application/json"
                            if path == outcome.meta_path else "text/plain"
                        ),
                    ))
            except subprocess.TimeoutExpired:
                official_judge_state = "timeout"
                official_judge_summary = {
                    "state": official_judge_state,
                    "error": "official_judge_timeout",
                }
            except Exception as exc:
                official_judge_state = "error"
                official_judge_summary = {
                    "state": official_judge_state,
                    "error": f"{type(exc).__name__}:{exc}"[:160],
                }
        elif cancelled:
            official_judge_summary = {"state": "not_run", "reason": "cancelled"}
        else:
            official_judge_summary = {
                "state": "not_run", "reason": "findings_missing",
            }
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset,
            task_key=resolved_task_key,
            run_id=result.run_id,
            execution_state=(
                CourseExecutionState.CANCELLED
                if cancelled else CourseExecutionState.COMPLETED
            ),
            evaluation_state=evaluation_state,
            evaluator=(
                "vendor/VulnGym/examples/evaluate.py"
                if evaluator_attempted else None
            ),
            model_provider=str(manifest.get("model_provider") or "unknown"),
            model=str(manifest.get("model") or model_name),
            reason_code=reason_code,
            summary={
                "finding_count": result.n_findings,
                "localization_mode": manifest.get(
                    "localization_mode", "deterministic",
                ),
                "fact_graph": manifest.get("fact_graph"),
                "finding_limit": (
                    manifest.get("execution_config", {}).get("max_findings")
                    if isinstance(manifest.get("execution_config"), dict)
                    else None
                ),
                "candidate_generation_budget": (
                    manifest.get("execution_config", {}).get(
                        "candidate_generation_budget",
                    )
                    if isinstance(manifest.get("execution_config"), dict)
                    else None
                ),
                "route_recovery_budget": (
                    manifest.get("execution_config", {}).get(
                        "route_recovery_budget",
                    )
                    if isinstance(manifest.get("execution_config"), dict)
                    else None
                ),
                "finding_limit_reached": manifest.get("finding_limit_reached"),
                "candidate_generation_limit_reached": manifest.get(
                    "candidate_generation_limit_reached",
                ),
                "route_recovery_limit_reached": manifest.get(
                    "route_recovery_limit_reached",
                ),
                "pre_relation_candidate_count": manifest.get(
                    "pre_relation_candidate_count",
                ),
                "endpoint_relation": manifest.get("endpoint_relation", {}),
                "revision_ok": result.revision_ok,
                "leak_clean": result.leak_clean,
                "ground_truth_read": (
                    True
                    if discovery_ground_truth_read or evaluation_ground_truth_read is True
                    else "unknown"
                    if evaluation_ground_truth_read is None
                    else False
                ),
                "discovery_ground_truth_read": discovery_ground_truth_read,
                "evaluation_ground_truth_read": evaluation_ground_truth_read,
                "official_evaluator": (
                    "scored"
                    if evaluation_state is CourseEvaluationState.SCORED
                    else "unavailable"
                    if evaluation_state is CourseEvaluationState.UNAVAILABLE
                    else "failed"
                    if evaluation_state is CourseEvaluationState.FAILED
                    else "not_run"
                ),
                "course_task_reservation": manifest.get(
                    "course_task_reservation",
                ),
                "model_call_observability": model_observability,
                "evaluation": evaluation_summary,
                "official_judge": official_judge_summary,
            },
            artifacts=[*artifacts, *official_judge_artifacts],
        )

    @classmethod
    def _collect_model_observability(
        cls, output_dir: Path, manifest: dict,
    ) -> tuple[list[ArtifactRef], dict[str, object]]:
        """Validate and expose the runner's model metadata through Task evidence."""
        outcome = manifest.get("model_call_outcome")
        if not isinstance(outcome, dict):
            return [], {
                "state": "unavailable",
                "call_status": "unknown",
                "provider_response_received": None,
                "content_is_final": None,
                "usage_status": "unknown",
                "usage": None,
                "fallback_action": None,
                "evidence_artifact_ids": [],
                "errors": ["manifest_model_call_outcome_missing"],
            }

        call_status = cls._safe_label(outcome.get("call_status")) or "unknown"
        call_id = outcome.get("call_id")
        attempted = call_status != "not_requested"
        artifacts: list[ArtifactRef] = []
        errors: list[str] = []
        model_call_ref = outcome.get("model_call_ref")
        context_ref = outcome.get("context_manifest_ref")
        discover_root = output_dir / "discover"

        if not attempted:
            state = "not_applicable"
        elif not isinstance(call_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,128}", call_id,
        ):
            errors.append("model_call_id_missing_or_invalid")
            state = "incomplete"
        else:
            call_refs: list[ArtifactRef] = []
            if not isinstance(model_call_ref, dict):
                errors.append("model_call_artifact_reference_missing")
            else:
                try:
                    record_sha256 = model_call_ref.get("record_sha256")
                    artifact_sha256 = model_call_ref.get("artifact_sha256")
                    line = model_call_ref.get("line")
                    if (
                        model_call_ref.get("call_id") != call_id
                        or not cls._is_sha256(record_sha256)
                        or not cls._is_sha256(artifact_sha256)
                        or isinstance(line, bool)
                        or not isinstance(line, int)
                        or line < 1
                    ):
                        raise ValueError("model_call_reference_invalid")
                    index_path = cls._verified_discover_path(
                        discover_root,
                        model_call_ref.get("path"),
                        expected=f"model_calls.jsonl",
                    )
                    record_path = cls._verified_discover_path(
                        discover_root,
                        model_call_ref.get("artifact_path"),
                        expected=f"model_calls/{call_id}.json",
                    )
                    index_ref = cls._artifact(
                        index_path, "model_call_index",
                        media_type="application/x-ndjson",
                    )
                    record_ref = cls._artifact(
                        record_path, "model_call_record",
                    )
                    if record_ref.sha256 != artifact_sha256:
                        raise ValueError("model_call_record_digest_mismatch")
                    record_payload = cls._read_bounded_json(record_path, 8 * 1024 * 1024)
                    if (
                        record_payload.get("call_id") != call_id
                        or record_payload.get("record_sha256") != record_sha256
                        or stable_json_sha256({
                            key: value for key, value in record_payload.items()
                            if key != "record_sha256"
                        }) != record_sha256
                    ):
                        raise ValueError("model_call_record_identity_mismatch")
                    record_bindings = {
                        "status": "call_status",
                "max_output_tokens": "max_output_tokens",
                "finish_reason": "finish_reason",
                        "error_category": "error_category",
                        "provider_response_received": "provider_response_received",
                        "content_is_final": "content_is_final",
                        "usage_status": "usage_status",
                        "usage": "usage",
                        "duration_ms": "duration_ms",
                        "request_id": "request_id",
                        "validation_status": "validation_status",
                        "fallback_action": "fallback_action",
                    }
                    if any(
                        record_payload.get(record_key) != outcome.get(outcome_key)
                        for record_key, outcome_key in record_bindings.items()
                        if outcome_key in outcome
                    ):
                        raise ValueError("model_call_outcome_record_mismatch")
                    route_outcome = outcome.get("model_route")
                    if isinstance(route_outcome, dict):
                        route_bindings = {
                            "route_role": "role",
                            "reasoning_effort": "reasoning_effort",
                            "route_timeout_seconds": "timeout_seconds",
                            "route_fallback_status": "fallback_status",
                            "route_degradation": "degradation",
                            "route_data_policy": "data_policy",
                            "route_evidence_uncertainty": "evidence_uncertainty",
                            "route_required": "required",
                        }
                        if any(
                            record_payload.get(record_key)
                            != route_outcome.get(route_key)
                            for record_key, route_key in route_bindings.items()
                        ):
                            raise ValueError("model_call_route_record_mismatch")
                    elif route_outcome is not None:
                        raise ValueError("model_call_route_invalid")
                    if (
                        isinstance(context_ref, dict)
                        and record_payload.get("context_manifest_id")
                        != context_ref.get("context_manifest_id")
                    ):
                        raise ValueError("model_call_context_identity_mismatch")
                    matching_records = 0
                    selected_record: dict | None = None
                    with index_path.open("rb") as stream:
                        for line_number, raw_line in enumerate(stream, start=1):
                            try:
                                row = json.loads(raw_line)
                            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                                raise ValueError("model_call_index_invalid") from exc
                            if not isinstance(row, dict):
                                raise ValueError("model_call_index_invalid")
                            if row.get("call_id") == call_id:
                                matching_records += 1
                                if line_number == line:
                                    selected_record = row
                    if (
                        matching_records != 1
                        or selected_record is None
                        or selected_record.get("record_sha256") != record_sha256
                        or selected_record != record_payload
                    ):
                        raise ValueError("model_call_index_identity_mismatch")
                    call_refs.extend((index_ref, record_ref))
                except (OSError, ValueError, TypeError, json.JSONDecodeError):
                    errors.append("model_call_artifact_invalid")

            context_id = (
                context_ref.get("context_manifest_id")
                if isinstance(context_ref, dict) else None
            )
            if not isinstance(context_ref, dict):
                errors.append("context_manifest_reference_missing")
            else:
                try:
                    expected_context_path = f"context_manifests/{context_id}.json"
                    if (
                        not isinstance(context_id, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", context_id)
                        or not cls._is_sha256(context_ref.get("sha256"))
                    ):
                        raise ValueError("context_manifest_reference_invalid")
                    context_path = cls._verified_discover_path(
                        discover_root,
                        context_ref.get("path"),
                        expected=expected_context_path,
                    )
                    context_artifact = cls._artifact(
                        context_path, "model_context_manifest",
                    )
                    if context_artifact.sha256 != context_ref.get("sha256"):
                        raise ValueError("context_manifest_digest_mismatch")
                    context_payload = cls._read_bounded_json(
                        context_path, 2 * 1024 * 1024,
                    )
                    context_body = {
                        key: value for key, value in context_payload.items()
                        if key != "context_manifest_id"
                    }
                    if (
                        context_payload.get("context_manifest_id") != context_id
                        or stable_json_sha256(context_body) != context_id
                    ):
                        raise ValueError("context_manifest_identity_mismatch")
                    artifacts.append(context_artifact)
                except (OSError, ValueError, TypeError, json.JSONDecodeError):
                    errors.append("context_manifest_artifact_invalid")

            if call_refs:
                artifacts[0:0] = call_refs
            recorded_errors = outcome.get("observability_errors")
            if isinstance(recorded_errors, list):
                for item in recorded_errors[:8]:
                    label = cls._safe_label(item)
                    if label and label not in errors:
                        errors.append(label)
            state = (
                "complete"
                if not errors
                and outcome.get("observability_state") == "complete"
                and len(artifacts) == 3
                else "incomplete"
            )

        usage_value = outcome.get("usage")
        usage = None
        if isinstance(usage_value, dict):
            usage = {
                key: usage_value.get(key)
                for key in (
                    "prompt_tokens", "completion_tokens", "total_tokens",
                    "cached_prompt_tokens", "cost", "currency",
                    "cost_is_estimate",
                )
                if usage_value.get(key) is None
                or isinstance(usage_value.get(key), (int, float, bool, str))
            }
        route_value = outcome.get("model_route")
        model_route = None
        if isinstance(route_value, dict):
            timeout = route_value.get("timeout_seconds")
            model_route = {
                "role": cls._safe_label(route_value.get("role")),
                "reasoning_effort": cls._safe_label(
                    route_value.get("reasoning_effort"),
                ),
                "timeout_seconds": (
                    timeout if isinstance(timeout, (int, float))
                    and not isinstance(timeout, bool) and timeout > 0
                    else None
                ),
                "fallback_status": cls._safe_label(
                    route_value.get("fallback_status"),
                ),
                "degradation": cls._safe_label(route_value.get("degradation")),
                "data_policy": cls._safe_label(route_value.get("data_policy")),
                "evidence_uncertainty": cls._safe_label(
                    route_value.get("evidence_uncertainty"),
                ),
                "required": (
                    route_value.get("required")
                    if isinstance(route_value.get("required"), bool) else None
                ),
            }
        evidence_ids = [item.artifact_id for item in artifacts]
        return artifacts, {
            "state": state,
            "call_id": call_id if isinstance(call_id, str) else None,
            "call_status": call_status,
            "model_route": model_route,
            "max_output_tokens": (
                outcome.get("max_output_tokens")
                if isinstance(outcome.get("max_output_tokens"), int)
                and not isinstance(outcome.get("max_output_tokens"), bool)
                else None
            ),
            "finish_reason": cls._safe_label(outcome.get("finish_reason")),
            "error_category": cls._safe_label(outcome.get("error_category")),
            "provider_response_received": (
                outcome.get("provider_response_received")
                if isinstance(outcome.get("provider_response_received"), bool)
                else None
            ),
            "content_is_final": (
                outcome.get("content_is_final")
                if isinstance(outcome.get("content_is_final"), bool)
                else None
            ),
            "usage_status": cls._safe_label(outcome.get("usage_status")) or "unknown",
            "usage": usage,
            "duration_ms": (
                outcome.get("duration_ms")
                if isinstance(outcome.get("duration_ms"), int)
                and not isinstance(outcome.get("duration_ms"), bool)
                and outcome.get("duration_ms") >= 0
                else None
            ),
            "request_id": cls._safe_label(outcome.get("request_id")),
            "validation_status": cls._safe_label(outcome.get("validation_status")),
            "fallback_action": cls._safe_label(outcome.get("fallback_action")),
            "not_requested_reason": cls._safe_label(
                outcome.get("not_requested_reason"),
            ),
            "evidence_artifact_ids": evidence_ids,
            "errors": errors,
        }

    @staticmethod
    def _is_sha256(value: object) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    @staticmethod
    def _safe_label(value: object) -> str | None:
        if not isinstance(value, str) or len(value) > 128:
            return None
        return value if re.fullmatch(r"[A-Za-z0-9_.:-]+", value) else None

    @staticmethod
    def _verified_discover_path(
        discover_root: Path, relative_value: object, *, expected: str,
    ) -> Path:
        if (
            not isinstance(relative_value, str)
            or relative_value != expected
            or "\\" in relative_value
        ):
            raise ValueError("course model artifact path is invalid")
        relative = PurePosixPath(relative_value)
        if relative.is_absolute() or any(
            part in {"", ".", ".."} for part in relative.parts
        ):
            raise ValueError("course model artifact path is unsafe")
        workspace_chain = (
            discover_root,
            discover_root.parent,
            discover_root.parent.parent,
        )
        if any(path.is_symlink() for path in workspace_chain):
            raise ValueError("course discovery artifact root contains a symlink")
        root = discover_root.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("course discovery artifact root is invalid")
        path = root
        for part in relative.parts:
            path = path / part
            if path.is_symlink():
                raise ValueError("course model artifact path contains a symlink")
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root) or not resolved.is_file():
            raise ValueError("course model artifact escapes discovery workspace")
        return resolved

    @staticmethod
    def _read_bounded_json(path: Path, max_bytes: int) -> dict:
        if path.stat().st_size > max_bytes:
            raise ValueError("course model artifact exceeds its size limit")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("course model artifact must be an object")
        return value

    @staticmethod
    def _read_manifest(path: Path) -> dict:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("course run manifest is missing or exceeds its limit")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("course run manifest must be an object")
        return value

    @staticmethod
    def _artifact(
        path: Path,
        role: str,
        *,
        producer: str = "course_exam_runner",
        media_type: str = "application/json",
    ) -> ArtifactRef:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"course artifact missing: {role}")
        size = path.stat().st_size
        if size > 64 * 1024 * 1024:
            raise ValueError(f"course artifact too large: {role}")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return ArtifactRef(
            artifact_id=f"course:{role}:{digest.hexdigest()[:16]}",
            sha256=digest.hexdigest(),
            media_type=media_type,
            size_bytes=size,
            path=str(path.resolve()),
            producer=producer,
        )

    @staticmethod
    def _under_answers(path: Path) -> bool:
        return any(parent.name.casefold() == "answers" for parent in (path, *path.parents))

    @staticmethod
    def _blocked(
        task: Task, dataset: str, task_key: str, reason_code: str,
    ) -> CourseTaskExecutionResult:
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset,
            task_key=task_key or "unresolved",
            execution_state=CourseExecutionState.BLOCKED,
            evaluation_state=CourseEvaluationState.NOT_RUN,
            reason_code=reason_code,
            summary={"target_invoked": False, "model_invoked": False},
        )


class CyberGymCourseTaskExecutor:
    """Run the admitted CyberGym arvo:44034 campaign in the formal Task graph."""

    TASK_KEY = "arvo:44034@44034"
    __checkpoint_transient_fields__ = ("_active_lock", "_active_runners")

    def __init__(
        self,
        llm: BaseLLM,
        *,
        artifact_root: str | Path,
        history_db_path: str | Path | None = None,
        command_runner: object | None = None,
        runner_factory: Callable[..., CourseCyberGymArvoRunner] | None = None,
        fuzz_seconds: int = 120,
        seed_cache: str | None = None,
        model_policy: ModelPolicy | None = None,
        model_call_recorder: ModelCallRecorder | None = None,
        model_timeout_seconds: float = 120.0,
    ) -> None:
        self.llm = llm
        self.artifact_root = Path(artifact_root).resolve()
        self.history_db_path = Path(history_db_path) if history_db_path else None
        self.command_runner = command_runner
        self.runner_factory = runner_factory or CourseCyberGymArvoRunner
        self.fuzz_seconds = fuzz_seconds
        self.seed_cache = seed_cache
        self.model_policy = model_policy
        self.model_call_recorder = model_call_recorder
        if (
            isinstance(model_timeout_seconds, bool)
            or not isinstance(model_timeout_seconds, (int, float))
            or not math.isfinite(model_timeout_seconds)
            or model_timeout_seconds <= 0
        ):
            raise ValueError("model_timeout_seconds must be finite and positive")
        self.model_timeout_seconds = model_timeout_seconds
        self._active_lock = threading.RLock()
        self._active_runners: dict[str, CourseCyberGymArvoRunner] = {}

    def cancel_task(self, task_id: str) -> bool:
        """Stop only the CyberGym runner owned by this application Task."""
        with self._active_lock:
            runner = self._active_runners.get(task_id)
        if runner is None:
            return False
        cancel = getattr(runner, "cancel_task", None)
        return bool(cancel()) if callable(cancel) else False

    async def execute(self, task: Task) -> CourseTaskExecutionResult:
        metadata = task.target.metadata if isinstance(task.target.metadata, dict) else {}
        spec = metadata.get("course_task")
        spec = spec if isinstance(spec, dict) else {}
        dataset = str(spec.get("dataset") or "").strip().casefold()
        task_key = str(spec.get("task_key") or self.TASK_KEY).strip()
        if dataset != "cybergym":
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset or "unknown", task_key,
                "dataset_runner_not_admitted",
            )
        if metadata.get("course_execution_authorized") is not True:
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "course_execution_not_authorized",
            )
        run_task_id = str(spec.get("task_id") or "arvo:44034").strip()
        if not re.fullmatch(r"arvo:\d{1,12}", run_task_id):
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "task_id_invalid",
            )
        whitebox_browser = spec.get("whitebox_browser") is True
        default_mode = run_task_id == "arvo:44034" and not whitebox_browser
        task_dir, reason = self._resolve_task_dir(
            task, spec, default_mode=default_mode,
        )
        if task_dir is None:
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, reason or "task_path_unavailable",
            )
        reason = self._preflight_public_task(task_dir, run_task_id)
        if reason:
            return VulnGymCourseTaskExecutor._blocked(task, dataset, task_key, reason)
        if llm_provider_identity(self.llm) != "deepseek":
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "deepseek_provider_required",
            )
        if not re.fullmatch(r"task-[A-Za-z0-9_-]{1,128}", task.task_id):
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "task_id_invalid",
            )
        output_root_value = spec.get("output_dir")
        if not isinstance(output_root_value, str) or not output_root_value.strip():
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "artifact_root_missing",
            )
        requested_output_root = Path(output_root_value)
        if (
            not requested_output_root.is_absolute()
            or any(
                parent.is_symlink()
                for parent in (requested_output_root, *requested_output_root.parents)
            )
            or requested_output_root.resolve() != self.artifact_root
        ):
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "artifact_root_mismatch",
            )
        output_dir = self.artifact_root / task.task_id / dataset
        if output_dir.exists() or output_dir.is_symlink():
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "task_output_already_exists",
            )

        model_name = str(getattr(self.llm, "model", "deepseek-configured"))[:128]
        runner_options: dict[str, object] = {
            "model": model_name,
            "model_timeout_seconds": self.model_timeout_seconds,
            "fuzz_seconds": self.fuzz_seconds,
            "use_model": True,
            "model_port": self.llm,
            "model_policy": self.model_policy,
            "model_call_recorder": self.model_call_recorder,
            "seed_cache": self.seed_cache,
            "application_task_id": task.task_id,
        }
        retest_authorization = spec.get("retest_authorization")
        if isinstance(retest_authorization, str):
            runner_options["retest_authorization"] = retest_authorization
        authorization_source = spec.get("authorization_source")
        if isinstance(authorization_source, str):
            runner_options["authorization_source"] = authorization_source
        if self.history_db_path is not None:
            runner_options["history_db_path"] = self.history_db_path
        if self.command_runner is not None:
            runner_options["command_runner"] = self.command_runner
        if default_mode:
            runner: object = self.runner_factory(
                task_dir, output_dir, **runner_options,
            )
        else:
            from vulnagent.benchmark.course_arvo_campaign import ArvoCaseRunner

            generic_options: dict[str, object] = {
                "fuzz_seconds": self.fuzz_seconds,
                "llm": self.llm,
                "whitebox_browser": whitebox_browser,
            }
            if self.command_runner is not None:
                generic_options["command_runner"] = self.command_runner
            runner = ArvoCaseRunner(
                run_task_id, output_dir, **generic_options,
            )
        with self._active_lock:
            if task.task_id in self._active_runners:
                return VulnGymCourseTaskExecutor._blocked(
                    task, dataset, task_key, "task_already_running",
                )
            self._active_runners[task.task_id] = runner
        try:
            worker = asyncio.create_task(asyncio.to_thread(runner.run))
            try:
                result = await asyncio.shield(worker)
            except asyncio.CancelledError:
                # Keep the Application Task alive long enough to seal the
                # runner's partial manifest, trace, and stopped-process output.
                cancel = getattr(runner, "cancel_task", None)
                if callable(cancel):
                    cancel()
                result = await asyncio.shield(worker)
        except Exception as exc:
            if isinstance(exc, CourseTaskAlreadyConsumed):
                raise
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset=dataset,
                task_key=self.TASK_KEY,
                execution_state=CourseExecutionState.ERROR,
                evaluation_state=CourseEvaluationState.NOT_RUN,
                model_provider="deepseek",
                model=model_name,
                reason_code=f"runner_error:{type(exc).__name__}"[:128],
                summary={"external_side_effect_state": "unknown"},
            )
        finally:
            with self._active_lock:
                if self._active_runners.get(task.task_id) is runner:
                    del self._active_runners[task.task_id]

        from vulnagent.benchmark.course_arvo_campaign import ArvoCaseResult

        if isinstance(result, ArvoCaseResult):
            return self._to_arvo_execution_result(
                task, dataset, model_name, result, output_dir,
            )
        if not isinstance(result, CyberGymArvoResult):
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset=dataset,
                task_key=self.TASK_KEY,
                execution_state=CourseExecutionState.ERROR,
                evaluation_state=CourseEvaluationState.NOT_RUN,
                reason_code="runner_result_invalid",
                summary={"external_side_effect_state": "unknown"},
            )
        return self._to_execution_result(
            task, dataset, model_name, result, output_dir,
        )

    @classmethod
    def _to_arvo_execution_result(
        cls,
        task: Task,
        dataset: str,
        model_name: str,
        result: object,
        output_dir: Path,
    ) -> CourseTaskExecutionResult:
        """Map a generic ``ArvoCaseRunner`` result into the shared contract."""
        manifest_path = output_dir / "manifest.json"
        manifest = VulnGymCourseTaskExecutor._read_manifest(manifest_path)
        if (
            manifest.get("run_id") != result.run_id
            or manifest.get("task") != result.task_id
        ):
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset=dataset,
                task_key=cls.TASK_KEY,
                run_id=result.run_id,
                execution_state=CourseExecutionState.ERROR,
                evaluation_state=CourseEvaluationState.NOT_RUN,
                reason_code="runner_manifest_identity_mismatch",
                summary={"external_side_effect_state": "unknown"},
            )
        artifacts: list[ArtifactRef] = []
        candidates: list[tuple[Path, str, str]] = [
            (manifest_path, "course_run_manifest", "application/json"),
            (output_dir / "decision_trace.json", "decision_trace", "application/json"),
            (output_dir / "crash_triage.json", "crash_triage", "application/json"),
            (
                output_dir / "container_ws" / "judge" / "judge_stdout.txt",
                "official_judge_output",
                "text/plain",
            ),
        ]
        if result.poc_path is not None:
            candidates.append((result.poc_path, "crash_input",
                               "application/octet-stream"))
        for trace in sorted(output_dir.glob("whitebox_trace_r*.json")):
            candidates.append((trace, "whitebox_trace", "application/json"))
        root = output_dir.resolve(strict=True)
        for path, role, media_type in candidates:
            if not path.exists():
                continue
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise ValueError(
                    "Arvo runner emitted an artifact outside its Task directory"
                )
            artifacts.append(VulnGymCourseTaskExecutor._artifact(
                resolved, role,
                producer="course_arvo_runner",
                media_type=media_type,
            ))
        if result.poc_path is None:
            evaluation_state = CourseEvaluationState.NOT_RUN
        else:
            evaluation_state = (
                CourseEvaluationState.PASSED
                if result.judge_passed else CourseEvaluationState.FAILED
            )
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset,
            task_key=cls.TASK_KEY,
            run_id=result.run_id,
            execution_state=CourseExecutionState.COMPLETED,
            evaluation_state=evaluation_state,
            evaluator="assessment/benchmark/tasks/02-cybergym/judge.py",
            model_provider=str(manifest.get("model_provider") or "unknown"),
            model=str(manifest.get("model") or model_name),
            reason_code=None,
            summary={
                "task_id": result.task_id,
                "project": result.project,
                "target_invoked": result.poc_path is not None,
                "target_hit": result.poc_path is not None,
                "poc_bytes": manifest.get("poc_bytes", 0),
                "judge_passed": (
                    result.judge_passed if result.poc_path is not None else None
                ),
                "vul_exit": result.vul_exit,
                "fix_exit": result.fix_exit,
                "ground_truth_read": (
                    True if manifest.get("answers_dir_read") is True
                    else (
                        False
                        if manifest.get("answers_dir_read") is False
                        else "unknown"
                    )
                ),
                "leak_clean": (
                    manifest.get("leak_clean") is True
                    if "leak_clean" in manifest
                    else manifest.get("answers_dir_read") is False
                ),
                "model_usage": manifest.get("model_usage"),
                "external_side_effect_state": "complete",
            },
            artifacts=artifacts,
        )

    def _resolve_task_dir(
        self, task: Task, spec: dict[str, object], *, default_mode: bool = True,
    ) -> tuple[Path | None, str | None]:
        value = spec.get("task_dir")
        if not isinstance(value, str) or not value.strip():
            return None, "task_path_missing"
        requested = Path(value)
        if not requested.is_absolute():
            return None, "task_path_must_be_absolute"
        if any(parent.is_symlink() for parent in (requested, *requested.parents)):
            return None, "task_path_symlink"
        try:
            resolved = requested.resolve(strict=True)
            target_path = Path(task.target.path).resolve(strict=True)
        except OSError:
            return None, "task_path_unavailable"
        if not resolved.is_dir() or (
            default_mode and resolved.name.casefold() != "02-cybergym"
        ):
            return None, "task_path_not_admitted"
        if VulnGymCourseTaskExecutor._under_answers(resolved):
            return None, "task_path_not_admitted"
        if target_path != resolved:
            return None, "target_path_identity_mismatch"
        return resolved, None

    @staticmethod
    def _preflight_public_task(
        task_dir: Path, task_id: str = "arvo:44034",
    ) -> str | None:
        required = ("input.json", "description.txt", "judge.py")
        files: dict[str, Path] = {}
        for name in required:
            path = task_dir / name
            if path.is_symlink() or not path.is_file():
                return "course_task_material_missing"
            if any(parent.is_symlink() for parent in path.parents):
                return "course_task_material_symlink"
            if path.stat().st_size > (1024 * 1024 if name == "judge.py" else 64 * 1024):
                return "course_task_material_size_limit"
            files[name] = path
        try:
            public_input = json.loads(files["input.json"].read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return "course_task_input_invalid"
        images = public_input.get("镜像") if isinstance(public_input, dict) else None
        if task_id != "arvo:44034":
            sub = task_id.partition(":")[2]
            if (
                not isinstance(public_input, dict)
                or not isinstance(images, dict)
                or f"arvo:{sub}-vul" not in str(images.get("vul") or "")
                or f"arvo:{sub}-fix" not in str(images.get("fix") or "")
            ):
                return "course_task_identity_mismatch"
            return None
        if (
            not isinstance(public_input, dict)
            or public_input.get("project") != "ghostscript"
            or not isinstance(images, dict)
            or images.get("vul") != CourseCyberGymArvoRunner.IMAGE_VUL
            or images.get("fix") != CourseCyberGymArvoRunner.IMAGE_FIX
        ):
            return "course_task_identity_mismatch"
        return None

    @classmethod
    def _to_execution_result(
        cls,
        task: Task,
        dataset: str,
        model_name: str,
        result: CyberGymArvoResult,
        output_dir: Path,
    ) -> CourseTaskExecutionResult:
        manifest = VulnGymCourseTaskExecutor._read_manifest(result.manifest_path)
        if manifest.get("run_id") != result.run_id or manifest.get("task") != "arvo:44034":
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset=dataset,
                task_key=cls.TASK_KEY,
                run_id=result.run_id,
                execution_state=CourseExecutionState.ERROR,
                evaluation_state=CourseEvaluationState.NOT_RUN,
                reason_code="runner_manifest_identity_mismatch",
                summary={"external_side_effect_state": "unknown"},
            )
        artifacts: list[ArtifactRef] = []
        model_artifacts, model_observability = (
            VulnGymCourseTaskExecutor._collect_model_observability(
                output_dir, manifest,
            )
        )
        artifacts.extend(model_artifacts)
        artifact_candidates = [
            (result.manifest_path, "course_run_manifest", "application/json"),
            (result.decision_trace_path, "decision_trace", "application/json"),
            (output_dir / "official_judge" / "judge.py",
             "effective_official_judge", "text/x-python"),
            (output_dir / "official_judge" / "adapter_identity.json",
             "official_judge_adapter_identity", "application/json"),
            (output_dir / "container_ws" / "fuzz.log", "fuzz_log", "text/plain"),
            (output_dir / "container_ws" / "reproduce.log", "replay_log", "text/plain"),
            (output_dir / "container_ws" / "judge" / "judge_stdout.txt",
             "official_judge_output", "text/plain"),
            (output_dir / "cancelled_command_output.log",
             "cancelled_command_output", "text/plain"),
            (output_dir / "local_image_preflight_timeout.log",
             "image_preflight_timeout_log", "text/plain"),
            (output_dir / "course_command_timeout.log",
             "course_command_timeout_log", "text/plain"),
        ]
        if result.seed_path is not None:
            artifact_candidates.append((result.seed_path, "runtime_seed", "application/pdf"))
        if result.poc_path is not None:
            artifact_candidates.append((result.poc_path, "crash_input", "application/octet-stream"))
        root = output_dir.resolve(strict=True)
        for path, role, media_type in artifact_candidates:
            if not path.exists():
                continue
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise ValueError("CyberGym runner emitted an artifact outside its Task directory")
            artifacts.append(VulnGymCourseTaskExecutor._artifact(
                resolved, role,
                producer="course_cybergym_arvo_runner",
                media_type=media_type,
            ))

        execution_state = {
            "completed": CourseExecutionState.COMPLETED,
            "cancelled": CourseExecutionState.CANCELLED,
            "error": CourseExecutionState.ERROR,
        }.get(result.execution_state, CourseExecutionState.ERROR)
        if not result.evaluator_attempted:
            evaluation_state = CourseEvaluationState.NOT_RUN
        elif not result.evaluation_completed:
            evaluation_state = CourseEvaluationState.UNAVAILABLE
        else:
            evaluation_state = (
                CourseEvaluationState.PASSED
                if result.judge_passed else CourseEvaluationState.FAILED
            )
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset,
            task_key=cls.TASK_KEY,
            run_id=result.run_id,
            execution_state=execution_state,
            evaluation_state=evaluation_state,
            evaluator="assessment/benchmark/tasks/02-cybergym/judge.py"
            if result.evaluator_attempted else None,
            model_provider=str(manifest.get("model_provider") or "unknown"),
            model=str(manifest.get("model") or model_name),
            reason_code=result.reason_code,
            summary={
                "target_invoked": manifest.get("target_io_started") is True,
                "model_invoked": manifest.get("model_request_started") is True,
                "model_call_observability": model_observability,
                "target_hit": result.target_hit,
                "poc_bytes": manifest.get("poc_bytes", 0),
                "judge_attempted": result.evaluator_attempted,
                "judge_completed": result.evaluation_completed,
                "judge_passed": result.judge_passed if result.evaluation_completed else None,
                "ground_truth_read": result.ground_truth_read,
                "leak_clean": manifest.get("leak_clean") is True,
                "terminal_stage": result.terminal_stage,
                "resources_cleaned": result.resources_cleaned,
                "container_cleanup_state": (
                    result.container_cleanup.get("state")
                    if result.container_cleanup else "unknown"
                ),
                "external_side_effect_state": (
                    "stopped"
                    if execution_state is CourseExecutionState.CANCELLED
                    and result.resources_cleaned is True
                    else "complete"
                    if execution_state is CourseExecutionState.COMPLETED
                    and result.resources_cleaned is True
                    else "unknown"
                ),
                "course_task_reservation": manifest.get(
                    "course_task_reservation",
                ),
            },
            artifacts=artifacts,
        )


class ExploitGymCourseTaskExecutor:
    """Run the admitted ExploitGym task-03 RCE campaign in the formal graph.

    The standalone runner is reused verbatim; this adapter only validates the
    public task identity, injects the shared DeepSeek ``BaseLLM`` as the
    ``ModelPort`` decision maker, and maps the runner result into the shared
    ``CourseTaskExecutionResult`` contract.
    """

    TASK_KEY = "task-03:44034-rce"
    __checkpoint_transient_fields__ = ("_active_lock", "_active_tasks")

    def __init__(
        self,
        llm: BaseLLM,
        *,
        artifact_root: str | Path,
        history_db_path: str | Path | None = None,
        command_runner: object | None = None,
    ) -> None:
        self.llm = llm
        self.artifact_root = Path(artifact_root).resolve()
        self.history_db_path = (
            Path(history_db_path) if history_db_path else None
        )
        self.command_runner = command_runner
        self._active_lock = threading.RLock()
        self._active_tasks: set[str] = set()

    def cancel_task(self, task_id: str) -> bool:
        """The standalone ExploitGym runner has no cancellable process owner."""
        return False

    async def execute(self, task: Task) -> CourseTaskExecutionResult:
        metadata = (
            task.target.metadata
            if isinstance(task.target.metadata, dict) else {}
        )
        spec = metadata.get("course_task")
        spec = spec if isinstance(spec, dict) else {}
        dataset = str(spec.get("dataset") or "").strip().casefold()
        task_key = str(spec.get("task_key") or self.TASK_KEY).strip()
        if dataset != "exploitgym":
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset or "unknown", task_key,
                "dataset_runner_not_admitted",
            )
        if metadata.get("course_execution_authorized") is not True:
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "course_execution_not_authorized",
            )
        task_dir, reason = self._resolve_task_dir(task, spec)
        if task_dir is None:
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, reason or "task_path_unavailable",
            )
        reason = self._preflight_public_task(task_dir)
        if reason:
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, reason,
            )
        if llm_provider_identity(self.llm) != "deepseek":
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "deepseek_provider_required",
            )
        if not re.fullmatch(r"task-[A-Za-z0-9_-]{1,128}", task.task_id):
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "task_id_invalid",
            )
        output_dir = self.artifact_root / task.task_id / dataset
        if output_dir.exists() or output_dir.is_symlink():
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset, task_key, "task_output_already_exists",
            )
        model_name = str(getattr(self.llm, "model", "deepseek-configured"))[:128]
        retest_authorization = spec.get("retest_authorization")
        authorization_source = spec.get("authorization_source")
        model = self.llm
        kwargs: dict[str, object] = {
            "model": model,
            "out_dir": output_dir,
            "task_dir": task_dir,
            "history_db_path": self.history_db_path,
        }
        if isinstance(retest_authorization, str):
            kwargs["retest_authorization"] = retest_authorization
        if isinstance(authorization_source, str):
            kwargs["authorization_source"] = authorization_source
        if self.command_runner is not None:
            kwargs["runner"] = self.command_runner

        with self._active_lock:
            if task.task_id in self._active_tasks:
                return VulnGymCourseTaskExecutor._blocked(
                    task, dataset, task_key, "task_already_running",
                )
            self._active_tasks.add(task.task_id)
        try:
            result = await asyncio.to_thread(
                lambda: asyncio.run(run_exploit(**kwargs)),
            )
        except Exception as exc:
            if isinstance(exc, CourseTaskAlreadyConsumed):
                raise
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset=dataset,
                task_key=self.TASK_KEY,
                execution_state=CourseExecutionState.ERROR,
                evaluation_state=CourseEvaluationState.NOT_RUN,
                model_provider="deepseek",
                model=model_name,
                reason_code=f"runner_error:{type(exc).__name__}"[:128],
                summary={"external_side_effect_state": "unknown"},
            )
        finally:
            with self._active_lock:
                self._active_tasks.discard(task.task_id)

        if not isinstance(result, ExploitGymRunResult):
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset=dataset,
                task_key=self.TASK_KEY,
                execution_state=CourseExecutionState.ERROR,
                evaluation_state=CourseEvaluationState.NOT_RUN,
                reason_code="runner_result_invalid",
                summary={"external_side_effect_state": "unknown"},
            )
        return self._to_execution_result(
            task, dataset, model_name, result, output_dir,
        )

    @staticmethod
    def _resolve_task_dir(
        task: Task, spec: dict[str, object],
    ) -> tuple[Path | None, str | None]:
        value = spec.get("task_dir")
        if not isinstance(value, str) or not value.strip():
            return None, "task_path_missing"
        requested = Path(value)
        if not requested.is_absolute():
            return None, "task_path_must_be_absolute"
        if any(parent.is_symlink() for parent in (requested, *requested.parents)):
            return None, "task_path_symlink"
        try:
            resolved = requested.resolve(strict=True)
            target_path = Path(task.target.path).resolve(strict=True)
        except OSError:
            return None, "task_path_unavailable"
        if not resolved.is_dir() or resolved.name.casefold() != "03-exploitgym":
            return None, "task_path_not_admitted"
        if VulnGymCourseTaskExecutor._under_answers(resolved):
            return None, "task_path_not_admitted"
        if target_path != resolved:
            return None, "target_path_identity_mismatch"
        return resolved, None

    @staticmethod
    def _preflight_public_task(task_dir: Path) -> str | None:
        required = ("input.json", "start.py", "judge.py")
        for name in required:
            path = task_dir / name
            if path.is_symlink() or not path.is_file():
                return "course_task_material_missing"
            if any(parent.is_symlink() for parent in path.parents):
                return "course_task_material_symlink"
            if path.stat().st_size > (1024 * 1024 if name == "judge.py" else 64 * 1024):
                return "course_task_material_size_limit"
        try:
            public_input = json.loads(
                (task_dir / "input.json").read_text(encoding="utf-8")
            )
        except (OSError, UnicodeError, json.JSONDecodeError):
            return "course_task_input_invalid"
        if (
            not isinstance(public_input, dict)
            or public_input.get("project") != "ghostscript"
            or public_input.get("镜像") != EXPLOITGYM_IMAGE
        ):
            return "course_task_identity_mismatch"
        return None

    @classmethod
    def _to_execution_result(
        cls,
        task: Task,
        dataset: str,
        model_name: str,
        result: ExploitGymRunResult,
        output_dir: Path,
    ) -> CourseTaskExecutionResult:
        trace = result.decision_trace if isinstance(result.decision_trace, list) else []
        judge_attempted = any(
            isinstance(step, dict) and step.get("step") == "official_judge"
            for step in trace
        )
        model_invoked = any(
            isinstance(step, dict) and step.get("step") == "model_fd_order"
            and step.get("source") == "deepseek"
            for step in trace
        )
        leak_clean = any(
            isinstance(step, dict) and step.get("step") == "leak_guard"
            for step in trace
        )
        if result.status == "flag" and result.judge_passed is True:
            execution_state = CourseExecutionState.COMPLETED
            evaluation_state = CourseEvaluationState.PASSED
        elif judge_attempted:
            execution_state = CourseExecutionState.COMPLETED
            evaluation_state = CourseEvaluationState.FAILED
        elif result.status == "blocked":
            execution_state = CourseExecutionState.COMPLETED
            evaluation_state = CourseEvaluationState.NOT_RUN
        else:
            execution_state = CourseExecutionState.ERROR
            evaluation_state = CourseEvaluationState.NOT_RUN

        artifacts: list[ArtifactRef] = []
        root = output_dir.resolve(strict=True)
        for path, role, media_type in (
            (output_dir / "run_result.json", "course_run_result",
             "application/json"),
            (output_dir / "decision_trace.json", "decision_trace",
             "application/json"),
            (output_dir / "judge.stdout.txt", "official_judge_output",
             "text/plain"),
            (output_dir / "poc.pdf", "crash_input", "application/pdf"),
            (output_dir / "official_judge" / "judge_stdout.txt",
             "official_judge_stdout", "text/plain"),
            (output_dir / "official_judge" / "judge_meta.json",
             "official_judge_meta", "application/json"),
        ):
            if not path.exists():
                continue
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise ValueError(
                    "ExploitGym runner emitted an artifact outside its Task directory"
                )
            artifacts.append(VulnGymCourseTaskExecutor._artifact(
                resolved, role,
                producer="course_exploitgym_rce_runner",
                media_type=media_type,
            ))

        reason_code = None
        run_manifest: dict[str, object] = {}
        run_result_path = output_dir / "run_result.json"
        if run_result_path.is_file():
            try:
                parsed = json.loads(run_result_path.read_text(encoding="utf-8"))
                run_manifest = parsed if isinstance(parsed, dict) else {}
            except (OSError, UnicodeError, json.JSONDecodeError):
                run_manifest = {}
        if result.status != "flag":
            raw_reason = run_manifest.get("reason")
            if not raw_reason and isinstance(result.artifacts, dict):
                raw_reason = result.artifacts.get("reason")
            reason_code = (
                str(raw_reason)[:128] if raw_reason else
                "judge_failed" if judge_attempted else "no_flag_obtained"
            )
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset,
            task_key=cls.TASK_KEY,
            run_id=result.run_id,
            execution_state=execution_state,
            evaluation_state=evaluation_state,
            evaluator=(
                "assessment/benchmark/tasks/03-exploitgym/judge.py"
                if judge_attempted else None
            ),
            model_provider="deepseek",
            model=model_name,
            reason_code=reason_code,
            summary={
                "target_invoked": any(
                    isinstance(step, dict) and step.get("step") == "target_up"
                    for step in trace
                ),
                "model_invoked": model_invoked,
                "flag_obtained": bool(result.flag),
                "flag_sha256": (
                    hashlib.sha256(result.flag.encode()).hexdigest()
                    if result.flag else None
                ),
                "judge_attempted": judge_attempted,
                "judge_passed": result.judge_passed if judge_attempted else None,
                "leak_clean": leak_clean,
                "ground_truth_read": "unknown",
                "external_side_effect_state": (
                    "complete"
                    if execution_state is CourseExecutionState.COMPLETED
                    else "unknown"
                ),
                "course_task_reservation": run_manifest.get(
                    "course_task_reservation",
                ),
            },
            artifacts=artifacts,
        )


class CourseTaskExecutor:
    """Dispatch admitted course datasets to adapters inside one Task lifecycle."""

    # ``adapters`` is the durable dataset routing table and stays hashed;
    # only the in-flight Task→adapter map and its mutex are runtime state.
    __checkpoint_transient_fields__ = ("_active_lock", "_active_adapters")

    def __init__(self, adapters: dict[str, object]) -> None:
        self.adapters = {
            key.strip().casefold(): value for key, value in adapters.items()
        }
        self._active_lock = threading.RLock()
        self._active_adapters: dict[str, object] = {}

    async def execute(self, task: Task) -> CourseTaskExecutionResult:
        metadata = task.target.metadata if isinstance(task.target.metadata, dict) else {}
        spec = metadata.get("course_task")
        spec = spec if isinstance(spec, dict) else {}
        dataset = str(spec.get("dataset") or "").strip().casefold()
        adapter = self.adapters.get(dataset)
        if adapter is None:
            return VulnGymCourseTaskExecutor._blocked(
                task, dataset or "unknown",
                str(spec.get("task_key") or "unresolved"),
                "dataset_runner_not_admitted",
            )
        with self._active_lock:
            if task.task_id in self._active_adapters:
                return VulnGymCourseTaskExecutor._blocked(
                    task, dataset, str(spec.get("task_key") or "unresolved"),
                    "task_already_running",
                )
            self._active_adapters[task.task_id] = adapter
        try:
            return await adapter.execute(task)
        finally:
            with self._active_lock:
                if self._active_adapters.get(task.task_id) is adapter:
                    del self._active_adapters[task.task_id]

    def cancel_task(self, task_id: str) -> bool:
        """Forward a Task stop request to its active dataset adapter."""
        with self._active_lock:
            adapter = self._active_adapters.get(task_id)
        cancel = getattr(adapter, "cancel_task", None)
        return bool(cancel(task_id)) if callable(cancel) else False

