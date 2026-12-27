"""System-level task lifecycle owner for the V0.2 agent runtime."""

import asyncio
from contextlib import ExitStack, contextmanager
import logging
import time
from uuid import uuid4
from typing import Any, Awaitable, Callable, Iterable

from vulnagent.agent_runtime import AgentRoute, AgentRuntime, RuntimeState
from vulnagent.contracts import (
    ANALYSIS_MODE_KEY,
    ANALYSIS_MODE_RESEARCH,
    AnalysisContext,
    AgentMessageType,
    AgentResult,
    DomainEvent,
    EvidenceRepository,
    EventType,
    ModuleExecutionError,
    Task,
    TaskLease,
    TaskLeaseLostError,
    TaskRepository,
    TaskStatus,
)
from vulnagent.contracts.common import utc_now
from vulnagent.core.event_bus import EventBus
from vulnagent.core.context_store import ContextRepository, InMemoryContextStore
from vulnagent.core.state_manager import StateManager
from vulnagent.core.checkpoint import (
    build_checkpoint_identity,
    create_task_execution_identity,
    validate_evidence_artifact_identities,
    validate_checkpoint_identity,
    validate_research_budget_snapshots,
    restore_verification_reserve_ms,
    validate_task_execution_identity,
    validate_runtime_checkpoint_cursor,
    validate_in_progress_fuzz_checkpoint,
    validate_in_progress_verification_checkpoint,
)
from vulnagent.utils.task_progress import bind_task_progress_recorder
from vulnagent.utils.terminal_snapshot import bind_terminal_reports
from vulnagent.agent_runtime.fuzz_recovery import (
    DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA,
    FUZZ_RESULT_CHECKPOINT_SOURCE,
    restore_discovery_fuzz_result_checkpoint,
    restore_fuzz_agent_result,
)
from vulnagent.agent_runtime.verification_recovery import (
    VERIFICATION_RESULT_CHECKPOINT_SOURCE,
    restore_verification_agent_result,
)


logger = logging.getLogger(__name__)

#: Stage-D port: re-render embedded reports against the now-terminal context.
#: Injected from the composition root -- ``core`` must NOT import ``report``.
ReportFinalizer = Callable[[AnalysisContext], None]
RecoveryReporter = Callable[[AnalysisContext], Awaitable[None]]


class TaskLeaseBusyError(RuntimeError):
    """The Task is currently owned by another execution."""


class Orchestrator:
    """Own task lifecycle while delegating agent flow to the runtime."""

    def __init__(
        self,
        task_manager: TaskRepository,
        evidence_store: EvidenceRepository,
        runtime: AgentRuntime,
        event_bus: EventBus | None = None,
        context_repository: ContextRepository | None = None,
        report_finalizer: ReportFinalizer | None = None,
        recovery_reporter: RecoveryReporter | None = None,
        execution_profile: str = "",
    ) -> None:
        self.task_manager = task_manager
        self.evidence_store = evidence_store

        self.state_manager = StateManager()
        self.event_bus = event_bus or EventBus()
        self.runtime = runtime
        self.context_repository = context_repository or InMemoryContextStore()
        # Stage-D: optional port that re-renders embedded reports after the
        # task reaches its terminal state.  When absent (e.g. unit fakes) the
        # orchestrator falls back to re-binding the embedded task snapshot.
        self.report_finalizer = report_finalizer
        self.recovery_reporter = recovery_reporter
        # AUD-10: the composition root owns the execution profile.  It is
        # persisted on the Task so report/ledger can judge mock output by the
        # SOURCE RUN that produced the case, not by the process that reads it.
        self.execution_profile = execution_profile

        # Keep stage-level snapshots in the same repositories used by the
        # API. Runtimes without this optional hook remain compatible, while
        # the formal AgentRuntime checkpoints every merged AgentResult.
        configure_checkpoint = getattr(runtime, "set_context_checkpoint", None)
        if callable(configure_checkpoint):
            configure_checkpoint(self._save_context)

        # 保存最近一次任务上下文。
        # 成功和失败任务都应该可追踪。
        self._contexts: dict[
            str,
            AnalysisContext,
        ] = {}

        # 防止同一个 task_id 同时进入两次运行流程。
        self._running_task_ids: set[str] = set()
        self._lease_lost_task_ids: set[str] = set()
        #: Fencing credential of the execution that owns each running Task.
        #: Every checkpoint/terminal write presents it so the storage adapter
        #: can refuse a superseded writer inside its own transaction.
        self._write_leases: dict[str, TaskLease] = {}
        self._partial_evidence_event_ids: dict[str, set[str]] = {}

    async def run(
        self,
        task_id: str,
    ) -> AnalysisContext:
        """Run a new task or safely continue from a validated stage boundary."""

        # --------------------------------------
        # 1. 并发保护
        # --------------------------------------

        if task_id in self._running_task_ids:
            raise TaskLeaseBusyError(
                f"Task is already running: {task_id}"
            )

        task = self.task_manager.get_task(task_id)

        if task is None:
            raise KeyError(
                f"Unknown task: {task_id}"
            )

        # Do not start work that cannot be committed as a unit. Independent
        # durable adapters cannot roll one another back after a failed write.
        repositories = (self.task_manager, self.evidence_store, self.context_repository)
        shared = self.task_manager is self.evidence_store is self.context_repository
        if not (
            shared and callable(getattr(self.task_manager, "update_task_with_context", None))
            and callable(getattr(self.context_repository, "save_context_with_evidence", None))
        ) and not all(callable(getattr(repo, "memory_transaction", None)) for repo in repositories):
            raise RuntimeError("Task, context and evidence require a shared atomic commit boundary")

        lease_store = self._task_lease_store()
        lease_owner = f"orchestrator:{uuid4().hex}"
        lease: TaskLease | None = None
        if lease_store is not None:
            acquired = lease_store.acquire_task_lease(
                task_id, lease_owner, lease_seconds=90.0,
            )
            lease = acquired if isinstance(acquired, TaskLease) else None
            if acquired is None or acquired is False:
                raise TaskLeaseBusyError(f"Task is owned by another execution: {task_id}")
            if lease is None:
                # A boolean-only adapter cannot fence later writes; build the
                # best available credential so the write path stays uniform.
                lease = TaskLease(task_id, lease_owner, 1)
            self._write_leases[task_id] = lease
            # Re-read after taking the cross-process lease to avoid acting on
            # a stale status snapshot observed before another process finished.
            task = self.task_manager.get_task(task_id)
            if task is None:
                self._release_task_lease(lease_store, lease)
                raise KeyError(f"Unknown task: {task_id}")

        lease_heartbeat: asyncio.Task | None = None
        if lease is not None:
            lease_heartbeat = asyncio.create_task(
                self._maintain_task_lease(task_id, lease, lease_store),
                name=f"vulnagent-lease-{task_id}",
            )

        # 从这里开始拥有这个 task 的运行权。
        # 在第一次 await 之前加入集合，
        # 防止 asyncio 并发请求重复启动。
        self._running_task_ids.add(task_id)

        resume_state: RuntimeState | None = None
        recovered_agent_result: AgentResult | None = None
        recovery_mode: str | None = None
        try:
            if task.status is TaskStatus.CREATED:
                # AUD-10: bind the profile BEFORE ``create_task_execution_identity``
                # and ``build_checkpoint_identity`` (which hashes task.metadata),
                # so the persisted value and the resume-time recomputation are
                # the same write.  ``update_task`` merges metadata; it never
                # replaces existing keys.
                task = self._bind_execution_profile(task)
                self._ensure_runnable(task)
                context = AnalysisContext(task=task)
                context.metadata["task_execution"] = create_task_execution_identity(task)
            else:
                (
                    context,
                    resume_state,
                    recovered_agent_result,
                    recovery_mode,
                ) = await self._prepare_resume(task)
        except BaseException as exc:
            if (
                isinstance(exc, Exception)
                and not isinstance(exc, TaskLeaseBusyError)
                and task.status is not TaskStatus.CREATED
                and task_id not in self._lease_lost_task_ids
            ):
                try:
                    await self._persist_recovery_refusal(task, exc)
                except Exception:
                    # Recovery bookkeeping must not strand the execution lease
                    # or replace the original refusal reason.
                    logger.exception(
                        "Unable to close refused recovery for Task %s", task_id,
                    )
            self._running_task_ids.discard(task_id)
            if lease_heartbeat is not None:
                lease_heartbeat.cancel()
                try:
                    await lease_heartbeat
                except asyncio.CancelledError:
                    pass
            self._write_leases.pop(task_id, None)
            if lease is not None and lease_store is not None:
                self._release_task_lease(lease_store, lease)
            self._lease_lost_task_ids.discard(task_id)
            self._partial_evidence_event_ids.pop(task_id, None)
            raise

        # 不要等成功以后再缓存。
        # 失败情况下也必须能看到最后 Context。
        self._contexts[task_id] = context
        self._partial_evidence_event_ids[task_id] = set()

        # Stage-D: always have a defined termination snapshot, even when the
        # runtime raises before returning an outcome (no unbound variable /
        # fall-through on the abnormal-exit path).
        termination: dict[str, Any] = {
            "termination_reason": "not_started",
            "execution_failed": True,
        }

        try:
            # ----------------------------------
            # 3. CREATED -> PROFILING (or retain the restored lifecycle state)
            # ----------------------------------

            if resume_state is None:
                if isinstance(self.runtime, AgentRuntime):
                    context.metadata["checkpoint_identity"] = await asyncio.to_thread(
                        build_checkpoint_identity,
                        task,
                        self.runtime,
                        execution_identity=context.metadata["task_execution"],
                    )
                else:
                    context.metadata["checkpoint_identity"] = {
                        "schema": "task-checkpoint-identity/unsupported-runtime",
                        "identity_hash": None,
                        "problems": ["runtime_does_not_expose_formal_checkpoint_contract"],
                    }
                self._advance(context, TaskStatus.PROFILING)
                self._save_context(context)
            else:
                context.metadata["resume_count"] = int(
                    context.metadata.get("resume_count", 0)
                ) + 1
                recovery_record: dict[str, Any] = {
                    "status": "resumed",
                    "run_id": context.metadata["task_execution"]["run_id"],
                    "identity_hash": context.metadata["checkpoint_identity"]["identity_hash"],
                    "route": context.metadata["runtime_checkpoint"]["route"],
                    "step_count": context.metadata["runtime_checkpoint"]["step_count"],
                    "mode": recovery_mode or "ready_agent_boundary",
                }
                if recovered_agent_result is not None:
                    recovered_name = recovered_agent_result.agent_name
                    recovery_record["recovered_agent"] = recovered_name
                    recovery_record["agent_execution_repeated"] = (
                        recovery_mode == "completed_discovery_result_receipt"
                    )
                    if recovered_name == "fuzz":
                        recovery_record["fuzz_engine_execution_repeated"] = False
                        if recovery_mode in {
                            "completed_discovery_result_receipt",
                            "completed_longhaul_partial_result",
                            "completed_initial_episode_partial_result",
                        }:
                            recovery_record["agent_result_reconstructed"] = True
                        if recovery_mode == "completed_longhaul_partial_result":
                            recovery_record.update({
                                "partial_campaign_terminalized": True,
                                "fuzz_agent_run_repeated": False,
                                "fuzz_agent_result_adapted": True,
                                "fuzz_engine_execution_repeated": False,
                                "longhaul_runner_execution_repeated": False,
                            })
                        if recovery_mode == "completed_initial_episode_partial_result":
                            recovery_record.update({
                                "partial_campaign_terminalized": True,
                                "fuzz_agent_run_repeated": False,
                                "fuzz_agent_result_adapted": True,
                                "fuzz_engine_execution_repeated": False,
                                "initial_episode_runner_execution_repeated": False,
                                "initial_episode_target_reexecuted": False,
                            })
                            recovered_message = (
                                recovered_agent_result.messages[0]
                                if len(recovered_agent_result.messages) == 1 else None
                            )
                            recovered_payload = (
                                recovered_message.payload
                                if recovered_message is not None
                                and isinstance(recovered_message.payload, dict)
                                else None
                            )
                            recovered_metadata = (
                                recovered_payload.get("metadata")
                                if isinstance(recovered_payload, dict) else None
                            )
                            partial_recovery = (
                                recovered_metadata.get("partial_recovery")
                                if isinstance(recovered_metadata, dict) else None
                            )
                            unstarted_decisions = (
                                partial_recovery.get("unstarted_decision_count")
                                if isinstance(partial_recovery, dict) else None
                            )
                            if type(unstarted_decisions) is int:
                                recovery_record[
                                    "unstarted_decision_count"
                                ] = unstarted_decisions
                    elif recovered_name == "verification":
                        recovery_record["verifier_execution_repeated"] = False
                        recovery_record["verification_result_reconstructed"] = True
                elif recovery_mode == "safe_pre_execution_fuzz_replay":
                    recovery_record.update({
                        "fuzz_agent_restarted_from_entry": True,
                        "fuzz_engine_execution_repeated": False,
                        "safety_basis": "no_discovery_or_fuzz_result_evidence",
                    })
                elif recovery_mode == "safe_pre_execution_discovery_replay":
                    recovery_record.update({
                        "fuzz_agent_restarted_from_entry": True,
                        "fuzz_engine_execution_repeated": True,
                        "fuzz_engine_invocation_repeated": True,
                        "external_action_repeated": False,
                        "safety_basis": (
                            "only_initial_model_policy_evidence_and_empty_run_workspace"
                        ),
                    })
                elif recovery_mode == "longhaul_campaign_resume":
                    recovery_record.update({
                        "fuzz_agent_restarted_from_entry": True,
                        "fuzz_engine_execution_repeated": True,
                        "longhaul_campaign_resumed": True,
                        "prior_completed_chunks_reexecuted": False,
                        "next_uncompleted_chunk_only": True,
                        "safety_basis": (
                            "same_task_source_runner_budget_and_completed_chunk_boundary_revalidated"
                        ),
                    })
                context.metadata["last_recovery"] = recovery_record
                self._save_context(context)

            self._publish(
                EventType.TASK_STARTED,
                task_id,
                "orchestrator",
                {
                    "status": context.task.status.value,
                    "resumed": resume_state is not None,
                },
            )

            # ----------------------------------
            # 4. Agent Runtime
            # ----------------------------------

            runtime_kwargs = {
                "on_route": lambda route: self._on_route(context, route),
            }
            if resume_state is not None:
                runtime_kwargs["initial_state"] = resume_state
            if recovered_agent_result is not None:
                recovered_route = {
                    "fuzz": "fuzz",
                    "verification": "verification",
                }.get(recovered_agent_result.agent_name)
                if recovered_route is None:
                    raise RuntimeError(
                        "Recovered AgentResult has no supported Runtime route"
                    )
                runtime_kwargs["recovered_agent_results"] = {
                    recovered_route: recovered_agent_result,
                }
            with bind_task_progress_recorder(
                lambda evidence: self._persist_partial_evidence(context, evidence),
            ):
                outcome = await self.runtime.run(context.task, context, **runtime_kwargs)

            # 有界运行时通过结构化标志报告终止原因（execution_failed /
            # step_limit_reached / fallback_used）。必须在任何终态转移前
            # 把该快照固化到 context.metadata，并随最终状态一并持久化，
            # 否则截断运行会在重启后被误认为一次完整成功。
            termination = self._termination_snapshot(outcome)
            context.metadata["termination"] = termination

            # Runtime 正常返回，
            # 但没有报告，仍然属于失败。
            if not context.reports:
                raise ModuleExecutionError(
                    "Agent runtime ended without a report: "
                    f"{outcome.termination_reason}"
                )

            if outcome.execution_failed:
                failure = ModuleExecutionError(
                    "Agent runtime execution failed: "
                    f"{outcome.termination_reason}"
                )
                # Stage-D: one terminal handler for a stage-level execution
                # failure -- re-freeze task/termination/risk_summary/conclusion.
                self._finalise_report(
                    context, "failed",
                    termination=termination, failure=failure,
                )
                return context

            # ----------------------------------
            # 6. REPORTING -> COMPLETED
            # ----------------------------------

            # Stage-D: the success path also goes through the SAME terminal
            # handler so task/termination/risk_summary/conclusion are recomputed
            # from one place.
            self._finalise_report(
                context, "completed",
                termination=termination,
            )

            return context

        except asyncio.CancelledError as exc:
            if task_id in self._lease_lost_task_ids:
                logger.error("Task %s stopped after losing execution lease", task_id)
                raise
            cancellation = ModuleExecutionError("Task cancelled by caller")
            cancelled_termination = dict(termination)
            cancelled_termination.update({
                "termination_reason": "cancelled",
                "execution_failed": True,
                "error": str(cancellation),
            })
            self._close_after_exception(context, cancelled_termination, cancellation)
            raise

        except TaskLeaseLostError:
            # A superseded execution must NOT run the failure bookkeeping: that
            # would overwrite the Task another instance now owns as FAILED.
            logger.error(
                "Task %s lost its write lease; stopping without any further write",
                task_id,
            )
            self._lease_lost_task_ids.add(task_id)
            raise

        except Exception as exc:
            if task_id in self._lease_lost_task_ids:
                logger.error(
                    "Task %s stopped after losing execution lease; preserving last durable checkpoint",
                    task_id,
                )
                raise
            logger.exception(
                "Pipeline failed for task %s",
                task_id,
            )

            # 尽最大努力把生命周期收敛到 FAILED。
            # Stage-D: the abnormal-exit path shares the SAME terminal handler
            # as success / stage-failure so task/termination/risk_summary/
            # conclusion are recomputed from one place and a stale "completed"
            # word can never survive an exception.
            abnormal_termination = dict(termination)
            abnormal_termination.update({
                "termination_reason": f"unhandled_exception:{type(exc).__name__}",
                "execution_failed": True,
                "error": str(exc),
            })
            self._close_after_exception(context, abnormal_termination, exc)
            raise

        finally:
            if lease_heartbeat is not None:
                lease_heartbeat.cancel()
                try:
                    await lease_heartbeat
                except asyncio.CancelledError:
                    pass
            self._write_leases.pop(task_id, None)
            if lease is not None and lease_store is not None:
                self._release_task_lease(lease_store, lease)
            self._lease_lost_task_ids.discard(task_id)
            self._partial_evidence_event_ids.pop(task_id, None)
            # 无论成功失败，都必须释放运行标记。
            self._running_task_ids.discard(
                task_id
            )

    def _task_lease_store(self):
        """Return the configured task store when it supports durable leases."""
        store = self.task_manager
        if all(callable(getattr(store, name, None)) for name in (
            "acquire_task_lease", "refresh_task_lease", "release_task_lease",
        )):
            return store
        return None

    @staticmethod
    def _release_task_lease(
        lease_store: Any,
        lease: TaskLease,
    ) -> None:
        """Release exactly this execution's lease generation."""
        try:
            lease_store.release_task_lease(
                lease.task_id, lease.owner_id, generation=lease.generation,
            )
        except TypeError:
            # Adapter predating the fencing token: release by owner only.
            lease_store.release_task_lease(lease.task_id, lease.owner_id)

    def _current_write_lease(
        self,
        task_id: str,
    ) -> TaskLease | None:
        """Return the credential this execution presents on every write."""
        if task_id in self._lease_lost_task_ids:
            raise TaskLeaseLostError("task write lease was lost")
        return self._write_leases.get(task_id)

    def _lease_write_kwargs(self, task_id: str) -> dict[str, Any]:
        """Lease keyword arguments for a fenced storage write (empty if none)."""
        lease = self._current_write_lease(task_id)
        return {} if lease is None else {"lease": lease}

    async def _maintain_task_lease(
        self,
        task_id: str,
        lease: TaskLease,
        lease_store: Any,
    ) -> None:
        """Renew the durable execution lease and stop work if ownership is lost.

        The renewal interval is derived from the granted lease, not fixed: a
        shortened lease (fixtures, tests, alternate deployments) would otherwise
        expire between renewals and the writer would be fenced out of its own
        checkpoints.
        """
        renew_seconds = 90.0
        expires_at = float(getattr(lease, "expires_at", 0.0) or 0.0)
        while True:
            interval = 20.0
            if expires_at > 0:
                interval = min(
                    20.0, max(0.05, (expires_at - time.time()) / 3.0),
                )
            await asyncio.sleep(interval)
            try:
                owned = lease_store.refresh_task_lease(
                    task_id, lease.owner_id, lease_seconds=renew_seconds,
                    generation=lease.generation,
                )
            except Exception:
                logger.exception("Unable to renew Task lease for %s", task_id)
                owned = False
            if not owned:
                self._lease_lost_task_ids.add(task_id)
                self.runtime.cancel_task(task_id)
                logger.error("Task execution lease lost; cancellation requested for %s", task_id)
                return
            expires_at = time.time() + renew_seconds

    def get_context(
        self,
        task_id: str,
    ) -> AnalysisContext | None:
        """Return the latest COMMITTED context as an isolated copy.

        A cached snapshot used to be returned once and never refreshed, so a
        long-lived API process kept serving the state it first saw even after
        another instance committed a newer one.  Public reads therefore always
        re-read the repository; the in-flight context stays internal.
        """

        persisted = self.context_repository.get_context(task_id)
        if persisted is None:
            return None
        return persisted.model_copy(deep=True)

    def attach_metadata(
        self,
        task_id: str,
        metadata: dict[str, Any],
    ) -> Task:
        """Merge metadata into a terminal Task without touching its lifecycle.

        A running Task's checkpoint identity hashes its whole metadata map; a
        write after the identity is bound would make the next resume fail with
        ``identity_mismatch``. Refuse instead of drifting silently.

        The merge is a compare-and-swap on ``updated_at``: two API instances
        attaching different keys used to read the same snapshot and the later
        writer silently dropped the earlier key.  On a conflict the snapshot is
        re-read and the merge retried.
        """

        if not isinstance(metadata, dict):
            raise TypeError("metadata must be a dict")
        return self._cas_metadata(task_id, metadata=dict(metadata), remove_keys=())

    def detach_metadata(
        self,
        task_id: str,
        keys: Iterable[str],
    ) -> Task:
        """Remove metadata keys from a terminal Task (migration rollback only)."""

        return self._cas_metadata(task_id, metadata=None, remove_keys=tuple(keys))

    _METADATA_CAS_ATTEMPTS = 8

    def _cas_metadata(
        self,
        task_id: str,
        *,
        metadata: dict[str, Any] | None,
        remove_keys: tuple[str, ...],
    ) -> Task:
        """Apply one metadata edit with a bounded compare-and-swap retry loop."""
        swap = getattr(self.task_manager, "compare_and_swap_metadata", None)
        last_seen: Task | None = None
        for _ in range(self._METADATA_CAS_ATTEMPTS):
            task = self.task_manager.get_task(task_id)
            if task is None:
                raise KeyError(f"Unknown task: {task_id}")
            if not self.state_manager.is_terminal(task.status):
                verb = "attached to" if metadata is not None else "detached from"
                raise RuntimeError(
                    f"Metadata can only be {verb} a terminal Task: "
                    f"{task_id} ({task.status.value})"
                )
            if not callable(swap):
                break
            updated = swap(
                task_id,
                expected_updated_at=task.updated_at,
                metadata=metadata,
                remove_keys=remove_keys,
            )
            if updated is not None:
                return updated
            last_seen = task
        if not callable(swap):
            # Repositories without CAS still get a single transactional write.
            if metadata is not None:
                return self.task_manager.update_task(
                    task_id, metadata=metadata,
                    **self._lease_write_kwargs(task_id))
            replace = getattr(self.task_manager, "replace_metadata", None)
            if not callable(replace):
                raise RuntimeError("Task repository cannot remove metadata keys")
            base = last_seen or self.task_manager.get_task(task_id)
            remaining = {
                key: value for key, value in (base.metadata if base else {}).items()
                if key not in set(remove_keys)
            }
            return replace(task_id, remaining)
        raise RuntimeError(
            "Concurrent metadata update kept conflicting; retry later: "
            f"{task_id}"
        )

    @staticmethod
    @contextmanager
    def _memory_transactions(*repositories):
        """Acquire process-local adapters in a fixed order for rollback on errors."""
        with ExitStack() as stack:
            for repository in repositories:
                transaction = getattr(repository, "memory_transaction", None)
                if callable(transaction):
                    stack.enter_context(transaction())
            yield

    def _save_evidence(self, context: AnalysisContext) -> None:
        for evidence in context.evidence:
            stored = self.evidence_store.save(evidence.model_copy(deep=True))
            if stored.evidence_id != evidence.evidence_id:
                raise ValueError("Evidence stored under a different ID; refusing dangling reference")

    def _save_context(self, context: AnalysisContext) -> None:
        """Persist referenced Evidence before the shared context snapshot."""
        task_id = context.task.task_id
        if task_id in self._lease_lost_task_ids:
            raise TaskLeaseLostError(
                "Task execution lease was lost; checkpoint write refused")
        lease_kwargs = self._lease_write_kwargs(task_id)
        atomic_save = getattr(
            self.context_repository, "save_context_with_evidence", None,
        )
        if (
            self.context_repository is self.evidence_store
            and callable(atomic_save)
        ):
            snapshot = atomic_save(context, **lease_kwargs)
            self._contexts[task_id] = snapshot
            return
        with self._memory_transactions(self.evidence_store, self.context_repository):
            self._save_evidence(context)
            snapshot = self.context_repository.save_context(
                context, **lease_kwargs)
        self._contexts[task_id] = snapshot

    def _persist_partial_evidence(
        self,
        context: AnalysisContext,
        evidence: Any,
    ) -> None:
        """Durably link intermediate stage Evidence before its Agent returns."""
        evidence = evidence.model_copy(deep=True)
        if evidence.task_id != context.task.task_id:
            raise ValueError("intermediate Evidence belongs to another Task")
        if context.task.task_id in self._lease_lost_task_ids:
            raise TaskLeaseLostError(
                "Task execution lease was lost; progress write refused")
        previous = next(
            (item for item in context.evidence if item.evidence_id == evidence.evidence_id),
            None,
        )
        if previous is not None and previous.model_dump(exclude={"created_at"}) != (
            evidence.model_dump(exclude={"created_at"})
        ):
            raise ValueError(
                f"intermediate Evidence ID conflicts with Task context: {evidence.evidence_id}"
            )
        if previous is not None:
            return
        pending = context.model_copy(deep=True)
        pending.evidence.append(evidence)
        self._save_context(pending)
        context.evidence.append(evidence)
        self._partial_evidence_event_ids.setdefault(
            context.task.task_id, set(),
        ).add(evidence.evidence_id)
        try:
            self._publish(
                EventType.EVIDENCE_ADDED,
                context.task.task_id,
                evidence.created_by,
                {"evidence_id": evidence.evidence_id, "intermediate": True},
            )
        except Exception:
            logger.exception("Progress notification failed after commit for %s", context.task.task_id)

    def is_running(
        self,
        task_id: str,
    ) -> bool:
        """Return whether the task currently owns an execution slot."""

        return task_id in self._running_task_ids

    def request_cancel(self, task_id: str) -> bool:
        """Request cancellation of the active task through its runtime capability."""
        if not self.is_running(task_id):
            return False
        return self.runtime.cancel_task(task_id)

    def _ensure_runnable(
        self,
        task: Task,
    ) -> None:
        """Ensure a task can enter a fresh orchestration run."""

        if self.state_manager.is_terminal(
            task.status
        ):
            raise RuntimeError(
                f"Task is already terminal: "
                f"{task.task_id} ({task.status.value})"
            )

        # A fresh execution may only start from CREATED. Active Tasks enter
        # through _prepare_resume and must pass identity/evidence validation.
        if task.status is not TaskStatus.CREATED:
            raise RuntimeError(
                f"Task cannot start from status "
                f"{task.status.value}: "
                f"{task.task_id}"
            )

    def _bind_execution_profile(
        self,
        task: Task,
    ) -> Task:
        """Persist the run profile on the Task before checkpoint identity.

        ``build_checkpoint_identity`` hashes the WHOLE ``task.metadata``; writing
        the profile after that call would make the first identity and the
        resume-time recomputation differ.  ``TaskRepository.update_task``
        merges the supplied metadata into the stored snapshot, so existing keys
        (``course_task``, ``fuzz_authorized``, ...) are preserved.  An empty
        profile (directly constructed unit Orchestrators) writes nothing.
        """

        profile = (self.execution_profile or "").strip()
        if not profile or task.metadata.get("execution_profile") == profile:
            return task
        return self.task_manager.update_task(
            task.task_id,
            metadata={"execution_profile": profile},
            **self._lease_write_kwargs(task.task_id),
        )

    @staticmethod
    def _evidence_grade(
        context: AnalysisContext,
    ) -> str:
        """Collapse the terminal reports' evidence facts into one grade.

        ``complete``   -- every report says ``limitations.evidence_complete``;
        ``incomplete`` -- at least one report has a broken evidence chain;
        ``unknown``    -- no report, or a report predating the limitations key.
        """

        if not context.reports:
            return "unknown"
        for report in context.reports:
            limitations = (report.content or {}).get("limitations")
            if not isinstance(limitations, dict) or "evidence_complete" not in limitations:
                return "unknown"
            if not bool(limitations["evidence_complete"]):
                return "incomplete"
        return "complete"

    async def _prepare_resume(
        self,
        task: Task,
    ) -> tuple[AnalysisContext, RuntimeState, AgentResult | None, str]:
        """Restore READY or a completed Fuzz result backed by durable Evidence."""
        if self.state_manager.is_terminal(task.status):
            raise RuntimeError(
                f"Task is already terminal: {task.task_id} ({task.status.value})"
            )
        context = self.context_repository.get_context(task.task_id)
        if context is None:
            raise RuntimeError(
                f"Task has no durable context for recovery: {task.task_id}"
            )
        checkpoint = context.metadata.get("runtime_checkpoint")
        if not isinstance(checkpoint, dict):
            raise RuntimeError("Task has no runtime checkpoint; recovery refused")
        if checkpoint.get("schema") != "agent-runtime-stage/1":
            raise RuntimeError("Unsupported runtime checkpoint schema; recovery refused")
        if checkpoint.get("task_id") != task.task_id:
            raise RuntimeError("Checkpoint task identity mismatch; recovery refused")
        phase = checkpoint.get("phase")
        if phase not in {"ready", "in_progress"}:
            raise RuntimeError(
                "Checkpoint is not at a completed Agent boundary; recovery refused"
            )
        if phase == "in_progress" and checkpoint.get("route") not in {
            "fuzz", "verification",
        }:
            raise RuntimeError(
                "Checkpoint is not at a completed Agent boundary; recovery refused"
            )

        execution_identity = context.metadata.get("task_execution")
        execution_problems = validate_task_execution_identity(
            execution_identity,
            task_id=task.task_id,
        )
        if execution_problems:
            raise RuntimeError(
                "Task execution identity validation failed; recovery refused: "
                + ", ".join(execution_problems)
            )

        evidence_list = getattr(self.evidence_store, "list_by_task", None)
        if not callable(evidence_list):
            raise RuntimeError(
                "Evidence repository cannot validate recovery ledger completeness"
            )
        durable_task_evidence = evidence_list(task.task_id)
        if not isinstance(durable_task_evidence, (list, tuple)):
            raise RuntimeError(
                "Evidence repository returned an invalid recovery ledger"
            )
        context_discovery = {
            item.evidence_id: item
            for item in context.evidence
            if item.source == "research.discovery"
        }
        durable_discovery_items = [
            item for item in durable_task_evidence
            if getattr(item, "source", None) == "research.discovery"
        ]
        durable_discovery = {
            item.evidence_id: item for item in durable_discovery_items
        }
        if (
            len(durable_discovery) != len(durable_discovery_items)
            or len(context_discovery) != sum(
                item.source == "research.discovery" for item in context.evidence
            )
            or any(item.task_id != task.task_id for item in durable_task_evidence)
            or context_discovery.keys() != durable_discovery.keys()
            or any(
                context_discovery[evidence_id] != durable_discovery[evidence_id]
                for evidence_id in context_discovery.keys() & durable_discovery.keys()
            )
        ):
            raise RuntimeError(
                "Research Evidence repository and Context ledger differ; "
                "recovery refused"
            )

        budget_problems = validate_research_budget_snapshots(
            durable_discovery_items,
            execution_identity,
            task_id=task.task_id,
            verification_reserve_ms=context.metadata.get(
                "verification_reserve_ms",
            ),
        )
        if budget_problems:
            raise RuntimeError(
                "Research budget snapshot validation failed; recovery refused: "
                + ", ".join(budget_problems)
            )
        recorded_verification_reserve = context.metadata.get(
            "verification_reserve_ms",
        )
        if recorded_verification_reserve is not None:
            restored_reserve, recovery_budget = restore_verification_reserve_ms(
                durable_discovery_items,
                recorded_verification_reserve,
            )
            context.metadata["verification_reserve_ms"] = restored_reserve
            context.metadata["verification_budget_recovery"] = recovery_budget

        if phase == "ready":
            cursor_problems = validate_runtime_checkpoint_cursor(
                checkpoint,
                task_id=task.task_id,
                runtime=self.runtime,
            )
        else:
            active_route = checkpoint.get("route")
            validate_active_route = {
                "fuzz": validate_in_progress_fuzz_checkpoint,
                "verification": validate_in_progress_verification_checkpoint,
            }.get(active_route)
            cursor_problems = (
                validate_active_route(
                    checkpoint,
                    task_id=task.task_id,
                    runtime=self.runtime,
                )
                if validate_active_route is not None
                else ["runtime_checkpoint_active_route_not_recoverable"]
            )
        if cursor_problems:
            raise RuntimeError(
                "Runtime checkpoint cursor validation failed; recovery refused: "
                + ", ".join(cursor_problems)
            )

        identity = context.metadata.get("checkpoint_identity")
        current_identity = await asyncio.to_thread(
            build_checkpoint_identity,
            task,
            self.runtime,
            execution_identity=execution_identity,
        )
        problems = validate_checkpoint_identity(
            identity,
            current_identity,
            completed_agents=checkpoint.get("completed_agents", []),
            runtime=self.runtime,
        )
        if checkpoint.get("identity_hash") != (
            identity.get("identity_hash") if isinstance(identity, dict) else None
        ):
            problems.append("checkpoint_identity_hash_mismatch")
        if problems:
            raise RuntimeError(
                "Task checkpoint identity validation failed; recovery refused: "
                + ", ".join(dict.fromkeys(problems))
            )

        if checkpoint.get("run_id") != execution_identity.get("run_id"):
            raise RuntimeError(
                "Runtime checkpoint Task run identity mismatch; recovery refused"
            )

        route_history = checkpoint.get("route_history")
        completed_agents = checkpoint.get("completed_agents")
        pending_actions = checkpoint.get("pending_actions")
        runtime_metadata = checkpoint.get("runtime_metadata")
        step_count = checkpoint.get("step_count")
        if (
            not isinstance(route_history, list)
            or any(not isinstance(route, str) for route in route_history)
            or not isinstance(completed_agents, list)
            or any(not isinstance(name, str) for name in completed_agents)
            or not isinstance(pending_actions, list)
            or any(not isinstance(action, str) for action in pending_actions)
            or not isinstance(runtime_metadata, dict)
            or isinstance(step_count, bool)
            or not isinstance(step_count, int)
            or step_count != len(route_history)
            or checkpoint.get("current_agent") != (
                route_history[-1] if route_history else None
            )
            or (
                phase == "ready"
                and (
                    not route_history
                    or checkpoint.get("route") != route_history[-1]
                )
            )
            or (
                phase == "in_progress"
                and checkpoint.get("route") not in {"fuzz", "verification"}
            )
        ):
            raise RuntimeError("Malformed runtime checkpoint cursor; recovery refused")

        evidence_get = getattr(self.evidence_store, "get", None)
        if not callable(evidence_get):
            raise RuntimeError("Evidence repository cannot validate recovery references")
        for evidence in context.evidence:
            persisted = evidence_get(evidence.evidence_id)
            if persisted != evidence or evidence.task_id != task.task_id:
                raise RuntimeError(
                    "Checkpoint Evidence is missing or conflicts with durable storage; "
                    "recovery refused"
                )
        artifact_problems = validate_evidence_artifact_identities(context.evidence)
        if artifact_problems:
            raise RuntimeError(
                "Checkpoint Evidence artifact integrity validation failed; "
                "recovery refused: " + ", ".join(artifact_problems)
            )

        recovered_result: AgentResult | None = None
        recovery_mode = "ready_agent_boundary"
        if phase == "in_progress" and checkpoint.get("route") == "verification":
            verification_agent = getattr(self.runtime, "_agents", {}).get(
                "verification",
            )
            verification_name = getattr(verification_agent, "name", None)
            requests = [
                (index, message)
                for index, message in enumerate(context.messages)
                if (
                    message.task_id == task.task_id
                    and message.sender == "supervisor"
                    and message.receiver == verification_name
                    and message.message_type is AgentMessageType.REQUEST_VERIFICATION
                )
            ]
            if not requests or context.messages[-1].message_id != requests[-1][1].message_id:
                raise RuntimeError(
                    "Completed VerificationAgent result has no unique pending request; "
                    "recovery refused"
                )
            request_index, request = requests[-1]
            if any(
                message.task_id == task.task_id
                and message.sender == verification_name
                and message.message_type is AgentMessageType.VERIFICATION_RESULT
                for message in context.messages[request_index + 1:]
            ):
                raise RuntimeError(
                    "VerificationAgent result is already merged into Context; "
                    "recovery refused"
                )
            task_receipts = [
                item for item in context.evidence
                if (
                    item.source == VERIFICATION_RESULT_CHECKPOINT_SOURCE
                    and item.data.get("request_id") == request.message_id
                )
            ]
            durable_receipts = [
                item for item in durable_task_evidence
                if (
                    getattr(item, "source", None)
                    == VERIFICATION_RESULT_CHECKPOINT_SOURCE
                    and getattr(item, "data", {}).get("request_id")
                    == request.message_id
                )
            ]
            if (
                len(task_receipts) != 1
                or len(durable_receipts) != 1
                or task_receipts[0] != durable_receipts[0]
            ):
                raise RuntimeError(
                    "VerificationAgent result receipt is missing or inconsistent; "
                    "recovery refused"
                )
            evidence_by_id = {
                item.evidence_id: item
                for item in context.evidence
                if item.evidence_id != task_receipts[0].evidence_id
            }
            try:
                recovered_result = restore_verification_agent_result(
                    task_receipts[0],
                    task_id=task.task_id,
                    target_id=task.target.target_id,
                    run_id=execution_identity["run_id"],
                    request_id=request.message_id,
                    input_findings=context.findings,
                    evidence_by_id=evidence_by_id,
                )
            except ValueError as exc:
                raise RuntimeError(str(exc)) from exc
            recovery_mode = "completed_verification_result_receipt"

        if phase == "in_progress" and checkpoint.get("route") == "fuzz":
            task_receipts = [
                item for item in context.evidence
                if item.source == FUZZ_RESULT_CHECKPOINT_SOURCE
            ]
            durable_receipts = [
                item for item in durable_task_evidence
                if getattr(item, "source", None) == FUZZ_RESULT_CHECKPOINT_SOURCE
            ]
            fuzz_agent = getattr(self.runtime, "_agents", {}).get("fuzz")
            fuzz_agent_name = getattr(fuzz_agent, "name", None)
            requests = [
                message for message in context.messages
                if (
                    message.task_id == task.task_id
                    and message.sender == "supervisor"
                    and message.receiver == fuzz_agent_name
                    and message.message_type is AgentMessageType.FUZZ_REQUEST
                )
            ]
            if len(requests) != 1:
                raise RuntimeError(
                    "Completed FuzzAgent result has an ambiguous persisted request; "
                    "recovery refused"
                )
            if any(
                message.task_id == task.task_id
                and message.sender == fuzz_agent_name
                and message.message_type is AgentMessageType.FUZZ_RESULT
                for message in context.messages
            ) or any(
                finding.task_id == task.task_id
                and finding.source_agent == fuzz_agent_name
                for finding in context.findings
            ):
                raise RuntimeError(
                    "Completed FuzzAgent result is already merged into Context; "
                    "recovery refused"
                )

            async def _reconcile_interrupted_resources() -> None:
                """Remove only a Runner orphan verified against this run."""
                recover_resources = getattr(
                    fuzz_agent, "recover_interrupted_task_resources", None,
                )
                if callable(recover_resources):
                    cleanup = await asyncio.to_thread(
                        recover_resources,
                        task,
                        run_id=execution_identity["run_id"],
                    )
                else:
                    cleanup = {
                        "status": "unavailable",
                        "reason": "fuzz_resource_recovery_not_supported",
                    }
                context.metadata["interrupted_resource_recovery"] = cleanup
                self._save_context(context)
                status = cleanup.get("status")
                if status == "active":
                    raise TaskLeaseBusyError(
                        "The prior Fuzz runner is still active; retry recovery "
                        "after its process stops"
                    )
                if status not in {
                    "not_required", "no_orphan", "stale_marker_removed",
                    "orphan_container_removed",
                }:
                    reason = cleanup.get("reason", "resource_recovery_unverified")
                    raise RuntimeError(
                        "Interrupted Fuzz resources could not be verified or "
                        f"cleaned ({reason}); recovery refused"
                    )

            evidence_by_id = {item.evidence_id: item for item in context.evidence}
            if (
                len(task_receipts) == 1
                and len(durable_receipts) == 1
                and task_receipts[0] == durable_receipts[0]
            ):
                try:
                    recovered_result = restore_fuzz_agent_result(
                        task_receipts[0],
                        task_id=task.task_id,
                        target_id=task.target.target_id,
                        run_id=execution_identity["run_id"],
                        request_id=requests[0].message_id,
                        evidence_by_id=evidence_by_id,
                    )
                except ValueError as exc:
                    raise RuntimeError(str(exc)) from exc
                recovery_mode = "completed_fuzz_result_receipt"
            elif not task_receipts and not durable_receipts:
                all_discovery_receipts = [
                    item for item in context.evidence
                    if item.source == "research.discovery"
                ]
                discovery_receipts = [
                    item for item in all_discovery_receipts
                    if (
                        item.data.get("stage") == "fuzz_result_checkpoint"
                    )
                ]
                all_durable_discovery = durable_discovery_items
                durable_discovery_receipts = [
                    item for item in all_durable_discovery
                    if (
                        getattr(item, "data", {}).get("stage")
                        == "fuzz_result_checkpoint"
                    )
                ]
                longhaul_resources_reconciled = False

                async def _reconcile_longhaul_resources_once() -> None:
                    nonlocal longhaul_resources_reconciled
                    if not longhaul_resources_reconciled:
                        await _reconcile_interrupted_resources()
                        longhaul_resources_reconciled = True

                async def _can_resume_longhaul_at_verified_boundary() -> bool:
                    """Run orphan cleanup, then validate the complete Task ledger."""
                    await _reconcile_longhaul_resources_once()
                    supports_resume = getattr(
                        fuzz_agent,
                        "supports_longhaul_campaign_resume",
                        None,
                    )
                    context_by_id = {
                        item.evidence_id: item for item in all_discovery_receipts
                    }
                    durable_by_id = {
                        getattr(item, "evidence_id", None): item
                        for item in all_durable_discovery
                    }
                    if (
                        not callable(supports_resume)
                        or len(context_by_id) != len(all_discovery_receipts)
                        or len(durable_by_id) != len(all_durable_discovery)
                        or context_by_id != durable_by_id
                    ):
                        return False
                    return bool(await asyncio.to_thread(
                        supports_resume,
                        task,
                        run_id=execution_identity["run_id"],
                        task_execution=execution_identity,
                        discovery_evidence=all_discovery_receipts,
                    ))

                supports_safe_replay = getattr(
                    fuzz_agent,
                    "supports_safe_pre_execution_recovery",
                    None,
                )
                fuzz_evidence = [
                    item for item in context.evidence
                    if (
                        item.created_by == fuzz_agent_name
                        or item.source in {"controlled_fuzzer", "mock_fuzzer"}
                    )
                ]
                safe_replay = bool(
                    not fuzz_evidence
                    and callable(supports_safe_replay)
                    and supports_safe_replay(
                        task,
                        discovery_evidence=all_discovery_receipts,
                        run_id=execution_identity["run_id"],
                    )
                )
                if safe_replay:
                    recovery_mode = (
                        "safe_pre_execution_discovery_replay"
                        if all_discovery_receipts
                        else "safe_pre_execution_fuzz_replay"
                    )
                elif not all_discovery_receipts and not all_durable_discovery:
                    await _reconcile_interrupted_resources()
                    raise RuntimeError(
                        "Fuzz result receipt is missing and execution state is "
                        "unknown; no safe pre-execution replay contract; "
                        "recovery refused"
                    )
                elif (
                    not discovery_receipts
                    and not durable_discovery_receipts
                    and any(
                        item.data.get("stage") == "episode_record"
                        and item.data.get("kind") == "initial"
                        for item in all_discovery_receipts
                    )
                    and not any(
                        item.data.get("stage") in {
                            "longhaul_chunk", "longhaul_checkpoint",
                        }
                        for item in all_discovery_receipts
                    )
                ):
                    await _reconcile_interrupted_resources()
                    restore_partial = getattr(
                        fuzz_agent,
                        "restore_completed_initial_episode_partial_result",
                        None,
                    )
                    if not callable(restore_partial):
                        raise RuntimeError(
                            "FuzzAgent cannot restore a completed initial Episode; "
                            "recovery refused"
                        )
                    try:
                        partial_result = restore_partial(
                            task,
                            run_id=execution_identity["run_id"],
                            discovery_evidence=all_discovery_receipts,
                        )
                    except Exception as exc:
                        raise RuntimeError(
                            "Completed initial Episode validation failed; "
                            "recovery refused"
                        ) from exc
                    context.metadata["verification_reserve_ms"] = partial_result.metadata.get(
                        "verification_reserve_ms", 0,
                    )
                    context.metadata["verification_budget_recovery"] = (
                        partial_result.metadata.get("verification_budget_recovery", {
                            "schema": "verification-budget-recovery/1",
                            "recorded_reserve_ms": 0,
                            "applied_reserve_ms": 0,
                            "status": "unavailable_zeroed",
                        })
                    )
                    adapt_completed_result = getattr(
                        fuzz_agent, "adapt_completed_engine_result", None,
                    )
                    if not callable(adapt_completed_result):
                        raise RuntimeError(
                            "FuzzAgent cannot adapt a completed initial Episode; "
                            "recovery refused"
                        )
                    try:
                        with bind_task_progress_recorder(
                            lambda item: self._persist_partial_evidence(context, item),
                        ):
                            recovered_result = await adapt_completed_result(
                                task, context, partial_result,
                            )
                    except Exception as exc:
                        raise RuntimeError(
                            "Completed initial Episode adaptation failed; "
                            "recovery refused"
                        ) from exc
                    recovery_mode = "completed_initial_episode_partial_result"
                elif (
                    not discovery_receipts
                    and not durable_discovery_receipts
                    and any(
                        item.data.get("stage") == "longhaul_chunk"
                        for item in all_discovery_receipts
                    )
                    and await _can_resume_longhaul_at_verified_boundary()
                ):
                    # No Agent result is reconstructed here: restart FuzzAgent
                    # and let Discovery revalidate the same boundary immediately
                    # before it runs only the not-yet-completed chunks.
                    recovery_mode = "longhaul_campaign_resume"
                elif (
                    not discovery_receipts
                    and not durable_discovery_receipts
                    and any(
                        item.data.get("stage") == "longhaul_chunk"
                        for item in all_discovery_receipts
                    )
                ):
                    await _reconcile_longhaul_resources_once()
                    restore_partial = getattr(
                        fuzz_agent,
                        "restore_completed_longhaul_partial_result",
                        None,
                    )
                    if not callable(restore_partial):
                        raise RuntimeError(
                            "FuzzAgent cannot restore completed Longhaul chunk facts; "
                            "recovery refused"
                        )
                    try:
                        partial_result = restore_partial(
                            task,
                            run_id=execution_identity["run_id"],
                            discovery_evidence=all_discovery_receipts,
                        )
                    except Exception as exc:
                        raise RuntimeError(
                            "Completed Longhaul partial result validation failed; "
                            "recovery refused"
                        ) from exc
                    context.metadata["verification_reserve_ms"] = partial_result.metadata.get(
                        "verification_reserve_ms", 0,
                    )
                    context.metadata["verification_budget_recovery"] = (
                        partial_result.metadata.get("verification_budget_recovery", {
                            "schema": "verification-budget-recovery/1",
                            "recorded_reserve_ms": 0,
                            "applied_reserve_ms": 0,
                            "status": "unavailable_zeroed",
                        })
                    )
                    adapt_completed_result = getattr(
                        fuzz_agent, "adapt_completed_engine_result", None,
                    )
                    if not callable(adapt_completed_result):
                        raise RuntimeError(
                            "FuzzAgent cannot adapt a completed partial result; "
                            "recovery refused"
                        )
                    try:
                        with bind_task_progress_recorder(
                            lambda item: self._persist_partial_evidence(context, item),
                        ):
                            recovered_result = await adapt_completed_result(
                                task, context, partial_result,
                            )
                    except Exception as exc:
                        raise RuntimeError(
                            "Completed Longhaul partial result adaptation failed; "
                            "recovery refused"
                        ) from exc
                    recovery_mode = "completed_longhaul_partial_result"
                elif (
                    len(discovery_receipts) != 1
                    or len(durable_discovery_receipts) != 1
                    or discovery_receipts[0] != durable_discovery_receipts[0]
                    or discovery_receipts[0].data.get("schema")
                    != DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA
                ):
                    await _reconcile_interrupted_resources()
                    raise RuntimeError(
                        "Discovery Evidence exists without one consistent completed "
                        "result receipt; recovery refused"
                    )
                else:
                    try:
                        restored_discovery_result = (
                            restore_discovery_fuzz_result_checkpoint(
                                discovery_receipts[0],
                                task_id=task.task_id,
                                target_id=task.target.target_id,
                                run_id=execution_identity["run_id"],
                                evidence_by_id=evidence_by_id,
                            )
                        )
                    except ValueError as exc:
                        raise RuntimeError(str(exc)) from exc
                    if context.metadata.get("verification_budget_recovery") is None:
                        saved_reserve = restored_discovery_result.metadata.get(
                            "verification_reserve_ms",
                        )
                        if saved_reserve is not None:
                            try:
                                restored_reserve, recovery_budget = (
                                    restore_verification_reserve_ms(
                                        durable_discovery_items, saved_reserve,
                                    )
                                )
                            except ValueError as exc:
                                raise RuntimeError(
                                    "Completed Discovery result verification reserve "
                                    "is invalid; recovery refused"
                                ) from exc
                            context.metadata["verification_reserve_ms"] = restored_reserve
                            context.metadata["verification_budget_recovery"] = (
                                recovery_budget
                            )
                            restored_discovery_result.metadata[
                                "verification_reserve_ms"
                            ] = restored_reserve
                    adapt_completed_result = getattr(
                        fuzz_agent, "adapt_completed_engine_result", None,
                    )
                    if not callable(adapt_completed_result):
                        raise RuntimeError(
                            "FuzzAgent cannot adapt a completed Discovery result; "
                            "recovery refused"
                        )
                    try:
                        with bind_task_progress_recorder(
                            lambda item: self._persist_partial_evidence(context, item),
                        ):
                            recovered_result = await adapt_completed_result(
                                task, context, restored_discovery_result,
                            )
                    except Exception as exc:
                        raise RuntimeError(
                            "Completed Discovery result adaptation failed; recovery refused"
                        ) from exc
                    recovery_mode = "completed_discovery_result_receipt"
            else:
                await _reconcile_interrupted_resources()
                raise RuntimeError(
                    "FuzzAgent result receipt is missing or inconsistent; "
                    "recovery refused"
                )

        context.task = task
        state = RuntimeState(
            task_id=task.task_id,
            current_agent=checkpoint["current_agent"],
            next_agent=None,
            step_count=step_count,
            route_history=list(route_history),
            messages=list(context.messages),
            pending_actions=list(pending_actions),
            completed_agents=list(completed_agents),
            runtime_metadata=dict(runtime_metadata),
            observation=checkpoint.get("observation"),
        )
        return context, state, recovered_result, recovery_mode

    async def _persist_recovery_refusal(
        self,
        task: Task,
        failure: Exception,
    ) -> None:
        """Close a refused recovery as FAILED and emit a report from saved facts.

        A refused checkpoint is never replayed. Persisting the refusal prevents
        an active Task from becoming a permanent retry loop after restart.
        """
        current = self.task_manager.get_task(task.task_id)
        if current is None or self.state_manager.is_terminal(current.status):
            return
        # Inspect the original snapshot before writing the terminal refusal.
        # The shared SQLite repository atomically commits Task status and
        # Context, so writing a placeholder first would replace the very
        # checkpoint we still need to classify.
        restored, context_problem = self._validated_recovery_context(task.task_id)
        if restored is not None:
            context = restored
            context.task = current
        else:
            context = AnalysisContext(
                task=current,
                metadata={
                    "recovery_context": "untrusted_snapshot",
                    "recovery_context_reason": context_problem or "context_unavailable",
                },
            )
        termination = {
            "termination_reason": "recovery_refused",
            "execution_failed": True,
            "recovery_error_type": type(failure).__name__,
        }
        resource_recovery = context.metadata.get(
            "interrupted_resource_recovery",
        )
        if isinstance(resource_recovery, dict):
            def audit_label(value: object, fallback: str) -> str:
                if (
                    isinstance(value, str)
                    and 1 <= len(value) <= 96
                    and value.isascii()
                    and all(char.isalnum() or char in "_-" for char in value)
                ):
                    return value
                return fallback

            termination["interrupted_resource_recovery"] = {
                "status": audit_label(
                    resource_recovery.get("status"), "unknown",
                ),
                "reason": audit_label(
                    resource_recovery.get("reason"), "unspecified",
                ),
            }
        context.metadata["recovery"] = {
            "status": "refused",
            "reason": "recovery_validation_failed",
            "failure_type": type(failure).__name__,
        }
        context.metadata["termination"] = termination
        context.metadata["terminal_state"] = "failed"
        if self.recovery_reporter is not None:
            draft = context.model_copy(deep=True)
            draft.task.status = TaskStatus.FAILED
            draft.task.error = str(failure)
            draft.task.metadata["termination"] = termination
            try:
                await self.recovery_reporter(draft)
                context.messages = draft.messages
                context.reports = draft.reports
                context.artifacts = draft.artifacts
            except Exception:
                logger.exception("Unable to generate recovery-refusal report for %s", task.task_id)
        self._close_after_exception(context, termination, failure)

    def _validated_recovery_context(
        self,
        task_id: str,
    ) -> tuple[AnalysisContext | None, str | None]:
        """Read one Context snapshot and validate it before report reuse.

        The check is intentionally stricter than ordinary display loading:
        every Task-scoped record and Evidence reference must belong to this
        Task, and each Evidence object must exactly match durable storage.
        """
        try:
            context = self.context_repository.get_context(task_id)
        except Exception:
            logger.exception(
                "Unable to read saved Context after recovery refusal for Task %s",
                task_id,
            )
            return None, "context_repository_unavailable"
        if context is None:
            return None, "context_missing"
        if context.task.task_id != task_id:
            return None, "context_task_identity_mismatch"

        task_scoped_records = (
            *context.messages,
            *context.findings,
            *context.verifications,
            *context.reports,
        )
        if any(getattr(record, "task_id", None) != task_id for record in task_scoped_records):
            return None, "context_record_identity_mismatch"

        evidence_get = getattr(self.evidence_store, "get", None)
        if not callable(evidence_get):
            return None, "evidence_repository_cannot_validate"
        evidence_ids: set[str] = set()
        for item in context.evidence:
            if item.task_id != task_id:
                return None, "evidence_task_identity_mismatch"
            try:
                persisted = evidence_get(item.evidence_id)
            except Exception:
                logger.exception(
                    "Unable to validate saved Evidence while refusing recovery for Task %s",
                    task_id,
                )
                return None, "evidence_repository_unavailable"
            if persisted != item:
                return None, "evidence_missing_or_conflicting"
            evidence_ids.add(item.evidence_id)

        if validate_evidence_artifact_identities(context.evidence):
            return None, "evidence_artifact_identity_mismatch"

        for message in context.messages:
            if not set(message.evidence_ids).issubset(evidence_ids):
                return None, "message_evidence_reference_mismatch"
        for finding in context.findings:
            if not finding.evidence_ids or not set(finding.evidence_ids).issubset(evidence_ids):
                return None, "finding_evidence_reference_mismatch"
        finding_ids = {finding.vulnerability_id for finding in context.findings}
        for verification in context.verifications:
            if (
                verification.vulnerability_id not in finding_ids
                or not set(verification.evidence_ids).issubset(evidence_ids)
            ):
                return None, "verification_reference_mismatch"
        return context, None

    def _advance(
        self,
        context: AnalysisContext,
        status: TaskStatus,
        *,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Validate and persist one lifecycle transition."""

        if context.task.task_id in self._lease_lost_task_ids:
            raise TaskLeaseLostError(
                "Task execution lease was lost; Task update refused")

        self.state_manager.validate(
            context.task.status,
            status,
        )

        atomic_advance = getattr(
            self.task_manager, "update_task_with_context", None,
        )
        if (
            self.task_manager is self.evidence_store is self.context_repository
            and callable(atomic_advance)
        ):
            updated, snapshot = atomic_advance(
                context,
                status=status,
                error=error,
                metadata=metadata,
                expected_status=context.task.status,
                **self._lease_write_kwargs(context.task.task_id),
            )
            context.task = updated
            self._contexts[context.task.task_id] = snapshot
            return

        context.task = self.task_manager.update_task(
            context.task.task_id,
            status=status,
            error=error,
            metadata=metadata,
            **self._lease_write_kwargs(context.task.task_id),
        )

    def _finalise_report(
        self,
        context: AnalysisContext,
        terminal: str,
        *,
        termination: dict[str, Any] | None,
        failure: Exception | None = None,
    ) -> None:
        """Prepare, render and grade an isolated terminal snapshot before publication."""
        task_id = context.task.task_id
        if task_id in self._lease_lost_task_ids:
            raise TaskLeaseLostError(
                "Task execution lease was lost; terminal write refused")
        previous_status = context.task.status
        status = TaskStatus(terminal)
        self.state_manager.validate(context.task.status, status)
        pending = context.model_copy(deep=True)
        reason = dict(termination or {})
        reason["execution_failed"] = status is TaskStatus.FAILED
        pending.metadata.update(termination=reason, terminal_state=terminal)
        error = None
        if status is TaskStatus.FAILED:
            error = str(failure or reason.get("error") or "task ended in failed state")
        updates: dict[str, Any] = {"termination": reason}
        if not pending.task.metadata.get("run_id"):
            updates["run_id"] = f"run-{task_id[:13]}-{utc_now().strftime('%Y%m%d%H%M%S')}"
        pending.task.status = status
        pending.task.error = error
        pending.task.metadata.update(updates)
        if self.report_finalizer is not None:
            try:
                self.report_finalizer(pending)
            except Exception as exc:
                if status is TaskStatus.COMPLETED:
                    raise
                # A stale success report must never accompany a failed task.
                logger.exception("Cannot render failure report for %s", task_id)
                pending.reports.clear()
                pending.metadata["report_error"] = type(exc).__name__
        if status is TaskStatus.COMPLETED:
            updates["evidence_grade"] = self._evidence_grade(pending)
            pending.task.metadata.update(updates)

        advance = getattr(self.task_manager, "update_task_with_context", None)
        if self.task_manager is self.evidence_store is self.context_repository and callable(advance):
            _, snapshot = advance(
                pending, status=status, error=error, metadata=updates,
                expected_status=previous_status,
                **self._lease_write_kwargs(task_id),
            )
        else:
            with self._memory_transactions(self.task_manager, self.evidence_store, self.context_repository):
                pending.task = self.task_manager.update_task(
                    task_id, status=status, error=error, metadata=updates,
                    **self._lease_write_kwargs(task_id),
                )
                bind_terminal_reports(pending)
                self._save_evidence(pending)
                snapshot = self.context_repository.save_context(
                    pending, **self._lease_write_kwargs(task_id))
        self._contexts[task_id] = snapshot
        context.task = snapshot.task
        context.metadata = snapshot.metadata
        context.messages = snapshot.messages
        context.reports = snapshot.reports

        # Notifications are not a reason to attempt a second terminal transition.
        for evidence in snapshot.evidence:
            if evidence.evidence_id not in self._partial_evidence_event_ids.get(task_id, set()):
                try:
                    self._publish(
                        EventType.EVIDENCE_ADDED, task_id, evidence.created_by,
                        {"evidence_id": evidence.evidence_id},
                    )
                except Exception:
                    logger.exception("Evidence notification failed after commit for %s", task_id)
        if failure is not None:
            try:
                self._publish_task_failed(context, failure)
            except Exception:
                logger.exception("Failure notification failed after commit for %s", task_id)

    def _close_after_exception(
        self, context: AnalysisContext, reason: dict[str, Any], error: Exception,
    ) -> None:
        """Preserve the last valid checkpoint and never mask the original exception."""
        task_id = context.task.task_id
        try:
            current = self.task_manager.get_task(task_id)
            if current is not None and not self.state_manager.is_terminal(current.status):
                self._finalise_report(context, "failed", termination=reason, failure=error)
            else:
                self._contexts.pop(task_id, None)
        except Exception:
            logger.exception("Unable to persist failure for task %s", task_id)
            self._contexts.pop(task_id, None)

    @staticmethod
    def _termination_snapshot(outcome: Any) -> dict[str, Any]:
        """Collapse runtime termination flags into one durable, JSON-safe record.

        The runtime reports termination through structured flags (see
        ``agent_runtime/runtime.py``) rather than free-text reasons; persist
        those flags so a bounded/truncated run stays distinguishable from a
        full execution after a restart.
        """
        runtime_metadata = dict(
            outcome.state.get("runtime_metadata") or {}
        )
        return {
            "termination_reason": str(
                outcome.termination_reason
            ),
            "termination_code": (
                str(runtime_metadata["termination_code"])
                if isinstance(runtime_metadata.get("termination_code"), str)
                else None
            ),
            "termination_detail": (
                str(runtime_metadata["termination_detail"])
                if isinstance(runtime_metadata.get("termination_detail"), str)
                else None
            ),
            "step_limit_reached": bool(
                outcome.step_limit_reached
            ),
            "execution_failed": bool(
                outcome.execution_failed
            ),
            "fallback_used": bool(
                runtime_metadata.get(
                    "fallback_used",
                    False,
                )
            ),
            "analysis_retries": int(
                runtime_metadata.get(
                    "analysis_retries",
                    0,
                )
            ),
            "analysis_retry_exhausted": bool(
                runtime_metadata.get(
                    "analysis_retry_exhausted",
                    False,
                )
            ),
            "agent_steps_executed": int(
                outcome.state.get("step_count", 0)
            ),
            "route_history": list(
                outcome.state.get("route_history", [])
            ),
        }

    @staticmethod
    def _termination_metadata(
        context: AnalysisContext,
    ) -> dict[str, Any] | None:
        """Return the persisted metadata keyed on any termination snapshot."""
        termination = context.metadata.get("termination")
        if termination is None:
            return None
        return {"termination": termination}

    def _on_route(
        self,
        context: AnalysisContext,
        route: AgentRoute,
    ) -> None:
        """Translate a runtime route into the public task lifecycle."""

        status = {
            AgentRoute.PLANNER:
                TaskStatus.PLANNING,

            AgentRoute.SOURCE_ANALYSIS:
                TaskStatus.ANALYZING,

            AgentRoute.CODE_AUDIT:
                TaskStatus.ANALYZING,

            AgentRoute.BINARY_ANALYSIS:
                TaskStatus.ANALYZING,

            AgentRoute.PROGRAM_RESTORATION:
                TaskStatus.ANALYZING,

            AgentRoute.CODE_DEOBFUSCATION:
                TaskStatus.ANALYZING,

            AgentRoute.FUZZ:
                TaskStatus.DYNAMIC_TESTING,

            AgentRoute.LLM_VULNERABILITY:
                TaskStatus.ANALYZING,

            AgentRoute.COURSE_TASK:
                TaskStatus.DYNAMIC_TESTING,

            AgentRoute.VERIFICATION:
                TaskStatus.VERIFYING,

            AgentRoute.REVIEWER:
                TaskStatus.VERIFYING,

            AgentRoute.REPORT:
                TaskStatus.REPORTING,
        }[route]

        if route is AgentRoute.FUZZ and context.task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_RESEARCH:
            # The research discovery adapter first prepares/analyzes the
            # project. Preserve the existing lifecycle rather than inventing
            # a second CLI-specific state machine or bypassing transitions.
            if context.task.status is TaskStatus.PLANNING:
                self._advance(context, TaskStatus.ANALYZING)
            if context.task.target.metadata.get("execute") is not True:
                status = TaskStatus.ANALYZING

        # 相同生命周期阶段无需重复持久化。
        if status != context.task.status:
            self._advance(
                context,
                status,
            )
            self._save_context(context)

    def _publish(
        self,
        event_type: EventType,
        task_id: str,
        producer: str,
        payload: dict[str, object] | None = None,
    ) -> None:
        """Publish one structured lifecycle event."""

        logger.info(
            "orchestration event",
            extra={
                "task_id": task_id,
                "agent": producer,
                "component": "core.orchestrator",
                "event": event_type.value,
            },
        )

        self.event_bus.publish(
            DomainEvent(
                event_type=event_type,
                task_id=task_id,
                producer=producer,
                payload=payload or {},
            )
        )

    def _publish_task_failed(
        self,
        context: AnalysisContext,
        exc: Exception,
    ) -> None:
        """Publish a sanitized terminal failure event."""

        self._publish(
            EventType.TASK_FAILED,
            context.task.task_id,
            "orchestrator",
            {
                "error": "task execution failed",
                "error_type": type(exc).__name__,
                "status": context.task.status.value,
            },
        )
