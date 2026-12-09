"""Process-death recovery against the formal research graph and SQLite."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from vulnagent.contracts import (
    AgentMessageType,
    Evidence,
    EvidenceType,
    FuzzResult,
    VerificationResult,
    VulnerabilityStatus,
)
from vulnagent.report.html import render_report_html
from vulnagent.storage.sqlite import SQLiteRepository

_WORKER = r'''
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
from datetime import datetime, timedelta, timezone

from vulnagent.agent_runtime import AgentRoute
from vulnagent.agents.fuzz_agent import FuzzAgent
from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.cli import run_pipeline
from vulnagent.bootstrap import build_profile_application
from vulnagent.contracts import (
    AgentMessageType,
    Evidence,
    EvidenceType,
    FuzzResult,
    Target,
    TargetType,
    VerificationResult,
    VulnerabilityStatus,
)
import vulnagent.agents.verification_agent as verification_agent
from vulnagent.agent_runtime.verification_recovery import (
    VERIFICATION_RESULT_CHECKPOINT_SOURCE,
)
import vulnagent.core.checkpoint as checkpoint
from vulnagent.settings import Settings
from vulnagent.storage.sqlite import SQLiteRepository

mode, root = sys.argv[1], Path(sys.argv[2])
class ProcessPartialInitialEpisodeEngine:
    """Seal one completed initial Episode and use production restore logic."""
    def __init__(self, workspace_root):
        self.workspace_root = Path(workspace_root)

    async def run(self, request):
        from hashlib import sha256
        from vulnagent.automation.discovery import (
            EpisodeRecord, _write_episode_record_manifest,
        )
        from vulnagent.automation.episode_runner import CrashRecord
        from vulnagent.utils.task_progress import persist_task_progress

        with (root / "initial-engine-calls.txt").open("a", encoding="utf-8") as stream:
            stream.write(request.task_id + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        run_id = request.metadata["task_run_id"]
        run_workspace = self.workspace_root / run_id / "workspace"
        episode_id = "ep-0123456789ab"
        episode_dir = run_workspace / "episodes" / episode_id
        rounds_dir, crashes_dir = episode_dir / "rounds", episode_dir / "crashes"
        rounds_dir.mkdir(parents=True)
        crashes_dir.mkdir(parents=True)
        log_path = rounds_dir / "round_0.log"
        log_bytes = (
            b"ERROR: AddressSanitizer: heap-buffer-overflow\n"
            b"#0 0x1234 in parse_packet /src/sample.c:12\n"
        )
        log_path.write_bytes(log_bytes)
        input_path = crashes_dir / "crash-000001"
        input_bytes = b"sealed synthetic crash input"
        input_path.write_bytes(input_bytes)
        operation_id = "op-0123456789abcdef0123456789abcdef"
        result_id = f"ev-{run_id}-episode_execution_result"
        crash = CrashRecord(
            input_name=input_path.name, round_index=0,
            fault_kind="asan_heap_overflow", root_cause_key="fixture-root",
            input_sha256=sha256(input_bytes).hexdigest(),
            crash_fingerprint="fixture-fingerprint", fingerprint_kind="root_cause",
            harness_version=1, build_id="fixture-build",
            log_sha256=sha256(log_bytes).hexdigest(), episode_id=episode_id,
        )
        record = EpisodeRecord(
            episode_id=episode_id, attempt_id=1, kind="initial", action_seq=1,
            harness_version=1, build_id="fixture-build",
            rounds_dir=str(rounds_dir), crashes_dir=str(crashes_dir),
            log_name_pattern="round", crashes=(crash,), verdict="target_crash",
            spent_seconds=1.0, coverage_status="unavailable",
        )
        manifest_observation = {
            "status": "completed", "failure_kind": None,
            "round_count": 1, "crash_count": 1,
            "spent_seconds": 1, "remaining_seconds": 299,
            "coverage_status": "unavailable",
            "rounds": [{"round_index": 0, "returncode": 1}],
            "operation_id": operation_id, "result_evidence_id": result_id,
        }
        manifest_path, manifest_digest = _write_episode_record_manifest(
            run_workspace, record=record, task_id=request.task_id,
            run_id=run_id, target_id=request.target_id,
            observation=manifest_observation,
        )
        budget_snapshot = {
            "schema": "research-task-budget-snapshot/3",
            "task_id": request.task_id, "task_run_id": run_id,
            "task_execution_identity_status": "verified",
            "task_deadline_at": request.metadata["task_budget"]["deadline_at"],
            "requested_task_budget_seconds": 300,
            "snapshot_at": datetime.now(timezone.utc).isoformat(),
            "wall_cap": 300.0, "wall_seconds": 0.1,
            "elapsed_wall_seconds": 0.1, "available": 299.9,
            "committed_reserved": 0.0, "reserved": {},
            "probes": 0, "executions": 1, "llm_calls": 0, "crashes": 1,
            "skipped_by_negative_memory": 0, "stage_wall": {},
            "stage_calls": {}, "stage_tokens": {}, "stage_tokens_unknown": [],
            "resume_state": {
                "elapsed_before_resume_seconds": 0.0,
                "wall_seconds_before_resume": 0.0,
                "spent_seconds_before_resume": 0.0,
            },
        }
        decision_id = f"ev-{run_id}-research_turn_decision"
        event_rows = [
            ("research_turn_decision", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id, "action": "initial_episode",
                "requested_action": "initial_episode",
            }),
            ("research_turn_action_started", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id, "requested_action": "initial_episode",
                "adapter_action": "EpisodeRunner.run_episodes",
                "decision_evidence_id": decision_id,
                "actual_action_status": "pending_adapter_result",
            }),
            ("episode_execution_result", {
                "schema": "episode-execution-result/1",
                "operation_id": operation_id, "run_id": run_id,
                "decision_evidence_id": decision_id, "status": "completed",
                "failure_kind": None, "completed_round_count": 1,
                "crash_count": 1, "spent_seconds": 1,
                "remaining_seconds": 299, "coverage_status": "unavailable",
            }),
            ("research_turn_observation", {
                "schema": "research-turn-event/2",
                "operation_id": operation_id, "requested_action": "initial_episode",
                "decision_evidence_id": decision_id, "result_evidence_id": result_id,
                "result_status": "completed",
                "actual_action_status": "runner_invocations_recorded",
                "actual_action": {"call_count": 1, "actions": ["run_episodes"]},
            }),
            ("episode_record", {
                "schema": "episode-record-evidence/1",
                "episode_id": episode_id, "action_seq": 1, "kind": "initial",
                "operation_id": operation_id, "result_evidence_id": result_id,
                "record_sha256": manifest_digest,
                "artifact_file_refs": [{
                    "role": "episode_record", "path": str(manifest_path),
                    "sha256": manifest_digest, "validate_inventory": True,
                }],
            }),
        ]
        if mode in {
            "initial_episode_later_action_start",
            "initial_episode_unstarted_next_decision",
        }:
            event_rows.extend([
                ("research_turn_decision", {
                    "schema": "research-turn-event/2",
                    "operation_id": "op-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "round_no": 1,
                    "action": "targeted_probe",
                    "requested_action": "targeted_probe",
                }),
            ])
            if mode == "initial_episode_later_action_start":
                event_rows.append(("research_turn_action_started", {
                    "schema": "research-turn-event/2",
                    "operation_id": "op-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "requested_action": "targeted_probe",
                    "actual_action_status": "pending_adapter_result",
                }))
        stage_counts = {}
        for sequence, (stage, fields) in enumerate(event_rows, start=1):
            stage_index = stage_counts.get(stage, 0) + 1
            stage_counts[stage] = stage_index
            evidence_suffix = f"-{stage_index}" if stage_index > 1 else ""
            persist_task_progress(Evidence(
                evidence_id=f"ev-{run_id}-{stage}{evidence_suffix}",
                task_id=request.task_id,
                evidence_type=EvidenceType.TOOL_RESULT,
                source="research.discovery", description=f"Fixture {stage}",
                data={
                    "stage": stage, "run_id": run_id,
                    "target_id": request.target_id,
                    "stage_event_index": stage_index, "stage_sequence": sequence,
                    "task_budget_snapshot": budget_snapshot, **fields,
                },
                reliability=0.8, created_by="research.discovery",
            ))
        os._exit(82)

    def recover_interrupted_task_resources(self, **_kwargs):
        return {"status": "no_orphan", "reason": "fixture_verified"}

    def restore_completed_initial_episode_partial_result(
        self, *, task_id, target_id, run_id, discovery_evidence,
    ):
        with (root / "initial-restore-calls.txt").open("a", encoding="utf-8") as stream:
            stream.write(run_id + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return AutomationDiscoveryEngine.restore_completed_initial_episode_partial_result(
            self, task_id=task_id, target_id=target_id, run_id=run_id,
            discovery_evidence=discovery_evidence,
        )

if mode in {
    "verification_start", "verification_resume", "verification_resume_refuse",
    "verification_no_receipt_start", "verification_cli_resume",
    "verification_cli_refuse",
}:
    import vulnagent.core.orchestrator as orchestrator_module
    async def waitable_test_lease(self, task_id, owner_id, lease_store):
        await asyncio.Event().wait()
    orchestrator_module.Orchestrator._maintain_task_lease = waitable_test_lease
original_run = FuzzAgent.run
async def tracked_run(self, task, context):
    with (root / "fuzz-calls.txt").open("a", encoding="utf-8") as stream:
        stream.write(task.task_id + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return await original_run(self, task, context)
FuzzAgent.run = tracked_run
original_resource_recovery = (
    AutomationDiscoveryEngine.recover_interrupted_task_resources
)
def stable_resource_recovery(self, **kwargs):
    if mode == "resume_active_runner":
        return {
            "status": "active", "reason": "launcher_process_still_alive",
        }
    if mode == "resume_bad_sequence_refuse":
        return {"status": "no_orphan", "reason": "fixture_verified"}
    return original_resource_recovery(self, **kwargs)
AutomationDiscoveryEngine.recover_interrupted_task_resources = (
    stable_resource_recovery
)

settings = Settings(
    vulnagent_profile="research", storage_backend="sqlite",
    sqlite_path=str(root / "tasks.db"),
    research_workspace_root=str(root / "workspaces"),
    research_memo_path=str(root / "memo.db"),
    research_assistant_enabled=False, research_critic_enabled=False,
    research_fact_enabled=False, llm_provider="mock", reasoner_provider="mock",
)
services = build_profile_application(settings)

class ProcessRecoveryCandidateEngine:
    async def run(self, request):
        run_id = request.metadata["task_run_id"]
        evidence = Evidence(
            evidence_id="ev-process-verification-crash",
            task_id=request.task_id,
            evidence_type=EvidenceType.CRASH_LOG,
            source="controlled_fuzzer",
            description="Synthetic crash evidence for process recovery",
            data={"run_id": run_id},
            reliability=0.9,
            created_by="fuzz",
        )
        return FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            executed=True,
            crashes=1,
            evidence=[evidence],
            metadata={
                "run_id": run_id,
                "task_run_id": run_id,
                "crash_candidates": [{
                    "vulnerability_id": "candidate-process-verification",
                    "title": "Synthetic parser crash",
                    "evidence_ids": [evidence.evidence_id],
                    "location": {"file_path": "sample.c", "line_start": 1},
                    "metadata": {"run_id": run_id},
                }],
            },
        )

class ProcessRecoveryVerifier:
    def __init__(self, calls_path):
        self.calls_path = calls_path

    async def verify(self, candidate, context):
        with self.calls_path.open("a", encoding="utf-8") as stream:
            stream.write(candidate.vulnerability_id + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.0,
            rationale="Synthetic result for receipt recovery.",
            evidence_ids=[item.evidence_id for item in context.evidence],
        )

class ProcessPartialLonghaulEngine:
    """Fixture engine for the Orchestrator's partial-boundary handoff."""
    def __init__(self, calls_path, restore_path):
        self.calls_path = calls_path
        self.restore_path = restore_path
        self.resource_recovery_contract = "process-recovery-fixture/1"

    def can_safely_resume_completed_longhaul_campaign(self, **_kwargs):
        # Orchestrator/FuzzAgent routing is exercised here; Discovery's real
        # source/Runner/checkpoint preflight is covered by the closed-loop test.
        return mode == "longhaul_resume_cli_resume"

    async def run(self, request):
        run_id = request.metadata["task_run_id"]
        with self.calls_path.open("a", encoding="utf-8") as stream:
            stream.write(request.task_id + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if request.metadata.get("_resume_longhaul_campaign") is True:
            return FuzzResult(
                task_id=request.task_id,
                target_id=request.target_id,
                executed=True,
                metadata={
                    "run_id": run_id,
                    "task_run_id": run_id,
                    "failed": False,
                    "campaign_resume": {
                        "status": "completed",
                        "prior_chunks_reexecuted": False,
                    },
                },
            )
        input_path = root / "partial-crash.bin"
        log_path = root / "partial-crash.log"
        input_path.write_bytes(b"synthetic sealed crash input")
        log_path.write_text("synthetic crash log\n", encoding="utf-8")
        deadline_at = request.metadata["task_budget"]["deadline_at"]
        deadline = datetime.fromisoformat(deadline_at.replace("Z", "+00:00"))
        started_at = deadline - timedelta(seconds=300)
        elapsed = max(0.0, (datetime.now(timezone.utc) - started_at).total_seconds())
        budget_snapshot = {
            "schema": "research-task-budget-snapshot/3",
            "task_id": request.task_id,
            "task_run_id": run_id,
            "task_execution_identity_status": "verified",
            "task_deadline_at": deadline_at,
            "requested_task_budget_seconds": 300,
            "snapshot_at": datetime.now(timezone.utc).isoformat(),
            "wall_cap": 300.0,
            "wall_seconds": elapsed,
            "elapsed_wall_seconds": elapsed,
            "available": max(0.0, 300.0 - elapsed),
            "committed_reserved": 0.0,
            "reserved": {},
            "probes": 0,
            "executions": 0,
            "llm_calls": 0,
            "crashes": 0,
            "skipped_by_negative_memory": 0,
            "stage_wall": {},
            "stage_calls": {},
            "stage_tokens": {},
            "stage_tokens_unknown": [],
            "resume_state": {
                "elapsed_before_resume_seconds": 0.0,
                "wall_seconds_before_resume": 0.0,
                "spent_seconds_before_resume": 0.0,
            },
        }
        discovery_module = __import__(
            "vulnagent.automation.discovery", fromlist=["persist_task_progress"],
        )

        discovery_module.persist_task_progress(Evidence(
            evidence_id=f"ev-{run_id}-longhaul-chunk-fixture",
            task_id=request.task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery",
            description="Completed Longhaul chunk boundary fixture",
            data={
                "stage": "longhaul_chunk", "run_id": run_id,
                "target_id": request.target_id, "chunk_index": 0,
                "task_budget_snapshot": budget_snapshot,
            },
            reliability=0.8,
            created_by="research.discovery",
        ))
        os._exit(81)

    def recover_interrupted_task_resources(self, **_kwargs):
        return {"status": "no_orphan", "reason": "fixture_verified"}

    def restore_completed_longhaul_partial_result(
        self, *, task_id, target_id, run_id, discovery_evidence,
    ):
        with self.restore_path.open("a", encoding="utf-8") as stream:
            stream.write(run_id + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if not any(
            item.data.get("stage") == "longhaul_chunk"
            and item.data.get("run_id") == run_id
            and item.data.get("target_id") == target_id
            for item in discovery_evidence
        ):
            raise ValueError("completed Longhaul chunk Evidence is missing")
        input_path = root / "partial-crash.bin"
        log_path = root / "partial-crash.log"
        input_evidence = Evidence(
            evidence_id=f"ev-{run_id}-partial-input-fixture",
            task_id=task_id,
            evidence_type=EvidenceType.FUZZ_INPUT,
            source="research.discovery.partial_recovery",
            description="Recovered fixture crash input",
            artifact_path=str(input_path),
            data={
                "artifact_sha256": hashlib.sha256(input_path.read_bytes()).hexdigest(),
                "run_id": run_id, "target_id": target_id,
            },
            reliability=0.8,
            created_by="research.discovery",
        )
        crash_evidence = Evidence(
            evidence_id=f"ev-{run_id}-partial-log-fixture",
            task_id=task_id,
            evidence_type=EvidenceType.CRASH_LOG,
            source="research.discovery.partial_recovery",
            description="Recovered fixture crash log",
            artifact_path=str(log_path),
            data={
                "artifact_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest(),
                "run_id": run_id, "target_id": target_id,
            },
            reliability=0.8,
            created_by="research.discovery",
        )
        return FuzzResult(
            task_id=task_id, target_id=target_id, executed=True, crashes=1,
            evidence=[input_evidence, crash_evidence],
            metadata={
                "run_id": run_id, "task_run_id": run_id, "failed": True,
                "reason": "process_interrupted_after_completed_longhaul_chunk",
                "verification_reserve_ms": 20_000,
                "verification_budget_recovery": {
                    "schema": "verification-budget-recovery/1",
                    "computed_at": datetime.now(timezone.utc).isoformat(),
                    "recorded_reserve_ms": 20_000,
                    "applied_reserve_ms": 20_000,
                    "status": "restored",
                },
                "partial_recovery": {
                    "status": "completed_chunk_boundary",
                    "runner_reexecuted": False,
                    "target_reexecuted": False,
                },
                "crash_candidates": [{
                    "vulnerability_id": f"candidate-{run_id}-partial",
                    "title": "Recovered partial Longhaul crash",
                    "evidence_ids": [input_evidence.evidence_id, crash_evidence.evidence_id],
                    "location": {"file_path": "sample.c", "line_start": 1},
                    "metadata": {
                        "run_id": run_id,
                        "recovered_from_completed_longhaul_chunk": True,
                    },
                }],
            },
        )

if mode in {
    "verification_start", "verification_resume", "verification_resume_refuse",
    "verification_no_receipt_start", "verification_cli_resume",
    "verification_cli_refuse",
}:
    services.orchestrator.runtime._agents["fuzz"].engine = (
        ProcessRecoveryCandidateEngine()
    )
    services.orchestrator.runtime._agents["verification"].verifier = (
        ProcessRecoveryVerifier(root / "verification-calls.txt")
    )

if mode in {
    "longhaul_partial_start", "longhaul_partial_resume",
    "longhaul_partial_cli_resume", "longhaul_resume_start",
    "longhaul_resume_cli_resume",
}:
    services.orchestrator.runtime._agents["fuzz"].engine = (
        ProcessPartialLonghaulEngine(
            root / "partial-engine-calls.txt",
            root / "partial-restore-calls.txt",
        )
    )
    services.orchestrator.runtime._agents["verification"].verifier = (
        ProcessRecoveryVerifier(root / "verification-calls.txt")
    )

if mode in {
    "initial_episode_partial_start", "initial_episode_partial_cli_resume",
    "initial_episode_later_action_start",
    "initial_episode_unstarted_next_decision",
}:
    services.orchestrator.runtime._agents["fuzz"].engine = (
        ProcessPartialInitialEpisodeEngine(settings.research_workspace_root)
    )
    services.orchestrator.runtime._agents["verification"].verifier = (
        ProcessRecoveryVerifier(root / "verification-calls.txt")
    )

async def main():
    if mode in {
        "start", "engine_exit", "pre_dispatch_exit", "model_policy_exit",
        "model_policy_bad_sequence_exit",
        "ingest_exit", "verification_start", "verification_no_receipt_start",
        "longhaul_partial_start", "longhaul_resume_start",
        "initial_episode_partial_start",
        "initial_episode_later_action_start",
        "initial_episode_unstarted_next_decision",
    }:
        # Precompute the real checkout identity before starting this fixture's
        # shortened lease; production performs the same identity calculation.
        checkpoint._application_code_tree_hash()
        task_metadata = {
            "analysis_mode": "research",
            "execute": mode in {
                "verification_start", "verification_no_receipt_start",
                "longhaul_partial_start", "longhaul_resume_start",
                "initial_episode_partial_start",
                "initial_episode_later_action_start",
                "initial_episode_unstarted_next_decision",
            },
            "time_budget_seconds": 300,
        }
        if mode in {
            "verification_start", "verification_no_receipt_start",
            "longhaul_partial_start", "longhaul_resume_start",
            "initial_episode_partial_start",
            "initial_episode_later_action_start",
            "initial_episode_unstarted_next_decision",
        }:
            task_metadata.update({
                "local_authorized": True,
                "fuzz_authorized": True,
                "dynamic_validation": True,
            })
        task = services.task_manager.create_task(Target(
            target_id="process-fixture", path=str(root / "source"),
            target_type=TargetType.PROJECT,
            metadata=task_metadata,
        ))
        (root / "task-id.txt").write_text(task.task_id, encoding="utf-8")
        # Shorten only the fixture's lease to exercise genuine expiry without
        # modifying the production 90-second lease or editing its SQLite row.
        lease_for_task = 35.0 if mode == "start" else 0.75
        original_lease = SQLiteRepository.acquire_task_lease
        def short_lease(self, task_id, owner_id, *, lease_seconds=300.0):
            return original_lease(
                self, task_id, owner_id, lease_seconds=lease_for_task,
            )
        SQLiteRepository.acquire_task_lease = short_lease
        if mode == "start":
            original_checkpoint = services.orchestrator.runtime._persist_runtime_checkpoint
            def crash_before_ready(context, state, *, phase, route):
                if phase == "ready" and route is AgentRoute.FUZZ:
                    os._exit(73)
                return original_checkpoint(context, state, phase=phase, route=route)
            services.orchestrator.runtime._persist_runtime_checkpoint = crash_before_ready
        elif mode == "pre_dispatch_exit":
            original_checkpoint = services.orchestrator.runtime._persist_runtime_checkpoint
            def crash_after_fuzz_checkpoint(context, state, *, phase, route):
                result = original_checkpoint(context, state, phase=phase, route=route)
                if phase == "in_progress" and route is AgentRoute.FUZZ:
                    os._exit(75)
                return result
            services.orchestrator.runtime._persist_runtime_checkpoint = (
                crash_after_fuzz_checkpoint
            )
        elif mode in {"model_policy_exit", "model_policy_bad_sequence_exit"}:
            import vulnagent.automation.discovery as discovery_module
            original_persist = discovery_module.persist_task_progress
            def crash_after_first_discovery_evidence(evidence):
                if (
                    mode == "model_policy_bad_sequence_exit"
                    and evidence.source == "research.discovery"
                    and evidence.data.get("stage") == "model_policy"
                ):
                    evidence.data["stage_sequence"] = 2
                original_persist(evidence)
                if (
                    evidence.source == "research.discovery"
                    and evidence.data.get("stage") == "model_policy"
                ):
                    os._exit(76)
            discovery_module.persist_task_progress = crash_after_first_discovery_evidence
        elif mode == "ingest_exit":
            import vulnagent.automation.discovery as discovery_module
            original_persist = discovery_module.persist_task_progress
            def crash_after_ingest_evidence(evidence):
                original_persist(evidence)
                if (
                    evidence.source == "research.discovery"
                    and evidence.data.get("stage") == "ingest"
                ):
                    os._exit(77)
            discovery_module.persist_task_progress = crash_after_ingest_evidence
        elif mode in {
            "verification_start", "verification_no_receipt_start",
            "longhaul_partial_start",
        }:
            original_persist = verification_agent.persist_task_progress
            def crash_during_verification_result_persistence(evidence):
                if (
                    mode == "verification_no_receipt_start"
                    and evidence.created_by == "verification"
                    and evidence.evidence_type is EvidenceType.VERIFICATION_RESULT
                ):
                    os._exit(80)
                original_persist(evidence)
                if (
                    mode == "verification_start"
                    and evidence.source == VERIFICATION_RESULT_CHECKPOINT_SOURCE
                ):
                    os._exit(79)
            verification_agent.persist_task_progress = (
                crash_during_verification_result_persistence
            )
        else:
            original_checkpoint = services.orchestrator.runtime._persist_runtime_checkpoint
            def inject_engine_exit(context, state, *, phase, route):
                if phase == "in_progress" and route is AgentRoute.FUZZ:
                    fuzz_agent = services.orchestrator.runtime._agents[
                        AgentRoute.FUZZ.value
                    ]
                    original_engine_run = fuzz_agent.engine.run
                    async def crash_after_engine_result(request):
                        with (root / "engine-calls.txt").open(
                            "a", encoding="utf-8",
                        ) as stream:
                            stream.write(request.task_id + "\n")
                            stream.flush()
                            os.fsync(stream.fileno())
                        result = await original_engine_run(request)
                        os._exit(74)
                        return result
                    fuzz_agent.engine.run = crash_after_engine_result
                return original_checkpoint(context, state, phase=phase, route=route)
            services.orchestrator.runtime._persist_runtime_checkpoint = (
                inject_engine_exit
            )
        await services.orchestrator.run(task.task_id)
        raise AssertionError("the worker did not terminate at the intended boundary")

    task_id = (root / "task-id.txt").read_text(encoding="utf-8")
    if mode == "check":
        try:
            await services.orchestrator.run(task_id)
        except RuntimeError as exc:
            if "owned by another execution" in str(exc):
                print(json.dumps({"status": "lease_busy"}))
                return
            raise
        raise AssertionError("active lease did not prevent recovery")

    if mode in {
        "resume_refuse", "resume_active_runner", "resume_bad_sequence_refuse",
        "verification_resume_refuse",
    }:
        try:
            await services.orchestrator.run(task_id)
        except RuntimeError as exc:
            refused_context = services.context_repository.get_context(task_id)
            print(json.dumps({
                "status": services.task_manager.get_task(task_id).status.value,
                "error": str(exc),
                "resource_recovery": (
                    refused_context.metadata.get("interrupted_resource_recovery")
                    if refused_context is not None else None
                ),
            }))
            return
        raise AssertionError("an interrupted Discovery with Evidence was replayed")

    context = await services.orchestrator.run(task_id)
    print(json.dumps({
        "task_id": task_id,
        "status": context.task.status.value,
        "recovery": context.metadata.get("last_recovery"),
        "routes": context.metadata["runtime_checkpoint"]["route_history"],
        "fuzz_results": sum(m.message_type is AgentMessageType.FUZZ_RESULT
                            for m in context.messages),
        "verification_results": len(context.verifications),
        "finding_statuses": [finding.status.value for finding in context.findings],
        "reports": len(context.reports),
        "missing_evidence_ids": context.reports[-1].content.get("limitations", {}).get(
            "missing_evidence_ids"),
    }))

if mode in {
    "cli", "verification_cli_resume", "verification_cli_refuse",
    "longhaul_partial_cli_resume", "longhaul_resume_cli_resume",
    "initial_episode_partial_cli_resume",
}:
    task_id = (root / "task-id.txt").read_text(encoding="utf-8")
    raise SystemExit(run_pipeline([
        "--resume-task-id", task_id, "--out", str(root / "export"),
        "--resume-wait-seconds", "50",
    ], services=services))
asyncio.run(main())
'''


def _run_recovery_worker(
    tmp_path: Path,
    mode: str,
) -> subprocess.CompletedProcess[str]:
    worker = tmp_path / "worker.py"
    if not worker.exists():
        worker.write_text(_WORKER, encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(worker), mode, str(tmp_path)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=dict(os.environ, PYTHONUTF8="1"), timeout=30,
    )


def test_research_task_recovers_after_actual_process_exit_and_lease_expiry(
    tmp_path: Path,
) -> None:
    """A real process exit preserves a receipt and lease without replaying Fuzz."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (source / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return (int)size; }\n",
        encoding="utf-8",
    )
    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=100,
        )

    first = run("start")
    assert first.returncode == 73, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    assert row[0] > time.time()
    blocked = run("check")
    assert blocked.returncode == 0, blocked.stderr
    assert json.loads(blocked.stdout.strip())["status"] == "lease_busy"
    # The CLI must wait on the real lease, without altering its durable row.
    assert row[0] > time.time()
    resumed = run("cli")
    assert resumed.returncode == 0, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.metadata["last_recovery"]["mode"] == "completed_fuzz_result_receipt"
    assert context.metadata["last_recovery"]["agent_execution_repeated"] is False
    assert context.metadata["runtime_checkpoint"]["route_history"].count("fuzz") == 1
    assert sum(m.message_type is AgentMessageType.FUZZ_RESULT for m in context.messages) == 1
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    manifest = json.loads((tmp_path / "export" / "export_manifest.json").read_text(encoding="utf-8"))
    assert manifest["identity"]["task_id"] == task_id
    assert (tmp_path / "fuzz-calls.txt").read_text(encoding="utf-8").splitlines() == [task_id]


def test_checkpoint_process_exit_before_replace_preserves_previous_checkpoint(
    tmp_path: Path,
) -> None:
    """A process death after staging/fsync cannot replace the last good file."""
    checkpoint = tmp_path / "longhaul_checkpoint.json"
    checkpoint.write_bytes(b"previous-complete-checkpoint")
    worker = r'''
import os
import sys
from pathlib import Path
import vulnagent.automation.longhaul_campaign as campaign_module

def exit_before_replace(_source, _destination):
    os._exit(73)

campaign_module.os.replace = exit_before_replace
campaign_module._atomic_write_checkpoint(
    Path(sys.argv[1]), b"new-complete-checkpoint",
)
raise AssertionError("the patched replace must terminate the worker")
'''
    workspace_root = Path(__file__).resolve().parents[2]
    completed = subprocess.run(
        [sys.executable, "-c", worker, str(checkpoint)],
        cwd=workspace_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=dict(os.environ, PYTHONUTF8="1"),
        timeout=20,
    )

    assert completed.returncode == 73, completed.stderr
    assert checkpoint.read_bytes() == b"previous-complete-checkpoint"
    staged = list(tmp_path.glob(".longhaul_checkpoint.json.*.tmp"))
    assert len(staged) == 1
    assert staged[0].read_bytes() == b"new-complete-checkpoint"


def test_longhaul_checkpoint_resumes_in_fresh_os_process_at_chunk_boundary(
    tmp_path: Path,
) -> None:
    """A completed fuzz chunk is skipped after a real process restart."""
    worker = r'''
import json
import os
from pathlib import Path
import re
import sys

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.automation.longhaul_campaign import CampaignIdentity, LonghaulCampaign
from vulnagent.fuzz.longhaul import LonghaulPlan, plan_chunks

mode, root_text = sys.argv[1], sys.argv[2]
root = Path(root_text).resolve()
state_path = root / "runner-state.json"

def load_state():
    if not state_path.exists():
        return {"chunk_indices": [], "logs": {}, "crashes": []}
    return json.loads(state_path.read_text(encoding="utf-8"))

def save_state(state):
    temporary = state_path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(state, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, state_path)

class DiskBackedRunner:
    def checkpoint_identity(self):
        return {
            "adapter": "process-recovery-fixture/1",
            "state_directory": str(root),
            "image_digest": "sha256:" + "a" * 64,
        }

    def run_shell(self, command, timeout_s=0):
        state = load_state()
        match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", command)
        if match:
            index = int(match.group(1))
            state["chunk_indices"].append(index)
            state["logs"][f"/workspace/rounds/chunk_{index}.log"] = (
                "#100 INITED cov: 5 ft: 20 exec/s: 100\n"
                "DONE cov: 8 ft: 30 exec/s: 120\n"
            )
            save_state(state)
            return ExecResult(0, f"chunk_{index}_exit=0\n", "")
        if "sha256sum" in command and "/workspace/corpus" in command:
            return ExecResult(0, "deadbeef\n", "")
        if "sha256sum" in command and "/workspace/crashes" in command:
            return ExecResult(0, "", "")
        return ExecResult(0, "", "")

    def read_file(self, path, timeout_s=60):
        return load_state()["logs"].get(path, "")

    def list_crash_files(self, timeout_s=60):
        return load_state()["crashes"]

identity = CampaignIdentity(
    run_id="process-resume-001",
    target_hash="target-snapshot",
    harness_hash="harness-snapshot",
    build_binary_sha256="binary-snapshot",
    build_tree_sha256="build-tree-snapshot",
    corpus_hash="initial-corpus",
    seed_corpus_hash="seed-corpus",
    image_digest="sha256:" + "a" * 64,
)
checkpoint_dir = root / "checkpoint"
if mode == "resume":
    prior_checkpoint = json.loads(
        (checkpoint_dir / "longhaul_checkpoint.json").read_text(encoding="utf-8")
    )
    saved_config = prior_checkpoint["execution_config"]
    plan_config = dict(saved_config["plan"])
    plan_config["total_seconds"] = 120
    plan = LonghaulPlan(**plan_config)
    effective_paths = saved_config["effective_paths"]
    binary_name = saved_config["binary_name"]
else:
    plan = LonghaulPlan(
        total_seconds=120,
        chunk_seconds=60,
        jobs=1,
        working_corpus_dir="/workspace/corpus/",
        seed_corpus_dir="/workspace/seed_corpus/",
        crash_dir="/workspace/crashes/",
    )
    effective_paths = {
        "working_corpus_dir": "/workspace/corpus/",
        "seed_corpus_dir": "/workspace/seed_corpus/",
        "crash_dir": "/workspace/crashes/",
    }
    binary_name = "fixture_fuzzer"
campaign = LonghaulCampaign(
    DiskBackedRunner(), binary_name, plan=plan,
    working_corpus_dir=effective_paths["working_corpus_dir"],
    seed_corpus_dir=effective_paths["seed_corpus_dir"],
    crash_dir=effective_paths["crash_dir"],
)
chunks = plan_chunks(plan.total_seconds, plan.chunk_seconds)
results = campaign.run_campaign(
    identity=identity,
    checkpoint_dir=checkpoint_dir,
    chunks=chunks[:1] if mode == "first" else chunks,
    resume=mode == "resume",
)
if mode == "first":
    os._exit(73)
print(json.dumps({"result_indices": [result.index for result in results]}))
'''
    workspace_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ, PYTHONUTF8="1")
    first = subprocess.run(
        [sys.executable, "-c", worker, "first", str(tmp_path)],
        cwd=workspace_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=20,
    )
    assert first.returncode == 73, first.stderr

    resumed = subprocess.run(
        [sys.executable, "-c", worker, "resume", str(tmp_path)],
        cwd=workspace_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=20,
    )
    assert resumed.returncode == 0, resumed.stderr
    assert json.loads(resumed.stdout.strip()) == {"result_indices": [1]}
    state = json.loads((tmp_path / "runner-state.json").read_text(encoding="utf-8"))
    assert state["chunk_indices"] == [0, 1]
    checkpoint = json.loads(
        (tmp_path / "checkpoint" / "longhaul_checkpoint.json").read_text(
            encoding="utf-8",
        )
    )
    assert [chunk["index"] for chunk in checkpoint["chunks"]] == [0, 1]
    assert checkpoint["in_progress_chunk"] is None


def test_formal_task_recovers_completed_longhaul_facts_after_os_process_exit(
    tmp_path: Path,
) -> None:
    """The formal graph terminalizes a sealed partial result without rerunning it."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=45,
        )

    first = run("longhaul_partial_start")
    assert first.returncode == 81, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    while time.time() < float(row[0]):
        time.sleep(min(0.05, max(0.0, float(row[0]) - time.time())))

    resumed = run("longhaul_partial_cli_resume")
    assert resumed.returncode == 3, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    recovery = context.metadata["last_recovery"]
    assert recovery["mode"] == "completed_longhaul_partial_result"
    assert recovery["partial_campaign_terminalized"] is True
    assert recovery["fuzz_agent_run_repeated"] is False
    assert recovery["fuzz_agent_result_adapted"] is True
    assert recovery["longhaul_runner_execution_repeated"] is False
    assert [finding.status.value for finding in context.findings] == ["uncertain"]
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "partial-engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
    assert len((tmp_path / "partial-restore-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines()) == 1
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id, task_id]
    assert (tmp_path / "verification-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [f"candidate-{recovery['run_id']}-partial"]

    manifest = json.loads(
        (tmp_path / "export" / "export_manifest.json").read_text(encoding="utf-8"),
    )
    assert manifest["identity"] == {
        "task_id": task_id,
        "target_id": "process-fixture",
        "run_id": recovery["run_id"],
    }
    exported_context_path = (
        tmp_path / "export" / manifest["files"]["context.json"]["path"]
    )
    exported_context = json.loads(
        exported_context_path.read_text(encoding="utf-8"),
    )
    assert exported_context["task"]["status"] == "failed"
    assert exported_context["reports"][-1]["content"]["limitations"][
        "missing_evidence_ids"
    ] == []


def test_formal_task_resumes_longhaul_campaign_through_fuzz_agent_after_os_exit(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "longhaul_resume_start")
    assert first.returncode == 81, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    while time.time() < float(row[0]):
        time.sleep(min(0.05, max(0.0, float(row[0]) - time.time())))

    resumed = _run_recovery_worker(tmp_path, "longhaul_resume_cli_resume")
    assert resumed.returncode == 0, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    recovery = context.metadata["last_recovery"]
    assert recovery["mode"] == "longhaul_campaign_resume"
    assert recovery["longhaul_campaign_resumed"] is True
    assert recovery["prior_completed_chunks_reexecuted"] is False
    assert recovery["next_uncompleted_chunk_only"] is True
    assert context.metadata["runtime_checkpoint"]["route_history"].count("fuzz") == 1
    assert len(context.reports) == 1
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "partial-engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id, task_id]
    assert not (tmp_path / "partial-restore-calls.txt").exists()
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id, task_id]


def test_pre_execution_recovery_rejects_noninitial_event_sequence(
    tmp_path: Path,
) -> None:
    """A model_policy label alone cannot authorize replay at a later cursor."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "model_policy_bad_sequence_exit")
    assert first.returncode == 76, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    refused = _run_recovery_worker(tmp_path, "resume_bad_sequence_refuse")
    assert refused.returncode == 0, refused.stderr
    payload = json.loads(refused.stdout.strip())
    assert payload["status"] == "failed"
    assert "research_budget_event_sequence_invalid:gap" in payload["error"]
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    assert context.metadata["recovery"]["status"] == "refused"
    assert [
        item.data["stage_sequence"]
        for item in context.evidence
        if item.source == "research.discovery"
    ] == [2]
    assert len([
        item for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "model_policy"
    ]) == 1


def test_formal_task_recovers_completed_initial_episode_after_os_process_exit(
    tmp_path: Path,
) -> None:
    """A sealed initial crash is handed to Verification without replaying Runner."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=45,
        )

    first = run("initial_episode_partial_start")
    assert first.returncode == 82, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    while time.time() < float(row[0]):
        time.sleep(min(0.05, max(0.0, float(row[0]) - time.time())))

    resumed = run("initial_episode_partial_cli_resume")
    assert resumed.returncode == 3, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    recovery = context.metadata["last_recovery"]
    assert recovery["mode"] == "completed_initial_episode_partial_result"
    assert recovery["partial_campaign_terminalized"] is True
    assert recovery["fuzz_agent_run_repeated"] is False
    assert recovery["initial_episode_runner_execution_repeated"] is False
    assert recovery["initial_episode_target_reexecuted"] is False
    assert [finding.status.value for finding in context.findings] == ["uncertain"]
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "initial-engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
    assert len((tmp_path / "initial-restore-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines()) == 1
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id, task_id]
    run_id = recovery["run_id"]
    assert (tmp_path / "verification-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [f"cand-{run_id}-initial-0"]

    manifest = json.loads(
        (tmp_path / "export" / "export_manifest.json").read_text(encoding="utf-8"),
    )
    assert manifest["identity"] == {
        "task_id": task_id,
        "target_id": "process-fixture",
        "run_id": run_id,
    }
    exported_context_path = (
        tmp_path / "export" / manifest["files"]["context.json"]["path"]
    )
    exported_context = json.loads(
        exported_context_path.read_text(encoding="utf-8"),
    )
    assert exported_context["reports"][-1]["content"]["limitations"][
        "missing_evidence_ids"
    ] == []


def test_formal_task_preserves_initial_episode_before_unstarted_decision(
    tmp_path: Path,
) -> None:
    """A persisted next-step decision is safe when no action has started."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=45,
        )

    first = run("initial_episode_unstarted_next_decision")
    assert first.returncode == 82, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    while time.time() < float(row[0]):
        time.sleep(min(0.05, max(0.0, float(row[0]) - time.time())))

    resumed = run("initial_episode_partial_cli_resume")
    assert resumed.returncode == 3, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    recovery = context.metadata["last_recovery"]
    assert recovery["mode"] == "completed_initial_episode_partial_result"
    assert recovery["unstarted_decision_count"] == 1
    assert recovery["initial_episode_runner_execution_repeated"] is False
    assert recovery["initial_episode_target_reexecuted"] is False
    assert [finding.status.value for finding in context.findings] == ["uncertain"]
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "initial-engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
    assert len((tmp_path / "initial-restore-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines()) == 1
    assert (tmp_path / "verification-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [f"cand-{recovery['run_id']}-initial-0"]


def test_formal_task_refuses_initial_episode_recovery_after_artifact_tampering(
    tmp_path: Path,
) -> None:
    """A damaged sealed crash input cannot be promoted after process restart."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=45,
        )

    first = run("initial_episode_partial_start")
    assert first.returncode == 82, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    record_evidence = next(
        item for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "episode_record"
    )
    manifest_path = Path(
        record_evidence.data["artifact_file_refs"][0]["path"],
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    workspace = manifest_path.parent
    input_relative = next(
        item["path"] for item in manifest["files"]
        if item["path"].startswith("crashes/")
    )
    (workspace / input_relative).write_bytes(b"tampered crash input")

    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    while time.time() < float(row[0]):
        time.sleep(min(0.05, max(0.0, float(row[0]) - time.time())))

    resumed = run("initial_episode_partial_cli_resume")
    assert resumed.returncode == 3, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    assert context.metadata["recovery"]["status"] == "refused"
    assert (tmp_path / "initial-engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
    assert not (tmp_path / "initial-restore-calls.txt").exists()
    assert not (tmp_path / "verification-calls.txt").exists()
    assert context.reports


def test_formal_task_refuses_initial_episode_if_later_action_started(
    tmp_path: Path,
) -> None:
    """A later action start makes the sealed initial result non-terminal."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=45,
        )

    first = run("initial_episode_later_action_start")
    assert first.returncode == 82, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    while time.time() < float(row[0]):
        time.sleep(min(0.05, max(0.0, float(row[0]) - time.time())))

    resumed = run("initial_episode_partial_cli_resume")
    assert resumed.returncode == 3, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    assert context.metadata["recovery"]["status"] == "refused"
    assert (tmp_path / "initial-engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
    assert len((tmp_path / "initial-restore-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines()) == 1
    assert not (tmp_path / "verification-calls.txt").exists()


def test_completed_discovery_result_recovers_without_reexecuting_engine(
    tmp_path: Path,
) -> None:
    """A crash after Discovery returns can rebuild AgentResult from durable Evidence."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (source / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return (int)size; }\n",
        encoding="utf-8",
    )
    worker = tmp_path / "worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), mode, str(tmp_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=30,
        )

    first = run("engine_exit")
    assert first.returncode == 74, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    resumed = run("resume_engine_checkpoint")
    assert resumed.returncode == 0, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.metadata["last_recovery"]["mode"] == (
        "completed_discovery_result_receipt"
    )
    assert context.metadata["last_recovery"]["fuzz_engine_execution_repeated"] is False
    assert context.metadata["last_recovery"]["agent_result_reconstructed"] is True
    assert context.metadata["runtime_checkpoint"]["route_history"].count("fuzz") == 1
    assert sum(
        message.message_type is AgentMessageType.FUZZ_RESULT
        for message in context.messages
    ) == 1
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "engine-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
    checkpoint_evidence = [
        item for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "fuzz_result_checkpoint"
    ]
    assert len(checkpoint_evidence) == 1
    saved_reserve = checkpoint_evidence[0].data["result_payload"][
        "result"
    ]["metadata"]["verification_reserve_ms"]
    checkpoint_budget = checkpoint_evidence[0].data["task_budget_snapshot"]
    assert saved_reserve == int(checkpoint_budget["available"] * 1000)
    assert context.metadata["verification_reserve_ms"] < saved_reserve
    agent_receipts = [
        item for item in context.evidence
        if item.source == "agent_runtime.fuzz_result_checkpoint"
    ]
    assert len(agent_receipts) == 1


def test_pre_dispatch_process_exit_restarts_only_unstarted_research_route(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (source / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return (int)size; }\n",
        encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "pre_dispatch_exit")
    assert first.returncode == 75, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    resumed = _run_recovery_worker(tmp_path, "resume_pre_dispatch")
    assert resumed.returncode == 0, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.metadata["last_recovery"]["mode"] == (
        "safe_pre_execution_fuzz_replay"
    )
    assert context.metadata["last_recovery"]["fuzz_agent_restarted_from_entry"] is True
    assert context.metadata["last_recovery"]["fuzz_engine_execution_repeated"] is False
    assert context.metadata["runtime_checkpoint"]["route_history"].count("fuzz") == 1
    assert sum(
        message.message_type is AgentMessageType.FUZZ_REQUEST
        for message in context.messages
    ) == 1
    assert sum(
        message.message_type is AgentMessageType.FUZZ_RESULT
        for message in context.messages
    ) == 1
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]


def test_pre_execution_model_policy_evidence_replays_after_validation(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (source / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return (int)size; }\n",
        encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "model_policy_exit")
    assert first.returncode == 76, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    resumed = _run_recovery_worker(tmp_path, "resume_pre_dispatch")
    assert resumed.returncode == 0, resumed.stderr
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.metadata["last_recovery"]["mode"] == (
        "safe_pre_execution_discovery_replay"
    )
    assert context.metadata["last_recovery"]["fuzz_engine_invocation_repeated"] is True
    assert context.metadata["last_recovery"]["external_action_repeated"] is False
    model_policy_evidence = [
        item for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "model_policy"
    ]
    assert len(model_policy_evidence) == 2
    model_policy_evidence.sort(
        key=lambda item: item.data.get("stage_event_index", 0),
    )
    prior_budget = model_policy_evidence[0].data["task_budget_snapshot"]
    resumed_budget = model_policy_evidence[1].data["task_budget_snapshot"]
    assert resumed_budget["wall_cap"] == prior_budget["wall_cap"]
    assert resumed_budget["available"] < prior_budget["available"]
    assert resumed_budget["resume_state"]["elapsed_before_resume_seconds"] > 0
    assert model_policy_evidence[1].data["stage_event_index"] == 2
    assert [
        item.data["stage_sequence"] for item in model_policy_evidence
    ] == [1, 2]
    from vulnagent.core.checkpoint import validate_research_budget_snapshots

    assert validate_research_budget_snapshots(
        [
            item for item in context.evidence
            if item.source == "research.discovery"
        ],
        context.metadata["task_execution"],
        task_id=task_id,
        verification_reserve_ms=context.metadata.get("verification_reserve_ms"),
    ) == []
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id, task_id]


def test_discovery_after_ingest_still_refuses_pre_execution_replay(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "ingest_exit")
    assert first.returncode == 77, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    refused = _run_recovery_worker(tmp_path, "resume_refuse")
    assert refused.returncode == 0, refused.stderr
    payload = json.loads(refused.stdout.strip())
    assert payload["status"] == "failed"
    assert "Discovery Evidence exists without one consistent completed result receipt" in payload[
        "error"
    ]
    assert payload["resource_recovery"] == {
        "status": "no_orphan", "reason": "verified",
    }
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    assert context.metadata["recovery"]["status"] == "refused"
    assert context.metadata["interrupted_resource_recovery"] == {
        "status": "no_orphan", "reason": "verified",
    }
    risk_summary = context.reports[-1].content["risk_summary"]
    assert risk_summary["termination_reasons"] == [
        payload["error"],
        "runner_resource_recovery:no_orphan:verified",
    ]
    assert "runner_resource_recovery:no_orphan:verified" in risk_summary[
        "headline"
    ]
    assert "runner_resource_recovery:no_orphan:verified" in render_report_html(
        context.reports[-1].content,
    )
    discovery_evidence = [
        item for item in context.evidence
        if item.source == "research.discovery"
    ]
    assert [item.data.get("stage") for item in discovery_evidence] == [
        "model_policy",
        "source_tree_identity",
        "ingest",
    ]
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]


def test_live_runner_keeps_recovery_waitable_instead_of_finalizing_task(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "ingest_exit")
    assert first.returncode == 77, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    active = _run_recovery_worker(tmp_path, "resume_active_runner")
    assert active.returncode == 0, active.stderr
    payload = json.loads(active.stdout.strip())
    assert payload["status"] not in {"failed", "completed"}, payload
    assert "prior Fuzz runner is still active" in payload["error"]
    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.metadata["interrupted_resource_recovery"] == {
        "status": "active", "reason": "launcher_process_still_alive",
    }
    assert not context.reports
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]


def test_completed_verification_result_recovers_without_replaying_verifier(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "verification_start")
    assert first.returncode == 79, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    resumed = _run_recovery_worker(tmp_path, "verification_resume")
    assert resumed.returncode == 0, resumed.stderr
    payload = json.loads(resumed.stdout.strip())
    assert payload["status"] == "completed"
    assert payload["recovery"]["mode"] == "completed_verification_result_receipt"
    assert payload["recovery"]["recovered_agent"] == "verification"
    assert payload["recovery"]["verifier_execution_repeated"] is False
    assert payload["verification_results"] == 1
    assert payload["finding_statuses"] == ["uncertain"]
    assert payload["missing_evidence_ids"] == []
    assert (tmp_path / "verification-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == ["candidate-process-verification"]
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]

    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.findings[0].status is VulnerabilityStatus.UNCERTAIN
    assert context.reports[-1].content["limitations"]["missing_evidence_ids"] == []


def test_incomplete_verification_without_receipt_fails_closed_without_replay(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "verification_no_receipt_start")
    assert first.returncode == 80, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    refused = _run_recovery_worker(tmp_path, "verification_cli_refuse")
    assert refused.returncode == 3, refused.stderr
    manifest = json.loads(
        (tmp_path / "export" / "export_manifest.json").read_text(encoding="utf-8"),
    )
    task_path = tmp_path / "export" / manifest["files"]["task.json"]["path"]
    context_path = tmp_path / "export" / manifest["files"]["context.json"]["path"]
    exported_task = json.loads(task_path.read_text(encoding="utf-8"))
    exported_context = json.loads(context_path.read_text(encoding="utf-8"))
    assert exported_task["status"] == "failed"
    assert exported_context["metadata"]["recovery"]["status"] == "refused"
    assert exported_context["reports"]
    assert (tmp_path / "verification-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == ["candidate-process-verification"]
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]

    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "failed"
    assert context.metadata["recovery"]["status"] == "refused"
    assert context.reports


def test_verification_receipt_recovers_through_formal_cli_and_exports_same_task(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )

    first = _run_recovery_worker(tmp_path, "verification_start")
    assert first.returncode == 79, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        row = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert row is not None
    expiry = float(row[0])
    while time.time() < expiry:
        time.sleep(min(0.05, max(0.0, expiry - time.time())))

    resumed = _run_recovery_worker(tmp_path, "verification_cli_resume")
    assert resumed.returncode == 0, resumed.stderr
    manifest = json.loads(
        (tmp_path / "export" / "export_manifest.json").read_text(encoding="utf-8"),
    )
    task_path = tmp_path / "export" / manifest["files"]["task.json"]["path"]
    context_path = tmp_path / "export" / manifest["files"]["context.json"]["path"]
    exported_task = json.loads(task_path.read_text(encoding="utf-8"))
    exported_context = json.loads(context_path.read_text(encoding="utf-8"))
    assert exported_task["task_id"] == task_id
    assert exported_task["status"] == "completed"
    assert exported_context["task"]["task_id"] == task_id
    assert exported_context["verifications"][0]["status"] == "uncertain"
    assert exported_context["reports"][-1]["content"]["limitations"][
        "missing_evidence_ids"
    ] == []
    assert (tmp_path / "verification-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == ["candidate-process-verification"]
    assert (tmp_path / "fuzz-calls.txt").read_text(
        encoding="utf-8",
    ).splitlines() == [task_id]
