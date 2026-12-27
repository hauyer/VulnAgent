"""Formal research Task coverage for the Harness pair gate.

The service graph is real; source, build, coverage and fuzz observations are
synthetic adapters. This proves task-to-report wiring without Docker, targets
outside the fixture, a remote model, or course benchmarks.
"""
from __future__ import annotations

import json
import hashlib
import re
from pathlib import Path

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.bootstrap import build_research_application
from vulnagent.core.checkpoint import validate_evidence_artifact_identities
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    FuzzRequest,
    FuzzResult,
    Target,
    TargetType,
    TaskStatus,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.mock import MockLLM
from vulnagent.settings import Settings
from vulnagent.utils.research_operation import record_runner_invocation
from vulnagent.verification.replay_verifier import ReplayVerifier


class HarnessPairLLM(BaseLLM):
    """Return a valid baseline Harness, then a bounded input-shaping edit."""

    def __init__(self) -> None:
        self.improvement_calls = 0

    async def generate(self, prompt: str, **kwargs) -> str:
        if "statically reachable but not observed" in prompt:
            self.improvement_calls += 1
        extra_call = (
            "    if (size > 1) x_parse(NULL, data + 1, (int)(size - 1));\n"
            if "statically reachable but not observed" in prompt else ""
        )
        return (
            "#include <stddef.h>\n#include <stdint.h>\n"
            "#include \"libx.h\"\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
            f"{extra_call}"
            "    x_parse(NULL, data, (int)size);\n"
            "    return 0;\n"
            "}\n"
        )


class PairedCoverageRunner:
    """Replace all container I/O while preserving the production commands."""

    def __init__(
        self,
        workspace: Path,
        *,
        coverage_gain: bool = True,
        candidate_build_fails: bool = False,
        coverage_status: str = "ok",
    ) -> None:
        self.workspace = Path(workspace)
        self.coverage_gain = coverage_gain
        self.candidate_build_fails = candidate_build_fails
        self.coverage_status = coverage_status
        self.commands: list[str] = []
        self.build_calls = 0
        self.pair_corpus_observations: list[dict[str, object]] = []

    def checkpoint_identity(self) -> dict:
        return {
            "adapter": "synthetic-container/1",
            "image": "synthetic@sha256:" + "ab" * 32,
            "cpus": 2.0,
            "memory": "2g",
            "pids_limit": 256,
            "host_workspace": str(self.workspace),
        }

    def run_shell(self, command: str, timeout_s: float = 3600) -> ExecResult:
        self.commands.append(command)
        command_hash = hashlib.sha256(
            command.encode("utf-8", errors="replace")
        ).hexdigest()
        record_runner_invocation(
            runner="paired-coverage-test-runner",
            image="synthetic-container/1",
            container_name="synthetic-harness-pair",
            timeout_seconds=float(timeout_s),
            inner_command_sha256=command_hash,
            runner_argv_sha256=command_hash,
        )
        if command == "sh /workspace/harness/build.sh":
            self.build_calls += 1
            if self.candidate_build_fails and self.build_calls >= 2:
                return ExecResult(1, "", "synthetic candidate build failure\n")
            build_dir = self.workspace / "build"
            build_dir.mkdir(parents=True, exist_ok=True)
            (build_dir / "libx_fuzzer").write_bytes(
                f"synthetic-build-{self.build_calls}".encode())
            return ExecResult(0, "BUILD_OK\n", "")
        if command == "sh /workspace/harness/build_cov.sh":
            return ExecResult(0, "COVERAGE_BUILD_OK\n", "")
        if "cov_sets.json" in command or "llvm-cov-18 export" in command:
            return ExecResult(0, self._coverage_json(command), "")
        if command.startswith("sha256sum /workspace/build/"):
            digest = "ab" * 32 if self.build_calls < 2 else "ef" * 32
            return ExecResult(0, f"{digest}  /workspace/build/libx_fuzzer\n", "")
        if "-runs=1 -max_len=4096" in command:
            return ExecResult(
                0, "DONE cov: 20 ft: 60 exec/s: 100\n"
                   "stat::number_of_executed_units: 1\n", "")
        if "round_0.log" in command:
            pair_match = re.search(
                r"/workspace/harness_pairs/([a-f0-9]+)/(?P<role>baseline|candidate)",
                command,
            )
            if pair_match:
                pair_id = pair_match.group(1)
                role = pair_match.group("role")
                pair_root = self.workspace / "harness_pairs" / pair_id
                selected = pair_root / role
                sibling = pair_root / ("candidate" if role == "baseline" else "baseline")
                marker = f"{role}-derived-input"
                sibling_marker = (
                    "baseline-derived-input" if role == "candidate"
                    else "candidate-derived-input"
                )
                self.pair_corpus_observations.append({
                    "role": role,
                    "own_marker_present_before": (selected / marker).exists(),
                    "sibling_marker_present": (sibling / sibling_marker).exists(),
                })
                (selected / marker).write_bytes(f"derived by {role}".encode())
            rounds = self.workspace / "rounds"
            rounds.mkdir(parents=True, exist_ok=True)
            (rounds / "round_0.log").write_text(
                "DONE cov: 20 ft: 60 exec/s: 100\n"
                "stat::number_of_executed_units: 12\n", encoding="utf-8")
            return ExecResult(0, "round_0_exit=0\n", "")
        if command.startswith("test -"):
            return ExecResult(0, "", "")
        return ExecResult(0, "", "")

    def _coverage_json(self, command: str) -> str:
        identity: dict[str, str] = {}
        for key, field in (
            ("BUILD_SHA", "build_hash"), ("SOURCE_SHA", "source_hash"),
            ("HARNESS_SHA", "harness_hash"), ("CORPUS_ID", "corpus_id"),
            ("CORPUS_SHA", "corpus_hash"), ("MEASUREMENT_ID", "measurement_id"),
        ):
            match = re.search(rf"\b{key}=([a-f0-9]+)", command)
            if match:
                identity[field] = match.group(1)
        candidate = self.build_calls >= 2
        observed = ["src.libx.x_parse"] if candidate and self.coverage_gain else []
        detail = [
            {"name": name, "filename": "/workspace/src/src/libx.c"}
            for name in observed
        ]
        identity.update({
            "binary_hash": "ef" * 32 if candidate else "ab" * 32,
            "profile_hash": "cd" * 32,
            "profraw_hash": "12" * 32,
        })
        return json.dumps({
            "status": self.coverage_status,
            **({"reason": "synthetic coverage provider unavailable"}
               if self.coverage_status != "ok" else {}),
            "instrumented": ["src.libx.x_parse"],
            "reachable": ["src.libx.x_parse"],
            "observed": observed,
            "observed_detail": detail,
            "identity": identity,
            "metrics": {
                "functions": {"percent": 100.0 if candidate else 0.0},
                "regions": {"percent": 100.0 if candidate else 0.0},
                "lines": {"percent": 100.0 if candidate else 0.0},
            },
        })

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        folder = self.workspace / "crashes"
        return sorted(path.name for path in folder.glob("crash-*"))

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        local = self.workspace / path.removeprefix("/workspace/")
        return local.read_text(encoding="utf-8") if local.is_file() else ""


async def _run_formal_pair_task(
    tmp_path: Path,
    *,
    runner_options: dict[str, object] | None = None,
    time_budget_seconds: int = 5000,
):
    source = tmp_path / "authorized-parser"
    (source / "include").mkdir(parents=True)
    (source / "src").mkdir()
    (source / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, int size);\n",
        encoding="utf-8",
    )
    (source / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "typedef struct x_ctx x_ctx;\nstruct x_ctx { int unused; };\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, int size) {\n"
        "  uint8_t dst[8]; if (size > 0) memcpy(dst, data, (size_t)size);\n"
        "  return 0;\n}\n"
        "x_ctx *x_open(const uint8_t *data, size_t size) {\n"
        "  x_parse(NULL, data, (int)size); return NULL;\n}\n",
        encoding="utf-8",
    )
    (source / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    runners: list[PairedCoverageRunner] = []

    def runner_factory(workspace: Path, image: str) -> PairedCoverageRunner:
        runner = PairedCoverageRunner(workspace, **(runner_options or {}))
        runners.append(runner)
        return runner

    discovery_llm = HarnessPairLLM()
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "research-runs",
        fallback=MockFuzzEngine(),
        runner_factory=runner_factory,
        llm=discovery_llm,
    )
    settings = Settings(
        _env_file=None,
        vulnagent_profile="research",
        llm_provider="mock",
        storage_backend="memory",
        binary_reverse_enabled=False,
    )
    app = build_research_application(
        settings=settings,
        discovery_engine=engine,
    )
    task = app.task_manager.create_task(Target(
        target_id="target-harness-pair",
        path=str(source),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "research",
            "execute": True,
            "local_authorized": True,
            "fuzz_authorized": True,
            "dynamic_validation": True,
            "generate_harness": True,
            "rounds": [10],
            "time_budget_seconds": time_budget_seconds,
            "longhaul_threshold": 10000,
        },
    ))

    context = await app.orchestrator.run(task.task_id)
    return app, task, context, runners


@pytest.mark.asyncio
async def test_formal_task_routes_harness_pair_into_shared_report(tmp_path):
    app, task, context, runners = await _run_formal_pair_task(tmp_path)

    assert context.task.status is TaskStatus.COMPLETED
    assert len(runners) == 1
    episode_records = [
        item for item in app.evidence_store.list_by_task(task.task_id)
        if item.data.get("stage") == "episode_record"
    ]
    assert episode_records
    assert any(item.data.get("kind") == "initial" for item in episode_records)
    for item in episode_records:
        assert validate_evidence_artifact_identities([item]) == []
        ref = item.data["artifact_file_refs"][0]
        manifest = json.loads(Path(ref["path"]).read_text(encoding="utf-8"))
        assert manifest["task_id"] == task.task_id
        assert manifest["run_id"] == item.data["run_id"]
        assert manifest["target_id"] == task.target.target_id
        assert manifest["episode_record"]["episode_id"] == item.data["episode_id"]
        assert manifest["episode_observation"]["round_count"] >= 1
    pair_paths = list((tmp_path / "research-runs").rglob("pair_manifest.json"))
    assert len(pair_paths) == 1
    pair = json.loads(pair_paths[0].read_text(encoding="utf-8"))
    assert pair["decision"] == {"status": "accepted", "reason": "accepted"}
    assert pair["task_id"] == task.task_id
    assert pair["trials"]["candidate_smoke"]["status"] == "smoke_ok"
    assert pair["comparison"]["gained_target_functions"] == ["src.libx.x_parse"]
    assert runners[0].pair_corpus_observations == [
        {
            "role": "baseline",
            "own_marker_present_before": False,
            "sibling_marker_present": False,
        },
        {
            "role": "candidate",
            "own_marker_present_before": False,
            "sibling_marker_present": True,
        },
    ]
    active_corpus = runners[0].workspace / "corpus"
    assert not (active_corpus / "baseline-derived-input").exists()
    assert (active_corpus / "candidate-derived-input").is_file()
    campaign_summary = json.loads(
        (pair_paths[0].parents[2] / "campaign_summary.json").read_text(
            encoding="utf-8"))
    assert len(campaign_summary["turn_events"]) == 1
    assert campaign_summary["turn_events"][0]["action"] == "targeted_probe"
    assert campaign_summary["turn_events"][-1]["action_status"] == (
        "skipped_unsupported_constraint")
    turn_evidence = [
        item for item in app.evidence_store.list_by_task(task.task_id)
        if item.data.get("stage") in {
            "research_turn_decision", "research_turn_action_started",
            "research_turn_observation",
        }
    ]
    assert len(turn_evidence) >= 12
    events_by_operation: dict[str, dict[str, object]] = {}
    for item in turn_evidence:
        events_by_operation.setdefault(item.data["operation_id"], {})[
            item.data["stage"]
        ] = item
    assert len(events_by_operation) >= 4
    operation_by_action = {
        events["research_turn_decision"].data["requested_action"]: events
        for events in events_by_operation.values()
    }
    assert {
        "harness_smoke", "initial_episode", "targeted_probe", "improve_harness",
    } <= set(operation_by_action)
    probe_events = operation_by_action["targeted_probe"]
    probe_decision = probe_events["research_turn_decision"]
    probe_start = probe_events["research_turn_action_started"]
    probe_observation = probe_events["research_turn_observation"]
    assert probe_decision.data["action"] == "targeted_probe"
    assert probe_start.data["requested_action"] == "targeted_probe"
    assert probe_start.data["decision_evidence_id"] == probe_decision.evidence_id
    assert probe_observation.data["decision_evidence_id"] == probe_decision.evidence_id
    assert probe_observation.data["actual_action_status"] == "unknown"

    fuzz_messages = [
        message for message in context.messages
        if message.message_type == "fuzz_result"
    ]
    assert len(fuzz_messages) == 1
    stages = fuzz_messages[0].payload["metadata"]["stages"]
    assert stages["harness_coverage_improvement"]["accepted"] is True
    assert stages["harness_coverage_improvement"]["pair_id"] == pair["pair_id"]
    report = context.reports[-1].content
    assert report["limitations"]["missing_evidence_ids"] == []
    activity = report["research_activity"]
    assert activity["operation_count"] >= 4
    operations_by_action = {
        operation["requested_action"]: operation
        for operation in activity["operations"]
    }
    assert operations_by_action["targeted_probe"]["state"] == "observed"
    assert operations_by_action["targeted_probe"]["actual_action"] is None
    assert operations_by_action["targeted_probe"]["actual_action_status"] == "unknown"
    assert operations_by_action["initial_episode"]["state"] == "observed"
    assert operations_by_action["initial_episode"]["result_evidence_status"] == "verified"
    assert operations_by_action["harness_smoke"]["state"] == "observed"
    assert operations_by_action["harness_smoke"]["result_evidence_status"] == "verified"
    paired_runner_operations = [
        operation for operation in activity["operations"]
        if operation["requested_action"] in {
            "build_identity_probe", "toolchain_identity_probe",
            "harness_build", "harness_smoke",
        }
    ]
    paired_actions = {operation["requested_action"] for operation in paired_runner_operations}
    assert {
        "build_identity_probe", "toolchain_identity_probe",
        "harness_build", "harness_smoke",
    } <= paired_actions
    assert all(operation["state"] == "observed" for operation in paired_runner_operations)
    assert all(
        operation["result_evidence_status"] == "verified"
        for operation in paired_runner_operations
    )
    binary_identity_results = [
        item for item in app.evidence_store.list_by_task(task.task_id)
        if item.data.get("stage") == "build_identity_probe_result"
    ]
    assert binary_identity_results
    assert all(
        re.fullmatch(r"[0-9a-f]{64}", str(item.data.get("binary_sha256") or ""))
        for item in binary_identity_results
    )
    candidate_smoke_results = [
        item for item in app.evidence_store.list_by_task(task.task_id)
        if item.data.get("stage") == "harness_smoke_result"
        and item.data.get("requested_action") == "harness_smoke"
    ]
    assert any(
        item.data.get("status") == "smoke_ok"
        and item.data.get("executed_units", 0) > 0
        for item in candidate_smoke_results
    )
    persisted = app.context_repository.get_context(task.task_id)
    assert persisted is not None
    initial_improvement = operations_by_action["improve_harness"]
    assert initial_improvement["state"] == "observed"
    assert initial_improvement["result_evidence_status"] == "verified"
    assert initial_improvement["actual_action"]["call_count"] > 0

    result_evidence = next(
        item for item in persisted.evidence
        if item.evidence_id == initial_improvement["result_evidence_id"]
    )
    assert result_evidence.data["stage"] == "harness_coverage_improvement"
    assert result_evidence.data["operation_id"] == initial_improvement["operation_id"]
    assert result_evidence.data["decision_evidence_id"] == (
        initial_improvement["evidence_ids"]["decision"][0]
    )
    assert result_evidence.data["throughput"]["status"] == "measured"
    assert result_evidence.data["throughput"]["passes_gate"] is True
    improvement_call = next(
        item for item in persisted.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") == "harness_improvement"
    )
    improvement_call_record = json.loads(
        Path(improvement_call.artifact_path).read_text(encoding="utf-8")
    )
    assert improvement_call_record["downstream_consumer"] == (
        "harness_coverage_improvement_pair"
    )
    assert "prompt" not in improvement_call_record
    assert "response" not in improvement_call_record
    assert any(
        item.data.get("stage") == "model_call_consumed"
        and improvement_call_record["call_id"]
        in item.data.get("call_ids", [])
        and item.data["consumer_status"] == "accepted"
        for item in persisted.evidence
    )
    assert any(
        item["call_id"] == improvement_call_record["call_id"]
        for item in stages["harness_coverage_improvement"]["model_call_refs"]
    )
    assert pair["comparison"]["throughput"][
        "candidate_to_baseline_ratio"
    ] >= 0.8
    assert any(
        str(evidence.data.get("stage", "")).startswith("coverage_")
        for evidence in persisted.evidence
    )


@pytest.mark.asyncio
async def test_candidate_build_failure_is_reported_through_formal_task(tmp_path):
    app, task, context, runners = await _run_formal_pair_task(
        tmp_path, runner_options={"candidate_build_fails": True},
    )

    assert context.task.status is TaskStatus.COMPLETED
    assert len(runners) == 1
    pair_paths = list((tmp_path / "research-runs").rglob("pair_manifest.json"))
    assert len(pair_paths) == 1
    pair = json.loads(pair_paths[0].read_text(encoding="utf-8"))
    assert pair["decision"] == {"status": "rejected", "reason": "build_failed"}
    assert pair["trials"]["baseline"]["status"] == "completed"
    assert "candidate_smoke" not in pair["trials"]
    assert not any("candidate-smoke" in command for command in runners[0].commands)

    improvement_evidence = [
        item for item in app.evidence_store.list_by_task(task.task_id)
        if item.data.get("stage") == "harness_coverage_improvement"
    ]
    assert len(improvement_evidence) == 1
    assert improvement_evidence[0].data["reason"] == "build_failed"
    report = context.reports[-1].content
    failed_improvement_operation = next(
        operation for operation in report["research_activity"]["operations"]
        if operation["requested_action"] == "improve_harness"
    )
    assert failed_improvement_operation["state"] == "observed"
    assert failed_improvement_operation["result_evidence_status"] == "verified"
    assert failed_improvement_operation["result_evidence_id"] == (
        improvement_evidence[0].evidence_id
    )
    fuzz_messages = [
        message for message in context.messages
        if message.message_type == "fuzz_result"
    ]
    assert len(fuzz_messages) == 1
    assert fuzz_messages[0].payload["metadata"]["stages"][
        "harness_coverage_improvement"]["reason"] == "build_failed"
    assert report["limitations"]["missing_evidence_ids"] == []


@pytest.mark.asyncio
async def test_exact_cross_task_memory_skips_only_repeated_harness_pair(
    tmp_path, monkeypatch,
):
    import vulnagent.automation.discovery as discovery_module

    monkeypatch.setattr(
        discovery_module, "collect_image_digest",
        lambda _image: "sha256:" + "cd" * 32,
    )
    source = tmp_path / "authorized-parser"
    (source / "include").mkdir(parents=True)
    (source / "src").mkdir()
    (source / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, int size);\n",
        encoding="utf-8",
    )
    (source / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "typedef struct x_ctx x_ctx;\nstruct x_ctx { int unused; };\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, int size) {\n"
        "  uint8_t dst[8]; if (size > 0) memcpy(dst, data, (size_t)size);\n"
        "  return 0;\n}\n",
        encoding="utf-8",
    )
    (source / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    runners: list[PairedCoverageRunner] = []

    def runner_factory(workspace: Path, _image: str) -> PairedCoverageRunner:
        runner = PairedCoverageRunner(workspace, coverage_gain=False)
        runners.append(runner)
        return runner

    harness_llm = HarnessPairLLM()
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "research-runs",
        fallback=MockFuzzEngine(),
        runner_factory=runner_factory,
        llm=harness_llm,
    )
    settings = Settings(
        _env_file=None,
        vulnagent_profile="research",
        llm_provider="mock",
        storage_backend="memory",
        binary_reverse_enabled=False,
    )
    app = build_research_application(
        settings=settings, discovery_engine=engine,
    )

    contexts = []
    tasks = []
    for _ in range(2):
        task = app.task_manager.create_task(Target(
            target_id="target-cross-task-memory",
            path=str(source),
            target_type=TargetType.PROJECT,
            metadata={
                "analysis_mode": "research",
                "execute": True,
                "local_authorized": True,
                "fuzz_authorized": True,
                "dynamic_validation": True,
                "generate_harness": True,
                "rounds": [10],
                "time_budget_seconds": 5000,
                "longhaul_threshold": 10000,
            },
        ))
        tasks.append(task)
        contexts.append(await app.orchestrator.run(task.task_id))

    assert len(runners) == 2
    pairs = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in (tmp_path / "research-runs").rglob("pair_manifest.json")
    ]
    first_pair = next(
        pair for pair in pairs
        if pair["task_id"] == tasks[0].task_id
        and pair["decision"].get("reason") == "no_net_target_coverage_gain"
    )
    second_pair = next(
        pair for pair in pairs
        if pair["task_id"] == tasks[1].task_id
        and pair["decision"].get("reason") == "reused_exact_negative_memory"
    )
    assert sum(pair["task_id"] == tasks[0].task_id for pair in pairs) == 1
    assert sum(pair["task_id"] == tasks[1].task_id for pair in pairs) == 1
    assert first_pair["decision"] == {
        "status": "rejected", "reason": "no_net_target_coverage_gain",
    }
    memory_items = [
        item for item in app.evidence_store.list_by_task(tasks[0].task_id)
        if item.source == "research.memory"
    ]
    assert len(memory_items) == 1
    assert memory_items[0].data["research_memory"]["outcome"] == (
        "no_net_target_coverage_gain"
    )
    assert second_pair["decision"]["status"] == "skipped"
    assert second_pair["decision"]["reason"] == "reused_exact_negative_memory"
    assert second_pair["research_memory"]["source_evidence_id"] == (
        memory_items[0].evidence_id
    )
    assert second_pair["trials"]["baseline"]["status"] == "not_run_exact_memory"
    assert runners[0].build_calls == 2
    assert runners[1].build_calls == 1
    assert second_pair["research_memory"]["candidate_source_status"] == (
        "reused_cached_candidate"
    )
    assert harness_llm.improvement_calls == 1
    second_pair_path = next(
        path for path in (tmp_path / "research-runs").rglob("pair_manifest.json")
        if json.loads(path.read_text(encoding="utf-8"))["pair_id"]
        == second_pair["pair_id"]
    )
    second_summary = json.loads(
        (second_pair_path.parents[2] / "campaign_summary.json").read_text(
            encoding="utf-8")
    )
    assert second_summary["summary"]["skipped_by_negative_memory"] == 1
    assert contexts[1].reports[-1].content["limitations"]["missing_evidence_ids"] == []
    turn_decisions = [
        item.data for item in app.evidence_store.list_by_task(tasks[1].task_id)
        if item.data.get("stage") == "turn_decision"
    ]
    assert len(turn_decisions) == 1
    memory_policy_steps = [
        step for step in turn_decisions[0]["steps"]
        if "decision_memory" in step.get("facts", {})
    ]
    assert len(memory_policy_steps) == 1
    memory_reference = memory_policy_steps[0]["facts"]["decision_memory"]
    assert memory_reference["evidence_id"] == memory_items[0].evidence_id
    assert memory_reference["source_task_id"] == tasks[0].task_id
    assert memory_reference["scope"] == (
        "exact measured Harness pair only; not evidence of absence"
    )
    assert "keep the hypothesis unresolved" in memory_policy_steps[0]["reason"]
    second_turn_events = [
        item for item in app.evidence_store.list_by_task(tasks[1].task_id)
        if item.data.get("stage") in {
            "research_turn_decision", "research_turn_action_started",
            "research_turn_observation",
        }
    ]
    memory_decisions = [
        item for item in second_turn_events
        if item.data.get("stage") == "research_turn_decision"
        and item.data.get("memory_advice")
    ]
    assert len(memory_decisions) == 1
    assert memory_decisions[0].data["memory_advice"]["evidence_id"] == (
        memory_items[0].evidence_id
    )
    initial_episode_events = [
        item for item in second_turn_events
        if item.data.get("requested_action") == "initial_episode"
    ]
    assert [item.data["stage"] for item in initial_episode_events] == [
        "research_turn_decision", "research_turn_action_started",
        "research_turn_observation",
    ]

class PartialCrashFailureEngine:
    """Return one durable earlier-chunk crash and an unknown later outcome."""

    async def run(self, request: FuzzRequest) -> FuzzResult:
        run_id = str(request.metadata["task_run_id"])
        evidence = Evidence(
            evidence_id="ev-formal-partial-crash",
            task_id=request.task_id,
            evidence_type=EvidenceType.CRASH_LOG,
            source="controlled_fuzzer",
            description="Crash from a completed fuzz chunk",
            data={"run_id": run_id, "chunk": 0},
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
                "failed": True,
                "reason": "later chunk outcome unknown",
                "crash_candidates": [{
                    "vulnerability_id": "candidate-formal-partial",
                    "title": "Observed parser crash",
                    "evidence_ids": [evidence.evidence_id],
                    "location": {"file_path": "src/parser.c", "line_start": 12},
                    "metadata": {"run_id": run_id, "chunk": 0},
                }],
            },
        )


class PartialCrashVerifier:
    """Keep the partial observation uncertain pending independent replay."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        self.seen.append(candidate.vulnerability_id)
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.0,
            rationale="Partial fuzz execution requires an independent replay.",
            evidence_ids=[item.evidence_id for item in context.evidence],
        )


@pytest.mark.asyncio
async def test_formal_partial_fuzz_failure_verifies_durable_candidate_before_failed_report(
    tmp_path: Path,
) -> None:
    source = tmp_path / "authorized-parser"
    source.mkdir()
    verifier = PartialCrashVerifier()
    app = build_research_application(
        settings=Settings(
            _env_file=None,
            vulnagent_profile="research",
            llm_provider="mock",
            storage_backend="memory",
            binary_reverse_enabled=False,
        ),
        llm=MockLLM(),
        discovery_engine=PartialCrashFailureEngine(),
        verifier=verifier,
    )
    task = app.task_manager.create_task(Target(
        target_id="target-partial-fuzz-failure",
        path=str(source),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "research",
            "execute": True,
            "local_authorized": True,
            "fuzz_authorized": True,
            "dynamic_validation": True,
            "time_budget_seconds": 120,
            "longhaul_threshold": 10000,
        },
    ))

    context = await app.orchestrator.run(task.task_id)

    assert context.task.status is TaskStatus.FAILED
    assert verifier.seen == ["candidate-formal-partial"]
    assert len(context.findings) == 1
    candidate = context.findings[0]
    assert candidate.status is VulnerabilityStatus.UNCERTAIN
    assert candidate.evidence_ids
    assert all(
        evidence_id in {item.evidence_id for item in context.evidence}
        for evidence_id in candidate.evidence_ids
    )
    assert context.reports
    report = context.reports[-1].content
    assert report["task"]["status"] == "failed"
    assert report["limitations"]["missing_evidence_ids"] == []
