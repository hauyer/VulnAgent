"""OS-process recovery of the formal Discovery Longhaul Campaign path.

The default test uses a synthetic Runner. An opt-in test uses an existing local
Docker image and a harmless generated C target; it never pulls images.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

import pytest

from vulnagent.storage.sqlite import SQLiteRepository


_WORKER = r'''
import asyncio
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

repo, mode, root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
use_docker = mode.startswith("docker_")
sys.path.insert(0, str(repo / "src"))
sys.path.insert(0, str(repo / "tests" / "unit"))

from test_discovery_closed_loop import FakeLLM, FakeRunner
from vulnagent.automation import discovery as discovery_module
from vulnagent.automation.episode_runner import ExecResult, SubprocessDockerRunner
from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.cli import run_pipeline
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import Target, TargetType
from vulnagent.core.checkpoint import _application_code_tree_hash
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.settings import Settings
from vulnagent.storage.sqlite import SQLiteRepository
from vulnagent.verification.project_replay import ProjectReplayVerifier


class ProcessRunner(FakeRunner):
    """Deterministic target-side substitute with durable action accounting."""

    def recover_orphaned_resources(self):
        return "no_orphan"

    def run_shell(self, inner_cmd, timeout_s=3600):
        if inner_cmd.startswith("find /workspace/corpus -type f -print0"):
            return ExecResult(0, "b" * 64 + "\n", "")
        result = super().run_shell(inner_cmd, timeout_s=timeout_s)
        if inner_cmd == "sh /workspace/harness/build.sh" and result.returncode == 0:
            binary = self.ws / "build" / "target_fuzzer"
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.write_bytes(b"synthetic resumable fuzz binary\n")
        match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
        if match:
            with (root / "chunk-executions.txt").open("a", encoding="utf-8") as stream:
                stream.write(match.group(1) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        return result


def runner_factory(workspace, _image):
    if use_docker:
        return SubprocessDockerRunner(workspace, image="research-base:m1")
    return ProcessRunner(workspace, crashes_per_round={0: []})


workspace_root = root / "workspaces"
settings = Settings(
    vulnagent_profile="research", storage_backend="sqlite",
    sqlite_path=str(root / "tasks.db"),
    research_workspace_root=str(workspace_root),
    research_memo_path=str(root / "memo.db"),
    research_assistant_enabled=False, research_critic_enabled=False,
    research_fact_enabled=False, llm_provider="mock", reasoner_provider="mock",
)
engine = AutomationDiscoveryEngine(
    workspace_root=workspace_root,
    fallback=MockFuzzEngine(), llm=FakeLLM(),
    runner_factory=runner_factory,
)
# This integration exercise is deliberately offline apart from the local Docker
# daemon: upstream advisory lookups are not part of the test's research scope.
discovery_module._osv_http_post = lambda *args, **kwargs: (_ for _ in ()).throw(
    RuntimeError("network lookup disabled in local synthetic integration")
)
if use_docker:
    original_run_shell = SubprocessDockerRunner.run_shell
    def record_docker_chunk(self, inner_cmd, timeout_s=3600):
        match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
        if match:
            with (root / "chunk-executions.txt").open("a", encoding="utf-8") as stream:
                stream.write(match.group(1) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            if mode in {"docker_active_start", "docker_cancel_active"}:
                active_chunk = root / "active-chunk.txt"
                active_chunk.write_text(match.group(1), encoding="ascii")
                with active_chunk.open("r+b") as stream:
                    os.fsync(stream.fileno())
        return original_run_shell(self, inner_cmd, timeout_s=timeout_s)
    SubprocessDockerRunner.run_shell = record_docker_chunk
else:
    discovery_module.collect_image_digest = lambda _image: "sha256:" + "a" * 64
services = build_research_application(
    settings=settings, llm=FakeLLM(), discovery_engine=engine,
    verifier=(ProjectReplayVerifier(
        artifact_root=workspace_root,
        work_root=root / "independent_verify",
    ) if mode in {"docker_vuln", "docker_longhaul_vuln"} else None),
)

original_acquire = SQLiteRepository.acquire_task_lease
def short_test_lease(self, task_id, owner_id, *, lease_seconds=300.0):
    duration = 3600.0 if use_docker else 0.25
    return original_acquire(self, task_id, owner_id, lease_seconds=duration)
SQLiteRepository.acquire_task_lease = short_test_lease


async def start_task():
    # Keep the runtime checkpoint's source identity tied to this exact
    # checkout before the process is deliberately terminated.
    _application_code_tree_hash()
    target = Target(
        target_id="synthetic-longhaul-process-recovery",
        path=str(root / "target"), target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "research", "execute": True,
            "local_authorized": True, "fuzz_authorized": True,
            "dynamic_validation": True, "generate_harness": True,
            "time_budget_seconds": 600, "rounds": [1],
            "longhaul_threshold": 10_000 if mode == "docker_vuln" else 1,
            "research_random_seed": 23,
            "chunk_seconds": 60 if mode in {
                "docker_active_start", "docker_cancel_active",
            } else 1,
            "fork_jobs": 1, "image": "research-base:m1",
            **({"fixed_source_path": str(root / "fixed_target")}
               if mode in {"docker_vuln", "docker_longhaul_vuln"} else {}),
            **({
                "legal_samples": [{
                    "path": str(root / "target" / "tests" / "data" / "legal.txt"),
                    "expected_behavior": "libFuzzer exits cleanly on a non-crashing input",
                    "oracle": {"oracle_type": "exit_code", "allowed_codes": [0]},
                    "required": True,
                }],
                "behavior_oracles": [
                    {"oracle_type": "exit_code", "allowed_codes": [0]},
                ],
            } if mode in {"docker_vuln", "docker_longhaul_vuln"} else {}),
        },
    )
    task = services.task_manager.create_task(target)
    (root / "task-id.txt").write_text(task.task_id, encoding="utf-8")
    with (root / "task-id.txt").open("r+b") as stream:
        os.fsync(stream.fileno())
    original_persist = discovery_module.persist_task_progress
    def exit_after_sealed_chunk(evidence):
        original_persist(evidence)
        if (
            mode not in {
                "docker_active_start", "docker_cancel_active", "docker_vuln",
                "docker_longhaul_vuln",
            }
            and evidence.source == "research.discovery"
            and evidence.data.get("stage") == "longhaul_checkpoint"
            and evidence.data.get("state") == "chunk_boundary"
            and evidence.data.get("last_completed_chunk_index") == 0
        ):
            os._exit(91)
    discovery_module.persist_task_progress = exit_after_sealed_chunk
    if mode == "docker_cancel_active":
        execution = asyncio.create_task(services.orchestrator.run(task.task_id))
        deadline = time.monotonic() + 180
        cancellation_requested = False
        while time.monotonic() < deadline and not execution.done():
            active_chunk = root / "active-chunk.txt"
            container_name = None
            if active_chunk.is_file():
                markers = list(workspace_root.glob(
                    "*/workspace/.vulnagent-active-container.json",
                ))
                for marker in markers:
                    try:
                        payload = json.loads(marker.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    name = payload.get("container_name")
                    if not isinstance(name, str):
                        continue
                    inspected = await asyncio.to_thread(
                        subprocess.run,
                        ["docker", "inspect", "--format", "{{.State.Running}}", name],
                        capture_output=True, text=True, timeout=10,
                    )
                    if inspected.returncode == 0 and inspected.stdout.strip() == "true":
                        container_name = name
                        break
            if container_name is not None:
                cancellation_requested = services.orchestrator.request_cancel(
                    task.task_id,
                )
                if cancellation_requested:
                    break
            await asyncio.sleep(0.1)
        if not cancellation_requested:
            raise AssertionError("active Docker task did not accept cancellation")
        await execution
        context = SQLiteRepository(root / "tasks.db").get_context(task.task_id)
        if context is None:
            raise AssertionError("cancelled task context was not persisted")
        failed_chunk = next((
            item for item in context.evidence
            if item.source == "research.discovery"
            and item.data.get("stage") == "research_turn_action_failed"
            and item.data.get("requested_action") == "longhaul_chunk"
        ), None)
        failed_action = (
            failed_chunk.data.get("actual_action")
            if failed_chunk is not None else None
        )
        failed_calls = (
            failed_action.get("calls")
            if isinstance(failed_action, dict) else []
        )
        output_refs = (
            failed_chunk.data.get("artifact_file_refs", [])
            if failed_chunk is not None else []
        )
        (root / "cancel-result.json").write_text(json.dumps({
            "status": context.task.status.value,
            "termination": context.metadata.get("termination"),
            "report_conclusion": (
                context.reports[-1].content.get("risk_summary", {}).get("conclusion")
                if context.reports else None
            ),
            "missing_evidence_ids": (
                context.reports[-1].content.get("limitations", {}).get(
                    "missing_evidence_ids",
                ) if context.reports else None
            ),
            "runner_output_refs": output_refs,
            "container_names": [
                call.get("container_name")
                for call in failed_calls
                if isinstance(call, dict)
                and isinstance(call.get("container_name"), str)
            ],
        }, sort_keys=True), encoding="utf-8")
        return

    await services.orchestrator.run(task.task_id)
    if mode in {"docker_vuln", "docker_longhaul_vuln"}:
        context = SQLiteRepository(root / "tasks.db").get_context(task.task_id)
        if context is None:
            raise AssertionError("completed synthetic Task context was not persisted")
        payload = {
            "task_id": context.task.task_id,
            "status": context.task.status.value,
            "termination": context.metadata.get("termination"),
            "findings": [{
                "id": item.vulnerability_id,
                "type": item.vulnerability_type,
                "status": item.status.value,
                "evidence_ids": list(item.evidence_ids),
                "metadata": item.metadata,
            } for item in context.findings],
            "verifications": [{
                "id": item.vulnerability_id,
                "status": item.status.value,
                "rationale": item.rationale,
                "metadata": item.metadata,
            } for item in context.verifications],
            "evidence": [{
                "id": item.evidence_id,
                "type": item.evidence_type.value,
                "path": item.artifact_path,
                "data": {
                    "stage": item.data.get("stage"),
                    "status": item.data.get("status"),
                    "chunk_index": item.data.get("chunk_index"),
                    "reason": item.data.get("reason"),
                    "log_sha256": item.data.get("log_sha256"),
                    "harvested_total": item.data.get("harvested_total"),
                    "input_sha256": item.data.get("input_sha256"),
                    "artifact_sha256": item.data.get("artifact_sha256"),
                    "crash_fingerprint": item.data.get("crash_fingerprint"),
                },
            } for item in context.evidence],
            "report": context.reports[-1].content if context.reports else None,
        }
        (root / "vuln-result.json").write_text(
            json.dumps(payload, sort_keys=True, default=str), encoding="utf-8",
        )
        return
    raise AssertionError("the intended completed-chunk process exit did not occur")


if mode in {
    "start", "docker_start", "docker_active_start", "docker_cancel_active",
    "docker_vuln", "docker_longhaul_vuln",
}:
    asyncio.run(start_task())
else:
    task_id = (root / "task-id.txt").read_text(encoding="utf-8")
    raise SystemExit(run_pipeline([
        "--resume-task-id", task_id,
        "--out", str(root / "export"),
        "--resume-wait-seconds", "20",
    ], services=services))

'''


def _write_target(path: Path) -> None:
    (path / "include").mkdir(parents=True)
    (path / "src").mkdir()
    (path / "include" / "libx.h").write_text(
        "#ifndef LIBX_H\n#define LIBX_H\n"
        "#include <stddef.h>\n#include <stdint.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, size_t size);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (path / "src" / "libx.c").write_text(
        "#include <stdlib.h>\n#include \"libx.h\"\n"
        "struct x_ctx { unsigned char marker; };\n"
        "x_ctx *x_open(const uint8_t *data, size_t size) {\n"
        "  (void)data; (void)size; return calloc(1, sizeof(x_ctx));\n}\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, size_t size) {\n"
        "  if (ctx == NULL || data == NULL || size == 0) return 0;\n"
        "  unsigned char value = 0;\n"
        "  for (size_t i = 0; i < size; ++i) value ^= data[i];\n"
        "  return value;\n}\n",
        encoding="utf-8",
    )
    (path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(libx C)\n"
        "add_library(libx STATIC src/libx.c)\n"
        "target_include_directories(libx PUBLIC \"${CMAKE_CURRENT_SOURCE_DIR}/include\")\n",
        encoding="utf-8",
    )


def _write_vulnerable_target(path: Path) -> None:
    """Create a tiny authorized target with one deterministic ASan fault."""
    _write_target(path)
    (path / "src" / "libx.c").write_text(
        "#include <stdlib.h>\n#include <string.h>\n#include \"libx.h\"\n"
        "struct x_ctx { unsigned char marker; };\n"
        "x_ctx *x_open(const uint8_t *data, size_t size) {\n"
        "  (void)data; (void)size; return calloc(1, sizeof(x_ctx));\n}\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, size_t size) {\n"
        "  (void)ctx;\n"
        "  if (data == NULL || size < 5) return 0;\n"
        "  if (memcmp(data, \"CRASH\", 5) == 0) {\n"
        "    unsigned char *buffer = (unsigned char *)malloc(8);\n"
        "    if (buffer == NULL) return 0;\n"
        "    memcpy((void *)((uintptr_t)buffer + 8), data, 1);\n"
        "    free(buffer);\n"
        "    return 1;\n"
        "  }\n"
        "  unsigned char value = 0;\n"
        "  for (size_t i = 0; i < size; ++i) value ^= data[i];\n"
        "  return value;\n}\n",
        encoding="utf-8",
    )
    seed_dir = path / "tests" / "data"
    seed_dir.mkdir(parents=True)
    (seed_dir / "crash-seed.txt").write_bytes(b"CRASH-trigger\n")
    (seed_dir / "legal.txt").write_bytes(b"safe-input\n")


def _write_fixed_target(path: Path) -> None:
    """Create the source layout expected by the independent replay builder."""
    _write_target(path)
    fixed_source_dir = path / "src"
    (fixed_source_dir / "include").mkdir()
    (fixed_source_dir / "include" / "libx.h").write_bytes(
        (path / "include" / "libx.h").read_bytes(),
    )
    (fixed_source_dir / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(libx_fixed C)\n"
        "add_library(libx STATIC libx.c)\n"
        "target_include_directories(libx PUBLIC \"${CMAKE_CURRENT_SOURCE_DIR}/include\")\n",
        encoding="utf-8",
    )


@pytest.mark.skipif(
    os.environ.get("VULNAGENT_TEST_REAL_DOCKER_RECOVERY") != "1",
    reason="set VULNAGENT_TEST_REAL_DOCKER_RECOVERY=1 to use the existing local image",
)
def test_formal_discovery_crash_reaches_independent_project_replay(
    tmp_path: Path,
) -> None:
    """A self-authored bug traverses real fuzzing, Evidence, replay, and report."""
    try:
        daemon = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=15,
        )
        image = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "research-base:m1"],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"local Docker is unavailable: {type(exc).__name__}")
    if daemon.returncode != 0 or not daemon.stdout.strip():
        pytest.skip("local Docker Engine is not running")
    if image.returncode != 0 or not image.stdout.strip():
        pytest.skip("research-base:m1 is not present locally; this test never pulls images")

    _write_vulnerable_target(tmp_path / "target")
    fixed_target = tmp_path / "fixed_target"
    # ProjectReplayVerifier copies the fixed source directory into the project
    # source root where the hash-bound build script expects CMakeLists.txt.
    _write_fixed_target(fixed_target)
    repository_root = Path(__file__).resolve().parents[2]
    worker = tmp_path / "discovery-docker-vuln-worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    process = subprocess.run(
        [sys.executable, str(worker), str(repository_root), "docker_vuln", str(tmp_path)],
        cwd=repository_root,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=dict(os.environ, PYTHONUTF8="1"), timeout=900,
    )
    assert process.returncode == 0, process.stderr + "\n" + process.stdout
    result = json.loads((tmp_path / "vuln-result.json").read_text(encoding="utf-8"))

    assert result["status"] == "completed"
    assert result["report"]["limitations"].get("missing_evidence_ids") == []
    crashes = [item for item in result["findings"] if item["type"] == "fuzz_crash"]
    assert crashes, result["evidence"]
    finding = crashes[0]
    assert finding["status"] == "confirmed"
    verification = next(
        item for item in result["verifications"] if item["id"] == finding["id"]
    )
    assert verification["status"] == "confirmed"
    replay = verification["metadata"]["project_replay"]
    assert replay["independent_build"] is True
    assert len(replay["workspaces"]) >= 2
    assert not replay["failures"]
    assert verification["metadata"]["replay"]["fix_validated"] is True
    assert finding["metadata"]["crash_lifecycle"]["stages"][
        "fixed_comparison"]["status"] == "validated"
    assert any(
        "every required legal sample passed" in note
        for note in verification["metadata"]["replay"]["notes"]
    )
    evidence_by_id = {item["id"]: item for item in result["evidence"]}
    assert all(evidence_id in evidence_by_id for evidence_id in finding["evidence_ids"])
    raw_input = next(
        evidence_by_id[evidence_id] for evidence_id in finding["evidence_ids"]
        if evidence_by_id[evidence_id]["type"] == "fuzz_input"
    )
    crash_log = next(
        evidence_by_id[evidence_id] for evidence_id in finding["evidence_ids"]
        if evidence_by_id[evidence_id]["type"] == "crash_log"
    )
    for evidence in (raw_input, crash_log):
        path = Path(evidence["path"])
        assert path.is_file()
    assert b"AddressSanitizer: heap-buffer-overflow" in Path(
        crash_log["path"],
    ).read_bytes()
    assert raw_input["data"]["artifact_sha256"] == hashlib.sha256(
        Path(raw_input["path"]).read_bytes()
    ).hexdigest()


@pytest.mark.skipif(
    os.environ.get("VULNAGENT_TEST_REAL_DOCKER_RECOVERY") != "1",
    reason="set VULNAGENT_TEST_REAL_DOCKER_RECOVERY=1 to use the existing local image",
)
def test_formal_longhaul_fork_crash_reaches_independent_project_replay(
    tmp_path: Path,
) -> None:
    """A fork-worker ASan trace must survive Longhaul sealing and replay."""
    try:
        daemon = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=15,
        )
        image = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "research-base:m1"],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"local Docker is unavailable: {type(exc).__name__}")
    if daemon.returncode != 0 or not daemon.stdout.strip():
        pytest.skip("local Docker Engine is not running")
    if image.returncode != 0 or not image.stdout.strip():
        pytest.skip("research-base:m1 is not present locally; this test never pulls images")

    _write_vulnerable_target(tmp_path / "target")
    _write_fixed_target(tmp_path / "fixed_target")
    repository_root = Path(__file__).resolve().parents[2]
    worker = tmp_path / "discovery-docker-longhaul-worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    process = subprocess.run(
        [
            sys.executable, str(worker), str(repository_root),
            "docker_longhaul_vuln", str(tmp_path),
        ],
        cwd=repository_root,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=dict(os.environ, PYTHONUTF8="1"), timeout=900,
    )
    assert process.returncode == 0, process.stderr + "\n" + process.stdout
    result = json.loads((tmp_path / "vuln-result.json").read_text(encoding="utf-8"))

    assert result["status"] == "completed"
    assert result["report"]["limitations"].get("missing_evidence_ids") == []
    finding = next(
        item for item in result["findings"] if item["type"] == "fuzz_crash"
    )
    assert finding["status"] == "confirmed"
    verification = next(
        item for item in result["verifications"] if item["id"] == finding["id"]
    )
    assert verification["status"] == "confirmed"
    assert verification["metadata"]["project_replay"]["independent_build"] is True
    assert verification["metadata"]["replay"]["fix_validated"] is True

    evidence_by_id = {item["id"]: item for item in result["evidence"]}
    crash_log = next(
        evidence_by_id[evidence_id] for evidence_id in finding["evidence_ids"]
        if evidence_by_id[evidence_id]["type"] == "crash_log"
    )
    log_bytes = Path(crash_log["path"]).read_bytes()
    assert b"sanitizer report: " in log_bytes
    assert b"AddressSanitizer: heap-buffer-overflow" in log_bytes
    assert any(
        item["data"].get("stage") == "longhaul_chunk"
        and item["data"].get("status") == "target_crash"
        and item["data"].get("log_sha256") == hashlib.sha256(log_bytes).hexdigest()
        for item in result["evidence"]
    )


def test_formal_discovery_campaign_resumes_after_os_process_exit(
    tmp_path: Path,
) -> None:
    """A sealed real-Discovery chunk resumes through the formal SQLite graph."""
    target = tmp_path / "target"
    _write_target(target)
    repository_root = Path(__file__).resolve().parents[2]
    worker = tmp_path / "discovery-recovery-worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), str(repository_root), mode, str(tmp_path)],
            cwd=repository_root,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=120,
        )

    first = run("start")
    assert first.returncode == 91, first.stderr
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        lease = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert lease is not None
    while time.time() < float(lease[0]):
        time.sleep(min(0.05, max(0.0, float(lease[0]) - time.time())))

    before_resume = (tmp_path / "chunk-executions.txt").read_text(
        encoding="utf-8",
    ).splitlines()
    assert before_resume == ["0"]

    resumed = run("resume")
    assert resumed.returncode == 0, resumed.stderr + "\n" + resumed.stdout

    executed = (tmp_path / "chunk-executions.txt").read_text(
        encoding="utf-8",
    ).splitlines()
    assert executed[0] == "0"
    assert len(executed) >= 2
    assert executed == [str(index) for index in range(len(executed))]

    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.metadata["last_recovery"]["mode"] == "longhaul_campaign_resume"
    assert context.metadata["last_recovery"]["longhaul_campaign_resumed"] is True
    chunks = [
        item.data["chunk_index"] for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "longhaul_chunk"
    ]
    assert chunks == list(range(len(chunks)))
    observations = [
        item for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "research_turn_observation"
        and item.data.get("requested_action") == "longhaul_chunk"
    ]
    assert [item.data["result_status"] for item in observations] == [
        "clean" for _ in observations
    ]
    assert len(context.reports) == 1
    assert context.reports[0].content["limitations"].get("missing_evidence_ids") == []
    assert (tmp_path / "export" / "export_manifest.json").is_file()


@pytest.mark.skipif(
    os.environ.get("VULNAGENT_TEST_REAL_DOCKER_RECOVERY") != "1",
    reason="set VULNAGENT_TEST_REAL_DOCKER_RECOVERY=1 to use the existing local image",
)
def test_formal_discovery_refuses_unknown_chunk_after_real_container_orphan(
    tmp_path: Path,
) -> None:
    """Kill an active synthetic fuzz Task and require scoped orphan cleanup."""
    try:
        daemon = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=15,
        )
        image = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "research-base:m1"],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"local Docker is unavailable: {type(exc).__name__}")
    if daemon.returncode != 0 or not daemon.stdout.strip():
        pytest.skip("local Docker Engine is not running")
    if image.returncode != 0 or not image.stdout.strip():
        pytest.skip("research-base:m1 is not present locally; this test never pulls images")

    _write_target(tmp_path / "target")
    repository_root = Path(__file__).resolve().parents[2]
    worker = tmp_path / "discovery-docker-recovery-worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")
    command = [
        sys.executable, str(worker), str(repository_root),
        "docker_active_start", str(tmp_path),
    ]
    process = subprocess.Popen(
        command, cwd=repository_root, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
    )
    killed = False
    container_name = ""
    marker_path: Path | None = None
    try:
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(
                    f"active-task worker exited before the test killed it: {process.returncode}"
                )
            active_chunk = tmp_path / "active-chunk.txt"
            markers = list(
                (tmp_path / "workspaces").glob(
                    "*/workspace/.vulnagent-active-container.json",
                ),
            )
            if active_chunk.is_file() and markers:
                for candidate in markers:
                    payload = json.loads(candidate.read_text(encoding="utf-8"))
                    name = payload.get("container_name")
                    if not isinstance(name, str):
                        continue
                    inspected = subprocess.run(
                        ["docker", "inspect", "--format", "{{.State.Running}}", name],
                        capture_output=True, text=True, timeout=10,
                    )
                    if inspected.returncode == 0 and inspected.stdout.strip() == "true":
                        container_name = name
                        marker_path = candidate
                        process.kill()
                        process.wait(timeout=20)
                        killed = True
                        break
            if killed:
                break
            time.sleep(0.1)
        assert killed, "worker never reached a running chunk container"
        assert marker_path is not None and marker_path.is_file()
        assert (tmp_path / "chunk-executions.txt").read_text(
            encoding="utf-8",
        ).splitlines() == ["0"]

        task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
        with sqlite3.connect(tmp_path / "tasks.db") as db:
            db.execute(
                "UPDATE task_leases SET lease_until = ? WHERE task_id = ?",
                (time.time() - 1.0, task_id),
            )
        resumed = subprocess.run(
            [
                sys.executable, str(worker), str(repository_root),
                "docker_resume_unknown", str(tmp_path),
            ],
            cwd=repository_root,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=180,
        )
        assert resumed.returncode == 3, resumed.stderr + "\n" + resumed.stdout

        executed = (tmp_path / "chunk-executions.txt").read_text(
            encoding="utf-8",
        ).splitlines()
        assert executed == ["0"]
        context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
        assert context is not None
        assert context.task.status.value == "failed"
        assert context.metadata["recovery"]["status"] == "refused"
        assert context.metadata["interrupted_resource_recovery"] == {
            "status": "orphan_container_removed", "reason": "verified",
        }
        assert not any(
            item.source == "research.discovery"
            and item.data.get("stage") == "longhaul_chunk"
            for item in context.evidence
        )
        checkpoint = next((tmp_path / "workspaces").glob(
            "*/longhaul/longhaul_checkpoint.json",
        ))
        checkpoint_data = json.loads(checkpoint.read_text(encoding="utf-8"))
        assert checkpoint_data["in_progress_chunk"]["index"] == 0
        assert context.reports[-1].content["limitations"].get("missing_evidence_ids") == []
        assert (tmp_path / "export" / "export_manifest.json").is_file()
        assert not marker_path.exists()
        inspected_after_recovery = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Running}}", container_name],
            capture_output=True, text=True, timeout=10,
        )
        assert inspected_after_recovery.returncode != 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=20)
        for candidate in (tmp_path / "workspaces").glob(
            "*/workspace/.vulnagent-active-container.json",
        ):
            try:
                SubprocessDockerRunner(
                    host_workspace=candidate.parent,
                    image="research-base:m1",
                ).recover_orphaned_resources()
            except Exception:
                pass


@pytest.mark.skipif(
    os.environ.get("VULNAGENT_TEST_REAL_DOCKER_RECOVERY") != "1",
    reason="set VULNAGENT_TEST_REAL_DOCKER_RECOVERY=1 to use the existing local image",
)
def test_formal_discovery_cancellation_stops_active_real_container(
    tmp_path: Path,
) -> None:
    """Cooperative Task cancellation stops and accounts for a real Runner action."""
    try:
        daemon = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=15,
        )
        image = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "research-base:m1"],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"local Docker is unavailable: {type(exc).__name__}")
    if daemon.returncode != 0 or not daemon.stdout.strip():
        pytest.skip("local Docker Engine is not running")
    if image.returncode != 0 or not image.stdout.strip():
        pytest.skip("research-base:m1 is not present locally; this test never pulls images")

    _write_target(tmp_path / "target")
    repository_root = Path(__file__).resolve().parents[2]
    worker = tmp_path / "discovery-docker-cancel-worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    process = subprocess.run(
        [
            sys.executable, str(worker), str(repository_root),
            "docker_cancel_active", str(tmp_path),
        ],
        cwd=repository_root,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=dict(os.environ, PYTHONUTF8="1"), timeout=240,
    )
    assert process.returncode == 0, process.stderr + "\n" + process.stdout
    result = json.loads((tmp_path / "cancel-result.json").read_text(encoding="utf-8"))
    assert result["status"] == "failed"
    assert result["termination"]["termination_reason"] == "cancelled"
    assert result["report_conclusion"] == "task_cancelled"
    assert result["missing_evidence_ids"] == []
    refs = result["runner_output_refs"]
    assert len(refs) == 1
    assert refs[0]["role"] == "runner_output_00"
    assert refs[0]["validate_inventory"] is True
    manifest_path = Path(refs[0]["path"])
    assert manifest_path.is_file()
    manifest_bytes = manifest_path.read_bytes()
    assert hashlib.sha256(manifest_bytes).hexdigest() == refs[0]["sha256"]
    manifest = json.loads(manifest_bytes)
    assert manifest["schema"] == "vulnagent-runner-output/1"
    assert manifest["status"] == "cancelled"
    assert len(result["container_names"]) == 1
    for name in result["container_names"]:
        inspected = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Running}}", name],
            capture_output=True, text=True, timeout=10,
        )
        assert inspected.returncode != 0
    assert (tmp_path / "chunk-executions.txt").read_text(
        encoding="utf-8",
    ).splitlines() == ["0"]
    assert not list((tmp_path / "workspaces").glob(
        "*/workspace/.vulnagent-active-container.json",
    ))


@pytest.mark.skipif(
    os.environ.get("VULNAGENT_TEST_REAL_DOCKER_RECOVERY") != "1",
    reason="set VULNAGENT_TEST_REAL_DOCKER_RECOVERY=1 to use the existing local image",
)
def test_formal_discovery_campaign_resumes_with_existing_docker_image(
    tmp_path: Path,
) -> None:
    """Exercise the formal restart path with the installed Docker Runner/image."""
    try:
        daemon = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=15,
        )
        image = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "research-base:m1"],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"local Docker is unavailable: {type(exc).__name__}")
    if daemon.returncode != 0 or not daemon.stdout.strip():
        pytest.skip("local Docker Engine is not running")
    if image.returncode != 0 or not image.stdout.strip():
        pytest.skip("research-base:m1 is not present locally; this test never pulls images")

    _write_target(tmp_path / "target")
    repository_root = Path(__file__).resolve().parents[2]
    worker = tmp_path / "discovery-docker-recovery-worker.py"
    worker.write_text(_WORKER, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1")

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(worker), str(repository_root), mode, str(tmp_path)],
            cwd=repository_root,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=300,
        )

    first = run("docker_start")
    assert first.returncode == 91, first.stderr + "\n" + first.stdout
    task_id = (tmp_path / "task-id.txt").read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        lease = db.execute(
            "SELECT lease_until FROM task_leases WHERE task_id = ?", (task_id,),
        ).fetchone()
    assert lease is not None
    with sqlite3.connect(tmp_path / "tasks.db") as db:
        db.execute(
            "UPDATE task_leases SET lease_until = ? WHERE task_id = ?",
            (time.time() - 1.0, task_id),
        )

    before_resume = (tmp_path / "chunk-executions.txt").read_text(
        encoding="utf-8",
    ).splitlines()
    assert before_resume == ["0"]

    resumed = run("docker_resume")
    assert resumed.returncode == 0, resumed.stderr + "\n" + resumed.stdout

    executed = (tmp_path / "chunk-executions.txt").read_text(
        encoding="utf-8",
    ).splitlines()
    assert executed[0] == "0"
    assert len(executed) >= 2
    assert executed == [str(index) for index in range(len(executed))]

    context = SQLiteRepository(tmp_path / "tasks.db").get_context(task_id)
    assert context is not None
    assert context.task.status.value == "completed"
    assert context.metadata["last_recovery"]["mode"] == "longhaul_campaign_resume"
    assert context.metadata["last_recovery"]["longhaul_campaign_resumed"] is True
    chunks = [
        item for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "longhaul_chunk"
    ]
    assert [item.data["chunk_index"] for item in chunks] == list(range(len(chunks)))
    assert all(item.data["status"] == "clean" for item in chunks)
    assert all(item.data["exit_code"] == 0 for item in chunks)
    for item in chunks:
        assert item.artifact_path is not None
        log_path = Path(item.artifact_path)
        assert log_path.is_file()
        assert hashlib.sha256(log_path.read_bytes()).hexdigest() == item.data["log_sha256"]
    observations = [
        item.data for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "research_turn_observation"
        and item.data.get("requested_action") == "longhaul_chunk"
    ]
    assert len(observations) == len(chunks)
    assert all(
        item.get("result_status") == "clean"
        and any(
            call.get("runner") == "SubprocessDockerRunner"
            for call in (item.get("actual_action") or {}).get("calls", [])
        )
        for item in observations
    )
    readbacks = [
        item.data for item in context.evidence
        if item.source == "research.discovery"
        and item.data.get("stage") == "longhaul_artifact_readback_result"
    ]
    assert len(readbacks) == len(chunks)
    assert all(
        row.get("workspace_path", "").startswith(".vulnagent-host-readback/")
        and row.get("file_count") == 1
        for result in readbacks
        for row in result.get("workspace_exports", [])
    )
    assert len(context.reports) == 1
    assert context.reports[0].content["limitations"].get("missing_evidence_ids") == []
    assert (tmp_path / "export" / "export_manifest.json").is_file()

