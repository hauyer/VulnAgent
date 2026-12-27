"""Formal API cancellation preserves partial evidence through the main graph."""

import asyncio
import hashlib
import io
import json
import shutil
import subprocess
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from vulnagent.api.app import create_app
from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import (
    EpisodeExecutionError,
    ExecResult,
    RunVerdict,
)
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import Evidence, EvidenceType, FuzzRequest, FuzzResult, Target, TargetType
from vulnagent.core.checkpoint import validate_evidence_artifact_identities
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.mock import MockLLM
from vulnagent.settings import Settings
from vulnagent.utils.research_operation import (
    record_runner_invocation,
    record_runner_output,
)


class BlockingCancellableFuzzEngine:
    """Synthetic FuzzEngine; it waits for cancellation and never starts a target."""

    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.stopped = asyncio.Event()

    async def run(self, request: FuzzRequest) -> FuzzResult:
        self.started.set()
        await self.stopped.wait()
        partial = Evidence(
            evidence_id=f"ev-{request.task_id}-partial",
            task_id=request.task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="synthetic-cancellable-fuzzer",
            description="Synthetic partial progress recorded before cancellation.",
            data={"stage": "preparation", "executed_target": False},
            reliability=0.8,
            created_by="integration-test",
        )
        return FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            evidence=[partial],
            metadata={
                "analysis_mode": "research",
                "run_id": "synthetic-cancel-run",
                "failed": True,
                "reason": "cancelled by API request",
                "stages": {
                    "cancellation": {
                        "status": "cancelled",
                        "active_task_resources_stopped": True,
                    }
                },
            },
        )

    def cancel_task(self, task_id: str) -> bool:
        self.stopped.set()
        return True


@pytest.mark.asyncio
async def test_api_cancellation_persists_partial_evidence_and_report(tmp_path):
    engine = BlockingCancellableFuzzEngine()
    services = build_research_application(
        settings=Settings(
            _env_file=None,
            vulnagent_profile="research",
            llm_provider="mock",
            storage_backend="memory",
            binary_reverse_enabled=False,
            research_workspace_root=str(tmp_path / "research"),
        ),
        llm=MockLLM(),
        discovery_engine=engine,
    )
    target = Target(
        target_id="target-cancel-test",
        path=str(tmp_path / "synthetic-source-never-executed"),
        target_type=TargetType.SOURCE,
        metadata={"analysis_mode": "research", "execute": False},
    )
    task = services.task_manager.create_task(target)
    api = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=api),
        base_url="http://test",
    ) as client:
        not_running = await client.post(f"/api/tasks/{task.task_id}/cancel")
        assert not_running.status_code == 409

        run_request = asyncio.create_task(client.post(f"/api/tasks/{task.task_id}/run"))
        await asyncio.wait_for(engine.started.wait(), timeout=20)
        cancel_response = await client.post(f"/api/tasks/{task.task_id}/cancel")
        assert cancel_response.status_code == 202
        assert cancel_response.json() == {"task_id": task.task_id, "status": "cancelling"}
        run_response = await asyncio.wait_for(run_request, timeout=20)

        assert run_response.status_code == 200
        assert run_response.json()["status"] == "failed"
        assert run_response.json()["metadata"]["termination"]["termination_reason"] == "cancelled"

        evidence_response = await client.get(f"/api/tasks/{task.task_id}/evidence")
        assert evidence_response.status_code == 200
        evidence_ids = {item["evidence_id"] for item in evidence_response.json()}
        assert f"ev-{task.task_id}-partial" in evidence_ids

        report_response = await client.get(f"/api/tasks/{task.task_id}/report")
        assert report_response.status_code == 200
        report_content = report_response.json()["content"]
        assert report_content["task"]["status"] == "failed"
        assert report_content["risk_summary"]["conclusion"] == "task_cancelled"


@pytest.mark.asyncio
async def test_api_cancellation_stops_discovery_runner_and_keeps_its_evidence(tmp_path):
    """Exercise the real Discovery cancellation adapter using a fake runner."""

    class BlockingRunner:
        def __init__(self, workspace: Path) -> None:
            self.workspace = workspace
            self.fuzz_started = threading.Event()
            self.stopped = threading.Event()
            self.fuzz_commands: list[str] = []

        def _record_result(
            self,
            command: str,
            result: ExecResult,
            *,
            status: str = "completed",
        ) -> ExecResult:
            invocation_id = uuid.uuid4().hex
            container_name = f"vulnagent-episode-{invocation_id}"
            record_runner_invocation(
                runner=type(self).__name__,
                image="research-base:test",
                container_name=container_name,
                timeout_seconds=1,
                inner_command_sha256=hashlib.sha256(
                    command.encode("utf-8")
                ).hexdigest(),
                runner_argv_sha256=hashlib.sha256(
                    container_name.encode("utf-8")
                ).hexdigest(),
            )
            invocation_dir = (
                self.workspace / ".vulnagent-runner-logs" / invocation_id
            )
            invocation_dir.mkdir(parents=True)
            streams = {}
            for name, value in (
                ("stdout", result.stdout.encode("utf-8")),
                ("stderr", result.stderr.encode("utf-8")),
            ):
                (invocation_dir / f"{name}.bin").write_bytes(value)
                digest = hashlib.sha256(value).hexdigest()
                streams[name] = {
                    "path": f"{name}.bin",
                    "bytes_seen": len(value),
                    "bytes_stored": len(value),
                    "sha256": digest,
                    "stored_sha256": digest,
                    "truncated": False,
                    "capture_error": None,
                }
            manifest_path = invocation_dir / "manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": "vulnagent-runner-output/1",
                    "invocation_id": invocation_id,
                    "container_name": container_name,
                    "status": status,
                    "returncode": result.returncode,
                    "limits": {
                        "bytes_per_stream": 8 * 1024 * 1024,
                        "workspace_bytes": 64 * 1024 * 1024,
                    },
                    "streams": streams,
                }, sort_keys=True),
                encoding="utf-8",
            )
            record_runner_output(
                container_name=container_name,
                stdout_artifact=(invocation_dir / "stdout.bin").relative_to(
                    self.workspace,
                ).as_posix(),
                stderr_artifact=(invocation_dir / "stderr.bin").relative_to(
                    self.workspace,
                ).as_posix(),
                manifest_artifact=manifest_path.relative_to(
                    self.workspace,
                ).as_posix(),
                manifest_sha256=hashlib.sha256(
                    manifest_path.read_bytes()
                ).hexdigest(),
                stdout_sha256=streams["stdout"]["sha256"],
                stderr_sha256=streams["stderr"]["sha256"],
                stdout_bytes=streams["stdout"]["bytes_seen"],
                stderr_bytes=streams["stderr"]["bytes_seen"],
                stdout_stored_bytes=streams["stdout"]["bytes_stored"],
                stderr_stored_bytes=streams["stderr"]["bytes_stored"],
                complete=status == "completed",
            )
            return result

        def run_shell(self, command: str, timeout_s: float = 3600) -> ExecResult:
            if command == "sh /workspace/harness/build.sh":
                build_dir = self.workspace / "build"
                build_dir.mkdir(parents=True, exist_ok=True)
                (build_dir / "synthetic_fuzzer").write_bytes(b"synthetic-build")
                return self._record_result(command, ExecResult(0, "BUILD_OK\n", ""))
            if "-runs=1 -max_len=4096" in command:
                return self._record_result(
                    command,
                    ExecResult(0, "stat::number_of_executed_units: 1\n", ""),
                )
            if "round_0.log" in command:
                self.fuzz_commands.append(command)
                self.fuzz_started.set()
                if not self.stopped.wait(timeout=20):
                    raise AssertionError("API cancellation did not reach the runner")
                self._record_result(
                    command,
                    ExecResult(130, "", "cancelled by API test\n"),
                    status="cancelled",
                )
                for index in range(40):
                    synthetic_container = f"synthetic-extra-{index:02d}"
                    record_runner_invocation(
                        runner=type(self).__name__,
                        image="research-base:test",
                        container_name=synthetic_container,
                        timeout_seconds=1,
                        inner_command_sha256=hashlib.sha256(
                            synthetic_container.encode("utf-8")
                        ).hexdigest(),
                        runner_argv_sha256=hashlib.sha256(
                            (synthetic_container + "-argv").encode("utf-8")
                        ).hexdigest(),
                    )
                raise EpisodeExecutionError(RunVerdict.CANCELLED, "cancelled by API test")
            return self._record_result(command, ExecResult(0, "", ""))

        def cancel(self) -> None:
            self.stopped.set()

        def list_crash_files(self, timeout_s: float = 60) -> list[str]:
            return []

        def read_file(self, path: str, timeout_s: float = 60) -> str:
            candidate = self.workspace / path.removeprefix("/workspace/")
            return candidate.read_text(encoding="utf-8") if candidate.is_file() else ""

    runners: list[BlockingRunner] = []

    def runner_factory(workspace: Path, image: str) -> BlockingRunner:
        runner = BlockingRunner(workspace)
        runners.append(runner)
        return runner

    source = tmp_path / "synthetic-project"
    (source / "include").mkdir(parents=True)
    (source / "src").mkdir()
    (source / "include" / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (source / "src" / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return 0; }\n",
        encoding="utf-8",
    )
    (source / "CMakeLists.txt").write_text("project(synthetic C)\n", encoding="utf-8")

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "discovery-runs",
        fallback=MockFuzzEngine(),
        runner_factory=runner_factory,
    )
    services = build_research_application(
        settings=Settings(
            _env_file=None,
            vulnagent_profile="research",
            llm_provider="mock",
            storage_backend="memory",
            binary_reverse_enabled=False,
            research_workspace_root=str(tmp_path / "discovery-runs"),
        ),
        llm=MockLLM(),
        discovery_engine=engine,
    )
    task = services.task_manager.create_task(
        Target(
            target_id="target-discovery-cancel-test",
            path=str(source),
            target_type=TargetType.PROJECT,
            metadata={
                "analysis_mode": "research",
                "execute": True,
                "local_authorized": True,
                "fuzz_authorized": True,
                "dynamic_validation": True,
                "generate_harness": False,
                "rounds": [1],
                "time_budget_seconds": 600,
            },
        )
    )
    api = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=api),
        base_url="http://test",
    ) as client:
        run_request = asyncio.create_task(client.post(f"/api/tasks/{task.task_id}/run"))
        deadline = asyncio.get_running_loop().time() + 20
        while not runners and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.01)
        assert runners, "formal Discovery did not create its injected runner"
        assert await asyncio.to_thread(runners[0].fuzz_started.wait, 20)

        cancel_response = await client.post(f"/api/tasks/{task.task_id}/cancel")
        assert cancel_response.status_code == 202
        run_response = await asyncio.wait_for(run_request, timeout=20)

        assert run_response.status_code == 200
        assert run_response.json()["status"] == "failed"
        assert run_response.json()["metadata"]["termination"]["termination_reason"] == "cancelled"
        assert runners[0].stopped.is_set()
        assert len(runners[0].fuzz_commands) == 1

        evidence_response = await client.get(f"/api/tasks/{task.task_id}/evidence")
        assert evidence_response.status_code == 200
        evidence_items = evidence_response.json()
        assert any(
            item["data"].get("status") == "cancelled"
            for item in evidence_items
        )
        runner_output_evidence = next(
            item for item in evidence_items
            if any(
                isinstance(ref, dict)
                and str(ref.get("role", "")).startswith("runner_output_")
                for ref in item["data"].get("artifact_file_refs", [])
            )
        )
        assert any(
            isinstance(item["data"].get("actual_action"), dict)
            and item["data"]["actual_action"].get("truncated") is True
            for item in evidence_items
        )
        assert validate_evidence_artifact_identities([
            SimpleNamespace(
                evidence_id=runner_output_evidence["evidence_id"],
                task_id=runner_output_evidence["task_id"],
                artifact_path=runner_output_evidence.get("artifact_path"),
                data=runner_output_evidence["data"],
            )
        ]) == []
        report_response = await client.get(f"/api/tasks/{task.task_id}/report")
        assert report_response.status_code == 200
        assert report_response.json()["content"]["risk_summary"]["conclusion"] == "task_cancelled"


@pytest.mark.asyncio
async def test_api_cancellation_reaches_default_docker_adapter_and_removes_its_container(
    tmp_path, monkeypatch,
):
    """Exercise the concrete Docker runner with a synthetic Docker CLI port.

    Popen/run are replaced at the adapter boundary, so this verifies process
    ownership and cancellation cleanup without contacting Docker or executing
    the fixture target.
    """
    import vulnagent.automation.episode_runner as episode_runner_module

    fuzz_started = threading.Event()
    stopped = threading.Event()
    run_argv: list[list[str]] = []
    remove_argv: list[list[str]] = []
    copy_argv: list[list[str]] = []
    workspace_by_container: dict[str, Path] = {}
    process_by_container: dict[str, object] = {}
    run_count_when_fuzz_started: list[int] = []

    class SyntheticDockerProcess:
        def __init__(self, argv, **kwargs) -> None:
            self.argv = list(argv)
            self.returncode: int | None = 0
            stdout_text = ""
            stderr_text = ""
            self._blocking = False
            inner = self.argv[self.argv.index("-c") + 1]
            workspace_mount = next(
                value for value in self.argv
                if isinstance(value, str) and value.endswith(":/workspace")
            )
            workspace = Path(workspace_mount.removesuffix(":/workspace"))
            container_name = self.argv[self.argv.index("--name") + 1]
            workspace_by_container[container_name] = workspace
            if "sh /workspace/harness/build.sh" in inner:
                build = workspace / "build"
                build.mkdir(parents=True, exist_ok=True)
                (build / "synthetic_fuzzer").write_bytes(b"synthetic-build")
                stdout_text = "BUILD_OK\n"
            elif "-runs=1 -max_len=4096" in inner:
                stdout_text = "stat::number_of_executed_units: 1\n"
            if "round_0.log" in inner:
                rounds = workspace / "rounds"
                rounds.mkdir(parents=True, exist_ok=True)
                (rounds / "round_0.log").write_text(
                    "INITED cov: 1 ft: 1\n",
                    encoding="utf-8",
                )
                crashes = workspace / "crashes"
                crashes.mkdir(parents=True, exist_ok=True)
                (crashes / "crash-cancelled-round").write_bytes(
                    b"bounded synthetic crash input",
                )
                self._blocking = True
                self.returncode = None
                run_count_when_fuzz_started.append(len(run_argv) + 1)
                fuzz_started.set()
            self.stdout = io.BytesIO(stdout_text.encode("utf-8"))
            self.stderr = io.BytesIO(stderr_text.encode("utf-8"))
            run_argv.append(self.argv)
            self._stopped = threading.Event()
            process_by_container[container_name] = self

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = -15
            self._stopped.set()
            stopped.set()

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.returncode = -9
            self._stopped.set()
            stopped.set()

    def synthetic_docker_run(argv, **kwargs):
        argv = list(argv)
        if len(argv) > 1 and argv[1] == "cp":
            copy_argv.append(argv)
            source_container, source_path = argv[2].split(":", 1)
            source = workspace_by_container[source_container] / source_path.removeprefix(
                "/workspace/",
            )
            destination = Path(argv[3])
            if source.is_dir():
                shutil.copytree(source, destination)
            else:
                shutil.copy2(source, destination)
        elif len(argv) > 1 and argv[1] == "stop":
            process = process_by_container.get(argv[-1])
            if process is not None and process.poll() is None:
                process.terminate()
        elif len(argv) > 1 and argv[1] == "rm":
            remove_argv.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    # Replace subprocess only inside the concrete adapter modules. No real
    # Docker client, daemon, target, or container is started by this test.
    import vulnagent.harness.images as harness_images_module
    monkeypatch.setattr(
        harness_images_module,
        "subprocess",
        SimpleNamespace(
            run=lambda argv, **kwargs: subprocess.CompletedProcess(
                argv, 0, f"sha256:{'0' * 64}\n", "",
            ),
            TimeoutExpired=subprocess.TimeoutExpired,
            SubprocessError=subprocess.SubprocessError,
        ),
    )
    harness_images_module.clear_image_availability_cache()
    monkeypatch.setattr(
        episode_runner_module,
        "subprocess",
        SimpleNamespace(
            Popen=SyntheticDockerProcess,
            run=synthetic_docker_run,
            PIPE=subprocess.PIPE,
            TimeoutExpired=subprocess.TimeoutExpired,
            SubprocessError=subprocess.SubprocessError,
        ),
    )

    source = tmp_path / "synthetic-project"
    (source / "include").mkdir(parents=True)
    (source / "src").mkdir()
    (source / "include" / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (source / "src" / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return 0; }\n",
        encoding="utf-8",
    )
    (source / "CMakeLists.txt").write_text("project(synthetic C)\n", encoding="utf-8")

    services = build_research_application(
        settings=Settings(
            _env_file=None,
            vulnagent_profile="research",
            llm_provider="mock",
            storage_backend="memory",
            binary_reverse_enabled=False,
            research_workspace_root=str(tmp_path / "discovery-runs"),
        ),
        llm=MockLLM(),
    )
    task = services.task_manager.create_task(
        Target(
            target_id="target-concrete-runner-cancel-test",
            path=str(source),
            target_type=TargetType.PROJECT,
            metadata={
                "analysis_mode": "research",
                "execute": True,
                "local_authorized": True,
                "fuzz_authorized": True,
                "dynamic_validation": True,
                "generate_harness": False,
                "rounds": [1],
                "time_budget_seconds": 600,
            },
        )
    )
    api = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=api),
        base_url="http://test",
    ) as client:
        run_request = asyncio.create_task(client.post(f"/api/tasks/{task.task_id}/run"))
        fuzz_began = await asyncio.to_thread(fuzz_started.wait, 20)
        if not fuzz_began:
            current_task = services.task_manager.get_task(task.task_id)
            task_state = (
                current_task.model_dump(mode="json") if current_task else None
            )
            pytest.fail(
                f"fuzz did not start; commands={run_argv!r}; "
                f"docker_cp={copy_argv!r}; docker_rm={remove_argv!r}; "
                f"request_done={run_request.done()}; task={task_state!r}"
            )
        cancel_response = await client.post(f"/api/tasks/{task.task_id}/cancel")
        assert cancel_response.status_code == 202
        run_response = await asyncio.wait_for(run_request, timeout=20)

        assert run_response.status_code == 200
        assert run_response.json()["status"] == "failed"
        assert run_response.json()["metadata"]["termination"]["termination_reason"] == "cancelled"
        assert stopped.is_set()
        assert run_argv

        round_argv = next(
            argv for argv in run_argv
            if "round_0.log" in argv[argv.index("-c") + 1]
        )
        round_name = round_argv[round_argv.index("--name") + 1]
        assert round_name.startswith("vulnagent-episode-")
        assert run_count_when_fuzz_started == [len(run_argv)]
        assert ["docker", "rm", "--force", round_name] in remove_argv
        assert copy_argv

        evidence_response = await client.get(f"/api/tasks/{task.task_id}/evidence")
        assert evidence_response.status_code == 200
        evidence_items = evidence_response.json()
        assert any(
            item["data"].get("status") == "cancelled"
            for item in evidence_items
        )
        episode_result = next(
            item for item in evidence_items
            if item["data"].get("stage") == "episode_execution_result"
        )
        exported_logs = episode_result["data"].get("workspace_exports", [])
        assert episode_result["data"].get("workspace_exports_status") == "complete"
        assert len(exported_logs) == 2
        exported_log = next(
            item for item in exported_logs
            if item["container_path"] == "/workspace/rounds/round_0.log"
        )
        exported_crashes = next(
            item for item in exported_logs
            if item["container_path"] == "/workspace/crashes"
        )
        assert exported_log["bytes"] > 0
        assert len(exported_log["sha256"]) == 64
        assert exported_crashes["bytes"] == len(b"bounded synthetic crash input")
        assert exported_crashes["file_count"] == 1
        assert len(exported_crashes["sha256"]) == 64
        crash_export_root = next(
            (
                workspace / exported_crashes["workspace_path"]
                for workspace in set(workspace_by_container.values())
                if (workspace / exported_crashes["workspace_path"]).is_dir()
            ),
            None,
        )
        assert crash_export_root is not None
        copied_crash = crash_export_root / "crash-cancelled-round"
        assert copied_crash.is_file() and not copied_crash.is_symlink()
        assert copied_crash.read_bytes() == b"bounded synthetic crash input"
        assert any(
            argv[1] == "cp" and argv[2].endswith(":/workspace/crashes")
            for argv in copy_argv
        )
        report_response = await client.get(f"/api/tasks/{task.task_id}/report")
        assert report_response.status_code == 200
        assert report_response.json()["content"]["risk_summary"]["conclusion"] == "task_cancelled"
