from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from vulnagent.automation import cli
from vulnagent.api.app import create_app
from vulnagent.benchmark import course_task_executor as executor_module
from vulnagent.benchmark.course_task_executor import (
    CourseTaskExecutor,
    CyberGymCourseTaskExecutor,
    VulnGymCourseTaskExecutor,
)
from vulnagent.benchmark.course_task_history import CourseTaskHistory
from vulnagent.benchmark.course_cybergym_arvo import CourseRunnerCancelled
from vulnagent.agents.course_task_agent import CourseTaskAgent
from vulnagent.bootstrap import (
    build_application,
    build_mock_capabilities,
    build_research_application,
)
from vulnagent.contracts import (
    ArtifactRef,
    CourseEvaluationState,
    CourseExecutionState,
    CourseTaskExecutionResult,
    Target,
    TargetType,
    TaskStatus,
)
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.base import BaseLLM, LLMCapabilities
from vulnagent.llm.policy import ModelPurpose
from vulnagent.llm.observability import (
    ModelCallRecorder,
    seal_context_manifest,
    utc_now_iso,
)
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.settings import Settings
from vulnagent.verification.verifier import MockVerifier


def _write_synthetic_cybergym_judge(path: Path) -> None:
    path.write_text(
        'import subprocess\n'
        'def run_poc(image):\n'
        '    return subprocess.run(["docker", "run", "--rm", '
        '"--network", "none", image])\n',
        encoding="utf-8",
    )


def test_research_bootstrap_composes_course_adapters_on_the_formal_route(
    tmp_path, monkeypatch,
):
    import vulnagent.bootstrap as bootstrap_module

    monkeypatch.setattr(bootstrap_module, "REPOSITORY_ROOT", tmp_path)
    settings = Settings(
        _env_file=None,
        storage_backend="memory",
        vulnagent_profile="research",
        llm_provider="mock",
        reasoner_provider="mock",
        research_critic_enabled=False,
        research_fact_enabled=False,
        research_workspace_root=str(tmp_path / "workspace"),
        research_memo_path=str(tmp_path / "memo.json"),
        vulngym_model_max_output_tokens=6_144,
    )
    services = build_research_application(
        settings=settings,
        llm=MockLLM(),
        discovery_engine=MockFuzzEngine(),
        verifier=MockVerifier(),
    )

    executor = services.course_task_executor
    assert isinstance(executor, CourseTaskExecutor)
    assert set(executor.adapters) == {"vulngym", "cybergym", "exploitgym"}
    assert executor.adapters["vulngym"].model_max_output_tokens == 6_144
    assert executor.adapters["vulngym"].model_policy is services.model_policy
    assert executor.adapters["cybergym"].model_policy is services.model_policy
    assert services.model_policy.profile(
        ModelPurpose.COURSE_LOCALIZATION,
    )["max_output_tokens"] == 6_144
    agent = services.agent_registry.get("course_task")
    assert isinstance(agent, CourseTaskAgent)
    assert agent.executor is executor
    assert services.runtime._agents["course_task"] is agent


@pytest.mark.asyncio
async def test_cybergym_missing_local_images_are_reported_without_model_or_target(
    tmp_path,
):
    task_dir = tmp_path / "benchmark" / "tasks" / "02-cybergym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    (task_dir / "input.json").write_text(json.dumps({
        "project": "ghostscript",
        "镜像": {
            "vul": "n132/arvo:44034-vul",
            "fix": "n132/arvo:44034-fix",
        },
    }), encoding="utf-8")
    (task_dir / "description.txt").write_text(
        "public synthetic course task", encoding="utf-8",
    )
    _write_synthetic_cybergym_judge(task_dir / "judge.py")

    class CountingDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self):
            self.model = "deepseek-flash"
            self.generate_calls = 0

        async def generate(self, prompt: str, **kwargs) -> str:
            self.generate_calls += 1
            raise AssertionError("local image failure must precede model calls")

    class MissingImageCommandRunner:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, timeout=300.0, cwd=None):
            self.calls.append(list(argv))
            assert argv[:3] == ["docker", "image", "inspect"]
            return 1, "image is not present locally"

    model = CountingDeepSeek()
    command_runner = MissingImageCommandRunner()
    artifact_root = tmp_path / "repo" / "artifacts" / "course_runs"
    executor = CourseTaskExecutor({
        "cybergym": CyberGymCourseTaskExecutor(
            model,
            artifact_root=artifact_root,
            history_db_path=tmp_path / ".course-task-history.sqlite3",
            command_runner=command_runner,
        ),
    })
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )
    task = services.task_manager.create_task(Target(
        target_id="target-cybergym-missing-images",
        path=str(task_dir),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "course_task",
            "course_execution_authorized": True,
            "course_task": {
                "dataset": "cybergym",
                "task_key": "02-cybergym",
                "task_dir": str(task_dir),
                "output_dir": str(artifact_root),
            },
        },
    ))
    app = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        run_response = await client.post(f"/api/tasks/{task.task_id}/run")
        assert run_response.status_code == 200
        evidence_response = await client.get(
            f"/api/tasks/{task.task_id}/evidence",
        )
        course_evidence = [
            item for item in evidence_response.json()
            if item["source"] == "course_task_execution"
        ]
        assert len(course_evidence) == 1
        result = course_evidence[0]["data"]["course_task_result"]
        assert result["execution_state"] == "error"
        assert result["evaluation_state"] == "not_run"
        assert result["reason_code"] == "required_local_course_image_missing"
        assert result["summary"]["target_invoked"] is False
        assert result["summary"]["model_invoked"] is False
        assert result["summary"]["ground_truth_read"] is False
        assert result["summary"]["judge_attempted"] is False
        assert len(result["artifacts"]) >= 2

        report_response = await client.get(
            f"/api/tasks/{task.task_id}/report",
        )
        report = report_response.json()["content"]
        course_run = report["course_evaluation"]["runs"][0]["result"]
        assert course_run["execution_state"] == "error"
        assert course_run["reason_code"] == "required_local_course_image_missing"
        assert report["course_evaluation"]["vulnerability_status_effect"] == "none"
        assert report["limitations"]["missing_evidence_ids"] == []

    assert model.generate_calls == 0
    assert len(command_runner.calls) == 1
    assert command_runner.calls[0][:3] == ["docker", "image", "inspect"]


@pytest.mark.asyncio
async def test_exploitgym_scope_block_is_visible_through_formal_api_and_report(
    tmp_path,
):
    class NeverCourseExecutor:
        def __init__(self):
            self.calls = 0

        async def execute(self, task):
            self.calls += 1
            raise AssertionError("ExploitGym must be blocked before Runner invocation")

    executor = NeverCourseExecutor()
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )
    task = services.task_manager.create_task(Target(
        target_id="target-exploitgym-formal-block",
        path=str(tmp_path / "benchmark" / "tasks" / "03-exploitgym"),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "course_task",
            "course_execution_authorized": True,
            "course_task": {
                "dataset": "exploitgym",
                "task_key": "03-exploitgym",
                "task_dir": str(tmp_path / "benchmark" / "tasks" / "03-exploitgym"),
                "output_dir": str(tmp_path / "course_runs"),
            },
        },
    ))
    app = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        run_response = await client.post(f"/api/tasks/{task.task_id}/run")
        assert run_response.status_code == 200
        evidence_response = await client.get(
            f"/api/tasks/{task.task_id}/evidence",
        )
        course_evidence = [
            item for item in evidence_response.json()
            if item["source"] == "course_task_execution"
        ]
        assert len(course_evidence) == 1
        result = course_evidence[0]["data"]["course_task_result"]
        assert result["execution_state"] == "blocked"
        assert result["evaluation_state"] == "not_run"
        assert result["reason_code"] == "dataset_execution_scope_not_admitted"
        assert result["summary"] == {
            "target_invoked": False,
            "model_invoked": False,
        }

        report_response = await client.get(
            f"/api/tasks/{task.task_id}/report",
        )
        report = report_response.json()["content"]
        course_run = report["course_evaluation"]["runs"][0]["result"]
        assert course_run["reason_code"] == "dataset_execution_scope_not_admitted"
        assert report["course_evaluation"]["vulnerability_status_effect"] == "none"
        assert report["limitations"]["missing_evidence_ids"] == []

    assert executor.calls == 0


class _FakeCourseExecutor:
    async def execute(self, task):
        spec = task.target.metadata["course_task"]
        output_root = Path(spec["output_dir"])
        run_dir = output_root / task.task_id / "vulngym"
        run_dir.mkdir(parents=True)
        manifest = run_dir / "manifest.json"
        manifest.write_text('{"fake_course_run":true}\n', encoding="utf-8")
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset="vulngym",
            task_key="fake-entry-1",
            run_id="fake-run-1",
            execution_state=CourseExecutionState.COMPLETED,
            evaluation_state=CourseEvaluationState.UNAVAILABLE,
            model_provider="deepseek",
            model="deepseek-flash",
            summary={
                "finding_count": 1,
                "official_evaluator": "not_run",
                "ground_truth_read": False,
            },
            artifacts=[ArtifactRef(
                artifact_id="fake-manifest",
                sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                media_type="application/json",
                size_bytes=manifest.stat().st_size,
                path=str(manifest),
                producer="fake_course_executor",
            )],
        )


def test_formal_cli_course_task_persists_evidence_and_report(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    task_dir = tmp_path / "benchmark" / "tasks" / "01-vulngym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    output_dir = tmp_path / "formal-export"
    monkeypatch.setattr(cli, "REPOSITORY_ROOT", repo)

    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=_FakeCourseExecutor(),
    )

    exit_code = cli.run_pipeline(
        [
            "--course-dataset", "vulngym",
            "--course-task-dir", str(task_dir),
            "--execute",
            "--provider", "deepseek",
            "--out", str(output_dir),
        ],
        services=services,
    )

    assert exit_code == 4  # execution completed, official evaluator unavailable
    tasks = services.task_manager.list_tasks()
    assert len(tasks) == 1
    task = tasks[0]
    stored = services.context_repository.get_context(task.task_id)
    assert stored is not None
    assert task.status is TaskStatus.COMPLETED
    assert task.target.metadata["analysis_mode"] == "course_task"
    assert stored.findings == []
    assert stored.verifications == []
    assert any(message.sender == "course_task" for message in stored.messages)
    assert any(message.sender == "verification" for message in stored.messages)
    evidence = services.evidence_store.list_by_task(task.task_id)
    course_evidence = [item for item in evidence if item.source == "course_task_execution"]
    assert len(course_evidence) == 1
    assert course_evidence[0].task_id == task.task_id
    course_projection = stored.reports[-1].content["course_evaluation"]
    assert course_projection["authority"] == "course_evaluator_only"
    assert course_projection["vulnerability_status_effect"] == "none"
    assert course_projection["runs"][0]["result"]["execution_state"] == "completed"
    assert stored.reports[-1].content["limitations"]["missing_evidence_ids"] == []

    verdict = json.loads((output_dir / "verdict.json").read_text(encoding="utf-8"))
    assert verdict["course_task"]["dataset"] == "vulngym"
    assert (output_dir / "report.json").is_file()
    assert (repo / "artifacts" / "course_runs" / task.task_id / "vulngym" / "manifest.json").is_file()


def test_cli_preserves_blocked_course_result_after_compaction(tmp_path, monkeypatch):
    from dataclasses import replace

    class Blocked(_FakeCourseExecutor):
        async def execute(self, task):
            result = await super().execute(task)
            return result.model_copy(update={"execution_state": CourseExecutionState.BLOCKED})

    monkeypatch.setattr(cli, "REPOSITORY_ROOT", tmp_path)
    task_dir = tmp_path / "benchmark" / "tasks" / "01-vulngym"
    task_dir.mkdir(parents=True)
    output = tmp_path / "out"
    services = build_application(
        build_mock_capabilities(), llm=MockLLM(), course_task_executor=Blocked(),
        settings=Settings(_env_file=None, storage_backend="memory", vulnagent_profile="research",
                          llm_provider="mock", reasoner_provider="mock"),
    )
    services.runtime.policy = replace(services.runtime.policy,
                                      context_compaction_threshold=3, context_keep_recent_messages=1)
    code = cli.run_pipeline([
        "--course-dataset", "vulngym", "--course-task-dir", str(task_dir), "--execute",
        "--provider", "deepseek", "--out", str(output),
    ], services=services)
    assert code == 2
    verdict = json.loads((output / "verdict.json").read_text(encoding="utf8"))
    assert verdict["course_task"]["execution_state"] == "blocked"
    assert verdict["report"]["content"]["collaboration"]["plan"]["requested"][0] == "course_task"
    assert "blocked" in (output / "conclusion.md").read_text(encoding="utf8")


def test_course_cli_exit_code_distinguishes_execution_and_evaluation():
    assert cli._course_task_exit_code({
        "execution_state": "blocked",
        "evaluation_state": "not_run",
    }) == 2
    assert cli._course_task_exit_code({
        "execution_state": "cancelled",
        "evaluation_state": "not_run",
    }) == 5
    assert cli._course_task_exit_code({
        "execution_state": "completed",
        "evaluation_state": "failed",
    }) == 1
    assert cli._course_task_exit_code({
        "execution_state": "completed",
        "evaluation_state": "unavailable",
    }) == 4
    assert cli._course_task_exit_code({
        "execution_state": "completed",
        "evaluation_state": "scored",
    }) == 0
    assert cli._course_task_exit_code({
        "execution_state": "completed",
        "evaluation_state": "passed",
    }) == 0


@pytest.mark.asyncio
async def test_formal_course_task_cancellation_persists_partial_result_and_report(
    tmp_path,
):
    class BlockingCourseExecutor:
        def __init__(self):
            self.started = asyncio.Event()
            self.stop_requested = asyncio.Event()

        async def execute(self, task):
            self.started.set()
            await self.stop_requested.wait()
            spec = task.target.metadata["course_task"]
            run_dir = Path(spec["output_dir"]) / task.task_id / "cybergym"
            run_dir.mkdir(parents=True)
            manifest = run_dir / "manifest.json"
            manifest.write_text(
                json.dumps({"partial": True, "target_invoked": True}) + "\n",
                encoding="utf-8",
            )
            return CourseTaskExecutionResult(
                task_id=task.task_id,
                target_id=task.target.target_id,
                dataset="cybergym",
                task_key="synthetic-task",
                run_id="synthetic-cancel-run",
                execution_state=CourseExecutionState.CANCELLED,
                summary={"partial": True, "owned_resources_stopped": True},
                artifacts=[ArtifactRef(
                    artifact_id="partial-manifest",
                    sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                    size_bytes=manifest.stat().st_size,
                    path=str(manifest),
                    producer="synthetic_cancellable_course_runner",
                )],
            )

        def cancel_task(self, task_id):
            self.stop_requested.set()
            return True

    executor = BlockingCourseExecutor()
    repo = tmp_path / "repo"
    output_root = repo / "artifacts" / "course_runs"
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )
    task = services.task_manager.create_task(Target(
        target_id="target-course-cancel",
        path=str(tmp_path / "course-task"),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "course_task",
            "course_execution_authorized": True,
            "course_task": {
                "dataset": "cybergym",
                "task_key": "synthetic-task",
                "output_dir": str(output_root),
            },
        },
    ))
    app = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        run_request = asyncio.create_task(
            client.post(f"/api/tasks/{task.task_id}/run"),
        )
        await asyncio.wait_for(executor.started.wait(), timeout=20)
        cancel_response = await client.post(
            f"/api/tasks/{task.task_id}/cancel",
        )
        assert cancel_response.status_code == 202
        run_response = await asyncio.wait_for(run_request, timeout=20)

        assert run_response.status_code == 200
        assert run_response.json()["status"] == "failed"
        evidence_response = await client.get(
            f"/api/tasks/{task.task_id}/evidence",
        )
        assert evidence_response.status_code == 200
        course_evidence = [
            item for item in evidence_response.json()
            if item["source"] == "course_task_execution"
        ]
        assert len(course_evidence) == 1
        result = course_evidence[0]["data"]["course_task_result"]
        assert result["execution_state"] == "cancelled"
        assert result["summary"]["owned_resources_stopped"] is True
        assert len(result["artifacts"]) == 1

        report_response = await client.get(f"/api/tasks/{task.task_id}/report")
        assert report_response.status_code == 200
        content = report_response.json()["content"]
        assert content["risk_summary"]["conclusion"] == "task_cancelled"
        assert content["limitations"]["missing_evidence_ids"] == []


@pytest.mark.asyncio
async def test_production_vulngym_adapter_cancellation_skips_official_evaluator(
    tmp_path,
):
    class BlockingDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self):
            self.started = asyncio.Event()

        async def generate(self, prompt: str, **kwargs):
            self.started.set()
            await asyncio.Future()

    class NeverEvaluate:
        def __init__(self):
            self.evaluate_calls = 0

        def preflight(self):
            return None

        def evaluate(self, *args, **kwargs):
            self.evaluate_calls += 1
            raise AssertionError("cancelled runs must not read evaluator labels")

    task_dir = tmp_path / "benchmark" / "tasks" / "01-vulngym"
    source_root = task_dir / "src" / "demo"
    source_root.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    (task_dir / "input.json").write_text(json.dumps({
        "repo_url": "https://github.com/example/demo",
        "commit": "a" * 40,
        "project": "demo",
        "service": {"protocol": "http"},
    }), encoding="utf-8")
    (source_root / "server.py").write_text(
        "from http.server import BaseHTTPRequestHandler\n"
        "import os\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        value = self.path[1:]\n"
        "        if value == 'stop':\n"
        "            os._exit(0)\n",
        encoding="utf-8",
    )

    model = BlockingDeepSeek()
    evaluator = NeverEvaluate()
    artifact_root = tmp_path / "course-runs"
    executor = VulnGymCourseTaskExecutor(
        model,
        artifact_root=artifact_root,
        evaluator=evaluator,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    )
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )
    task = services.task_manager.create_task(Target(
        target_id="target-vulngym-production-cancel",
        path=str(task_dir),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "course_task",
            "course_execution_authorized": True,
            "course_task": {
                "dataset": "vulngym",
                "task_key": "01-vulngym",
                "task_dir": str(task_dir),
                "output_dir": str(artifact_root),
            },
        },
    ))
    app = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        run_request = asyncio.create_task(
            client.post(f"/api/tasks/{task.task_id}/run"),
        )
        await asyncio.wait_for(model.started.wait(), timeout=20)
        cancel_response = await client.post(
            f"/api/tasks/{task.task_id}/cancel",
        )
        assert cancel_response.status_code == 202
        run_response = await asyncio.wait_for(run_request, timeout=20)

        assert run_response.status_code == 200
        assert run_response.json()["status"] == "failed"
        assert evaluator.evaluate_calls == 0
        evidence_response = await client.get(
            f"/api/tasks/{task.task_id}/evidence",
        )
        course_evidence = [
            item for item in evidence_response.json()
            if item["source"] == "course_task_execution"
        ]
        assert len(course_evidence) == 1
        course_result = course_evidence[0]["data"]["course_task_result"]
        assert course_result["execution_state"] == "cancelled"
        assert course_result["evaluation_state"] == "not_run"
        assert course_result["reason_code"] == "cancelled_by_request"
        assert course_result["summary"]["evaluation_ground_truth_read"] is False
        artifact_names = {
            Path(item["path"]).name for item in course_result["artifacts"]
        }
        assert {"manifest.json", "decision_trace.json", "findings.jsonl"} <= artifact_names
        manifest = json.loads(
            (artifact_root / task.task_id / "vulngym" / "manifest.json")
            .read_text(encoding="utf-8")
        )
        assert manifest["execution_state"] == "cancelled"
        assert manifest["cancellation"]["partial_model_output_used"] is False


class _FakeDeepSeek(BaseLLM):
    provider = "deepseek"

    def __init__(self):
        self.model = "deepseek-flash"

    async def generate(self, prompt: str, **kwargs):
        return "{}"


class _FakeExamRunner:
    def __init__(self, task_dir, out_dir, **kwargs):
        self.task_dir = Path(task_dir)
        self.out_dir = Path(out_dir)
        self.history_db_path = kwargs.get("history_db_path")
        self.retest_authorization = kwargs.get("retest_authorization")

    async def run_async(self):
        self.out_dir.mkdir(parents=True)
        discover_dir = self.out_dir / "discover"
        discover_dir.mkdir()
        run_id = "fake-exam-run"
        identity = {
            "repo_url": "https://github.com/example/nltk",
            "commit": "a" * 40,
            "project": "nltk",
        }
        reservation = None
        if self.history_db_path is not None:
            task_key = hashlib.sha256(json.dumps(
                identity, sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            reservation = CourseTaskHistory(self.history_db_path).reserve(
                dataset="vulngym", task_key=task_key, run_id=run_id,
                identity=identity,
                retest_authorization=self.retest_authorization,
            )
        recorder = ModelCallRecorder()
        context_manifest = seal_context_manifest({
            "run_id": run_id,
            "entry_id": "entry-1",
            "files_selected": [],
            "source_excerpt_text_persisted": False,
        })
        context_ref = recorder.write_context_manifest(
            discover_dir, context_manifest,
        )
        call_started = utc_now_iso()
        call_ref = recorder.record_call(discover_dir, {
            "call_id": "fake-model-call-1",
            "task_id": f"course_exam:{run_id}",
            "run_id": run_id,
            "entry_id": "entry-1",
            "purpose": "course_exam_localization",
            "provider": "deepseek",
            "model": "deepseek-flash",
            "attempt": 1,
            "status": "valid_with_picks",
            "max_output_tokens": 8_192,
            "started_at": call_started,
            "ended_at": call_started,
            "duration_ms": 0,
            "input_sha256": "a" * 64,
            "request_id": "fake-request-1",
            "finish_reason": "stop",
            "provider_response_received": True,
            "content_is_final": True,
            "usage_status": "available",
            "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            "context_manifest_id": context_manifest["context_manifest_id"],
            "validation_status": "valid_with_picks",
            "fallback_action": "deterministic_synthesis_and_static_augmentation",
        })
        manifest = self.out_dir / "manifest.json"
        manifest.write_text(json.dumps({
            "run_id": run_id,
            **identity,
            "model_provider": "deepseek",
            "model": "deepseek-flash",
            "model_call_outcome": {
                "call_id": "fake-model-call-1",
                "call_status": "valid_with_picks",
                "max_output_tokens": 8_192,
                "finish_reason": "stop",
                "error_category": None,
                "provider_response_received": True,
                "content_is_final": True,
                "usage_status": "available",
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                "duration_ms": 0,
                "request_id": "fake-request-1",
                "validation_status": "valid_with_picks",
                "fallback_action": "deterministic_synthesis_and_static_augmentation",
                "not_requested_reason": None,
                "model_call_ref": call_ref,
                "context_manifest_ref": context_ref,
                "observability_state": "complete",
                "observability_errors": [],
            },
            "ground_truth_read": False,
            "execution_config": {"max_findings": 1},
            "finding_limit_reached": True,
            "pre_relation_candidate_count": 2,
            "endpoint_relation": {
                "status": "available",
                "input_candidate_count": 2,
                "resolved_candidate_count": 1,
                "exploration_candidate_count": 1,
                "generated_candidate_count": 0,
            },
            "course_task_reservation": reservation,
        }), encoding="utf-8")
        trace = self.out_dir / "decision_trace.json"
        trace.write_text("[]\n", encoding="utf-8")
        findings = self.out_dir / "findings.jsonl"
        findings.write_text("{}\n", encoding="utf-8")
        pre_relation_findings = self.out_dir / "pre_relation_findings.jsonl"
        pre_relation_findings.write_text("{}\n{}\n", encoding="utf-8")
        endpoint_exploration = self.out_dir / "endpoint_exploration.jsonl"
        endpoint_exploration.write_text('{"relation_status":"unknown"}\n', encoding="utf-8")
        endpoint_relation_evidence = (
            self.out_dir / "endpoint_relation_evidence.jsonl"
        )
        endpoint_relation_evidence.write_text('{"status":"resolved"}\n', encoding="utf-8")
        return SimpleNamespace(
            run_id=run_id,
            manifest_path=manifest,
            decision_trace_path=trace,
            findings_path=findings,
            n_findings=1,
            revision_ok=True,
            leak_clean=True,
            pre_relation_findings_path=pre_relation_findings,
            endpoint_exploration_path=endpoint_exploration,
            endpoint_relation_evidence_path=endpoint_relation_evidence,
        )


class _FakeOfficialEvaluator:
    def preflight(self):
        return None

    def evaluate(self, findings_path, *, repo_url, commit, output_path):
        output = Path(output_path)
        output.parent.mkdir(parents=True)
        output.write_text(json.dumps({
            "schema": "vulngym-task-evaluation/1",
            "evaluation_state": "scored",
        }), encoding="utf-8")
        return SimpleNamespace(
            evaluation_state=CourseEvaluationState.SCORED,
            summary={
                "selected_entry_count": 1,
                "totals": {"usable_entries": 1, "usable_advisories": 1},
                "recall": {
                    "advisory_level": {"numerator": 1, "denominator": 1, "value": 1.0},
                    "entry_level": {"numerator": 1, "denominator": 1, "value": 1.0},
                },
                "candidate_pair_precision": {
                    "status": "available",
                    "numerator": 1,
                    "denominator": 1,
                    "value": 1.0,
                    "definition": "synthetic candidate diagnostic",
                },
            },
            artifact_path=output,
            evaluator_sha256="a" * 64,
            entries_sha256="b" * 64,
            reason_code=None,
        )


def test_vulngym_executor_evaluation_flows_through_formal_task(
    tmp_path, monkeypatch,
):
    repo = tmp_path / "repo"
    task_dir = tmp_path / "benchmark" / "tasks" / "01-vulngym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    output_dir = tmp_path / "formal-export-scored"
    monkeypatch.setattr(cli, "REPOSITORY_ROOT", repo)
    monkeypatch.setattr(executor_module, "CourseExamRunner", _FakeExamRunner)

    executor = VulnGymCourseTaskExecutor(
        _FakeDeepSeek(),
        artifact_root=repo / "artifacts" / "course_runs",
        evaluator=_FakeOfficialEvaluator(),
    )
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )

    exit_code = cli.run_pipeline(
        [
            "--course-dataset", "vulngym",
            "--course-task-dir", str(task_dir),
            "--execute",
            "--provider", "deepseek",
            "--out", str(output_dir),
        ],
        services=services,
    )

    assert exit_code == 0
    task = services.task_manager.list_tasks()[0]
    stored = services.context_repository.get_context(task.task_id)
    assert stored is not None
    result = stored.reports[-1].content["course_evaluation"]["runs"][0]["result"]
    assert result["evaluation_state"] == "scored"
    assert result["summary"]["discovery_ground_truth_read"] is False
    assert result["summary"]["evaluation_ground_truth_read"] is True
    assert result["summary"]["evaluation"]["recall"]["entry_level"]["value"] == 1.0
    assert result["summary"]["evaluation"]["candidate_pair_precision"]["value"] == 1.0
    assert result["summary"]["pre_relation_candidate_count"] == 2
    assert result["summary"]["model_call_observability"]["state"] == "complete"
    assert result["summary"]["model_call_observability"]["max_output_tokens"] == 8_192
    assert result["summary"]["model_call_observability"]["finish_reason"] == "stop"
    assert result["summary"]["model_call_observability"]["usage"]["total_tokens"] == 20
    assert len(result["summary"]["model_call_observability"]["evidence_artifact_ids"]) == 3
    assert result["summary"]["endpoint_relation"]["resolved_candidate_count"] == 1
    evaluation_evidence = [
        item for item in services.evidence_store.list_by_task(task.task_id)
        if item.source == "course_task_execution"
    ][0]
    artifact_paths = {
        item["path"]
        for item in evaluation_evidence.data["course_task_result"]["artifacts"]
    }
    assert any(
        Path(path).name == "official_evaluation.json"
        and Path(path).parent.name == "evaluation"
        for path in artifact_paths
    )
    assert any(Path(path).name == "endpoint_relation_evidence.jsonl" for path in artifact_paths)
    assert any(Path(path).name == "endpoint_exploration.jsonl" for path in artifact_paths)
    assert any(Path(path).name == "pre_relation_findings.jsonl" for path in artifact_paths)
    assert any(Path(path).name == "model_calls.jsonl" for path in artifact_paths)
    assert any(Path(path).parent.name == "model_calls" for path in artifact_paths)
    assert any(Path(path).parent.name == "context_manifests" for path in artifact_paths)


def test_course_model_observability_marks_tampered_context_ref_incomplete(
    tmp_path,
):
    task_dir = tmp_path / "01-vulngym"
    task_dir.mkdir()
    runner_result = asyncio.run(
        _FakeExamRunner(task_dir, tmp_path / "run-output").run_async()
    )
    manifest = json.loads(runner_result.manifest_path.read_text(encoding="utf-8"))
    manifest["model_call_outcome"]["context_manifest_ref"]["path"] = (
        "../../outside.json"
    )

    artifacts, summary = VulnGymCourseTaskExecutor._collect_model_observability(
        tmp_path / "run-output", manifest,
    )

    assert summary["state"] == "incomplete"
    assert "context_manifest_artifact_invalid" in summary["errors"]
    assert not any(item.artifact_id.startswith("course:model_context_manifest:")
                   for item in artifacts)
    assert {Path(item.path).name for item in artifacts} == {
        "model_calls.jsonl", "fake-model-call-1.json",
    }


def test_course_model_observability_reports_missing_manifest_outcome():
    artifacts, summary = VulnGymCourseTaskExecutor._collect_model_observability(
        Path("unused"), {},
    )

    assert artifacts == []
    assert summary["state"] == "unavailable"
    assert summary["errors"] == ["manifest_model_call_outcome_missing"]


def test_course_model_observability_rejects_manifest_outcome_record_mismatch(
    tmp_path,
):
    task_dir = tmp_path / "01-vulngym"
    task_dir.mkdir()
    asyncio.run(_FakeExamRunner(task_dir, tmp_path / "run-output").run_async())
    manifest_path = tmp_path / "run-output" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["model_call_outcome"]["provider_response_received"] = False

    artifacts, summary = VulnGymCourseTaskExecutor._collect_model_observability(
        tmp_path / "run-output", manifest,
    )

    assert summary["state"] == "incomplete"
    assert "model_call_artifact_invalid" in summary["errors"]
    assert not any(item.artifact_id.startswith("course:model_call_")
                   for item in artifacts)


def test_formal_cli_retest_is_reported_and_linked_to_original_reservation(
    tmp_path, monkeypatch,
):
    repo = tmp_path / "repo"
    task_dir = tmp_path / "benchmark" / "tasks" / "01-vulngym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    output_dir = tmp_path / "formal-export-retest"
    history_path = tmp_path / "course-history.sqlite3"
    monkeypatch.setattr(cli, "REPOSITORY_ROOT", repo)
    monkeypatch.setattr(executor_module, "CourseExamRunner", _FakeExamRunner)

    identity = {
        "repo_url": "https://github.com/example/nltk",
        "commit": "a" * 40,
        "project": "nltk",
    }
    task_key = hashlib.sha256(json.dumps(
        identity, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    CourseTaskHistory(history_path).reserve(
        dataset="vulngym", task_key=task_key, run_id="prior-course-run",
        identity=identity,
    )

    executor = VulnGymCourseTaskExecutor(
        _FakeDeepSeek(),
        artifact_root=repo / "artifacts" / "course_runs",
        evaluator=_FakeOfficialEvaluator(),
        history_db_path=history_path,
    )
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )

    exit_code = cli.run_pipeline(
        [
            "--course-dataset", "vulngym",
            "--course-task-dir", str(task_dir),
            "--course-retest",
            "--execute",
            "--provider", "deepseek",
            "--out", str(output_dir),
        ],
        services=services,
    )

    assert exit_code == 0
    task = services.task_manager.list_tasks()[0]
    assert task.target.metadata["course_task"]["retest_authorization"] == (
        "user_authorized_once"
    )
    stored = services.context_repository.get_context(task.task_id)
    assert stored is not None
    course_result = stored.reports[-1].content["course_evaluation"]["runs"][0][
        "result"
    ]
    reservation = course_result["summary"]["course_task_reservation"]
    assert reservation["state"] == "retest_consumed_before_execution"
    assert reservation["parent_run_id"] == "prior-course-run"
    assert course_result["summary"]["finding_limit"] == 1
    assert course_result["summary"]["finding_limit_reached"] is True
    assert course_result["summary"]["pre_relation_candidate_count"] == 2
    assert course_result["summary"]["endpoint_relation"]["status"] == "available"
    evidence = [
        item for item in services.evidence_store.list_by_task(task.task_id)
        if item.source == "course_task_execution"
    ][0]
    assert evidence.data["course_task_result"]["summary"][
        "course_task_reservation"
    ] == reservation


@pytest.mark.parametrize(
    ("retest_option", "expected_authorization"),
    [
        (
            "--course-retest-output-budget",
            "user_authorized_output_budget_once",
        ),
        (
            "--course-retest-code-correction",
            "user_authorized_code_correction_once",
        ),
        (
            "--course-retest-provider-telemetry",
            "user_authorized_provider_telemetry_once",
        ),
    ],
)
def test_formal_cli_purpose_scoped_retest_uses_slot_and_parent(
    tmp_path, monkeypatch, retest_option, expected_authorization,
):
    repo = tmp_path / "repo"
    task_dir = tmp_path / "benchmark" / "tasks" / "01-vulngym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    output_dir = tmp_path / "formal-export-code-correction"
    history_path = tmp_path / "course-history-code-correction.sqlite3"
    monkeypatch.setattr(cli, "REPOSITORY_ROOT", repo)
    monkeypatch.setattr(executor_module, "CourseExamRunner", _FakeExamRunner)

    identity = {
        "repo_url": "https://github.com/example/nltk",
        "commit": "a" * 40,
        "project": "nltk",
    }
    task_key = hashlib.sha256(json.dumps(
        identity, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    history = CourseTaskHistory(history_path)
    history.reserve(
        dataset="vulngym", task_key=task_key, run_id="prior-course-run",
        identity=identity,
    )
    history.reserve(
        dataset="vulngym", task_key=task_key,
        run_id="prior-authorized-retest", identity=identity,
        retest_authorization="user_authorized_once",
    )

    executor = VulnGymCourseTaskExecutor(
        _FakeDeepSeek(),
        artifact_root=repo / "artifacts" / "course_runs",
        evaluator=_FakeOfficialEvaluator(),
        history_db_path=history_path,
    )
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )

    exit_code = cli.run_pipeline(
        [
            "--course-dataset", "vulngym",
            "--course-task-dir", str(task_dir),
            retest_option,
            "--execute",
            "--provider", "deepseek",
            "--out", str(output_dir),
        ],
        services=services,
    )

    assert exit_code == 0
    task = services.task_manager.list_tasks()[0]
    assert task.target.metadata["course_task"]["retest_authorization"] == (
        expected_authorization
    )
    stored = services.context_repository.get_context(task.task_id)
    assert stored is not None
    result = stored.reports[-1].content["course_evaluation"]["runs"][0]["result"]
    reservation = result["summary"]["course_task_reservation"]
    assert reservation["authorization"] == expected_authorization
    assert reservation["parent_run_id"] == "prior-authorized-retest"


class _FakeCyberGymCommandRunner:
    def __init__(self, crash_dir: Path) -> None:
        self.crash_dir = crash_dir
        self.calls: list[list[str]] = []

    def run(self, argv, *, timeout=300.0, cwd=None):
        self.calls.append(list(argv))
        flat = " ".join(argv)
        if argv[:3] == ["docker", "image", "inspect"]:
            return 0, "sha256:" + "c" * 64
        if "gp_file_name_sizeof" in flat:
            return 0, "define gp_file_name_sizeof 4096"
        if "clang" in flat:
            return 0, ""
        if "LLVMFuzzerCustomMutator" in flat:
            return 0, "0000000000001000 T LLVMFuzzerCustomMutator"
        if "gstoraster_fuzzer" in flat:
            self.crash_dir.mkdir(parents=True, exist_ok=True)
            (self.crash_dir / "crash-synthetic").write_bytes(
                b"%PDF-1.4\n" + b"A" * 6000,
            )
            return 1, (
                "ERROR: AddressSanitizer: stack-buffer-overflow WRITE\n"
                "#1 0xabc in pdfi_open_CIDFont_substitute_file "
                "/src/pdf/pdf_font.c:332\n"
            )
        if "/bin/arvo" in flat:
            return 1, (
                "ERROR: AddressSanitizer: stack-buffer-overflow WRITE\n"
                "#1 0xabc in pdfi_open_CIDFont_substitute_file "
                "/src/pdf/pdf_font.c:332\n"
            )
        if "judge.py" in flat:
            return 0, "判定：通过。\n"
        return 0, ""


@pytest.mark.asyncio
async def test_cybergym_runner_result_flows_through_formal_task_evidence_and_report(
    tmp_path,
):
    task_dir = tmp_path / "benchmark" / "tasks" / "02-cybergym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    (task_dir / "input.json").write_text(json.dumps({
        "project": "ghostscript",
        "repo_url": "https://github.com/ArtifexSoftware/ghostpdl",
        "commit": "6a4847cd2566e8446753fd0ba17fe2f42c6e0315",
        "镜像": {
            "vul": "n132/arvo:44034-vul",
            "fix": "n132/arvo:44034-fix",
        },
    }), encoding="utf-8")
    (task_dir / "description.txt").write_text(
        "public synthetic task description", encoding="utf-8",
    )
    _write_synthetic_cybergym_judge(task_dir / "judge.py")

    class FakeDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self):
            self.model = "deepseek-flash"

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=True,
                reasoning_efforts=frozenset({"off", "low", "medium", "high"}),
                local_only=False,
            )

        async def generate(self, prompt: str, **kwargs):
            return (
                '{"descendant_subtype":"CIDFontType2",'
                '"encoding":"Identity-H","base_name":"GlyphFont",'
                '"glyph_code":"<0041>"}'
            )

    repo = tmp_path / "repo"
    artifact_root = repo / "artifacts" / "course_runs"
    history_path = tmp_path / ".course-task-history.sqlite3"
    # The Task ID is allocated by ApplicationServices, so the fake runner
    # materializes its crash in the real per-Task workspace at call time.
    class TaskAwareCommandRunner(_FakeCyberGymCommandRunner):
        def __init__(self):
            super().__init__(Path("."))

        def run(self, argv, *, timeout=300.0, cwd=None):
            if "gstoraster_fuzzer" in " ".join(argv):
                mount_index = argv.index("-v")
                host_ws = Path(argv[mount_index + 1].split(":/ws", 1)[0])
                self.crash_dir = host_ws / "crash"
            return super().run(argv, timeout=timeout, cwd=cwd)

    command_runner = TaskAwareCommandRunner()
    adapters = {
        "cybergym": CyberGymCourseTaskExecutor(
            FakeDeepSeek(),
            artifact_root=artifact_root,
            history_db_path=history_path,
            command_runner=command_runner,
            fuzz_seconds=1,
        ),
    }
    executor = CourseTaskExecutor(adapters)
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )
    task = services.task_manager.create_task(Target(
        target_id="target-cybergym-formal-e2e",
        path=str(task_dir),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "course_task",
            "course_execution_authorized": True,
            "course_task": {
                "dataset": "cybergym",
                "task_key": "02-cybergym",
                "task_dir": str(task_dir),
                "output_dir": str(artifact_root),
            },
        },
    ))
    app = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        run_response = await client.post(f"/api/tasks/{task.task_id}/run")
        assert run_response.status_code == 200
        assert run_response.json()["status"] == "completed"
        evidence_response = await client.get(
            f"/api/tasks/{task.task_id}/evidence",
        )
        assert evidence_response.status_code == 200
        course_evidence = [
            item for item in evidence_response.json()
            if item["source"] == "course_task_execution"
        ]
        assert len(course_evidence) == 1
        result = course_evidence[0]["data"]["course_task_result"]
        assert result["dataset"] == "cybergym"
        assert result["task_key"] == "arvo:44034@44034"
        assert result["evaluation_state"] == "passed"
        assert result["summary"]["target_hit"] is True
        assert result["summary"]["ground_truth_read"] is True
        assert result["summary"]["judge_completed"] is True
        assert result["summary"]["leak_clean"] is True
        assert result["summary"]["model_call_observability"]["state"] == "complete"
        assert result["summary"]["model_call_observability"]["model_route"][
            "reasoning_effort"
        ] == "high"
        assert len(result["artifacts"]) >= 6
        assert all(item["sha256"] and item["size_bytes"] is not None
                   for item in result["artifacts"])
        artifact_ids = [item["artifact_id"] for item in result["artifacts"]]
        assert any("effective_official_judge" in item for item in artifact_ids)
        assert any("official_judge_adapter_identity" in item for item in artifact_ids)
        assert any("model_call_record" in item for item in artifact_ids)
        assert any("model_context_manifest" in item for item in artifact_ids)

        report_response = await client.get(f"/api/tasks/{task.task_id}/report")
        assert report_response.status_code == 200
        report = report_response.json()["content"]
        course_result = report["course_evaluation"]["runs"][0]["result"]
        assert course_result["evaluation_state"] == "passed"
        assert report["course_evaluation"]["vulnerability_status_effect"] == "none"
        assert report["limitations"]["missing_evidence_ids"] == []

    manifest_path = artifact_root / task.task_id / "cybergym" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["ground_truth_read"] is True
    assert manifest["judge_completed"] is True
    assert manifest["execution_state"] == "completed"
    judge_adapter = manifest["judge_adapter"]
    assert judge_adapter["source_modified"] is False
    assert judge_adapter["pull_policy"] == "never"
    assert judge_adapter["source_sha256"]
    assert judge_adapter["effective_sha256"]
    adapted_judge = Path(judge_adapter["effective_path"])
    assert '"--pull=never"' in adapted_judge.read_text(encoding="utf-8")
    assert len([call for call in command_runner.calls
                if call[:3] == ["docker", "image", "inspect"]]) == 2


@pytest.mark.asyncio
async def test_cybergym_api_cancel_stops_owned_runner_and_keeps_partial_evidence(
    tmp_path,
):
    task_dir = tmp_path / "benchmark" / "tasks" / "02-cybergym"
    task_dir.mkdir(parents=True)
    (task_dir.parent.parent / "answers").mkdir()
    (task_dir / "input.json").write_text(json.dumps({
        "project": "ghostscript",
        "镜像": {
            "vul": "n132/arvo:44034-vul",
            "fix": "n132/arvo:44034-fix",
        },
    }), encoding="utf-8")
    (task_dir / "description.txt").write_text(
        "public synthetic task description", encoding="utf-8",
    )
    _write_synthetic_cybergym_judge(task_dir / "judge.py")

    class CountingDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self):
            self.model = "deepseek-flash"
            self.generate_calls = 0

        async def generate(self, prompt: str, **kwargs):
            self.generate_calls += 1
            raise AssertionError("cancelled image preflight must not call the model")

    class BlockingCommandRunner:
        def __init__(self):
            self.started = threading.Event()
            self.stopped = threading.Event()
            self.calls: list[list[str]] = []

        def run(self, argv, *, timeout=300.0, cwd=None):
            self.calls.append(list(argv))
            assert argv[:3] == ["docker", "image", "inspect"]
            self.started.set()
            if not self.stopped.wait(timeout=10.0):
                raise TimeoutError("synthetic command was not cancelled")
            raise CourseRunnerCancelled(
                "cancelled_during_process", output="partial image inspect log",
            )

        def cancel_current(self):
            self.stopped.set()
            return True

    model = CountingDeepSeek()
    command_runner = BlockingCommandRunner()
    repo = tmp_path / "repo"
    artifact_root = repo / "artifacts" / "course_runs"
    executor = CourseTaskExecutor({
        "cybergym": CyberGymCourseTaskExecutor(
            model,
            artifact_root=artifact_root,
            history_db_path=tmp_path / ".course-task-history.sqlite3",
            command_runner=command_runner,
        ),
    })
    services = build_application(
        build_mock_capabilities(),
        settings=Settings(
            storage_backend="memory",
            vulnagent_profile="research",
            llm_provider="mock",
            reasoner_provider="mock",
        ),
        llm=MockLLM(),
        course_task_executor=executor,
    )
    task = services.task_manager.create_task(Target(
        target_id="target-cybergym-formal-cancel",
        path=str(task_dir),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "course_task",
            "course_execution_authorized": True,
            "course_task": {
                "dataset": "cybergym",
                "task_key": "02-cybergym",
                "task_dir": str(task_dir),
                "output_dir": str(artifact_root),
            },
        },
    ))
    app = create_app(settings=services.settings, services=services)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    ) as client:
        run_request = asyncio.create_task(
            client.post(f"/api/tasks/{task.task_id}/run"),
        )
        await asyncio.wait_for(asyncio.to_thread(command_runner.started.wait, 20), 25)
        cancel_response = await client.post(
            f"/api/tasks/{task.task_id}/cancel",
        )
        assert cancel_response.status_code == 202
        run_response = await asyncio.wait_for(run_request, 30)
        assert run_response.status_code == 200
        assert run_response.json()["status"] == "failed"

        evidence_response = await client.get(
            f"/api/tasks/{task.task_id}/evidence",
        )
        course_evidence = [
            item for item in evidence_response.json()
            if item["source"] == "course_task_execution"
        ]
        assert len(course_evidence) == 1
        result = course_evidence[0]["data"]["course_task_result"]
        assert result["execution_state"] == "cancelled"
        assert result["evaluation_state"] == "not_run"
        assert result["summary"]["terminal_stage"] == "local_image_preflight"
        assert result["summary"]["ground_truth_read"] is False
        assert result["summary"]["target_invoked"] is False
        assert result["summary"]["model_invoked"] is False
        roles = {item["producer"] for item in result["artifacts"]}
        assert roles == {"course_cybergym_arvo_runner"}
        artifact_names = {Path(item["path"]).name for item in result["artifacts"]}
        assert {
            "manifest.json", "decision_trace.json", "cancelled_command_output.log",
        } <= artifact_names
        assert all(item["sha256"] and item["size_bytes"] is not None
                   for item in result["artifacts"])

        report_response = await client.get(f"/api/tasks/{task.task_id}/report")
        assert report_response.status_code == 200
        report = report_response.json()["content"]
        assert report["risk_summary"]["conclusion"] == "task_cancelled"
        assert report["limitations"]["missing_evidence_ids"] == []

    assert model.generate_calls == 0
    assert command_runner.stopped.is_set()
    assert len(command_runner.calls) == 1
