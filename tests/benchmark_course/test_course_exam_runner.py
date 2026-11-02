"""Tests for the autonomous course-exam runner.

Coverage:
  * answers denylist hard-rejects evaluator-only paths while allowing the
    white-box task tree;
  * the runner aborts when leaked terms sit in the agent workspace;
  * an offline (no-model) run over a synthetic HTTP-server task produces a
    schema-valid findings.jsonl whose deterministic (entry, sink) pair lands on
    the real handler/defect lines.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from pathlib import Path

import httpx
import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vulnagent.benchmark.course_exam_runner import CourseExamRunner  # noqa: E402
from vulnagent.benchmark.course_vulngym import load_course_input  # noqa: E402
from vulnagent.benchmark.course_vulngym_localize import (  # noqa: E402
    classify_category,
)
from vulnagent.benchmark import course_exam_runner as exam_runner_module  # noqa: E402
from vulnagent.llm.base import (  # noqa: E402
    BaseLLM,
    LLMCapabilities,
    LLMResponse,
    LLMUsage,
)
from vulnagent.llm.openai_compatible import DeepSeekAdapter  # noqa: E402
from vulnagent.benchmark.course_task_history import (  # noqa: E402
    CourseTaskAlreadyConsumed,
)
from vulnagent.benchmark.leak_guard import (  # noqa: E402
    AnswersDenylist,
    WorkspaceLeakError,
)


def test_answers_denylist_blocks_answer_paths(tmp_path: Path) -> None:
    answers = tmp_path / "benchmark" / "answers" / "01-vulngym"
    answers.mkdir(parents=True)
    (answers / "answer.json").write_text("{}", encoding="utf-8")
    denylist = AnswersDenylist([answers.parent])

    with pytest.raises(WorkspaceLeakError):
        denylist.assert_allowed(answers / "answer.json")
    with pytest.raises(WorkspaceLeakError):
        denylist.assert_allowed(answers)
    # White-box task tree stays allowed.
    task_src = tmp_path / "benchmark" / "tasks" / "01-vulngym" / "src"
    task_src.mkdir(parents=True)
    assert denylist.assert_allowed(task_src) == task_src.resolve()


def test_denylist_is_blocked_helper(tmp_path: Path) -> None:
    root = tmp_path / "answers"
    root.mkdir()
    d = AnswersDenylist([root])
    assert d.is_blocked(root / "answer.json") is True
    assert d.is_blocked(tmp_path / "input.json") is False


def _make_synthetic_task(tmp_path: Path) -> Path:
    """Build a minimal benchmark/tasks/<id> tree with one vulnerable server."""
    task = tmp_path / "benchmark" / "tasks" / "00-demo"
    src = task / "src" / "demo"
    src.mkdir(parents=True)

    (task / "input.json").write_text(json.dumps({
        "repo_url": "https://github.com/demo/demo",
        "commit": "a" * 40,
        "project": "demo",
        "source_tree": {"path": "benchmark/tasks/00-demo/src/demo"},
        "service": {"bind": "0.0.0.0:8000", "container_port": 8000,
                    "protocol": "http"},
    }), encoding="utf-8")

    # A tiny HTTP app: do_GET handler -> self.path input -> os._exit(0).
    (src / "demo_app.py").write_text(
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "import os\n"
        "\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        sp = self.path[1:]\n"
        "        if sp == 'bye':\n"
        "            print('bye')\n"
        "            os._exit(0)\n"
        "\n"
        "def main():\n"
        "    HTTPServer(('', 8000), Handler).serve_forever()\n",
        encoding="utf-8",
    )
    return task


def test_offline_run_produces_schema_valid_findings(tmp_path: Path) -> None:
    task = _make_synthetic_task(tmp_path)
    out = tmp_path / "run"
    runner = CourseExamRunner(
        task, out, use_model=False, max_findings=200,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    )
    result = runner.run()

    assert result.n_findings > 0
    findings = [json.loads(l) for l in
                result.findings_path.read_text(encoding="utf-8").splitlines()
                if l.strip()]
    required = {"repo_url", "commit", "entry_point", "critical_operation",
                "trace", "reasoning"}
    for f in findings:
        assert required <= set(f)
        assert f["repo_url"] == "https://github.com/demo/demo"
        assert f["commit"] == "a" * 40
        # The white-box root is src/demo itself, so files are repo-root
        # relative (demo_app.py); the real nltk tree yields nltk/... prefix
        # the same way because the package directory sits inside the root.
        assert f["entry_point"]["file"] == "demo_app.py"
        assert f["critical_operation"]["file"] == "demo_app.py"

    # Deterministic funccluster must pair the do_GET handler with os._exit(0).
    do_get_line = 6      # line of `def do_GET` in demo_app.py
    exit_line = 9        # line of `os._exit(0)`
    pair = next(
        (f for f in findings
         if f["entry_point"]["file"] == "demo_app.py"
         and abs(f["entry_point"]["line"] - do_get_line) <= 2
         and abs(f["critical_operation"]["line"] - exit_line) <= 2),
        None,
    )
    assert pair is not None, f"no handler->sink pair found in {findings[:3]}"
    # Trace starts at the entry and ends at the sink.
    assert pair["trace"][0]["line"] == pair["entry_point"]["line"]


@pytest.mark.asyncio
async def test_cancel_during_static_scan_skips_model_and_writes_partial_run(
    tmp_path: Path, monkeypatch,
) -> None:
    class UnusedDeepSeek(BaseLLM):
        provider = "deepseek"

        def __init__(self):
            self.calls = 0

        async def generate(self, prompt: str, **kwargs):
            self.calls += 1
            raise AssertionError("model should be skipped after static cancellation")

    task = _make_synthetic_task(tmp_path)
    scan_started = threading.Event()
    release_scan = threading.Event()
    real_scan = exam_runner_module.scan_tree

    def blocking_scan(*args, **kwargs):
        scan_started.set()
        if not release_scan.wait(timeout=10):
            raise TimeoutError("synthetic scan was not released")
        return real_scan(*args, **kwargs)

    monkeypatch.setattr(exam_runner_module, "scan_tree", blocking_scan)
    model = UnusedDeepSeek()
    runner = CourseExamRunner(
        task, tmp_path / "run-cancel-static", llm=model, use_model=True,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    )
    running = asyncio.create_task(runner.run_async())
    assert await asyncio.wait_for(asyncio.to_thread(scan_started.wait), timeout=10)
    assert runner.cancel_task() is True
    release_scan.set()

    result = await asyncio.wait_for(running, timeout=20)
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert result.cancelled is True
    assert model.calls == 0
    assert manifest["execution_state"] == "cancelled"
    assert manifest["cancellation"]["stage"] == "static_analysis"
    assert manifest["cancellation"]["model_request_started"] is False
    assert result.findings_path.is_file()


def test_vulngym_task_is_reserved_before_a_second_run(tmp_path: Path) -> None:
    task = _make_synthetic_task(tmp_path)
    history = tmp_path / ".course-task-history.sqlite3"
    first = CourseExamRunner(
        task, tmp_path / "first", use_model=False,
        history_db_path=history,
    ).run()
    manifest = json.loads(first.manifest_path.read_text(encoding="utf-8"))
    assert manifest["course_task_reservation"]["state"] == "consumed_before_execution"

    second_out = tmp_path / "second"
    with pytest.raises(CourseTaskAlreadyConsumed, match="vulngym"):
        CourseExamRunner(
            task, second_out, use_model=False, history_db_path=history,
        ).run()
    assert not (second_out / "export" / "findings.jsonl").exists()


def test_vulngym_retest_is_explicit_one_time_and_linked_to_first_run(
    tmp_path: Path,
) -> None:
    task = _make_synthetic_task(tmp_path)
    history = tmp_path / ".course-task-history.sqlite3"
    first = CourseExamRunner(
        task, tmp_path / "first-retest-control", use_model=False,
        history_db_path=history,
    ).run()
    original_manifest = json.loads(
        first.manifest_path.read_text(encoding="utf-8"),
    )

    retest = CourseExamRunner(
        task, tmp_path / "authorized-retest", use_model=False,
        history_db_path=history,
        retest_authorization="user_authorized_once",
    ).run()
    retest_manifest = json.loads(
        retest.manifest_path.read_text(encoding="utf-8"),
    )
    reservation = retest_manifest["course_task_reservation"]
    assert reservation["state"] == "retest_consumed_before_execution"
    assert reservation["parent_run_id"] == original_manifest["run_id"]
    assert reservation["run_id"] == retest_manifest["run_id"]

    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest"):
        CourseExamRunner(
            task, tmp_path / "third-run", use_model=False,
            history_db_path=history,
            retest_authorization="user_authorized_once",
        ).run()
    assert not (tmp_path / "third-run" / "export" / "findings.jsonl").exists()


def test_observed_entry_surface_leads_dense_distractor(tmp_path: Path) -> None:
    task = _make_synthetic_task(tmp_path)
    src = task / "src" / "demo"
    # This file is deliberately sink-dense and named like an app, so generic
    # source/sink ranking would place it ahead of the actual HTTP handler.
    noisy = "import os\n\ndef unrelated():\n" + "    os._exit(1)\n" * 24
    (src / "aaa_noise_app.py").write_text(noisy, encoding="utf-8")

    out = tmp_path / "run-priority"
    result = CourseExamRunner(
        task, out, use_model=False, max_findings=1,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run()
    finding = json.loads(result.findings_path.read_text(encoding="utf-8").splitlines()[0])
    trace = json.loads(result.decision_trace_path.read_text(encoding="utf-8"))
    scan = next(step for step in trace if step["step"] == "static_sink_scan")

    assert scan["observation"]["entry_surface_files"] == ["demo_app.py"]
    assert finding["entry_point"]["file"] == "demo_app.py"
    assert finding["critical_operation"]["file"] == "demo_app.py"

    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert len(manifest["source_tree_sha256"]) == 64
    assert len(manifest["code_identity"]["sha256"]) == 64
    assert "src/vulnagent/automation/cli.py" in manifest["code_identity"]["files"]
    assert "src/vulnagent/benchmark/course_task_executor.py" in (
        manifest["code_identity"]["files"]
    )
    assert "src/vulnagent/benchmark/course_task_history.py" in (
        manifest["code_identity"]["files"]
    )
    assert manifest["endpoint_relation"]["status"] == "available"
    assert manifest["pre_relation_candidate_count"] > 0
    assert manifest["n_findings"] == result.n_findings
    assert result.pre_relation_findings_path is not None
    assert result.endpoint_exploration_path is not None
    assert result.endpoint_relation_evidence_path is not None
    relation_evidence = [
        json.loads(line) for line in
        result.endpoint_relation_evidence_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(relation_evidence) == result.n_findings
    assert all(item["status"] == "resolved" for item in relation_evidence)
    assert manifest["endpoint_relation"]["source_snapshot_id"] == (
        manifest["source_tree_sha256"]
    )
    assert manifest["execution_config"]["max_findings"] == 1
    assert manifest["execution_config"]["use_model"] is False
    assert result.n_findings == 1
    assert manifest["finding_limit_reached"] is True


def test_http_service_metadata_does_not_supply_a_vulnerability_class(
    tmp_path: Path,
) -> None:
    task = _make_synthetic_task(tmp_path)
    inp = load_course_input(task / "input.json")
    runner = CourseExamRunner(
        task, tmp_path / "run-public-category", use_model=False,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    )

    public = runner._build_public_advisory(inp)
    public_text = json.dumps(public, ensure_ascii=False).casefold()
    knowledge = classify_category(
        f"{public['vuln_category_l1']} {public['vuln_category_l2']}"
    )

    assert "shutdown" not in public_text
    assert "拒绝服务" not in public_text
    assert any(r"os\._exit" in pattern for pattern in knowledge.sink)


def test_runner_aborts_on_workspace_leak(tmp_path: Path) -> None:
    task = _make_synthetic_task(tmp_path)
    out = tmp_path / "run"
    out.mkdir(parents=True)
    # Plant a leaked answer file inside the agent workspace before the run.
    ws = out / "discover" / "agent_workspace"
    ws.mkdir(parents=True)
    (ws / "answer.json").write_text("{}", encoding="utf-8")

    runner = CourseExamRunner(
        task, out, use_model=False,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    )
    with pytest.raises(WorkspaceLeakError):
        runner.run()


def test_decision_trace_persisted(tmp_path: Path) -> None:
    task = _make_synthetic_task(tmp_path)
    out = tmp_path / "run"
    runner = CourseExamRunner(
        task, out, use_model=False,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    )
    result = runner.run()
    trace = json.loads(result.decision_trace_path.read_text(encoding="utf-8"))
    steps = {t["step"] for t in trace}
    assert "leak_self_check" in steps
    assert "program_understanding" in steps
    assert "static_sink_scan" in steps
    assert "export_findings" in steps
    for t in trace:
        assert set(t) >= {"step", "assumption", "action", "observation",
                          "next_decision_reason"}


def test_model_trace_stores_context_and_hashes_without_raw_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = _make_synthetic_task(tmp_path)

    class FakeDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self):
            self.requested_max_tokens = None
            self.requested_reasoning_effort = None

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=True,
                reasoning_efforts=frozenset({"off", "low", "medium", "high"}),
                local_only=False,
            )

        async def generate(self, prompt: str, **kwargs) -> str:
            assert "demo_app.py" in prompt
            self.requested_max_tokens = kwargs.get("max_tokens")
            self.requested_reasoning_effort = kwargs.get("reasoning_effort")
            return (
                '{"entry_point":[{"file":"demo_app.py","line":6}],'
                '"critical_operation":[{"file":"demo_app.py","line":9}]}'
            )

    llm = FakeDeepSeek()
    result = CourseExamRunner(
        task, tmp_path / "model-run", llm=llm, use_model=True,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run()

    trace = json.loads(result.decision_trace_path.read_text(encoding="utf-8"))
    model_step = next(item for item in trace if item["step"] == "model_pick")
    observation = model_step["observation"]
    assert observation["parse_status"] == "valid_with_picks"
    assert observation["response_sha256"]
    assert "model_raw" not in observation
    context_ref = observation["context_manifest_ref"]
    assert context_ref["context_manifest_id"]
    context = json.loads(
        (result.out_dir / "discover" / context_ref["path"])
        .read_text(encoding="utf-8")
    )
    assert context["files_selected"]
    assert context["output_token_budget"] == 8_192
    assert context["source_excerpt_text_persisted"] is False
    call_record = json.loads(
        (result.out_dir / "discover" / "model_calls.jsonl")
        .read_text(encoding="utf-8").splitlines()[0]
    )
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    model_outcome = manifest["model_call_outcome"]
    assert llm.requested_max_tokens == 8_192
    assert llm.requested_reasoning_effort == "high"
    assert model_outcome["max_output_tokens"] == 8_192
    assert model_outcome["finish_reason"] is None
    assert call_record["status"] == "valid_with_picks"
    assert call_record["provider"] == "deepseek"
    assert call_record["usage_status"] == "unknown"
    assert call_record["reasoning_effort"] == "high"
    assert call_record["route_role"] == "primary"
    assert call_record["route_degradation"] == "none"
    assert call_record["context_manifest_id"] == context["context_manifest_id"]
    assert model_outcome["call_status"] == "valid_with_picks"
    assert model_outcome["provider_response_received"] is True
    assert model_outcome["content_is_final"] is True
    assert model_outcome["usage_status"] == "unknown"
    assert model_outcome["observability_state"] == "complete"
    assert model_outcome["model_route"]["reasoning_effort"] == "high"
    assert model_outcome["model_route"]["timeout_seconds"] > 0
    assert model_outcome["model_call_ref"]["call_id"] == call_record["call_id"]
    assert model_outcome["context_manifest_ref"]["context_manifest_id"] == (
        context["context_manifest_id"]
    )
    from vulnagent.benchmark.course_task_executor import (
        VulnGymCourseTaskExecutor,
    )

    _, formal_summary = VulnGymCourseTaskExecutor._collect_model_observability(
        result.out_dir, manifest,
    )
    assert formal_summary["state"] == "complete"
    assert formal_summary["model_route"]["reasoning_effort"] == "high"
    tampered_manifest = dict(manifest)
    tampered_outcome = dict(manifest["model_call_outcome"])
    tampered_outcome["model_route"] = {
        **tampered_outcome["model_route"],
        "reasoning_effort": "off",
    }
    tampered_manifest["model_call_outcome"] = tampered_outcome
    _, tampered_summary = VulnGymCourseTaskExecutor._collect_model_observability(
        result.out_dir, tampered_manifest,
    )
    assert tampered_summary["state"] == "incomplete"
    assert "model_call_artifact_invalid" in tampered_summary["errors"]


def test_context_manifest_write_failure_blocks_provider_and_marks_formal_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = _make_synthetic_task(tmp_path)

    class CountingDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self) -> None:
            self.calls = 0

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=True,
                reasoning_efforts=frozenset({"off", "high"}),
                local_only=False,
            )

        async def generate(self, prompt: str, **kwargs) -> str:
            self.calls += 1
            return '{"entry_point":[],"critical_operation":[]}'

    def fail_context_write(self, workspace, manifest):
        raise OSError("synthetic context storage failure")

    monkeypatch.setattr(
        exam_runner_module.ModelCallRecorder,
        "write_context_manifest",
        fail_context_write,
    )
    model = CountingDeepSeek()
    result = CourseExamRunner(
        task, tmp_path / "context-write-failure", llm=model, use_model=True,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run()

    assert model.calls == 0
    assert result.n_findings > 0  # deterministic synthesis remains available
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    outcome = manifest["model_call_outcome"]
    assert outcome["call_status"] == "preflight_failed"
    assert outcome["error_category"] == "context_manifest_persistence_failed"
    assert outcome["provider_response_received"] is False
    assert outcome["context_manifest_ref"] is None
    assert outcome["observability_state"] == "incomplete"

    call_record = json.loads(
        (result.out_dir / "discover" / "model_calls.jsonl")
        .read_text(encoding="utf-8").splitlines()[0]
    )
    assert call_record["status"] == "preflight_failed"
    assert call_record["provider_attempts"] == []
    assert call_record["context_manifest_id"]

    from vulnagent.benchmark.course_task_executor import (
        VulnGymCourseTaskExecutor,
    )

    _, formal_summary = VulnGymCourseTaskExecutor._collect_model_observability(
        result.out_dir, manifest,
    )
    assert formal_summary["state"] == "incomplete"
    assert "context_manifest_reference_missing" in formal_summary["errors"]


def test_model_picks_are_discarded_when_call_record_cannot_be_persisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = _make_synthetic_task(tmp_path)

    class PickingDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        def __init__(self) -> None:
            self.calls = 0

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=True,
                reasoning_efforts=frozenset({"off", "high"}),
                local_only=False,
            )

        async def generate(self, prompt: str, **kwargs) -> str:
            self.calls += 1
            assert "demo_app.py" in prompt
            return (
                '{"entry_point":[{"file":"demo_app.py","line":6}],'
                '"critical_operation":[{"file":"demo_app.py","line":9}]}'
            )

    def fail_call_record(self, workspace, record):
        raise OSError("synthetic call-record storage failure")

    monkeypatch.setattr(
        exam_runner_module.ModelCallRecorder,
        "record_call",
        fail_call_record,
    )
    model = PickingDeepSeek()
    result = CourseExamRunner(
        task, tmp_path / "call-record-failure", llm=model, use_model=True,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run()

    assert model.calls == 1
    assert result.n_findings > 0  # use deterministic, auditable fallback
    trace = json.loads(result.decision_trace_path.read_text(encoding="utf-8"))
    model_step = next(item for item in trace if item["step"] == "model_pick")
    assert model_step["observation"]["model_picks"] == {
        "entry_point": [], "critical_operation": [],
    }
    assert model_step["observation"]["call_status"] == "observability_incomplete"
    assert model_step["observation"]["model_call_persistence_error"] == "OSError"

    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    outcome = manifest["model_call_outcome"]
    assert outcome["call_status"] == "observability_incomplete"
    assert outcome["error_category"] == "model_call_persistence_failed"
    assert outcome["provider_response_received"] is True
    assert outcome["context_manifest_ref"] is not None
    assert outcome["model_call_ref"] is None
    assert outcome["observability_state"] == "incomplete"
    assert outcome["model_route"]["reasoning_effort"] == "high"
    assert "model_call_persistence_failed" in outcome["observability_errors"]

    from vulnagent.benchmark.course_task_executor import (
        VulnGymCourseTaskExecutor,
    )

    _, formal_summary = VulnGymCourseTaskExecutor._collect_model_observability(
        result.out_dir, manifest,
    )
    assert formal_summary["state"] == "incomplete"
    assert "model_call_artifact_reference_missing" in formal_summary["errors"]


def test_model_assistance_requires_an_injected_provider(tmp_path: Path) -> None:
    task = _make_synthetic_task(tmp_path)
    with pytest.raises(ValueError, match="injected BaseLLM"):
        CourseExamRunner(task, tmp_path / "missing-provider", use_model=True)


def test_reasoning_only_response_preserves_usage_and_request_id(
    tmp_path: Path,
) -> None:
    task = _make_synthetic_task(tmp_path)

    def response(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"x-request-id": "req-course-reasoning-only-7"},
            json={
                "choices": [{"message": {
                    "content": "",
                    "reasoning_content": "private reasoning must never persist",
                }, "finish_reason": "length"}],
                "usage": {
                    "prompt_tokens": 125,
                    "completion_tokens": 700,
                    "total_tokens": 825,
                },
            },
        )

    llm = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test/v1",
        model="deepseek-flash",
        transport=httpx.MockTransport(response),
    )
    result = CourseExamRunner(
        task, tmp_path / "reasoning-only-run", llm=llm, use_model=True,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run()

    call_record = json.loads(
        (result.out_dir / "discover" / "model_calls.jsonl")
        .read_text(encoding="utf-8").splitlines()[0]
    )
    assert call_record["status"] == "provider_error"
    assert call_record["error_category"] == "empty_final_content"
    assert call_record["usage_status"] == "available"
    assert call_record["usage"]["total_tokens"] == 825
    assert call_record["request_id"] == "req-course-reasoning-only-7"
    assert call_record["provider_response_received"] is True
    assert call_record["content_is_final"] is False
    assert call_record["finish_reason"] == "length"
    assert call_record["provider_attempts"][0]["status"] == "response_received"
    assert "private reasoning" not in json.dumps(call_record)
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest["model_call_outcome"]["finish_reason"] == "length"
    assert manifest["model_call_outcome"]["max_output_tokens"] == 8_192


def test_nonfinal_llm_response_is_never_parsed_or_persisted(
    tmp_path: Path,
) -> None:
    task = _make_synthetic_task(tmp_path)

    class ReasoningOnlyDeepSeek(BaseLLM):
        provider = "deepseek"
        model = "deepseek-flash"

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=True,
                reasoning_efforts=frozenset({"off", "high"}),
                local_only=False,
            )

        async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
            return LLMResponse(
                text="private reasoning that must not persist",
                usage=LLMUsage(
                    prompt_tokens=80, completion_tokens=400, total_tokens=480,
                ),
                request_id="req-course-nonfinal-8",
                content_is_final=False,
                finish_reason="private reasoning must not persist",
            )

        async def generate(self, prompt: str, **kwargs) -> str:
            return "private reasoning that must not persist"

    result = CourseExamRunner(
        task, tmp_path / "nonfinal-run", llm=ReasoningOnlyDeepSeek(),
        use_model=True,
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run()
    call_record = json.loads(
        (result.out_dir / "discover" / "model_calls.jsonl")
        .read_text(encoding="utf-8").splitlines()[0]
    )
    serialized = json.dumps(call_record, ensure_ascii=False)
    assert call_record["status"] == "reasoning_only_response"
    assert call_record["content_is_final"] is False
    assert call_record["provider_response_received"] is True
    assert call_record["request_id"] == "req-course-nonfinal-8"
    assert call_record["usage"]["total_tokens"] == 480
    assert call_record["output_sha256"] is None
    assert call_record["output_chars"] == 0
    assert call_record["finish_reason"] is None
    assert "private reasoning" not in serialized


def test_course_model_factory_pins_deepseek_settings(monkeypatch) -> None:
    from vulnagent.benchmark.course_model import build_course_deepseek_llm
    from vulnagent.llm.router import LLMRouter
    from vulnagent.settings import Settings
    import vulnagent.settings as settings_module

    class FakeDeepSeek:
        provider = "deepseek"

    class FakeRouter:
        def get(self, name: str):
            assert name == "deepseek"
            return FakeDeepSeek()

    captured: dict[str, object] = {}

    def fake_from_settings(cls, settings):
        captured["settings"] = settings
        return FakeRouter()

    monkeypatch.setattr(
        settings_module, "get_settings",
        lambda: Settings(deepseek_api_key="test-key"),
    )
    monkeypatch.setattr(LLMRouter, "from_settings", classmethod(fake_from_settings))

    llm = build_course_deepseek_llm(
        model_name="deepseek-flash", timeout_seconds=121.0,
    )

    settings = captured["settings"]
    assert settings.llm_provider == "deepseek"
    assert settings.deepseek_model == "deepseek-flash"
    assert settings.deepseek_timeout_seconds == 121.0
    assert llm.provider == "deepseek"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
