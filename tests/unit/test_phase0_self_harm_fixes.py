"""Phase 0 offline regression tests: stop self-inflicted spend/loop failures.

Covers P0-1 (per-arm task scope), P0-2 (bounded inflight backoff + separate
embedding quota), P0-3 (scope-isolated unresolved-call blocking), P0-4
(zero-growth early stop opt-in + investigator convergence/abstain) and P0-5
(generic micro-probe opt-in).  Every test is offline: no Docker, no network.
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import sys
from pathlib import Path

import httpx
import pytest

from vulnagent.agent_runtime.interactive_loop import (
    MIN_ZERO_GROWTH_TURNS,
    EarlyStopGate,
    InteractiveLoopConfig,
)
from vulnagent.benchmark.vulngym.interactive_adapter import (
    apply_deterministic_l3,
    interactive_localize_with_code_browser,
)
from vulnagent.llm.openai_compatible import DeepSeekAdapter
from vulnagent.llm.remote_policy import RemoteCallPolicy
from vulnagent.llm.retrieval_client import NeuralRetrievalClient
from vulnagent.llm.spend_ledger import (
    SpendBlocked,
    SpendLedger,
    SpendQuota,
    inflight_backoff_delays,
    is_inflight_block,
)
from vulnagent.research.multi_perspective_explorer import MultiPerspectiveConfig
from vulnagent.settings import Settings


# --------------------------------------------------------------------- helpers
def _load_patch_loop_module():
    root = Path(__file__).resolve().parents[2]
    path = root / "experiments" / "run_patch_loop.py"
    spec = importlib.util.spec_from_file_location(
        "_phase0_run_patch_loop_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _ledger(path: Path, *, calls: int = 10, max_inflight: int = 0) -> SpendLedger:
    ledger = SpendLedger(path, max_inflight_attempts=max_inflight)
    ledger.ensure_scopes([SpendQuota("account:test", calls, 1_000_000)])
    return ledger


def _ok_embed() -> httpx.Response:
    return httpx.Response(200, json={
        "data": [{"index": 0, "embedding": [1.0, 0.0]}],
        "usage": {"total_tokens": 5},
    })


def _chat_body(*, usage: dict | None = None) -> dict:
    body = {
        "id": "chatcmpl-test",
        "model": "deepseek-chat",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop",
        }],
    }
    if usage is not None:
        body["usage"] = usage
    return body


# ------------------------------------------------------------ P0-1: task scope
def test_patch_loop_task_scope_keys_by_target_arm_and_run() -> None:
    loop = _load_patch_loop_module()
    legacy = loop.patch_loop_task_scope("arvo_44574", "legacy", "run-1")
    investigator = loop.patch_loop_task_scope(
        "arvo_44574", "investigator", "run-1")
    assert legacy == "arvo_44574:legacy:run-1"
    assert investigator == "arvo_44574:investigator:run-1"
    assert legacy != investigator


def test_patch_loop_task_scope_isolates_reruns_and_defaults_arm() -> None:
    loop = _load_patch_loop_module()
    first = loop.patch_loop_task_scope("arvo_37575", "legacy", "run-a")
    rerun = loop.patch_loop_task_scope("arvo_37575", "legacy", "run-b")
    assert first != rerun
    assert loop.patch_loop_task_scope("arvo_37575", "", "run-a") == (
        "arvo_37575:default:run-a")
    assert loop.patch_loop_task_scope("", "", "") == "unknown-target:default:run"


def test_patch_loop_scopes_are_seeded_side_by_side_in_one_ledger(
    tmp_path: Path,
) -> None:
    loop = _load_patch_loop_module()
    settings = Settings(
        _env_file=None,
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
        model_task_request_budget=1,
        model_task_token_budget=1000,
    )
    ledger = SpendLedger.from_settings(settings)
    legacy = loop.patch_loop_task_scope("arvo_44574", "legacy", "run-1")
    investigator = loop.patch_loop_task_scope(
        "arvo_44574", "investigator", "run-1")
    legacy_scope = ledger.ensure_task_scope(legacy)
    investigator_scope = ledger.ensure_task_scope(investigator)
    assert legacy_scope == f"task:{legacy}"
    assert investigator_scope == f"task:{investigator}"
    # Exhaust the legacy arm's own quota; the investigator arm stays untouched.
    assert ledger.reserve("legacy-1", (legacy_scope,), 10)
    other = ledger.snapshot(scope=investigator_scope)["quotas"][0]
    assert other["calls_left"] == 1
    ledger.close()


# ------------------------------------------ P0-2: backoff + separate embed quota
def test_inflight_backoff_delays_are_bounded_and_jittered() -> None:
    assert len(inflight_backoff_delays(attempts=0)) == 0
    low = inflight_backoff_delays(random_source=lambda: 0.0)
    high = inflight_backoff_delays(random_source=lambda: 1.0)
    assert len(low) == len(high) == 3
    assert sum(low) <= 6.0 and sum(high) <= 6.0
    assert all(0.0 < delay <= 2.0 for delay in low)
    assert all(a < b for a, b in zip(low, high))


def test_is_inflight_block_only_matches_inflight_limit() -> None:
    assert is_inflight_block(SpendBlocked("inflight_limit", scope="s"))
    assert not is_inflight_block(SpendBlocked("usage_unresolved", scope="s"))
    assert not is_inflight_block(RuntimeError("inflight_limit"))


def test_retrieval_client_retries_transient_inflight_block(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "ledger.sqlite3", max_inflight=1)
    assert ledger.reserve("blocker", ("account:test",), 1)
    sleeps: list[float] = []

    def release_blocker(delay: float) -> None:
        sleeps.append(delay)
        ledger.release("blocker", "test_release")

    calls: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return _ok_embed()

    client = NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="sk-test",
        policy=RemoteCallPolicy.permissive(),
        spend_ledger=ledger,
        spend_scopes=("account:test",),
        transport=httpx.MockTransport(handler),
        sleep=release_blocker,
        inflight_retry_delays=(0.5,),
    )
    vectors = client.embed_texts(["source"], contains_source=True)
    assert vectors == [[1.0, 0.0]]
    assert calls == [1] and sleeps == [0.5]
    assert client.telemetry.inflight_backoff_waits == 1
    ledger.close()


def test_retrieval_client_blocks_after_bounded_inflight_waits(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "ledger.sqlite3", max_inflight=1)
    assert ledger.reserve("blocker", ("account:test",), 1)
    sleeps: list[float] = []
    calls: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover
        calls.append(1)
        return _ok_embed()

    client = NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="sk-test",
        policy=RemoteCallPolicy.permissive(),
        spend_ledger=ledger,
        spend_scopes=("account:test",),
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
        inflight_retry_delays=(0.25, 0.5),
    )
    with pytest.raises(SpendBlocked) as excinfo:
        client.embed_texts(["source"], contains_source=True)
    assert excinfo.value.reason == "inflight_limit"
    assert sleeps == [0.25, 0.5]
    assert client.telemetry.inflight_backoff_waits == 2
    assert client.telemetry.http_attempts == 0 and calls == []
    ledger.close()


@pytest.mark.asyncio
async def test_chat_adapter_retries_transient_inflight_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.llm import openai_compatible as module

    monkeypatch.setattr(module, "inflight_backoff_delays", lambda **_: (0.0,))
    ledger = _ledger(tmp_path / "ledger.sqlite3", calls=5, max_inflight=0)
    original = ledger.reserve
    seen: list[str] = []

    def flaky_reserve(attempt_id, scopes, body_bytes, **kwargs):
        seen.append(attempt_id)
        if len(seen) == 1:
            raise SpendBlocked("inflight_limit", scope="account:test")
        return original(attempt_id, scopes, body_bytes, **kwargs)

    monkeypatch.setattr(ledger, "reserve", flaky_reserve)
    calls: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, json=_chat_body(
            usage={"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}))

    adapter = DeepSeekAdapter(
        api_key="test-key",
        base_url="https://gateway.invalid/v1",
        model="deepseek-chat",
        transport=httpx.MockTransport(handler),
        remote_policy=RemoteCallPolicy.permissive(),
        spend_ledger=ledger,
        spend_scopes=("account:test",),
    )
    result = await adapter.generate("hello")
    assert "ok" in str(result)
    assert len(seen) == 2 and calls == [1]
    ledger.close()


@pytest.mark.asyncio
async def test_chat_adapter_blocks_after_bounded_inflight_waits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.llm import openai_compatible as module

    monkeypatch.setattr(
        module, "inflight_backoff_delays", lambda **_: (0.0, 0.0))
    ledger = _ledger(tmp_path / "ledger.sqlite3", calls=5, max_inflight=0)
    seen: list[str] = []

    def always_inflight(attempt_id, scopes, body_bytes, **kwargs):
        seen.append(attempt_id)
        raise SpendBlocked("inflight_limit", scope="account:test")

    monkeypatch.setattr(ledger, "reserve", always_inflight)
    calls: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover
        calls.append(1)
        return httpx.Response(200, json=_chat_body())

    adapter = DeepSeekAdapter(
        api_key="test-key",
        base_url="https://gateway.invalid/v1",
        model="deepseek-chat",
        transport=httpx.MockTransport(handler),
        remote_policy=RemoteCallPolicy.permissive(),
        spend_ledger=ledger,
        spend_scopes=("account:test",),
    )
    with pytest.raises(SpendBlocked) as excinfo:
        await adapter.generate("hello")
    assert excinfo.value.reason == "inflight_limit"
    assert len(seen) == 3 and calls == []
    ledger.close()


def test_embedding_task_scope_is_separate_from_chat_task_scope(
    tmp_path: Path,
) -> None:
    settings = Settings(
        _env_file=None,
        deepseek_api_key="sk-test-not-a-real-key",
        deepseek_base_url="https://gateway.invalid/v1",
        model_spend_ledger_path=str(tmp_path / "spend.sqlite3"),
    )
    assert settings.model_task_embed_token_budget == 150_000
    client = NeuralRetrievalClient.from_settings(settings, task_scope="t1")
    assert "task:t1:embed" in client.spend_scopes
    assert "task:t1" not in client.spend_scopes
    quotas = {
        row["scope"]: row
        for row in client.spend_ledger.snapshot()["quotas"]
    }
    assert quotas["task:t1:embed"]["tokens_left"] == 150_000
    assert "task:t1" not in quotas
    # Re-seeding the same embed scope is idempotent.
    assert client.spend_ledger.ensure_embed_task_scope("t1") == "task:t1:embed"
    client.spend_ledger.close()


# ------------------------------------ P0-3: scoped unresolved-call blocking
def test_unresolved_block_is_isolated_to_owning_task_scope(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "ledger.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("task:t1", 5, 100_000),
        SpendQuota("task:t2", 5, 100_000),
    ])
    assert ledger.reserve(
        "a1", ("account:test", "task:t1",), 10)
    assert ledger.mark_pending("a1", "cancelled")
    # The untouched task still spends: account-level unresolved state does not
    # lock an unrelated task.
    assert ledger.reserve(
        "a2", ("account:test", "task:t2"), 10, block_on_unresolved=True)
    # The owning task is blocked with the narrow scope reported.
    with pytest.raises(SpendBlocked) as excinfo:
        ledger.reserve(
            "a3", ("account:test", "task:t1"), 10, block_on_unresolved=True)
    assert excinfo.value.reason == "usage_unresolved"
    assert excinfo.value.scope == "task:t1"
    ledger.close()


def test_unresolved_block_falls_back_to_all_scopes_without_task(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "ledger.sqlite3")
    assert ledger.reserve("a1", ("account:test",), 10)
    assert ledger.mark_pending("a1", "cancelled")
    with pytest.raises(SpendBlocked) as excinfo:
        ledger.reserve("a2", ("account:test",), 10, block_on_unresolved=True)
    assert excinfo.value.reason == "usage_unresolved"
    assert excinfo.value.scope == "account:test"
    # Pending reservations are never silently refunded.
    assert ledger.snapshot()["quotas"][0]["calls_left"] == 9
    ledger.close()


def test_unresolved_block_prefers_batch_scope_over_account(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "ledger.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("batch:b1", 5, 100_000),
        SpendQuota("batch:b2", 5, 100_000),
    ])
    assert ledger.reserve("a1", ("account:test", "batch:b1"), 10)
    assert ledger.mark_pending("a1", "cancelled")
    assert ledger.reserve(
        "a2", ("account:test", "batch:b2"), 10, block_on_unresolved=True)
    with pytest.raises(SpendBlocked) as excinfo:
        ledger.reserve(
            "a3", ("account:test", "batch:b1"), 10, block_on_unresolved=True)
    assert excinfo.value.reason == "usage_unresolved"
    assert excinfo.value.scope == "batch:b1"
    ledger.close()


# ------------------------------------------- P0-4: early stop + investigation
def test_early_stop_defaults_off_everywhere() -> None:
    assert Settings(_env_file=None).early_stop_zero_growth_turns == 0
    assert InteractiveLoopConfig().early_stop_zero_growth_turns == 0
    assert MultiPerspectiveConfig().early_stop_zero_growth_turns == 0


def test_early_stop_gate_clamps_positive_limit_to_floor() -> None:
    assert EarlyStopGate(zero_growth_limit=-3).zero_growth_limit == 0
    assert EarlyStopGate(zero_growth_limit=0).zero_growth_limit == 0
    assert EarlyStopGate(zero_growth_limit=2).zero_growth_limit == MIN_ZERO_GROWTH_TURNS


def test_early_stop_gate_requires_sink_or_route_before_zero_growth() -> None:
    gate = EarlyStopGate(zero_growth_limit=3)
    assert gate.zero_growth_limit == 5
    # 6 zero-growth turns (turn 2..6) without any sink/route contact: no stop.
    for _ in range(MIN_ZERO_GROWTH_TURNS + 1):
        assert gate.observe_turn(nodes=1, edges=0) == ""
    assert gate.zero_growth_turns == MIN_ZERO_GROWTH_TURNS

    reached = EarlyStopGate(zero_growth_limit=3)
    reached.observe_tool(
        "code.inspect_function_ops",
        {"status": "ok", "ops": [{"op_kind": "exec_cmd"}]},
    )
    assert reached.sink_or_route_reached
    for _ in range(MIN_ZERO_GROWTH_TURNS):
        assert reached.observe_turn(nodes=1, edges=0) == ""
    assert reached.observe_turn(nodes=1, edges=0) == "zero_growth"


def test_early_stop_gate_sink_detection_variants() -> None:
    cases = [
        ("code.list_entrypoints", {"total_matched": 2}),
        ("code.list_entrypoints", {"entries_text": "route GET /x"}),
        ("code.inspect_function_ops", {"ops_text": "10: [network] send()"}),
        ("code.diff_sibling_routes", {"anomalies": [{"kind": "guard_gap"}]}),
    ]
    for tool, payload in cases:
        gate = EarlyStopGate(zero_growth_limit=2)
        gate.observe_tool(tool, payload)
        assert gate.sink_or_route_reached, (tool, payload)

    quiet = EarlyStopGate(zero_growth_limit=2)
    quiet.observe_tool("code.list_entrypoints", {"total_matched": 0})
    quiet.observe_tool("code.inspect_function_ops", {"ops": [{"op_kind": "log"}]})
    quiet.observe_tool("code.diff_sibling_routes", {"anomalies": []})
    assert not quiet.sink_or_route_reached


class _StubInvestigator:
    def tool_schema(self) -> dict:
        return {"name": "submit_patch_plan", "parameters": {"type": "object"}}

    def _noop(self, *_args, **_kwargs) -> dict:
        return {"status": "ok"}

    inspect_asan_stacks = _noop
    read_lines = _noop
    search_text = _noop
    find_callers = _noop
    get_symbol_def = _noop
    inspect_build_and_harness = _noop
    run_upstream_tests = _noop
    probe_runtime_values = _noop
    submit_patch_plan = _noop


class _StubLLM:
    def __init__(self, replies: list[str]) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **_options: object) -> str:
        self.prompts.append(prompt)
        return self.replies.pop(0)


def test_investigator_prompt_injects_convergence_override_near_the_end() -> None:
    from vulnagent.verification.patch_investigator import PatchInvestigationAgent

    agent = PatchInvestigationAgent(
        _StubInvestigator(), _StubLLM([]), max_steps=4)
    assert "CONVERGENCE OVERRIDE" not in agent._prompt("task", [], 1)
    assert "CONVERGENCE OVERRIDE" not in agent._prompt("task", [], 2)
    assert "CONVERGENCE OVERRIDE" in agent._prompt("task", [], 3)
    assert "CONVERGENCE OVERRIDE" in agent._prompt("task", [], 4)

    short = PatchInvestigationAgent(
        _StubInvestigator(), _StubLLM([]), max_steps=1)
    assert "CONVERGENCE OVERRIDE" not in short._prompt("task", [], 1)


def test_investigator_abstain_ends_round_honestly() -> None:
    from vulnagent.verification.patch_investigator import PatchInvestigationAgent

    llm = _StubLLM([
        '{"tool":"abstain","arguments":{"reason":"no defensible fix"}}',
    ])
    agent = PatchInvestigationAgent(
        _StubInvestigator(), llm, max_steps=2)
    result = asyncio.run(agent.run("task"))
    assert result["status"] == "abstained"
    assert result["reason"] == "no defensible fix"
    assert result["steps"] == 1 and result["probe_calls"] == 0
    assert result["trace"][-1]["status"] == "abstained"
    assert "CONVERGENCE OVERRIDE" in llm.prompts[0]


# ------------------------------------------------ P0-5: generic micro-probe
class _TraceBrowser:
    def __init__(self) -> None:
        self.trace_calls_seen = 0
        self.runtime_probes = 0
        self.micro_poc_runtime = self._runtime

    def trace_calls(self, symbol: str, **_kwargs: object) -> dict:
        self.trace_calls_seen += 1
        return {
            "status": "ok",
            "edge_count": 1,
            "paths": [{
                "symbols": [symbol, "writeFile"],
                "files": [{"file": "src/app.js", "line": 3, "kind": "call"}],
            }],
        }

    def _runtime(self, _probe: object) -> dict:
        self.runtime_probes += 1
        return {"guard_blocked": False, "runtime": "test"}


def _l3_record() -> dict:
    return {
        "key": ("src/app.js", 2, "src/app.js", 3),
        "note": "query name reaches writeFile",
        "score": 3.0,
        "sink_category": "path_traversal",
    }


def _l3_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "app.js").write_text(
        "function download(req, res) {\n"
        "  const name = String(req.query.name || '');\n"
        "  return writeFile('/srv/' + name);\n"
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


def test_generic_micro_probe_disabled_skips_sandbox_but_keeps_trace(
    tmp_path: Path,
) -> None:
    repo = _l3_repo(tmp_path)
    browser = _TraceBrowser()
    records = [_l3_record()]
    stats = apply_deterministic_l3(
        records, browser, repo,
        category_text="path traversal", max_trace=10, max_probe=5,
        enable_micro_probe=False,
    )
    assert stats["micro_probe_enabled"] is False
    assert stats["micro_poc_runs"] == 0
    assert browser.runtime_probes == 0
    assert stats["trace_calls"] >= 1
    assert records[0].get("micro_poc_status") is None
    assert records[0]["score"] == 3.0


def test_generic_micro_probe_remains_available_for_direct_callers(
    tmp_path: Path,
) -> None:
    repo = _l3_repo(tmp_path)
    browser = _TraceBrowser()
    records = [_l3_record()]
    stats = apply_deterministic_l3(
        records, browser, repo,
        category_text="path traversal", max_trace=10, max_probe=5,
    )
    assert stats["micro_probe_enabled"] is True
    assert stats["micro_poc_runs"] == 1
    assert browser.runtime_probes == 2


def test_public_adapter_defaults_generic_micro_probe_off() -> None:
    signature = inspect.signature(interactive_localize_with_code_browser)
    parameter = signature.parameters["enable_generic_micro_probe"]
    assert parameter.default is False
    dual = inspect.signature(
        __import__(
            "vulnagent.benchmark.vulngym.interactive_adapter",
            fromlist=["_run_dual_parallel_localization"],
        )._run_dual_parallel_localization
    )
    assert dual.parameters["enable_generic_micro_probe"].default is False


def test_batch_cli_requires_explicit_opt_in_for_generic_micro_probe() -> None:
    from vulnagent.benchmark.course_vulngym_batch import _build_parser

    parser = _build_parser()
    base_args = ["--vendor", "vendor-dir", "--out", "out-dir"]
    default_args = parser.parse_args(base_args)
    assert default_args.enable_generic_micro_probe is False
    assert default_args.enable_micro_poc_tool is True

    opted_in = parser.parse_args(base_args + ["--enable-generic-micro-probe"])
    assert opted_in.enable_generic_micro_probe is True


def test_public_adapter_defaults_target_micro_exec_off() -> None:
    signature = inspect.signature(interactive_localize_with_code_browser)
    assert signature.parameters["enable_target_micro_exec"].default is False
    dual = inspect.signature(
        __import__(
            "vulnagent.benchmark.vulngym.interactive_adapter",
            fromlist=["_run_dual_parallel_localization"],
        )._run_dual_parallel_localization
    )
    assert dual.parameters["enable_target_micro_exec"].default is False


def test_batch_cli_requires_explicit_opt_in_for_target_micro_exec() -> None:
    from vulnagent.benchmark.course_vulngym_batch import (
        CourseVulnGymBatchRunner,
        _build_parser,
    )

    parser = _build_parser()
    base_args = ["--vendor", "vendor-dir", "--out", "out-dir"]
    default_args = parser.parse_args(base_args)
    assert default_args.enable_target_micro_exec is False
    opted_in = parser.parse_args(base_args + ["--enable-target-micro-exec"])
    assert opted_in.enable_target_micro_exec is True
    runner_signature = inspect.signature(CourseVulnGymBatchRunner.__init__)
    assert runner_signature.parameters["enable_target_micro_exec"].default is False


def test_interactive_trace_declares_all_phase_timings() -> None:
    import time as _time

    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _PHASE_TIMING_KEYS,
        _add_phase_timing,
        _new_phase_timings,
    )

    assert _PHASE_TIMING_KEYS == (
        "audit_bundle",
        "pre_retrieval",
        "interactive_browse",
        "l3_trace",
        "neural_rerank",
        "skeptic",
        "listwise_adjudicator",
        "target_micro_exec",
    )
    timings = _new_phase_timings()
    assert set(timings) == set(_PHASE_TIMING_KEYS)
    assert all(type(value) is float and value == 0.0 for value in timings.values())
    _add_phase_timing(timings, "skeptic", _time.perf_counter() - 0.01)
    assert timings["skeptic"] > 0.0
    assert timings["target_micro_exec"] == 0.0