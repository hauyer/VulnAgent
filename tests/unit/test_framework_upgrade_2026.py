"""Comprehensive unit & integration tests for the VulnAgent framework upgrade.

Covers all five architectural pillars:
1. Three-layer Fact-Intent Graph projection (Title -> Summary -> Evidence)
   wired into AgentRuntime and evidence/graph.py;
2. Sandboxed WorkspaceCodeBrowser (list/search/read/callers/sibling-route diff)
   registered in ToolRegistry via bootstrap and wired into CodeAuditAgent +
   VulnGym interactive localization;
3. Bounded InteractiveAgentLoop with allow-list enforcement, truncation guard,
   FactGraph ingestion, and stall stop-loss;
4. Budget-aware ModelPolicy tiering + Commander budget stop-loss + parallel
   FanoutManager-backed EnsembleOrchestrator with stop-loss & isolation;
5. Source-guided semantic seed synthesis + coverage-plateau loop in
   ArvoCaseRunner and zero-strategy deterministic ProcessWatchdog.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from vulnagent.agent_runtime import (
    AgentRoute,
    EnsembleOrchestrator,
    FactKind,
    FactNode,
    FanoutPolicy,
    InteractiveAgentLoop,
    InteractiveLoopConfig,
    LayeredFactGraph,
    ModuleResult,
    Supervisor,
)
from vulnagent.agent_runtime.state import initial_runtime_state
from vulnagent.automation.watchdog import ProcessWatchdog, WatchdogConfig
from vulnagent.benchmark.course_arvo_campaign import (
    ArvoCaseRunner,
    build_afl_fuzz_cmd,
    crash_location_is_target,
    discover_out_artifacts,
    parse_afl_stats,
    parse_arvo_script,
)
from vulnagent.benchmark.course_vulngym_batch import load_redacted_candidates
from vulnagent.benchmark.course_vulngym_localize import (
    interactive_localize_with_code_browser,
)
from vulnagent.bootstrap import build_mock_application, build_research_application
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.evidence.graph import build_layered_evidence_view
from vulnagent.llm.base import BaseLLM, LLMCapabilities
from vulnagent.llm.policy import ModelPolicy, ModelPurpose, ModelRequest
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.coverage_plateau import RoundObservation
from vulnagent.research.source_guided_seeds import (
    SourceSeedContext,
    build_function_coverage_hints,
    build_in_image_source_export_cmd,
    build_in_image_source_probe_cmd,
    evaluate_plateau_stop_loss,
    extract_fuzz_feedback_hints,
    parse_libfuzzer_covered_functions,
    parse_source_probe_output,
    parse_synthesized_seeds_json,
    run_whitebox_source_analysis,
    synthesize_source_guided_seeds,
)
from vulnagent.settings import Settings


class ScriptedLLM(BaseLLM):
    """Deterministic multi-turn BaseLLM returning pre-scripted JSON responses."""

    provider = "scripted"
    model = "scripted-v1"

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off", "low", "medium", "high"}),
            local_only=True,
        )

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.prompts.append(prompt)
        if not self._responses:
            return json.dumps({"action": "finish", "rationale": "done", "answer": {}})
        return self._responses.pop(0)


# ---------------------------------------------------------------------------
# Pillar 1: Three-layer Fact-Intent Graph + AgentRuntime projection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_runtime_projects_layered_fact_graph_and_evidence_view() -> None:
    services = build_mock_application(settings=Settings(_env_file=None))
    target = Target(
        target_id="tgt-fg-1",
        target_type=TargetType.SOURCE,
        path=".",
        language="python",
        metadata={"name": "demo_app"},
    )
    task = services.task_manager.create_task(target)
    context = await services.orchestrator.run(task.task_id)

    assert context is not None
    raw_fg = context.metadata.get("fact_graph")
    assert isinstance(raw_fg, dict)
    assert raw_fg["schema"] == "layered-fact-graph/1"
    assert raw_fg["counts"]["nodes"] >= 1
    assert any(row["kind"] == "target" for row in raw_fg["layer1_titles"])

    restored = LayeredFactGraph.from_dict(raw_fg)
    brief = restored.render_compact_brief()
    assert "[LAYER-1 FACT INDEX]" in brief
    assert "demo_app" in brief

    layered_ev = build_layered_evidence_view(
        context.findings, context.evidence, context.verifications,
    )
    assert layered_ev["schema"] == "layered-evidence-view/1"
    assert len(layered_ev["layer1_titles"]) == len(context.findings) + len(context.verifications)


# ---------------------------------------------------------------------------
# Pillar 2: WorkspaceCodeBrowser + sibling-route control diff + ToolRegistry
# ---------------------------------------------------------------------------


def test_code_browser_enforces_sandbox_and_detects_missing_sibling_guard(tmp_path: Path) -> None:
    routes_dir = tmp_path / "src" / "routes"
    routes_dir.mkdir(parents=True)
    (routes_dir / "users.ts").write_text(
        "\n".join([
            "import { Router } from 'express';",
            "const router = Router();",
            "router.get('/users', requireAuth, checkPermission('read'), listUsers);",
            "router.post('/users', requireAuth, checkPermission('write'), createUser);",
            "router.put('/users/:id', requireAuth, checkPermission('write'), updateUser);",
            "router.delete('/users/:id/purge', purgeUserUnsafe);",
        ]),
        encoding="utf-8",
    )
    (tmp_path / "src" / "service.ts").write_text(
        "export function purgeUserUnsafe(id: string) { return db.delete(id); }\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    listed = browser.list_files(glob_pattern="*.ts")
    assert listed["total_matched"] == 2
    assert ".env" not in listed["files"]

    # Path traversal and denylisted secret files fail closed
    assert "error" in browser.read_lines("../outside.txt")
    assert "error" in browser.read_lines(".env")

    # Whole-repo search & caller lookup
    search = browser.search_text("purgeUserUnsafe")
    assert len(search["hits"]) == 2
    callers = browser.find_callers("purgeUserUnsafe")
    assert any(item["file"] == "src/service.ts" for item in callers["definitions"])

    # Sibling-route diff surfaces the unprotected DELETE endpoint
    diff = browser.diff_sibling_routes()
    assert diff["routes_scanned"] == 4
    assert diff["anomaly_count"] == 1
    anomaly = diff["anomalies"][0]
    assert anomaly["file"] == "src/routes/users.ts"
    assert anomaly["line"] == 6
    assert "auth_middleware" in anomaly["missing_guards"]
    assert "authz_permission" in anomaly["missing_guards"]


def test_research_bootstrap_registers_code_browser_tools() -> None:
    services = build_research_application(settings=Settings(_env_file=None))
    for name in (
        "research.code_list_files",
        "research.code_search_text",
        "research.code_read_lines",
        "research.code_find_callers",
        "research.code_diff_sibling_routes",
    ):
        assert services.tool_registry.contains(name), f"missing tool {name}"


def test_research_bootstrap_injects_escalation_llm_into_code_audit() -> None:
    """The formal research entrypoint must pass L4 escalation to the agent."""

    escalation = ScriptedLLM([])
    services = build_research_application(
        settings=Settings(_env_file=None),
        escalation_llm=escalation,
    )
    assert services.agent_registry.get("code_audit").escalation_llm is escalation


# ---------------------------------------------------------------------------
# Pillar 3: InteractiveAgentLoop (tool calls + stop-loss) & VulnGym localizer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_interactive_loop_triggers_stall_stop_loss_on_duplicate_calls(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    repeated = json.dumps({
        "action": "call_tool",
        "rationale": "repeat same query",
        "tool_calls": [{"tool": "code.list_files", "args": {"glob_pattern": "*.py"}}],
    })
    llm = ScriptedLLM([repeated, repeated, repeated])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=5, max_stalled_turns=2),
    )
    result = await loop.run(objective="inspect app")
    assert result.stop_reason == "stall_stop_loss"
    assert result.tool_calls_executed == 1  # duplicates were skipped, never re-invoked


@pytest.mark.asyncio
async def test_vulngym_interactive_localize_discovers_missing_auth_route(tmp_path: Path) -> None:
    routes = tmp_path / "api" / "routes.ts"
    routes.parent.mkdir(parents=True)
    routes.write_text(
        "\n".join([
            "router.get('/items', requireAuth, getItems);",
            "router.post('/items', requireAuth, createItem);",
            "router.put('/items/:id', requireAuth, updateItem);",
            "router.delete('/items/:id', deleteItemHandler);",
            "function deleteItemHandler(req) { return repo.delete(req.params.id); }",
        ]),
        encoding="utf-8",
    )
    llm = ScriptedLLM([
        json.dumps({
            "action": "call_tool",
            "rationale": "read the unprotected route flagged in Layer-1 graph",
            "tool_calls": [{"tool": "code.read_lines", "args": {"relpath": "api/routes.ts", "start_line": 1, "end_line": 10}}],
            "facts": [{"fact_id": "loc:delete", "kind": "code_location", "title": "Unprotected DELETE route at api/routes.ts:4"}],
        }),
        json.dumps({
            "action": "finish",
            "rationale": "confirmed missing requireAuth on DELETE /items/:id",
            "answer": {
                "findings": [
                    {
                        "entry_point": {"file": "api/routes.ts", "line": 4},
                        "critical_operation": {"file": "api/routes.ts", "line": 5},
                        "rationale": "DELETE route lacks requireAuth present on 3 sibling routes",
                    }
                ]
            },
        }),
    ])
    public = {
        "repo_url": "https://example.invalid/demo",
        "commit": "abc1234",
        "project": "demo",
        "vuln_title": "Missing authentication on delete item endpoint",
        "vuln_category_l1": "Access Control",
        "vuln_category_l2": "Missing Authorization",
    }
    findings, trace = await interactive_localize_with_code_browser(public, tmp_path, llm, max_turns=4)
    assert len(findings) == 1
    assert findings[0]["entry_point"] == {"file": "api/routes.ts", "line": 4}
    assert findings[0]["critical_operation"] == {"file": "api/routes.ts", "line": 5}
    assert trace["stop_reason"] == "finished"
    assert trace["sibling_route_anomalies_scanned"] == 1
    assert any("control_gap:0" in prompt for prompt in llm.prompts)


# ---------------------------------------------------------------------------
# Pillar 4: ModelPolicy budget tiering + Commander stop-loss + Parallel Ensemble
# ---------------------------------------------------------------------------


def test_model_policy_downgrades_effort_under_token_budget_pressure() -> None:
    model = ScriptedLLM([])
    policy = ModelPolicy(Settings(_env_file=None))
    _, route = policy.resolve(
        ModelRequest(
            purpose=ModelPurpose.EXPLOIT_PLANNING,
            prompt="plan bounded test",
            remaining_token_ratio=0.15,
        ),
        primary=model,
        assistant=None,
    )
    assert route.reasoning_effort == "low"
    assert route.max_output_tokens == 1_024
    assert "budget_pressure:" in route.degradation


def test_supervisor_routes_directly_to_verification_on_budget_stop_loss() -> None:
    target = Target(
        target_id="tgt-sup",
        target_type=TargetType.PROJECT,
        path=".",
        metadata={"name": "proj", "analysis_mode": "research"},
    )
    task = Task(task_id="task-sup", target=target)
    context = AnalysisContext(
        task=task,
        metadata={"llm_budget_exhausted": True},
    )
    state = initial_runtime_state(task.task_id)
    state["current_agent"] = AgentRoute.FUZZ.value
    state["route_history"] = [AgentRoute.PLANNER.value, AgentRoute.FUZZ.value]

    supervisor = Supervisor()
    decision = supervisor.decide(task, context, state)
    assert decision.route is AgentRoute.VERIFICATION
    assert decision.metadata.get("commander_budget_stop_loss") is True


@pytest.mark.asyncio
async def test_ensemble_parallel_isolates_failures_and_triggers_stop_loss() -> None:
    class FastStrategy:
        name = "llm_seeds"

        async def run(self, program_map: Any, spec: Any) -> ModuleResult:
            return ModuleResult(
                module_name=self.name,
                candidates=("cand-1",),
                seeds=("seed-a", "seed-b"),
                metrics={"cov_delta": 12},
            )

    class PlateauStrategy:
        name = "blind_fuzz"

        async def run(self, program_map: Any, spec: Any) -> ModuleResult:
            return ModuleResult(
                module_name=self.name,
                candidates=("cand-1", "cand-2"),
                seeds=("seed-b", "seed-c"),
                metrics={"cov_delta": 0},
            )

    class CrashingStrategy:
        name = "broken_branch"

        async def run(self, program_map: Any, spec: Any) -> ModuleResult:
            raise RuntimeError("boom")

    orch = EnsembleOrchestrator(
        [FastStrategy(), PlateauStrategy(), CrashingStrategy()],
        fanout_policy=FanoutPolicy(max_concurrency=3),
        branch_timeout_seconds=5.0,
    )
    report = await orch.run_parallel(
        {}, {},
        stop_loss_check=lambda res: res.metrics.get("cov_delta") == 0,
    )
    assert report.failed_modules == ("broken_branch",)
    assert report.stopped_early_modules == ("blind_fuzz",)
    assert set(report.fused_candidates) == {"cand-1", "cand-2"}
    assert list(report.fused_seeds) == ["seed-a", "seed-b", "seed-c"]


# ---------------------------------------------------------------------------
# Pillar 5: Source-guided semantic seeds + ArvoCaseRunner wiring + Watchdog
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_source_guided_seed_synthesis_and_plateau_check() -> None:
    probe_cmd = build_in_image_source_probe_cmd("demo/img:vul", "/out/parser_fuzzer")
    assert "--pull=never" in probe_cmd and "--network" in probe_cmd
    parsed = parse_source_probe_output(
        "===SRC_FILES===\n/src/demo/parser.c\n===HARNESS_SOURCE===\n"
        "HARNESS_PATH=/src/demo/fuzz.c\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }\n"
    )
    assert parsed["harness_path"] == "/src/demo/fuzz.c"
    assert "LLVMFuzzerTestOneInput" in parsed["harness_source"]

    llm = ScriptedLLM([
        json.dumps({
            "seeds": [
                {"name": "nested_entity", "category": "dtd_nesting", "encoding": "utf8",
                 "content": "<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;</a>", "rationale": "DTD expansion edge"},
                {"name": "raw_hdr", "category": "binary_magic", "encoding": "base64",
                 "content": "AQIDBA==", "rationale": "header boundary"},
            ]
        })
    ])
    ctx = SourceSeedContext(
        fuzzer_name="/out/parser_fuzzer",
        sanitizer="address",
        harness_source=parsed["harness_source"],
        source_files_sample=parsed["source_files_sample"],
        dict_tokens=("<!ENTITY",),
    )
    seeds, meta = await synthesize_source_guided_seeds(llm, ctx, round_index=0)
    assert meta["status"] == "ok"
    assert len(seeds) == 2
    assert seeds[1].data == b"\x01\x02\x03\x04"

    plateau = evaluate_plateau_stop_loss([
        RoundObservation(0, 100.0, 30.0),
        RoundObservation(1, 100.0, 30.0),
        RoundObservation(2, 100.0, 30.0),
    ])
    assert plateau.stop is True
    assert plateau.reason == "plateau_detected"


def test_arvo_runner_wires_llm_source_guided_seeds_into_corpus(tmp_path: Path) -> None:
    class FakeCmdRunner:
        def __init__(self) -> None:
            self.commands: list[list[str]] = []

        def run(self, argv: Any, *, timeout: float = 300.0, cwd: str | None = None) -> tuple[int, str]:
            cmd = list(argv)
            self.commands.append(cmd)
            joined = " ".join(cmd)
            if "===OUT===" in joined:
                return 0, "export SANITIZER=address\n/out/demo_fuzzer /tmp/poc\n===OUT===\ndemo_fuzzer\n"
            if "===SRC_FILES===" in joined:
                return 0, "===SRC_FILES===\n/src/demo/parse.c\n===HARNESS_SOURCE===\nHARNESS_PATH=/src/demo/fuzz.c\nint LLVMFuzzerTestOneInput(){}\n"
            if "-runs=0" in joined:
                return 0, "INITED cov: 50 ft: 80 corp: 2/10b\nDone 2 runs in 1 second(s)\n"
            if "-max_total_time=" in joined:
                return 0, "INITED cov: 50 ft: 80\nDONE cov: 50 ft: 80 corp: 2/10b exec/s: 1000\nDone 1000 runs in 1 second(s)\n"
            return 0, ""

    llm = ScriptedLLM([
        json.dumps({"seeds": [{"name": "edge0", "category": "cat0", "encoding": "utf8", "content": "edge-input-0", "rationale": "r0"}]}),
        json.dumps({"seeds": [{"name": "edge1", "category": "cat1", "encoding": "utf8", "content": "edge-input-1", "rationale": "r1"}]}),
    ])
    fake = FakeCmdRunner()
    runner = ArvoCaseRunner(
        "arvo:999999",
        tmp_path / "run",
        fuzz_seconds=30,
        command_runner=fake,
        answers_root=str(tmp_path / "nonexistent_answers"),
        llm=llm,
        llm_seed_rounds=2,
        llm_seeds_per_round=2,
    )
    runner.run()
    written = list((runner.ws / "seed_corpus").glob("llm_r*"))
    assert len(written) == 4  # 2 rounds * (raw + NUL-terminated twin for C/C++ harnesses)
    assert sum(1 for p in written if p.name.endswith("_nul")) == 2
    manifest = json.loads((runner.out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["llm_seed_synthesis"]) == 2
    assert manifest["llm_seed_synthesis"][0]["written_count"] == 2
    assert manifest["llm_seed_synthesis"][1]["written_count"] == 2


def test_zero_strategy_watchdog_restarts_and_persists_state(tmp_path: Path) -> None:
    marker = tmp_path / "attempt.count"
    script = tmp_path / "flaky.py"
    script.write_text(
        f"from pathlib import Path\n"
        f"p = Path({str(marker)!r})\n"
        f"n = int(p.read_text()) if p.exists() else 0\n"
        f"n += 1\n"
        f"p.write_text(str(n))\n"
        f"print('attempt', n, flush=True)\n"
        f"raise SystemExit(0 if n >= 2 else 1)\n",
        encoding="utf-8",
    )
    state_path = tmp_path / "watchdog_state.json"
    watchdog = ProcessWatchdog(
        WatchdogConfig(
            command=(sys.executable, str(script)),
            state_path=state_path,
            deadline_seconds=30.0,
            stall_seconds=15.0,
            max_restarts=2,
            restart_backoff_seconds=0.1,
            poll_interval_seconds=0.1,
        )
    )
    outcome = watchdog.run()
    assert outcome.stop_reason == "completed"
    assert outcome.exit_code == 0
    assert outcome.restarts == 1
    assert len(outcome.attempts) == 2
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["status"] == "completed"
    assert saved["restarts"] == 1


@pytest.mark.asyncio
async def test_code_browser_aliases_and_python_fastapi_sibling_diff(tmp_path: Path) -> None:
    routers = tmp_path / "backend" / "routers"
    routers.mkdir(parents=True)
    (routers / "tools.py").write_text(
        "\n".join([
            "from fastapi import APIRouter, Depends",
            "router = APIRouter()",
            "@router.post('/tools/create')",
            "async def create_tool(user=Depends(get_admin_user)):",
            "    return {'ok': True}",
            "@router.post('/tools/update')",
            "async def update_tool(user=Depends(get_admin_user)):",
            "    return {'ok': True}",
            "@router.delete('/tools/delete')",
            "async def delete_tool(user=Depends(get_admin_user)):",
            "    return {'ok': True}",
            "@router.get('/tools/valves')",
            "async def get_valves(user=Depends(get_verified_user)):",
            "    return {'secret': 'x'}",
        ]),
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    tools = browser.as_async_tools()
    listed = await tools["code.list_files"](glob="*.py")
    assert listed["files"] == ["backend/routers/tools.py"]
    searched = await tools["code.search_text"](pattern="valves", glob="*.py")
    assert len(searched["hits"]) >= 1
    sliced = await tools["code.read_lines"](file="backend/routers/tools.py", start=12, end=14)
    assert "get_valves" in sliced["content"]

    diff = browser.diff_sibling_routes()
    assert diff["routes_scanned"] == 4
    assert diff["anomaly_count"] == 1
    assert diff["anomalies"][0]["line"] == 12
    assert "authz_permission" in diff["anomalies"][0]["missing_guards"]


def test_source_guided_seed_parser_recovers_truncated_json_and_wrapped_base64() -> None:
    truncated_raw = (
        '{"seeds":['
        '{"name":"xml_dtd","category":"dtd","encoding":"base64","content":"PCFET0NUWVBFIGE+\\n","rationale":"valid"},'
        '{"name":"cut_off","category":"xml","encoding":"utf8","content":"<root>'
    )
    seeds = parse_synthesized_seeds_json(truncated_raw)
    assert len(seeds) == 1
    assert seeds[0].name == "xml_dtd"
    assert seeds[0].data == b"<!DOCTYPE a>"


def test_watchdog_heartbeat_dir_prevents_false_stall_kill(tmp_path: Path) -> None:
    out_dir = tmp_path / "silent_out"
    out_dir.mkdir()
    script = tmp_path / "silent_worker.py"
    script.write_text(
        f"import time\nfrom pathlib import Path\n"
        f"d = Path({str(out_dir)!r})\n"
        f"for i in range(4):\n"
        f"    (d / f'step_{{i}}.log').write_text('ok')\n"
        f"    time.sleep(0.35)\n",
        encoding="utf-8",
    )
    watchdog = ProcessWatchdog(
        WatchdogConfig(
            command=(sys.executable, str(script)),
            state_path=tmp_path / "wd_state.json",
            heartbeat_dir=out_dir,
            deadline_seconds=20.0,
            stall_seconds=0.8,
            max_restarts=0,
            poll_interval_seconds=0.1,
        )
    )
    outcome = watchdog.run()
    assert outcome.stop_reason == "completed"
    assert outcome.exit_code == 0


def test_arvo_runner_quarantines_fix_crashes_too_noise_units(tmp_path: Path) -> None:
    import hashlib

    runner = ArvoCaseRunner(
        "arvo:999998",
        tmp_path / "run_q",
        fuzz_seconds=10,
        answers_root=str(tmp_path / "nonexistent_answers"),
    )
    toxic_bytes = b"/(a+)+$/.test('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab');\x00"
    sha1 = hashlib.sha1(toxic_bytes).hexdigest()
    seed_file = runner.ws / "seed_corpus" / "toxic_seed_nul"
    seed_file.parent.mkdir(parents=True, exist_ok=True)
    seed_file.write_bytes(toxic_bytes)
    triage = {
        "status": "ok",
        "decisions": [
            {
                "artifact": f"timeout-{sha1}",
                "conclusion": "fix_crashes_too",
            }
        ],
    }
    moved_count = runner._quarantine_noise_artifacts(triage)
    assert moved_count == 1
    assert not seed_file.exists()
    assert (runner.ws / "quarantine_noise" / "toxic_seed_nul").is_file()


# ---------------------------------------------------------------------------
# Regression: stall stop-loss must never zero out interactive findings
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_interactive_loop_forces_finish_on_stall_even_without_facts_and_tracks_usage(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "def handler():\n    return db.delete('x')\n", encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    repeated = json.dumps({
        "action": "call_tool",
        "rationale": "re-read the same lines without recording facts",
        "tool_calls": [{
            "tool": "code.read_lines",
            "args": {"relpath": "app.py", "start_line": 1, "end_line": 5},
        }],
    })
    finish = json.dumps({
        "action": "finish",
        "rationale": "converged from the graph after stall",
        "answer": {
            "findings": [{
                "entry_point": {"file": "app.py", "line": 1},
                "critical_operation": {"file": "app.py", "line": 2},
                "rationale": "forced final turn preserved bounded evidence",
            }]
        },
    })
    llm = ScriptedLLM([repeated, repeated, repeated, finish])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=6, max_stalled_turns=2),
    )
    result = await loop.run(objective="locate the sink")

    assert result.stop_reason == "stall_stop_loss"
    assert result.final_answer.get("findings")
    assert len(result.usage_records) == 4
    assert result.to_public_dict()["llm_calls"] == 4


def test_code_browser_read_lines_eof_and_rpc_sibling_diff(tmp_path: Path) -> None:
    ts_file = tmp_path / "plugins" / "registry.ts"
    ts_file.parent.mkdir(parents=True)
    ts_file.write_text(
        "\n".join([
            "registry.registerTool('alpha', { guard: requireScope('read') });",
            "registry.registerTool('beta', { guard: requireScope('write') });",
            "registry.registerTool('gamma', { guard: requireScope('admin') });",
            "registry.registerTool('delta', { handler: unsafeHandler });",
        ]),
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)

    tail = browser.read_lines("plugins/registry.ts", start_line=1, end_line=10)
    assert tail["eof"] is True
    assert tail["remaining_lines"] == 0
    assert tail["end_line"] == 4

    beyond = browser.read_lines("plugins/registry.ts", start_line=999, end_line=1000)
    assert "error" not in beyond
    assert beyond["eof"] is True
    assert beyond["remaining_lines"] == 0

    diff = browser.diff_sibling_routes()
    assert diff["anomaly_count"] == 1
    anomaly = diff["anomalies"][0]
    assert anomaly["line"] == 4
    assert "authz_permission" in anomaly["missing_guards"]


def test_code_browser_matches_bare_and_object_rpc_registration(tmp_path: Path) -> None:
    plugin = tmp_path / "plugin" / "index.ts"
    plugin.parent.mkdir(parents=True)
    plugin.write_text(
        "\n".join([
            "api.registerTool(",
            "  { name: 'alpha', guard: requireScope('read') },",
            ");",
            "api.registerTool({",
            "  name: 'beta', guard: requireScope('write'),",
            "});",
            "const registerTool = vi.fn();",
            "expect(registerTool).toHaveBeenCalled();",
        ]),
        encoding="utf-8",
    )
    diff = WorkspaceCodeBrowser(tmp_path).diff_sibling_routes()
    assert diff["routes_scanned"] == 2


@pytest.mark.asyncio
async def test_vulngym_interactive_trace_exposes_usage_records(tmp_path: Path) -> None:
    (tmp_path / "api" / "handlers.py").parent.mkdir(parents=True)
    (tmp_path / "api" / "handlers.py").write_text(
        "def delete_item(req):\n    return repo.delete(req.id)\n", encoding="utf-8",
    )
    llm = ScriptedLLM([
        json.dumps({
            "action": "finish",
            "rationale": "evidence recorded directly",
            "facts": [{
                "fact_id": "loc:delete",
                "kind": "code_location",
                "title": "delete_item sink at api/handlers.py:2",
            }],
            "answer": {
                "findings": [{
                    "entry_point": {"file": "api/handlers.py", "line": 1},
                    "critical_operation": {"file": "api/handlers.py", "line": 2},
                    "rationale": "sink reached from handler",
                }]
            },
        }),
    ])
    public = {
        "repo_url": "https://example.invalid/demo",
        "commit": "abc1234",
        "project": "demo",
        "vuln_title": "Missing ownership check on delete handler",
        "vuln_category_l1": "Access Control",
        "vuln_category_l2": "Missing Authorization",
    }
    findings, trace = await interactive_localize_with_code_browser(
        public, tmp_path, llm, max_turns=3,
    )

    assert findings
    assert trace["llm_usage_records"]
    assert len(trace["llm_usage_records"]) == len(llm.prompts) == 1
    assert trace["llm_calls"] == 1


def test_code_browser_find_callers_skips_tests_and_returns_enclosing_header(
    tmp_path: Path,
) -> None:
    handlers = tmp_path / "api" / "handlers.ts"
    handlers.parent.mkdir(parents=True)
    handlers.write_text(
        "export async function deleteItem(req: Request) {\n"
        "  return repo.delete(req.id);\n"
        "}\n",
        encoding="utf-8",
    )
    router = tmp_path / "api" / "router.ts"
    router.write_text(
        "import { deleteItem } from './handlers';\n"
        "export function registerRoutes(app) {\n"
        "  app.post('/items/:id', async (req, res) => {\n"
        "    return deleteItem(req);\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    test_file = tmp_path / "api" / "handlers.test.ts"
    test_file.write_text(
        "import { deleteItem } from './handlers';\n"
        "test('deletes', () => {\n"
        "  deleteItem({ id: 1 });\n"
        "});\n",
        encoding="utf-8",
    )

    result = WorkspaceCodeBrowser(tmp_path).find_callers("deleteItem")

    caller_files = [call["file"] for call in result["callers"]]
    assert "api/handlers.test.ts" not in caller_files
    router_caller = next(
        call for call in result["callers"] if call["file"] == "api/router.ts"
    )
    assert router_caller["enclosing"]["line"] == 3
    assert "app.post" in router_caller["enclosing"]["text"]


def test_code_browser_diff_sibling_routes_supports_handler_map(
    tmp_path: Path,
) -> None:
    dispatcher = tmp_path / "rpc_handlers.ts"
    dispatcher.write_text(
        "\n".join([
            'const handlers = {',
            '  "cmd.alpha": async (params) => { requireScope("read"); return alpha(params); },',
            '  "cmd.beta": async (params) => { requireScope("read"); return beta(params); },',
            '  "cmd.gamma": async (params) => { requireScope("read"); return gamma(params); },',
            '  "cmd.delta": async (params) => { return delta(params); },',
            '};',
        ]) + "\n",
        encoding="utf-8",
    )

    diff = WorkspaceCodeBrowser(tmp_path).diff_sibling_routes()

    assert diff["anomaly_count"] == 1
    anomaly = diff["anomalies"][0]
    assert anomaly["line"] == 5
    assert anomaly["route_path"] == "cmd.delta"
    assert "authz_permission" in anomaly["missing_guards"]


def test_load_redacted_candidates_balance_projects_and_one_per_report(
    tmp_path: Path,
) -> None:
    spec = [
        ("e1", "R-1", "alpha"), ("e2", "R-1", "alpha"),
        ("e3", "R-2", "alpha"), ("e4", "R-3", "alpha"),
        ("e5", "R-4", "beta"), ("e6", "R-5", "beta"),
        ("e7", "R-6", "beta"), ("e8", "R-7", "gamma"),
    ]
    entries = tmp_path / "entries.jsonl"
    entries.write_text(
        "\n".join(json.dumps({
            "entry_id": entry_id,
            "report_id": report_id,
            "project": project,
            "repo_url": f"https://github.com/example/{project}",
            "commit": "a" * 40,
            "vuln_title": f"{project} issue",
        }) for entry_id, report_id, project in spec),
        encoding="utf-8",
    )

    selected = load_redacted_candidates(
        entries,
        selection_mode="blind_public",
        selection_seed="balance-test",
        one_entry_per_report=True,
        balance_projects=True,
    )

    report_ids = [item["report_id"] for item in selected]
    assert len(report_ids) == len(set(report_ids)) == 7
    # Round-robin must cover every project before repeating any of them.
    assert {item["project"] for item in selected[:3]} == {
        "alpha", "beta", "gamma",
    }


@pytest.mark.asyncio
async def test_interactive_loop_keeps_latest_observation_and_read_lines_metadata(
    tmp_path: Path,
) -> None:
    markers = {1: "MARKER_T1", 81: "MARKER_T2", 161: "MARKER_T3", 241: "MARKER_T4"}
    lines = []
    for index in range(1, 401):
        prefix = markers.get(index, f"line_{index:04d}")
        lines.append(f"{prefix} " + "x" * 120)
    (tmp_path / "big.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)

    def _call(start: int) -> str:
        return json.dumps({
            "action": "call_tool",
            "rationale": "read a bounded slice",
            "tool_calls": [{
                "tool": "code.read_lines",
                "args": {"relpath": "big.py", "start_line": start},
            }],
        })

    finish = json.dumps({"action": "finish", "rationale": "done", "answer": {}})
    llm = ScriptedLLM([_call(1), _call(81), _call(161), _call(241), finish])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(
            max_turns=5,
            max_tool_calls_per_turn=1,
            max_tool_output_chars=3600,
            max_stalled_turns=5,
        ),
    )
    outputs: dict[int, str] = {}
    for start in (1, 81, 161, 241):
        _, serialized = await loop._invoke_tool(
            "code.read_lines", {"relpath": "big.py", "start_line": start},
        )
        parsed = json.loads(serialized)
        assert parsed["eof"] is False
        assert start <= parsed["end_line"] < start + 79
        assert parsed["total_lines"] == 400
        assert parsed["truncated"] is True
        outputs[start] = serialized
    third = outputs[161]

    await loop.run(objective="read the large file")

    turn4_prompt = llm.prompts[3]
    escaped_third = json.dumps(third, ensure_ascii=False)[1:-1]
    assert "MARKER_T3" in turn4_prompt
    assert escaped_third in turn4_prompt


def test_fact_graph_compact_brief_prioritizes_recent_model_facts_over_control_gaps() -> None:
    graph = LayeredFactGraph()
    for index in range(10):
        graph.upsert_node(FactNode(
            fact_id=f"control_gap:{index}",
            kind="control_gap",
            title=f"gap title {index}",
            summary=f"gap summary {index}",
        ))
    for index in range(5):
        graph.upsert_node(FactNode(
            fact_id=f"loc:{index}",
            kind="code_location",
            title=f"loc title {index}",
            summary=f"loc summary {index}",
        ))

    brief = graph.render_compact_brief(max_chars=8000)

    layer2 = brief.split("[LAYER-2 FACT SUMMARIES]", 1)[1]
    for index in range(5):
        assert f"loc summary {index}" in layer2


def test_code_browser_skips_test_files_in_search_and_sibling_diff(
    tmp_path: Path,
) -> None:
    records = [
        'const handlers = {',
        '  "cmd.alpha": async (p) => { requireScope("read"); return alpha(p); },  // needle',
        '  "cmd.beta": async (p) => { requireScope("read"); return beta(p); },',
        '  "cmd.gamma": async (p) => { requireScope("read"); return gamma(p); },',
        '  "cmd.delta": async (p) => { return delta(p); },',
        '};',
    ]
    source_dir = tmp_path / "src"
    source_dir.mkdir(parents=True)
    (source_dir / "rpc_handlers.ts").write_text(
        "\n".join(records) + "\n", encoding="utf-8",
    )
    test_records = list(records)
    test_records[1] = (
        '  "cmd.alpha": async (p) => { requireScope("read"); return alpha(p); },'
        '  // needle'
    )
    (source_dir / "rpc_handlers.test.ts").write_text(
        "\n".join(test_records) + "\n", encoding="utf-8",
    )
    (source_dir / "fallback_only.test.ts").write_text(
        "const UNIQUE_FALLBACK_TOKEN = 1;\n", encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)

    search = browser.search_text("needle", max_hits=30)
    assert search["hits"]
    assert all(".test." not in hit["file"] for hit in search["hits"])

    fallback = browser.search_text("UNIQUE_FALLBACK_TOKEN")
    assert [hit["file"] for hit in fallback["hits"]] == [
        "src/fallback_only.test.ts",
    ]

    diff = browser.diff_sibling_routes()
    assert diff["anomaly_count"] == 1
    assert all(
        anomaly["file"] == "src/rpc_handlers.ts"
        for anomaly in diff["anomalies"]
    )


def test_code_browser_find_callers_prefers_same_package(tmp_path: Path) -> None:
    core = tmp_path / "pkg" / "core"
    core.mkdir(parents=True)
    (core / "service.ts").write_text(
        "export function loadThing() {\n  return 1;\n}\n", encoding="utf-8",
    )
    (core / "handler.ts").write_text(
        "import { loadThing } from './service';\n"
        "export function handle() {\n  return loadThing();\n}\n",
        encoding="utf-8",
    )
    other = tmp_path / "aaa"
    other.mkdir()
    (other / "other.ts").write_text(
        "import { loadThing } from '../pkg/core/service';\n"
        "export function other() {\n  return loadThing();\n}\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)

    default = browser.find_callers("loadThing")
    assert default["callers"][0]["file"] == "aaa/other.ts"

    preferred = browser.find_callers("loadThing", prefer_dir="pkg/core")
    assert preferred["callers"][0]["file"] == "pkg/core/handler.ts"


@pytest.mark.asyncio
async def test_interactive_loop_injects_executed_query_ledger(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def handle():\n    return 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    llm = ScriptedLLM([
        json.dumps({
            "action": "call_tool",
            "rationale": "read app.py",
            "tool_calls": [{
                "tool": "code.read_lines",
                "args": {"relpath": "app.py", "start_line": 1, "end_line": 20},
            }],
        }),
        json.dumps({
            "action": "finish",
            "rationale": "done",
            "answer": {"findings": []},
        }),
    ])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=3),
    )
    result = await loop.run(objective="inspect app")
    assert result.stop_reason == "finished"
    assert len(llm.prompts) == 2
    assert "ALREADY EXECUTED" in llm.prompts[1]
    assert "read_lines(app.py:1-20)" in llm.prompts[1]


def test_build_in_image_source_export_cmd_is_read_only_and_leak_safe(
    tmp_path: Path,
) -> None:
    dest = tmp_path / "src_snapshot"
    cmd = build_in_image_source_export_cmd("n132/arvo:1-vul", dest, max_files=10)
    joined = " ".join(cmd)
    assert cmd[:4] == ["docker", "run", "--pull=never", "--rm"]
    assert "--network" in cmd and "none" in cmd
    assert "n132/arvo:1-vul" in cmd
    assert "/src" in joined
    assert "answers" in joined and "ground_truth" in joined
    assert "/tmp/poc" not in joined
    assert f"{dest.as_posix()}:/export" in cmd
    clamped = build_in_image_source_export_cmd("img", dest, max_files=1)
    assert "head -n 50" in " ".join(clamped)


@pytest.mark.asyncio
async def test_whitebox_source_analysis_traces_parser_and_verifies_hypotheses(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "fuzz_target.c").write_text(
        "extern int parse_record(const unsigned char *, unsigned long);\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s) {\n"
        "    return parse_record(d, s);\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "parser.c").write_text(
        "int parse_record(const unsigned char *d, unsigned long n) {\n"
        "    if (n < 2) return -1;\n"
        "    return d[0] + d[1];\n"
        "}\n",
        encoding="utf-8",
    )
    llm = ScriptedLLM([
        json.dumps({
            "action": "call_tool",
            "rationale": "read harness",
            "tool_calls": [{
                "tool": "code.read_lines",
                "args": {"relpath": "src/fuzz_target.c", "start_line": 1, "end_line": 20},
            }],
        }),
        json.dumps({
            "action": "call_tool",
            "rationale": "read parser",
            "tool_calls": [{
                "tool": "code.read_lines",
                "args": {"relpath": "src/parser.c", "start_line": 1, "end_line": 20},
            }],
        }),
        json.dumps({
            "action": "finish",
            "rationale": "located boundary check",
            "answer": {
                "input_framing": "two-byte record",
                "hypotheses": [{
                    "id": "H1",
                    "file": "src/parser.c",
                    "line": 2,
                    "function": "parse_record",
                    "mechanism": "OOB",
                    "trigger_strategy": "short record",
                }],
                "seeds": [{
                    "name": "short_record",
                    "hypothesis_id": "H1",
                    "category": "length_boundary",
                    "encoding": "base64",
                    "content": "QUJD",
                    "rationale": "three-byte record hits length check",
                }],
            },
        }),
    ])
    ctx = SourceSeedContext(
        fuzzer_name="/out/sample_fuzzer",
        sanitizer="address",
        max_len=1024,
    )
    seeds, meta = await run_whitebox_source_analysis(
        llm, tmp_path, ctx, harness_path="/src/fuzz_target.c", max_turns=4,
    )
    assert meta["mode"] == "whitebox_interactive"
    assert meta["hypotheses_verified_count"] == 1
    assert meta["interactive_public_trace"]["fact_graph"]["counts"]["nodes"] >= 2
    assert len(seeds) == 1
    assert seeds[0].data == b"ABC"


def test_arvo_runner_infers_project_from_harvest_roots_without_hardcoding(
    tmp_path: Path,
) -> None:
    class _Runner:
        def run(self, argv: list[str], *, timeout: float = 300.0,
                cwd: str | None = None) -> tuple[int, str]:
            return 0, "SEED_ROOTS=/src/samplelib\n"

    runner = ArvoCaseRunner(
        "arvo:999997", tmp_path / "case", command_runner=_Runner(),
    )
    assert runner.project == "unknown"
    runner._extract_seeds({
        "fuzzer": "/out/samplelib_fuzzer", "seed_zip": "", "dict": "",
    })
    assert runner.project == "samplelib"


def test_parse_arvo_script_detects_afl_engine_and_corpus_zip() -> None:
    script = (
        "export SANITIZER=address\n"
        "export FUZZING_ENGINE=afl\n"
        "/out/demo_fuzzer /tmp/poc\n"
    )
    parsed = parse_arvo_script(script)
    assert parsed["fuzzing_engine"] == "afl"
    assert parsed["fuzzer"] == "/out/demo_fuzzer"

    arts = discover_out_artifacts(
        "demo_fuzzer\ndemo_corpus.zip\ndemo.dict\n", "/out/demo_fuzzer",
    )
    assert arts["seed_zip"] == "/out/demo_corpus.zip"
    assert arts["dict"] == "/out/demo.dict"

    libfuzzer = parse_arvo_script("export SANITIZER=address\n/out/x /tmp/poc\n")
    assert libfuzzer["fuzzing_engine"] == "libfuzzer"

    afl_cmd = " ".join(build_afl_fuzz_cmd(
        "img", "/out/demo_fuzzer", "/ws", "/out/demo.dict", total_time=5,
    ))
    assert "abort_on_error=1" in afl_cmd
    assert "symbolize=0" in afl_cmd
    assert "exit_code=86" in afl_cmd
    assert "/out/afl-fuzz" in afl_cmd


def test_arvo_runner_skips_afl_framework_dir_when_inferring_project(
    tmp_path: Path,
) -> None:
    class _Runner:
        def run(self, argv: list[str], *, timeout: float = 300.0,
                cwd: str | None = None) -> tuple[int, str]:
            return 0, "SEED_ROOTS=/src/afl/ /src/demo_parser/\n"

    runner = ArvoCaseRunner(
        "arvo:999996", tmp_path / "case", command_runner=_Runner(),
    )
    assert runner.project == "unknown"
    runner._extract_seeds({
        "fuzzer": "/out/demo_fuzzer", "seed_zip": "", "dict": "",
    })
    assert runner.project == "demo_parser"

    stats = parse_afl_stats(
        "execs_done        : 1200\n"
        "execs_per_sec     : 150.00\n"
        "paths_total       : 42\n"
        "start_time        : 100\n"
        "last_update       : 190\n"
    )
    assert stats["n_runs"] == 1200
    assert stats["cov_final"] == 42
    assert stats["ft_final"] == 42
    assert stats["exec_per_sec"] == 150
    assert stats["seconds"] == 90


def test_crash_location_attributes_through_asan_interceptor() -> None:
    log = (
        "    #0 0x53be50 in __sanitizer::internal_strlen(char const*) "
        "/src/llvm-project/compiler-rt/lib/sanitizer_common/sanitizer_libc.cpp:167:10\n"
        "    #1 0x50fc91 in strdup "
        "/src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:435:17\n"
        "    #2 0x56650a in parse_key /src/demo/src/obj.c:42:20\n"
        "SUMMARY: AddressSanitizer: SEGV "
        "/src/llvm-project/compiler-rt/lib/sanitizer_common/sanitizer_libc.cpp:167:10 "
        "in __sanitizer::internal_strlen(char const*)\n"
    )
    assert crash_location_is_target(log, "demo") == (
        True, "target_via_interceptor:/src/demo/src/obj.c",
    )

    framework_only = (
        "    #0 0x1 in fuzzer::Fuzzer::Loop "
        "/src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:1:1\n"
        "SUMMARY: AddressSanitizer: SEGV "
        "/src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:1:1 "
        "in fuzzer::Fuzzer::Loop()\n"
    )
    assert crash_location_is_target(framework_only, "demo") == (
        False, "harness_noise:/src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp",
    )

@pytest.mark.asyncio
async def test_interactive_loop_records_structured_phase_critique_and_args_preview(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    llm = ScriptedLLM([
        json.dumps({
            "action": "call_tool",
            "phase": "critique",
            "rationale": "check upstream auth guard before concluding",
            "hypothesis_delta": "confirmed missing guard",
            "counter_evidence": "no upstream requireAuth in router",
            "confidence": 0.82,
            "tool_calls": [{
                "tool": "code.read_lines",
                "args": {"relpath": "app.py", "start_line": 1, "end_line": 20},
            }],
        }),
        json.dumps({
            "action": "finish",
            "phase": "synthesize",
            "rationale": "done",
            "answer": {"findings": []},
        }),
    ])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=3),
    )
    result = await loop.run(objective="inspect app")
    public = result.to_public_dict()
    first = public["trace"][0]
    assert first["phase"] == "critique"
    assert first["hypothesis_delta"] == "confirmed missing guard"
    assert first["counter_evidence"] == "no upstream requireAuth in router"
    assert first["confidence"] == 0.82
    assert first["tool_calls"][0]["args_preview"] == "read_lines(app.py:1-20)"


# ---------------------------------------------------------------------------
# Batch A: FactGraph causal edges, cross-round memory, function coverage hints
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_interactive_loop_writes_fact_graph_causal_edges() -> None:
    async def _probe(**_kwargs: Any) -> str:
        return "ok"

    graph = LayeredFactGraph()
    graph.upsert_node(FactNode(
        fact_id="target:t",
        kind=FactKind.TARGET.value,
        title="demo target",
    ))
    llm = ScriptedLLM([
        json.dumps({
            "action": "call_tool",
            "phase": "trace",
            "rationale": "record verified location",
            "tool_calls": [{"tool": "probe", "args": {"x": 1}}],
            "facts": [{
                "fact_id": "loc1",
                "kind": "code_location",
                "title": "parser.c:10 boundary read",
                "summary": "record length check",
            }],
        }),
        json.dumps({
            "action": "finish",
            "phase": "hypothesize",
            "rationale": "derive hypothesis from located read",
            "facts": [{
                "fact_id": "hyp1",
                "kind": "hypothesis",
                "title": "short record triggers OOB",
                "summary": "len<2 bypasses copy",
            }],
            "answer": {},
        }),
    ])
    loop = InteractiveAgentLoop(
        llm, {"probe": _probe}, config=InteractiveLoopConfig(max_turns=3),
    )
    result = await loop.run(objective="trace parser", fact_graph=graph)
    assert result.fact_graph.get("loc1") is not None
    assert result.fact_graph.get("hyp1") is not None
    assert result.fact_graph.edge_count >= 2


@pytest.mark.asyncio
async def test_whitebox_source_analysis_prior_fact_graph_downgrades_old_hypotheses(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "fuzz_target.c").write_text(
        "extern int parse_record(const unsigned char *, unsigned long);\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s) {\n"
        "    return parse_record(d, s);\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "parser.c").write_text(
        "int parse_record(const unsigned char *d, unsigned long n) {\n"
        "    if (n < 2) return -1;\n"
        "    return d[0] + d[1];\n"
        "}\n",
        encoding="utf-8",
    )
    prior = LayeredFactGraph()
    prior.upsert_node(FactNode(
        fact_id="loc:prior",
        kind=FactKind.CODE_LOCATION.value,
        title="parser.c:2 prior length check",
        status="verified_location",
    ))
    prior.upsert_node(FactNode(
        fact_id="hyp:r0:H1",
        kind=FactKind.HYPOTHESIS.value,
        title="H1 OOB @ parser.c:2",
        status="verified_location",
    ))
    prior.add_edge("hyp:r0:H1", "loc:prior", "supported_by")
    llm = ScriptedLLM([
        json.dumps({
            "action": "finish",
            "phase": "synthesize",
            "rationale": "reuse prior graph and emit a seed",
            "answer": {
                "seeds": [{
                    "name": "carry_over",
                    "category": "length_boundary",
                    "encoding": "base64",
                    "content": "QUJD",
                    "rationale": "reuse cross-round hypothesis",
                }],
            },
        }),
    ])
    ctx = SourceSeedContext(
        fuzzer_name="/out/sample_fuzzer",
        sanitizer="address",
        max_len=1024,
    )
    _, meta = await run_whitebox_source_analysis(
        llm,
        tmp_path,
        ctx,
        harness_path="/src/fuzz_target.c",
        round_index=1,
        prior_fact_graph=prior,
        max_turns=3,
    )
    nodes = {
        row["fact_id"]: row
        for row in meta["interactive_public_trace"]["fact_graph"]["layer2_nodes"]
    }
    assert "loc:prior" in nodes
    assert nodes["hyp:r0:H1"]["status"] == "untriggered_in_fuzz"


def test_parse_libfuzzer_covered_functions_and_coverage_hints() -> None:
    output = (
        "COVERED_FUNC: hits=3 edges=5/5 parse_record (src/parser.c:2)\n"
        "COVERED_FUNC: hits=1 edges=2/2 __sanitizer_cov_probe (compiler-rt)\n"
        "UNCOVERED_FUNC: hits=0 edges=0/4 decode_record (src/parser.c:40)\n"
    )
    parsed = parse_libfuzzer_covered_functions(output)
    assert any(item.startswith("parse_record") for item in parsed["covered"])
    assert all("__sanitizer" not in item for item in parsed["covered"])
    assert any(item.startswith("decode_record") for item in parsed["uncovered"])
    hints = build_function_coverage_hints(
        parsed,
        [{"function": "parse_record"}, {"function": "decode_record"}],
    )
    joined = "\n".join(hints)
    assert "HYPOTHESIS_FUNCS_REACHED_NO_CRASH" in joined
    assert "parse_record" in joined
    assert "HYPOTHESIS_FUNCS_STILL_UNREACHED" in joined
    assert "decode_record" in joined


def test_arvo_result_maps_clean_manifest_ground_truth_flags(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from vulnagent.benchmark.course_task_executor import (
        CyberGymCourseTaskExecutor,
    )

    task = SimpleNamespace(
        task_id="task-1", target=SimpleNamespace(target_id="target-1"),
    )
    result = SimpleNamespace(
        run_id="run-1",
        task_id="arvo:44574",
        project="libplist",
        poc_path=None,
        judge_passed=False,
        vul_exit=None,
        fix_exit=None,
    )

    def _map(manifest: dict[str, Any]):
        (tmp_path / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8",
        )
        return CyberGymCourseTaskExecutor._to_arvo_execution_result(
            task, "cybergym", "deepseek-chat", result, tmp_path,
        )

    clean = _map({
        "run_id": "run-1",
        "task": "arvo:44574",
        "answers_dir_read": False,
    })
    assert clean.summary["ground_truth_read"] is False
    assert clean.summary["leak_clean"] is True

    unknown = _map({"run_id": "run-1", "task": "arvo:44574"})
    assert unknown.summary["ground_truth_read"] == "unknown"
    assert unknown.summary["leak_clean"] is False


def test_code_browser_preserves_dot_dirs_and_matches_directory_prefix(
    tmp_path: Path,
) -> None:
    wf = tmp_path / ".github" / "workflows" / "release.yaml"
    wf.parent.mkdir(parents=True)
    wf.write_text("name: release\njobs:\n  build:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
    (tmp_path / "action.yml").write_text("name: root-action\n", encoding="utf-8")
    cli = tmp_path / "src" / "pkg" / "cli" / "server.py"
    cli.parent.mkdir(parents=True)
    cli.write_text("class AgentLoader:\n    pass\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    # Leading dot in .github/ must be preserved while .env remains denied.
    read_wf = browser.read_lines(".github/workflows/release.yaml", start_line=1, end_line=10)
    assert "error" not in read_wf
    assert "release" in read_wf["content"]
    assert "error" in browser.read_lines(".env")

    # **/*.yml must also match root-level action.yml.
    listed = browser.list_files(glob_pattern="**/*.yml")
    assert "action.yml" in listed["files"]

    # Directory-prefix glob_pattern (no wildcard) must match files under that dir.
    search_pref = browser.search_text("AgentLoader", glob_pattern="src/pkg/cli")
    assert search_pref["files_matched"] == 1
    assert search_pref["hits"][0]["file"] == "src/pkg/cli/server.py"


def test_source_cache_extract_skips_cyclic_symlinks(tmp_path: Path) -> None:
    import io
    import tarfile

    from vulnagent.benchmark.course_vulngym_batch import SourceCache

    tar_path = tmp_path / "cyclic.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        file_bytes = b"print('ok')\n"
        info = tarfile.TarInfo("repo-abc/app.py")
        info.size = len(file_bytes)
        tf.addfile(info, io.BytesIO(file_bytes))
        sym = tarfile.TarInfo("repo-abc/loop")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "../repo-abc/loop"
        tf.addfile(sym)

    out_root = SourceCache._extract_cached_tarball(tar_path, tmp_path / "out")
    assert out_root is not None
    assert (out_root / "app.py").is_file()
    assert not (out_root / "loop").exists()
