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
from vulnagent.benchmark.course_arvo_campaign import ArvoCaseRunner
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
    build_in_image_source_probe_cmd,
    evaluate_plateau_stop_loss,
    parse_source_probe_output,
    parse_synthesized_seeds_json,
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
