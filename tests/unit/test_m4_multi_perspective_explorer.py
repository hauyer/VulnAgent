"""Milestone M4 unit & integration tests: task-agnostic MultiPerspectiveExplorer.

Verifies:
1. Genuine directional tool-profile isolation (bottom_up vs top_down) in parallel runs.
2. Canonical FactGraph Meet-in-the-Middle 3-node call chain recovery across A and B.
3. Budget-aware auto-downgrade and lossless single-branch error isolation.
4. Formal mainline CodeAuditAgent dual_parallel wiring and FactGraph propagation.
5. Thin VulnGym dual_parallel adapter: consensus promotion, graph MITM synthesis,
   test filtering, example demotion, and hard <=32 cap.
6. Manual-vs-canonical FactGraph deduplication & parent_id remapping in InteractiveAgentLoop.
7. CourseVulnGymBatchRunner CLI flags and _implementation_identity() coverage.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.agent_runtime.fact_graph import LayeredFactGraph
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agents.code_audit_agent import CodeAuditAgent
from vulnagent.benchmark.course_vulngym_batch import (
    CourseVulnGymBatchRunner,
    _build_parser,
)
from vulnagent.benchmark.course_vulngym_localize import (
    interactive_localize_with_code_browser,
)
from vulnagent.contracts import (
    AnalysisContext,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
)
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.multi_perspective_explorer import (
    ExplorationRequest,
    MultiPerspectiveConfig,
    detect_repo_shape,
    run_multi_perspective_exploration,
)


class _RoleDispatchLLM(BaseLLM):
    """Deterministic fake LLM routing turns by specialist perspective prompt."""

    def __init__(
        self,
        *,
        branch_a: list[dict[str, Any] | Exception] | None = None,
        branch_b: list[dict[str, Any] | Exception] | None = None,
        single: list[dict[str, Any] | Exception] | None = None,
    ) -> None:
        self._queues: dict[str, list[dict[str, Any] | Exception]] = {
            "A": list(branch_a or []),
            "B": list(branch_b or []),
            "S": list(single or []),
        }
        self.system_prompts: dict[str, list[str]] = {"A": [], "B": [], "S": []}
        self.prompts: dict[str, list[str]] = {"A": [], "B": [], "S": []}

    def _bucket(self, prompt: str) -> str:
        if "PERSPECTIVE A (BOTTOM-UP" in prompt:
            return "A"
        if "PERSPECTIVE B (TOP-DOWN" in prompt:
            return "B"
        return "S"

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return (await self.generate_with_usage(prompt, **kwargs)).text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        bucket = self._bucket(prompt)
        self.prompts[bucket].append(prompt)
        self.system_prompts[bucket].append(str(kwargs.get("system_prompt") or ""))
        queue = self._queues[bucket]
        if not queue:
            return LLMResponse(
                text=json.dumps({"action": "finish", "answer": {"findings": []}}),
                usage=LLMUsage(
                    prompt_tokens=300,
                    cached_prompt_tokens=150,
                    completion_tokens=40,
                    total_tokens=340,
                    cost=0.001,
                    currency="USD",
                    cost_is_estimate=True,
                ),
            )
        nxt = queue.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return LLMResponse(
            text=json.dumps(nxt, ensure_ascii=False),
            usage=LLMUsage(
                prompt_tokens=400,
                cached_prompt_tokens=200,
                completion_tokens=60,
                total_tokens=460,
                cost=0.0015,
                currency="USD",
                cost_is_estimate=True,
            ),
        )


def _create_three_layer_repo(root: Path) -> None:
    (root / "api").mkdir(parents=True)
    (root / "core").mkdir(parents=True)
    (root / "examples").mkdir(parents=True)
    (root / "tests").mkdir(parents=True)

    (root / "api" / "routes.py").write_text(
        "from core.service import run_service\n"
        "\n"
        "@router.post('/exec')\n"
        "def exec_route(req):\n"
        "    return run_service(req.cmd)\n",
        encoding="utf-8",
    )
    (root / "core" / "service.py").write_text(
        "from core.sink import exec_cmd\n"
        "\n"
        "def run_service(cmd):\n"
        "    return exec_cmd(cmd)\n",
        encoding="utf-8",
    )
    (root / "core" / "sink.py").write_text(
        "import subprocess\n"
        "\n"
        "def exec_cmd(cmd):\n"
        "    # execute user command\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (root / "examples" / "demo.py").write_text(
        "from core.sink import exec_cmd\n"
        "def demo():\n"
        "    return exec_cmd('echo hi')\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_sink.py").write_text(
        "def test_exec():\n"
        "    assert True\n",
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_directional_tool_profile_isolation_and_mitm_recovery(tmp_path: Path) -> None:
    _create_three_layer_repo(tmp_path)
    llm = _RoleDispatchLLM(
        branch_a=[
            {
                "action": "call_tool",
                "phase": "trace",
                "tool_calls": [
                    {
                        "tool": "code.inspect_function_ops",
                        "args": {"relpath": "core/sink.py", "symbol": "exec_cmd"},
                    },
                    {
                        "tool": "code.find_callers",
                        "args": {"symbol": "exec_cmd", "def_file": "core/sink.py"},
                    },
                ],
            },
            {
                "action": "finish",
                "phase": "synthesize",
                "answer": {
                    "findings": [
                        {
                            "entry_point": {"file": "core/service.py", "line": 3},
                            "critical_operation": {"file": "core/sink.py", "line": 5},
                            "rationale": "run_service calls exec_cmd -> subprocess.run",
                        }
                    ]
                },
            },
        ],
        branch_b=[
            {
                "action": "call_tool",
                "phase": "recon",
                "tool_calls": [
                    {"tool": "code.list_entrypoints", "args": {"kind": "route"}},
                    {
                        "tool": "code.resolve_callee",
                        "args": {"relpath": "api/routes.py", "symbol": "run_service"},
                    },
                ],
            },
            {
                "action": "call_tool",
                "phase": "trace",
                "tool_calls": [
                    {
                        "tool": "code.read_symbol",
                        "args": {"relpath": "api/routes.py", "symbol": "exec_route"},
                    }
                ],
            },
            {
                "action": "finish",
                "phase": "synthesize",
                "answer": {
                    "findings": [
                        {
                            "entry_point": {"file": "api/routes.py", "line": 4},
                            "critical_operation": {"file": "core/service.py", "line": 4},
                            "rationale": "POST /exec delegates to run_service",
                        }
                    ]
                },
            },
        ],
    )

    outcome = await run_multi_perspective_exploration(
        ExplorationRequest(
            source_root=tmp_path,
            objective_summary="Command injection via /exec route",
            category_clues="Injection / CMDI",
            subsystem_tokens=("exec", "service"),
            sink_seed_files=("core/sink.py (score=80)",),
            entry_seed_files=("api/routes.py",),
        ),
        llm,
        config=MultiPerspectiveConfig(strategy="dual_parallel", max_turns_per_agent=4),
    )

    assert outcome.strategy_used == "dual_parallel"
    assert outcome.repo_shape == "service"
    assert len(outcome.branches) == 2

    # Verify strict directional tool isolation in system prompts.
    sys_a = llm.system_prompts["A"][0]
    sys_b = llm.system_prompts["B"][0]
    assert "code.find_callers" in sys_a
    assert "code.inspect_function_ops" in sys_a
    assert "code.list_entrypoints" not in sys_a
    assert "code.resolve_callee" not in sys_a
    assert "code.diff_sibling_routes" not in sys_a
    assert "code.trace_calls" in sys_a
    assert "code.repo_map" in sys_a

    assert "code.list_entrypoints" in sys_b
    assert "code.resolve_callee" in sys_b
    assert "code.diff_sibling_routes" in sys_b
    assert "code.trace_calls" in sys_b
    assert "code.repo_map" in sys_b
    assert "code.find_callers" not in sys_b
    assert "code.inspect_function_ops" not in sys_b

    # Verify canonical entity alignment & 3-node Meet-in-the-Middle recovery:
    # B grounded file:api/routes.py -> sym:core/service.py:run_service
    # A grounded sym:core/service.py:run_service -> sym:core/sink.py:exec_cmd
    mid = outcome.merged_graph.get("sym:core/service.py:run_service")
    assert mid is not None
    assert set(mid.metadata.get("observed_by") or []) >= {"bottom_up_sink", "top_down_entry"}
    assert outcome.telemetry["shared_canonical_nodes"] >= 1
    assert outcome.telemetry["cross_branch_mitm_count"] >= 1
    assert any(
        path[0] in {"sym:api/routes.py:exec_route", "file:api/routes.py"}
        and "sym:core/service.py:run_service" in path
        and path[-1] == "sym:core/sink.py:exec_cmd"
        for path in outcome.meet_in_the_middle_paths
    )
    assert outcome.telemetry["tools_used_a"].get("code.inspect_function_ops") == 1
    assert outcome.telemetry["tools_used_b"].get("code.resolve_callee") == 1

    # Turn-0 zero-cost repository atlas reaches both branches.
    assert outcome.telemetry["repo_atlas_enabled"] is True
    assert outcome.telemetry["repo_atlas_packages"] >= 1
    assert outcome.telemetry["repo_atlas_chars"] > 0
    assert outcome.telemetry["repo_atlas_error"] == ""
    assert "Turn-0 Repository Atlas" in llm.prompts["A"][0]
    assert "Turn-0 Repository Atlas" in llm.prompts["B"][0]


@pytest.mark.asyncio
async def test_budget_auto_downgrade_and_branch_error_isolation(tmp_path: Path) -> None:
    _create_three_layer_repo(tmp_path)

    # 1. Tight cost budget auto-downgrades dual_parallel -> degraded_single.
    llm_budget = _RoleDispatchLLM(
        single=[{"action": "finish", "answer": {"findings": []}}],
    )
    out_budget = await run_multi_perspective_exploration(
        ExplorationRequest(source_root=tmp_path, objective_summary="Tight budget test"),
        llm_budget,
        config=MultiPerspectiveConfig(
            strategy="dual_parallel",
            max_turns_per_agent=4,
            max_cost_budget=0.005,
        ),
    )
    assert out_budget.strategy_used == "degraded_single"
    assert out_budget.telemetry["budget_downgraded"] is True
    assert len(out_budget.branches) == 1
    assert out_budget.branches[0].tool_profile == "all"

    # 2. Single-branch exception degrades losslessly while surviving branch returns ok.
    class _FailingBranchBLLM(_RoleDispatchLLM):
        async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
            if self._bucket(prompt) == "B":
                raise RuntimeError("simulated network outage on branch B")
            return await super().generate_with_usage(prompt, **kwargs)

    llm_err = _FailingBranchBLLM(
        branch_a=[
            {
                "action": "call_tool",
                "tool_calls": [
                    {"tool": "code.read_symbol", "args": {"relpath": "core/sink.py", "symbol": "exec_cmd"}},
                ],
            },
            {
                "action": "finish",
                "answer": {
                    "findings": [
                        {
                            "entry_point": {"file": "core/sink.py", "line": 3},
                            "critical_operation": {"file": "core/sink.py", "line": 5},
                            "rationale": "sink confirmed",
                        }
                    ]
                },
            },
        ],
    )
    out_err = await run_multi_perspective_exploration(
        ExplorationRequest(source_root=tmp_path, objective_summary="Error isolation test"),
        llm_err,
        config=MultiPerspectiveConfig(strategy="dual_parallel", max_turns_per_agent=3),
    )
    branch_a = out_err.branch_by_id("bottom_up_sink")
    branch_b = out_err.branch_by_id("top_down_entry")
    assert branch_a is not None and branch_a.status == "ok"
    assert len(branch_a.final_answer.get("findings") or []) == 1
    # InteractiveAgentLoop catches provider errors cleanly into stall_stop_loss / model_error
    assert branch_b is not None
    assert branch_b.stop_reason in {"model_error", "branch_error", "stall_stop_loss"}
    assert branch_b.final_answer == {}


@pytest.mark.asyncio
async def test_formal_code_audit_agent_dual_parallel_integration(tmp_path: Path) -> None:
    _create_three_layer_repo(tmp_path)
    llm = _RoleDispatchLLM(
        branch_a=[
            {
                "action": "call_tool",
                "tool_calls": [
                    {"tool": "code.read_symbol", "args": {"relpath": "core/sink.py", "symbol": "exec_cmd"}},
                ],
            },
            {
                "action": "finish",
                "answer": {
                    "verified_locations": [
                        {"file": "core/sink.py", "line": 5, "role": "sink"},
                    ],
                    "summary": "shell=True sink confirmed",
                },
            },
        ],
        branch_b=[
            {
                "action": "call_tool",
                "tool_calls": [
                    {"tool": "code.list_entrypoints", "args": {"kind": "route"}},
                ],
            },
            {
                "action": "finish",
                "answer": {
                    "verified_locations": [
                        {"file": "api/routes.py", "line": 4, "role": "entry"},
                    ],
                    "summary": "POST /exec route unguarded",
                },
            },
        ],
    )
    agent = CodeAuditAgent(
        llm=llm,
        code_browser_factory=WorkspaceCodeBrowser,
    )
    task = Task(
        task_id="task-m4-audit",
        target=Target(
            target_id="tgt-m4",
            name="demo-service",
            target_type=TargetType.SOURCE,
            path=str(tmp_path),
            metadata={
                "interactive_code_browse": True,
                "interactive_strategy": "dual_parallel",
                "interactive_max_turns": 3,
            },
        ),
    )
    candidate = VulnerabilityCandidate(
        vulnerability_id="cand-1",
        task_id=task.task_id,
        target_id=task.target.target_id,
        source_agent="source_audit",
        title="Command injection in exec_cmd",
        vulnerability_type="command_injection",
        cwe_id="CWE-78",
        severity="HIGH",
        confidence=0.8,
        description="shell=True in exec_cmd",
        metadata={"audit_domain": "software_code", "sink": "subprocess.run"},
    )
    context = AnalysisContext(task=task, findings=[candidate])
    trace = await agent._run_interactive_browse(task, context, [candidate])

    assert trace is not None
    assert trace["strategy"] == "dual_parallel"
    assert trace["repo_shape"] == "service"
    locs = trace["final_answer"]["verified_locations"]
    assert {loc["source_branch"] for loc in locs} == {"bottom_up_sink", "top_down_entry"}
    fg = context.metadata["fact_graph"]
    node_ids = {n["fact_id"] for n in fg.get("layer2_nodes", [])}
    assert "sym:core/sink.py:exec_cmd" in node_ids
    assert any(fid.startswith("entry:api/routes.py:") for fid in node_ids)


@pytest.mark.asyncio
async def test_vulngym_dual_parallel_consensus_mitm_and_example_demotion(tmp_path: Path) -> None:
    _create_three_layer_repo(tmp_path)
    llm = _RoleDispatchLLM(
        branch_a=[
            {
                "action": "call_tool",
                "tool_calls": [
                    {"tool": "code.read_symbol", "args": {"relpath": "core/sink.py", "symbol": "exec_cmd"}},
                    {"tool": "code.find_callers", "args": {"symbol": "exec_cmd", "def_file": "core/sink.py"}},
                ],
            },
            {
                "action": "finish",
                "answer": {
                    "findings": [
                        {
                            "entry_point": {"file": "examples/demo.py", "line": 2},
                            "critical_operation": {"file": "core/sink.py", "line": 5},
                            "rationale": "example caller",
                        },
                        {
                            "entry_point": {"file": "core/service.py", "line": 3},
                            "critical_operation": {"file": "core/sink.py", "line": 5},
                            "rationale": "service -> exec_cmd",
                        },
                        {
                            "entry_point": {"file": "tests/test_sink.py", "line": 1},
                            "critical_operation": {"file": "core/sink.py", "line": 5},
                            "rationale": "test file should be filtered",
                        },
                    ]
                },
            },
        ],
        branch_b=[
            {
                "action": "call_tool",
                "tool_calls": [
                    {"tool": "code.read_symbol", "args": {"relpath": "api/routes.py", "symbol": "exec_route"}},
                    {"tool": "code.resolve_callee", "args": {"relpath": "api/routes.py", "symbol": "run_service"}},
                ],
            },
            {
                "action": "finish",
                "answer": {
                    "findings": [
                        {
                            "entry_point": {"file": "core/service.py", "line": 3},
                            "critical_operation": {"file": "core/sink.py", "line": 5},
                            "rationale": "consensus pair from top-down",
                        },
                        {
                            "entry_point": {"file": "api/routes.py", "line": 4},
                            "critical_operation": {"file": "core/service.py", "line": 4},
                            "rationale": "POST /exec -> run_service",
                        },
                    ]
                },
            },
        ],
    )
    public = {
        "repo_url": "https://example.invalid/demo",
        "commit": "deadbeef",
        "project": "demo",
        "vuln_title": "Command injection in exec_cmd via /exec",
        "vuln_category_l1": "Injection",
        "vuln_category_l2": "CMDI",
    }
    findings, trace = await interactive_localize_with_code_browser(
        public,
        tmp_path,
        llm,
        max_findings=48,
        localization_strategy="dual_parallel",
        dual_max_turns=4,
    )

    assert len(findings) <= 32
    assert trace["localization_strategy"] == "dual_parallel"
    assert trace["graph_mitm_added"] >= 1
    assert len(trace["llm_usage_records"]) == 4

    # Tests must never be emitted.
    assert all(not f["entry_point"]["file"].startswith("tests/") for f in findings)
    # Top-2 must contain both the explicit dual_consensus pair and the 3-hop graph_mitm boundary pair.
    top2_origins = {f["origin"] for f in findings[:2]}
    assert "interactive_code_browser:dual_consensus" in top2_origins
    assert "interactive_code_browser:graph_mitm" in top2_origins
    assert any(
        f["origin"] == "interactive_code_browser:dual_consensus"
        and f["entry_point"] == {"file": "core/service.py", "line": 3}
        and f["critical_operation"] == {"file": "core/sink.py", "line": 5}
        for f in findings[:2]
    )
    # Graph-backed Meet-in-the-Middle pair (api/routes.py:4 -> core/sink.py:5) must be synthesized.
    assert any(
        f["origin"] == "interactive_code_browser:graph_mitm"
        and f["entry_point"]["file"] == "api/routes.py"
        and f["critical_operation"] == {"file": "core/sink.py", "line": 5}
        for f in findings[:2]
    )
    # Example finding must be strictly demoted below all production findings.
    example_indices = [
        idx for idx, f in enumerate(findings)
        if f["entry_point"]["file"].startswith("examples/")
    ]
    prod_indices = [
        idx for idx, f in enumerate(findings)
        if not f["entry_point"]["file"].startswith("examples/")
    ]
    if example_indices:
        assert min(example_indices) > max(prod_indices)


@pytest.mark.asyncio
async def test_manual_fact_merges_into_canonical_node_without_duplication(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "def danger(x):\n"
        "    return eval(x)\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    llm = _RoleDispatchLLM(
        single=[
            {
                "action": "call_tool",
                "tool_calls": [
                    {"tool": "code.read_symbol", "args": {"relpath": "app.py", "symbol": "danger"}},
                ],
            },
            {
                "action": "finish",
                "facts": [
                    {
                        "fact_id": "manual_loc",
                        "kind": "code_location",
                        "title": "eval sink in danger",
                        "summary": "eval called on untrusted x",
                        "metadata": {"file": "app.py", "symbol": "danger", "line": 2},
                    },
                    {
                        "fact_id": "hyp_1",
                        "kind": "hypothesis",
                        "title": "RCE via danger",
                        "parent_id": "manual_loc",
                        "relation": "supported_by",
                    },
                ],
                "answer": {"ok": True},
            },
        ]
    )
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=3, enable_auto_fact_grounding=True),
        worker_name="tester",
    )
    res = await loop.run(objective="Check canonical dedup")
    assert res.fact_graph.get("manual_loc") is None
    canon = res.fact_graph.get("sym:app.py:danger")
    assert canon is not None
    assert "eval called on untrusted x" in canon.summary
    edges = res.fact_graph.to_dict()["edges"]
    assert any(
        e["from"] == "hyp_1" and e["to"] == "sym:app.py:danger" and e["relation"] == "supported_by"
        for e in edges
    )


def test_workflow_repo_shape_and_batch_cli_flags(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        "on: pull_request_target\njobs:\n  build:\n    steps:\n      - run: echo hi\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    shape = detect_repo_shape(
        browser,
        ExplorationRequest(
            source_root=tmp_path,
            objective_summary="GitHub Actions workflow injection in ci.yml",
            sink_seed_files=(".github/workflows/ci.yml (score=90)",),
        ),
    )
    assert shape == "workflow"

    parser = _build_parser()
    args = parser.parse_args(["--vendor", str(tmp_path), "--out", str(tmp_path / "out")])
    assert args.localization_strategy == "dual_parallel"
    assert args.dual_max_turns == 7
    assert args.interactive_max_turns == 10
    assert args.enable_verifier is True
    assert args.enable_repo_atlas is True
    assert args.enable_trace_calls_tool is True
    assert args.enable_micro_poc_tool is True
    assert args.enable_tiered_escalation is True
    assert args.only_entries == ""
    paired = parser.parse_args([
        "--vendor", str(tmp_path), "--out", str(tmp_path / "paired"),
        "--no-repo-atlas", "--no-call-graph", "--no-micro-poc",
        "--no-tiered-escalation",
    ])
    assert paired.enable_repo_atlas is False
    assert paired.enable_trace_calls_tool is False
    assert paired.enable_micro_poc_tool is False
    assert paired.enable_tiered_escalation is False
    entries = parser.parse_args([
        "--vendor", str(tmp_path), "--out", str(tmp_path / "entries"),
        "--only-entries", "entry-00001,entry-00002",
    ])
    assert entries.only_entries == "entry-00001,entry-00002"

    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path,
        out_dir=tmp_path / "out",
        use_model=False,
        localization_strategy="dual_parallel",
        dual_max_turns=6,
    )
    ident = runner._implementation_identity()
    hashed_files = set(ident.get("files", {}).keys())
    assert any(p.endswith("multi_perspective_explorer.py") for p in hashed_files)
    assert any(p.endswith("fanout.py") for p in hashed_files)

def test_l3_tool_capability_toggles_are_explicit(tmp_path: Path) -> None:
    """Paired runs must be able to remove trace/micro-PoC without other changes."""
    browser = WorkspaceCodeBrowser(tmp_path)
    full = browser.as_async_tools(profile="bottom_up")
    assert "code.trace_calls" in full
    assert "code.prove_micro_poc" in full
    assert "code.repo_map" in full
    baseline = browser.as_async_tools(
        profile="bottom_up",
        enable_trace_calls=False,
        enable_micro_poc=False,
        enable_repo_map=False,
    )
    assert "code.trace_calls" not in baseline
    assert "code.prove_micro_poc" not in baseline
    assert "code.repo_map" not in baseline
    descriptions = browser.tool_descriptions(
        profile="bottom_up",
        enable_trace_calls=False,
        enable_micro_poc=False,
        enable_repo_map=False,
    )
    schemas = browser.tool_schemas(
        profile="bottom_up",
        enable_trace_calls=False,
        enable_micro_poc=False,
        enable_repo_map=False,
    )
    assert "code.trace_calls" not in descriptions
    assert "code.prove_micro_poc" not in descriptions
    assert "code.trace_calls" not in schemas
    assert "code.prove_micro_poc" not in schemas

