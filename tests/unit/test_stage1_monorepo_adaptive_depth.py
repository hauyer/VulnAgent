"""Unit tests for Stage-1 monorepo adaptive depth, balanced Slice-First, and dual attempt tracking."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from vulnagent.benchmark.vulngym.slice_first import review_audit_bundle_with_llm
from vulnagent.llm.base import LLMResponse, LLMUsage


class _StubLLM:
    def __init__(self, reply_text: str) -> None:
        self.reply_text = reply_text
        self.prompts: list[str] = []

    async def generate_with_usage(
        self,
        prompt: str,
        *,
        max_tokens: int = 1024,
        temperature: float = 0.0,
        reasoning_effort: str = "off",
    ) -> LLMResponse:
        self.prompts.append(prompt)
        return LLMResponse(
            text=self.reply_text,
            usage=LLMUsage(
                prompt_tokens=100,
                completion_tokens=40,
                total_tokens=140,
            ),
            provider_attempts=({"http_status": 200, "outcome": "ok"},),
        )


def test_slice_first_balances_auth_and_slice_quotas_and_falls_back_on_typo(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "routes.ts").write_text(
        "\n".join(f"const line{i} = {i};" for i in range(1, 30)),
        encoding="utf-8",
    )
    (tmp_path / "src" / "exec.ts").write_text(
        "\n".join(f"const s{i} = {i};" for i in range(1, 30)),
        encoding="utf-8",
    )
    bundle = {
        "auth_gaps": [
            {
                "packet_id": f"auth-{i}",
                "route": {"file": "src/routes.ts", "line": i + 1, "method": "POST", "path": f"/api/exec{i}"},
                "handler_line": i + 2,
                "score": 90.0 - i,
                "cwe_guess": "CWE-862",
                "missing_auth": True,
                "reason": "missing auth exec route",
            }
            for i in range(6)
        ],
        "slices": [
            {
                "packet_id": f"slice-{i}",
                "entry_file": "src/routes.ts",
                "entry_line": i + 10,
                "sink_file": "src/exec.ts",
                "sink_line": i + 5,
                "sink_kind": "cmd_exec",
                "sink_symbol": "execFile",
                "entry_label": "POST /api/exec",
                "score": 50.0 - i,
                "unguarded": True,
                "hop_count": 1,
                "cwe_guess": "CWE-78",
            }
            for i in range(4)
        ],
        "configs": [],
    }
    # LLM marks slice-0 vulnerable but omits directory prefix ("routes.ts" instead of "src/routes.ts")
    reply = (
        '[{"packet_id":"slice-0","vulnerable":true,'
        '"entry_file":"routes.ts","entry_line":10,'
        '"sink_file":"exec.ts","sink_line":5,"cwe":"CWE-78","confidence":0.85,"reason":"cmd injection"}]'
    )
    llm = _StubLLM(reply)
    attempts: list[list[dict[str, object]]] = []
    public = {"title": "Command injection in exec route", "category_l1": "Injection", "category_l2": "Command"}
    findings, telemetry, usages = asyncio.run(
        review_audit_bundle_with_llm(
            bundle,
            tmp_path,
            llm,
            public,
            attempt_records=attempts,
        )
    )
    assert telemetry["auth_selected"] == 3
    assert telemetry["slice_selected"] == 3
    assert telemetry["rejected_disk_mismatch"] == 0
    assert len(findings) == 1
    assert findings[0]["entry_point"] == {"file": "src/routes.ts", "line": 10}
    assert findings[0]["critical_operation"] == {"file": "src/exec.ts", "line": 5}
    assert len(usages) == 1
    assert len(attempts) == 1 and attempts[0][0]["http_status"] == 200


def test_slice_first_falls_back_to_unguarded_slices_when_relevance_is_zero(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("def handle():\n    eval(x)\n", encoding="utf-8")
    bundle = {
        "auth_gaps": [],
        "slices": [
            {
                "packet_id": "slice-unguarded",
                "entry_file": "app/main.py",
                "entry_line": 1,
                "sink_file": "app/main.py",
                "sink_line": 2,
                "sink_kind": "code_eval",
                "sink_symbol": "eval",
                "entry_label": "handle",
                "score": 40.0,
                "unguarded": True,
                "hop_count": 1,
                "cwe_guess": "CWE-94",
            }
        ],
        "configs": [],
    }
    llm = _StubLLM('[{"packet_id":"slice-unguarded","vulnerable":false}]')
    public = {"title": "Completely unrelated wording foo bar baz", "category_l1": "Other", "category_l2": ""}
    _findings, telemetry, _usages = asyncio.run(
        review_audit_bundle_with_llm(bundle, tmp_path, llm, public)
    )
    assert telemetry["packets_selected"] == 1
    assert telemetry["slice_selected"] == 1
    assert telemetry["status"] == "reviewed"


def test_settings_expose_explore_and_skeptic_task_budgets(tmp_path: Path) -> None:
    from vulnagent.llm.spend_ledger import SpendLedger
    from vulnagent.settings import Settings

    settings = Settings(
        _env_file=None,
        model_spend_ledger_path=str(tmp_path / "spend.sqlite3"),
        model_task_explore_token_budget=160_000,
        model_task_explore_request_budget=40,
        model_task_skeptic_token_budget=35_000,
        model_task_skeptic_request_budget=25,
    )
    ledger = SpendLedger.from_settings(settings)
    explore_scope = ledger.ensure_explore_task_scope("run1:entry-1")
    skeptic_scope = ledger.ensure_skeptic_task_scope("run1:entry-1")
    assert explore_scope == "task:run1:entry-1:explore"
    assert skeptic_scope == "task:run1:entry-1:skeptic"
    snap = ledger.snapshot()
    by_scope = {row["scope"]: row for row in snap["quotas"]}
    assert by_scope[explore_scope]["tokens_left"] == 160_000
    assert by_scope[explore_scope]["calls_left"] == 40
    assert by_scope[skeptic_scope]["tokens_left"] == 35_000
    assert by_scope[skeptic_scope]["calls_left"] == 25


def test_interactive_loop_stops_immediately_on_spend_blocked() -> None:
    from vulnagent.agent_runtime.interactive_loop import (
        InteractiveAgentLoop,
        InteractiveLoopConfig,
    )
    from vulnagent.llm.base import LLMCapabilities
    from vulnagent.llm.spend_ledger import SpendBlocked

    class _BlockedNativeLLM:
        capabilities = LLMCapabilities(native_tool_calling=True)
        calls = 0

        async def chat_with_tools(self, messages, **kwargs):
            self.calls += 1
            raise SpendBlocked("quota_missing_or_exhausted:task:r1:e1:explore")

    llm = _BlockedNativeLLM()
    loop = InteractiveAgentLoop(
        llm,  # type: ignore[arg-type]
        tools={},
        config=InteractiveLoopConfig(max_turns=6, max_stalled_turns=3, use_native_tools=True),
    )
    res = asyncio.run(loop.run(objective="Locate entry and sink"))
    assert llm.calls == 1
    assert res.stop_reason == "budget_exhausted"
    assert any("SpendBlocked" in e for e in res.model_errors)


def test_stratified_top5_prevents_auth_gap_from_evicting_dual_consensus() -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _rank_interactive_findings_for_top_k,
    )

    def _mk(ep_f: str, ep_l: int, co_f: str, co_l: int, origin: str, **extra):
        return {
            "repo_url": "https://example.invalid/repo",
            "commit": "a" * 40,
            "origin": origin,
            "note": "n",
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
            **extra,
        }

    # Regression for paperclip GHSA-XFQJ: 5 standalone auth_gap packets in
    # access.ts previously occupied Top-5 and evicted a real dual_consensus hit
    # in access.ts all the way to rank #16.
    validated = [
        _mk("server/routes/access.ts", 100 + i * 20, "server/routes/access.ts", 105 + i * 20,
            "interactive_code_browser:slice_first_reviewed",
            reviewed=True, packet_kind="auth_gap")
        for i in range(5)
    ] + [
        _mk("server/routes/access.ts", 1909, "server/routes/access.ts", 1910,
            "interactive_code_browser:dual_consensus"),
        _mk("server/routes/jobs.ts", 42, "server/services/exec.ts", 88,
            "interactive_code_browser:slice_first_reviewed",
            reviewed=True, packet_kind="slice"),
        _mk("server/routes/admin.ts", 12, "server/services/admin.ts", 55,
            "interactive_code_browser:selective_deep_wave"),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    assert len(ranked) == len(validated)
    top5 = ranked[:5]
    top5_origins = [item["origin"] for item in top5]
    assert "interactive_code_browser:dual_consensus" in top5_origins
    assert "interactive_code_browser:selective_deep_wave" in top5_origins
    # Non-auth_gap reviewed slice stays Tier 0 in Top-5
    assert any(
        item.get("packet_kind") == "slice" for item in top5
    )
    # Dual consensus hit in access.ts is in Top-5 (never evicted by auth_gap)
    assert any(
        item["entry_point"] == {"file": "server/routes/access.ts", "line": 1909}
        for item in top5
    )
    # Standalone auth_gap packets are capped <=2 in Top-5 when Tier 0/1 exists
    auth_gap_in_top5 = [
        item for item in top5
        if item["origin"] == "interactive_code_browser:slice_first_reviewed"
        and item.get("packet_kind") == "auth_gap"
    ]
    assert len(auth_gap_in_top5) <= 2


def test_selective_second_wave_triggers_only_on_wave1_divergence(tmp_path: Path) -> None:
    from vulnagent.llm.base import BaseLLM, LLMCapabilities
    from vulnagent.research.multi_perspective_explorer import (
        ExplorationRequest,
        MultiPerspectiveConfig,
        run_multi_perspective_exploration,
    )

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.py").write_text(
        "def route_a():\n    return svc_a()\n\ndef route_b():\n    return svc_b()\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "service.py").write_text(
        "def svc_a():\n    return eval(x)\n\ndef svc_b():\n    return exec(y)\n",
        encoding="utf-8",
    )

    class _ScriptedLLM(BaseLLM):
        def __init__(self, findings_by_role: dict[str, list[dict[str, object]]], model: str) -> None:
            self._findings = findings_by_role
            self.model = model
            self.prompts: list[str] = []

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(native_tool_calling=False)

        async def generate(self, prompt: str, **kwargs):
            return (await self.generate_with_usage(prompt, **kwargs)).text

        async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
            self.prompts.append(prompt)
            if "SELECTIVE WAVE-2 HETEROGENEOUS DEEP COMPLETER" in prompt:
                role = "w2"
            elif "PERSPECTIVE A" in prompt:
                role = "a"
            else:
                role = "b"
            payload = {
                "thought": "finish",
                "action": "finish",
                "answer": {"findings": self._findings.get(role, [])},
            }
            import json as _json
            return LLMResponse(
                text=_json.dumps(payload),
                usage=LLMUsage(prompt_tokens=80, completion_tokens=30, total_tokens=110),
                provider_attempts=({"http_status": 200, "outcome": "ok"},),
            )

    req = ExplorationRequest(
        source_root=tmp_path,
        objective_summary="Code injection in route_a -> svc_a",
    )
    cfg = MultiPerspectiveConfig(
        strategy="dual_parallel",
        max_turns_per_agent=2,
        enable_selective_second_wave=True,
        selective_second_wave_max_turns=2,
        enable_threat_surface_cache=False,
        enable_repo_atlas=False,
        enable_tiered_escalation=False,
    )

    # Case 1: Wave 1 achieves diverse convergence (>=2 distinct agreed entrypoints) -> Wave 2 SKIPPED.
    shared_pair = [
        {
            "entry_point": {"file": "app/routes.py", "line": 1},
            "critical_operation": {"file": "app/service.py", "line": 2},
            "rationale": "route_a -> svc_a",
        },
        {
            "entry_point": {"file": "app/routes.py", "line": 25},
            "critical_operation": {"file": "app/service.py", "line": 5},
            "rationale": "route_b -> svc_b",
        },
    ]
    primary_conv = _ScriptedLLM({"a": shared_pair, "b": shared_pair}, model="v4-flash")
    secondary_conv = _ScriptedLLM({"w2": shared_pair}, model="v4.1-flash")
    out_conv = asyncio.run(run_multi_perspective_exploration(
        req, primary_conv, config=cfg, secondary_llm=secondary_conv,
    ))
    assert out_conv.telemetry["selective_second_wave"]["triggered"] is False
    assert out_conv.telemetry["selective_second_wave"]["wave1_converged"] is True
    assert len(secondary_conv.prompts) == 0
    assert out_conv.branch_by_id("selective_deep_wave") is None

    # Case 2: Wave 1 diverges (A and B return disjoint files/lines) -> Wave 2 TRIGGERS
    # on secondary_llm and receives Wave-1 Frontier Handoff brief.
    div_a = [{
        "entry_point": {"file": "app/service.py", "line": 1},
        "critical_operation": {"file": "app/service.py", "line": 2},
        "rationale": "sink only",
    }]
    div_b = [{
        "entry_point": {"file": "app/routes.py", "line": 4},
        "critical_operation": {"file": "app/routes.py", "line": 5},
        "rationale": "entry only",
    }]
    primary_div = _ScriptedLLM({"a": div_a, "b": div_b}, model="v4-flash")
    secondary_div = _ScriptedLLM({"w2": shared_pair}, model="v4.1-flash")
    out_div = asyncio.run(run_multi_perspective_exploration(
        req, primary_div, config=cfg, secondary_llm=secondary_div,
    ))
    sw = out_div.telemetry["selective_second_wave"]
    assert sw["triggered"] is True
    assert sw["wave1_converged"] is False
    assert sw["model"] == "v4.1-flash"
    assert sw["findings"] == 2
    assert len(secondary_div.prompts) == 1
    assert "WAVE-1 DISCONNECTED FRONTIER HANDOFF" in secondary_div.prompts[0]
    assert out_div.branch_by_id("selective_deep_wave") is not None


def test_wave1_convergence_rejects_degenerate_self_lines_and_internal_helpers() -> None:
    from vulnagent.agent_runtime.fact_graph import LayeredFactGraph
    from vulnagent.agent_runtime.working_memory import DeadEndLedger, ReadCoverageMemory
    from vulnagent.research.multi_perspective_explorer import (
        BranchExplorationOutcome,
        _evaluate_wave1_convergence,
    )

    def _branch(agent_id: str, pairs: list[tuple[str, int, str, int]]):
        return BranchExplorationOutcome(
            agent_id=agent_id,
            tool_profile="all",
            status="ok",
            stop_reason="finished",
            turns_executed=2,
            tool_calls_executed=2,
            final_answer={
                "findings": [
                    {
                        "entry_point": {"file": ef, "line": el},
                        "critical_operation": {"file": cf, "line": cl},
                    }
                    for ef, el, cf, cl in pairs
                ],
            },
            fact_graph=LayeredFactGraph(),
            read_memory=ReadCoverageMemory(),
            dead_ends=DeadEndLedger(),
        )

    # 1. Degenerate workflow self-line (81 -> 81) must NOT count as converged!
    deg = (
        _branch("bottom_up_sink", [(".github/workflows/release.yaml", 81, ".github/workflows/release.yaml", 81)]),
        _branch("top_down_entry", [(".github/workflows/release.yaml", 81, ".github/workflows/release.yaml", 81)]),
    )
    c_deg = _evaluate_wave1_convergence(deg, 0, repo_shape="workflow")
    assert c_deg["converged"] is False
    assert c_deg["reason"] == "wave1_degenerate_self_line_only"

    # 2. Internal helper same-file agreement in a service repo must NOT suppress Wave 2!
    helper = (
        _branch("bottom_up_sink", [("internal/mcp/client.go", 61, "internal/mcp/client.go", 133)]),
        _branch("top_down_entry", [("internal/mcp/client.go", 61, "internal/mcp/client.go", 133)]),
    )
    c_helper = _evaluate_wave1_convergence(helper, 0, repo_shape="service")
    assert c_helper["converged"] is False
    assert c_helper["reason"] == "wave1_internal_helper_only_needs_boundary"

    # 3. Single agreed boundary pair triggers Wave 2 for sibling/outer coverage!
    single_real = (
        _branch("bottom_up_sink", [("internal/handler/mcp.go", 37, "internal/mcp/client.go", 133)]),
        _branch("top_down_entry", [("internal/handler/mcp.go", 37, "internal/mcp/client.go", 133)]),
    )
    c_single = _evaluate_wave1_convergence(single_real, 0, repo_shape="service")
    assert c_single["converged"] is False
    assert c_single["reason"] == "wave1_single_entry_needs_sibling_and_outer_coverage"

    # 4. Diverse multi-entry handler -> sink agreement IS converged!
    real = (
        _branch("bottom_up_sink", [
            ("internal/handler/mcp.go", 37, "internal/mcp/client.go", 133),
            ("internal/handler/mcp.go", 147, "internal/mcp/client.go", 133),
        ]),
        _branch("top_down_entry", [
            ("internal/handler/mcp.go", 37, "internal/mcp/client.go", 133),
            ("internal/handler/mcp.go", 147, "internal/mcp/client.go", 133),
        ]),
    )
    c_real = _evaluate_wave1_convergence(real, 0, repo_shape="service")
    assert c_real["converged"] is True


def test_single_file_library_top5_prefers_distinct_primary_sinks_over_anchors() -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _rank_interactive_findings_for_top_k,
    )

    def _mk(ep_l: int, co_l: int, origin: str):
        return {
            "repo_url": "https://example.invalid/sdk",
            "commit": "b" * 40,
            "origin": origin,
            "note": "n",
            "entry_point": {"file": "src/server/http.ts", "line": ep_l},
            "critical_operation": {"file": "src/server/http.ts", "line": co_l},
        }

    validated = [
        _mk(582, 700, "interactive_code_browser:dual_consensus"),
        _mk(582, 641, "interactive_code_browser:bottom_up_sink"),
        _mk(321, 938, "interactive_code_browser:bottom_up_sink"),
        _mk(900, 960, "interactive_code_browser:top_down_entry"),
        _mk(582, 694, "interactive_code_browser:enclosing_sink_anchor"),
        _mk(582, 620, "interactive_code_browser:enclosing_sink_anchor"),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    top5 = ranked[:5]
    # All 4 distinct-bucket primaries (including 321->938) must enter Top-5 ahead of anchors!
    assert any(item["critical_operation"]["line"] == 938 for item in top5)
    assert sum(1 for item in top5 if "anchor" not in item["origin"]) == 4


def test_workflow_advisory_skips_unrelated_code_slice_fallback(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "pip.go").write_text("package pip\nfunc run() {\n}\n", encoding="utf-8")
    bundle = {
        "auth_gaps": [],
        "slices": [{
            "packet_id": "slice-pip",
            "entry_file": "pkg/pip.go", "entry_line": 2,
            "sink_file": "pkg/pip.go", "sink_line": 2,
            "sink_kind": "command", "sink_symbol": "exec.Command",
            "entry_label": "run", "score": 45.0, "unguarded": True,
            "hop_count": 1, "cwe_guess": "CWE-78",
        }],
        "configs": [],
    }
    llm = _StubLLM('[{"packet_id":"slice-pip","vulnerable":true}]')
    public = {"vuln_title": "GitHub Actions workflow command injection via pull_request_target"}
    findings, telemetry, _ = asyncio.run(
        review_audit_bundle_with_llm(bundle, tmp_path, llm, public)
    )
    assert findings == []
    assert telemetry["status"] == "skipped_no_relevant_packets"
    assert len(llm.prompts) == 0


def test_wave1_convergence_triggers_wave2_on_internal_crossfile_or_low_ratio() -> None:
    from vulnagent.agent_runtime.fact_graph import LayeredFactGraph
    from vulnagent.agent_runtime.working_memory import DeadEndLedger, ReadCoverageMemory
    from vulnagent.research.multi_perspective_explorer import (
        BranchExplorationOutcome,
        _evaluate_wave1_convergence,
    )

    def _branch(agent_id: str, pairs: list[tuple[str, int, str, int]]):
        return BranchExplorationOutcome(
            agent_id=agent_id,
            tool_profile="all",
            status="ok",
            stop_reason="finished",
            turns_executed=2,
            tool_calls_executed=2,
            final_answer={
                "findings": [
                    {
                        "entry_point": {"file": ef, "line": el},
                        "critical_operation": {"file": cf, "line": cl},
                    }
                    for ef, el, cf, cl in pairs
                ],
            },
            fact_graph=LayeredFactGraph(),
            read_memory=ReadCoverageMemory(),
            dead_ends=DeadEndLedger(),
        )

    # 1. Cross-file agreement between two internal helpers (not a route/handler/monitor)
    # on a service repo must trigger Wave 2 so outer webhook/monitor entrypoints are traced.
    internal_cross = (
        _branch("bottom_up_sink", [
            ("extensions/chat/src/inbound.ts", 57, "extensions/chat/src/policy.ts", 46),
            ("extensions/chat/src/inbound.ts", 121, "extensions/chat/src/policy.ts", 46),
        ]),
        _branch("top_down_entry", [
            ("extensions/chat/src/inbound.ts", 57, "extensions/chat/src/policy.ts", 46),
            ("extensions/chat/src/inbound.ts", 121, "extensions/chat/src/policy.ts", 46),
        ]),
    )
    c_int = _evaluate_wave1_convergence(internal_cross, 2, repo_shape="service")
    assert c_int["converged"] is False
    assert c_int["reason"] == "wave1_internal_helper_only_needs_boundary"

    # 2. Low agreement ratio (2 agreed out of 8 distinct union pairs = 0.25 < 0.50)
    # must trigger Wave 2 rather than discarding 6 diverged candidate paths.
    low_ratio = (
        _branch("bottom_up_sink", [
            ("src/server/http.ts", 582, "src/server/http.ts", 642),
            ("src/server/http.ts", 810, "src/server/http.ts", 828),
            ("src/server/http.ts", 321, "src/server/http.ts", 641),
            ("src/server/http.ts", 374, "src/server/http.ts", 402),
            ("src/server/http.ts", 791, "src/server/http.ts", 801),
        ]),
        _branch("top_down_entry", [
            ("src/server/http.ts", 582, "src/server/http.ts", 642),
            ("src/server/http.ts", 810, "src/server/http.ts", 828),
            ("src/server/http.ts", 374, "src/server/http.ts", 433),
            ("src/server/http.ts", 582, "src/server/http.ts", 700),
            ("src/server/http.ts", 900, "src/server/http.ts", 932),
        ]),
    )
    c_low = _evaluate_wave1_convergence(low_ratio, 0, repo_shape="library")
    assert c_low["converged"] is False
    assert c_low["reason"] == "wave1_low_agreement_ratio_needs_deep_wave"
    assert c_low["agreement_ratio"] < 0.50


def test_consensus_file_second_sink_beats_peripheral_files_in_top5() -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _rank_interactive_findings_for_top_k,
    )

    def _mk(ep_f: str, ep_l: int, co_f: str, co_l: int, origin: str):
        return {
            "repo_url": "https://example.invalid/wf",
            "commit": "c" * 40,
            "origin": origin,
            "note": "n",
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
        }

    wf = ".github/workflows/reusable-release.yaml"
    validated = [
        _mk(wf, 1, wf, 81, "interactive_code_browser:ensemble_consensus"),
        _mk(".github/workflows/release.yaml", 3, ".github/workflows/release.yaml", 39, "interactive_code_browser:selective_deep_wave"),
        _mk(".github/workflows/auto-ready.yaml", 7, ".github/workflows/auto-ready.yaml", 28, "interactive_code_browser:selective_deep_wave"),
        _mk(".github/workflows/auto-close.yaml", 3, ".github/workflows/auto-close.yaml", 12, "interactive_code_browser:selective_deep_wave"),
        _mk(".github/actions/triage/action.yaml", 7, ".github/actions/triage/action.yaml", 17, "interactive_code_browser:selective_deep_wave"),
        _mk(wf, 81, wf, 111, "interactive_code_browser:top_down_entry"),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    top5 = ranked[:5]
    # Distinct sink 81->111 inside the consensus file must enter Top-5 ahead of
    # single-branch peripheral workflow files!
    assert any(
        item["entry_point"]["file"] == wf and item["critical_operation"]["line"] == 111
        for item in top5
    )


def test_forward_ast_entry_anchor_handles_multiline_decorator_and_create_server(tmp_path: Path) -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import ast_anchor_companions
    from vulnagent.research.code_browser import WorkspaceCodeBrowser

    py_src = tmp_path / "api" / "v1.py"
    py_src.parent.mkdir(parents=True)
    py_src.write_text(
        "@v1_router.post(\n"
        "    path='/exec',\n"
        "    summary='Exec',\n"
        "    tags=['blocks'],\n"
        "    dependencies=[Security(user)],\n"
        "    status_code=200,\n"
        ")\n"
        "async def execute_block(x):\n"
        "    return run(x)\n",
        encoding="utf-8",
    )
    ts_src = tmp_path / "src" / "monitor.ts"
    ts_src.parent.mkdir(parents=True)
    ts_lines = [
        "export function createWebhookServer(opts: any) {",
        *["  const pad = 1;"] * 8,
        "  const server = createServer(async (req, res) => {",
        "    handle(req);",
        "  });",
        "}",
    ]
    ts_src.write_text("\n".join(ts_lines) + "\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    py_comps = ast_anchor_companions(browser, [], "api/v1.py", 1, "api/v1.py", 9)
    assert any(c["tag"] == "ast_entry_anchor" and c["entry_line"] == 8 for c in py_comps)

    ts_comps = ast_anchor_companions(browser, [], "src/monitor.ts", 1, "src/policy.ts", 46)
    assert any(c["tag"] == "ast_entry_anchor" and c["entry_line"] == 10 for c in ts_comps)


def test_tier0_boundary_priority_and_internal_helper_backtrack_reserve_in_top5() -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _rank_interactive_findings_for_top_k,
    )

    def _mk(ep_f: str, ep_l: int, co_f: str, co_l: int, origin: str):
        return {
            "repo_url": "https://example.invalid/svc",
            "commit": "d" * 40,
            "origin": origin,
            "note": "n",
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
        }

    # Case A: Tier-0 external HTTP handler must enter Top-5 ahead of single-branch Tier-1
    # even when sharing the same sink bucket as an internal service Tier-0 finding.
    wk = [
        _mk("internal/service/mcp.go", 232, "internal/mcp/client.go", 133, "interactive_code_browser:ensemble_consensus"),
        _mk("internal/handler/mcp.go", 37, "internal/mcp/client.go", 164, "interactive_code_browser:top_down_entry"),
        _mk("internal/handler/mcp.go", 312, "internal/service/mcp.go", 251, "interactive_code_browser:selective_deep_wave"),
        _mk("internal/handler/mcp.go", 37, "internal/service/mcp.go", 43, "interactive_code_browser:top_down_entry"),
        _mk("internal/agent/tool.go", 67, "internal/mcp/client.go", 133, "interactive_code_browser:ensemble_consensus"),
        _mk("internal/handler/mcp.go", 37, "internal/mcp/client.go", 133, "interactive_code_browser:ensemble_consensus"),
    ]
    ranked_wk = _rank_interactive_findings_for_top_k(wk)
    assert any(
        item["entry_point"]["file"] == "internal/handler/mcp.go"
        and item["critical_operation"]["line"] == 133
        for item in ranked_wk[:5]
    )

    # Case B: When slots #0..#3 are all same-file internal utility pairs, slot #4
    # reserves space for the top cross-file caller_backtrack.
    util = [
        _mk("pkg/src/httpSecurity.ts", 40, "pkg/src/httpSecurity.ts", 42, "interactive_code_browser:ensemble_consensus"),
        _mk("pkg/src/httpSecurity.ts", 65, "pkg/src/httpSecurity.ts", 88, "interactive_code_browser:ensemble_consensus"),
        _mk("pkg/src/httpSecurity.ts", 133, "pkg/src/httpSecurity.ts", 142, "interactive_code_browser:top_down_entry"),
        _mk("pkg/src/httpSecurity.ts", 188, "pkg/src/httpSecurity.ts", 214, "interactive_code_browser:bottom_up_sink"),
        _mk("pkg/src/httpSecurity.ts", 14, "pkg/src/httpSecurity.ts", 21, "interactive_code_browser:selective_deep_wave"),
        _mk("pkg/src/utils.ts", 456, "pkg/src/httpSecurity.ts", 42, "interactive_code_browser:caller_backtrack_hop1"),
    ]
    ranked_util = _rank_interactive_findings_for_top_k(util)
    assert any(
        item["entry_point"]["file"] == "pkg/src/utils.ts"
        and item["critical_operation"]["file"] == "pkg/src/httpSecurity.ts"
        for item in ranked_util[:5]
    )


def test_state_persistence_sink_anchor_and_tier05_boundary_to_consensus_sink(tmp_path: Path) -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _rank_interactive_findings_for_top_k,
        ast_anchor_companions,
    )
    from vulnagent.research.code_browser import WorkspaceCodeBrowser

    # 1. State-persistence sink anchor inside an auth/pairing mutation function
    pair_file = tmp_path / "src" / "infra" / "device-pairing.ts"
    pair_file.parent.mkdir(parents=True)
    pair_lines = [
        "export async function approveDevicePairing(requestId: string) {",
        "  const state = loadState();",
        "  const tok = state.tokens[requestId];",
        *["  const noop = 1;"] * 8,
        "  await persistState(state);",
        "  return state;",
        "}",
    ]
    pair_file.write_text("\n".join(pair_lines) + "\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    sink_syms = [{"name": "approveDevicePairing", "kind": "function", "start_line": 1, "end_line": len(pair_lines)}]
    comps = ast_anchor_companions(
        browser, [], "src/gateway/devices.ts", 10, "src/infra/device-pairing.ts", 3,
        sink_symbols=sink_syms,
    )
    assert any(c["tag"] == "ast_sink_anchor" and c["sink_line"] == 12 for c in comps)

    # 2. Tier-0.5 external boundary handler targeting consensus sink beats generic Tier-1
    def _mk(ep_f: str, ep_l: int, co_f: str, co_l: int, origin: str):
        return {
            "repo_url": "https://example.invalid/wk",
            "commit": "e" * 40,
            "origin": origin,
            "note": "n",
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
        }

    wk = [
        _mk("internal/mcp/client.go", 61, "internal/mcp/client.go", 133, "interactive_code_browser:ensemble_consensus"),
        _mk("internal/agent/tools/mcp_tool.go", 67, "internal/mcp/client.go", 133, "interactive_code_browser:dual_consensus"),
        _mk("internal/handler/mcp_service.go", 312, "internal/service/mcp.go", 251, "interactive_code_browser:selective_deep_wave"),
        _mk("internal/mcp/manager.go", 40, "internal/mcp/manager.go", 48, "interactive_code_browser:top_down_entry"),
        _mk("internal/service/mcp.go", 232, "internal/service/mcp.go", 263, "interactive_code_browser:selective_deep_wave"),
        _mk("internal/handler/mcp_service.go", 37, "internal/mcp/client.go", 133, "interactive_code_browser:selective_deep_wave"),
    ]
    ranked = _rank_interactive_findings_for_top_k(wk)
    assert any(
        item["entry_point"]["file"] == "internal/handler/mcp_service.go"
        and item["entry_point"]["line"] == 37
        and item["critical_operation"]["line"] == 133
        for item in ranked[:5]
    )


def test_derived_ast_boundary_anchor_targeting_consensus_sink_promoted_to_top5() -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _rank_interactive_findings_for_top_k,
    )

    def _mk(ep_f: str, ep_l: int, co_f: str, co_l: int, origin: str):
        return {
            "repo_url": "https://example.invalid/nc",
            "commit": "f" * 40,
            "origin": origin,
            "note": "n",
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
        }

    validated = [
        _mk("ext/src/inbound.ts", 57, "ext/src/policy.ts", 46, "interactive_code_browser:dual_consensus"),
        _mk("ext/src/policy.ts", 130, "ext/src/policy.ts", 46, "interactive_code_browser:dual_consensus"),
        _mk("ext/src/policy.ts", 130, "ext/src/policy.ts", 150, "interactive_code_browser:selective_deep_wave"),
        _mk("ext/src/inbound.ts", 57, "ext/src/inbound.ts", 124, "interactive_code_browser:selective_deep_wave"),
        _mk("ext/src/monitor.ts", 74, "ext/src/monitor.ts", 57, "interactive_code_browser:selective_deep_wave"),
        _mk("ext/src/monitor.ts", 74, "ext/src/policy.ts", 46, "interactive_code_browser:cross_wave_bridge"),
        _mk("ext/src/monitor.ts", 81, "ext/src/policy.ts", 46, "interactive_code_browser:ast_entry_anchor"),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    assert any(
        item["entry_point"]["file"] == "ext/src/monitor.ts"
        and item["entry_point"]["line"] == 81
        and item["critical_operation"]["line"] == 46
        for item in ranked[:5]
    )




