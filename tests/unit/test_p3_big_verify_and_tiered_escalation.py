"""Offline unit tests for Phase III Idea A (BiG-Verify) & Idea C (Tiered Escalation).

Verifies with zero external API calls:
1. Build-free ``RepoThreatSurface`` extraction and fingerprint-keyed JSON disk cache;
2. Cache-preserving mid-run ``SharedFrontierExchange`` in native multi-turn mode
   (proving 100% byte-identical message prefix preservation across turns!);
3. Deterministic ``CounterfactualGuardFalsifier`` (parent-router inheritance,
   sink sanitizer detection, and bypass-advisory non-penalization invariant);
4. ``dual_parallel`` VulnGym adapter integration demoting strongly guarded candidates;
5. ``TieredEscalationController`` trigger assessment, bounded compact digest,
   and selective 0-vs-1 escalation calls.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.agent_runtime.fact_graph import FactKind, FactNode, LayeredFactGraph
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agent_runtime.working_memory import DeadEndLedger, ReadCoverageMemory
from vulnagent.benchmark.vulngym.interactive_adapter import (
    interactive_localize_with_code_browser,
)
from vulnagent.llm.base import (
    BaseLLM,
    LLMCapabilities,
    LLMMessage,
    LLMResponse,
    LLMToolCall,
    LLMToolDefinition,
    LLMUsage,
)
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.guard_falsifier import (
    audit_candidate_guards,
    is_bypass_advisory,
)
from vulnagent.research.multi_perspective_explorer import (
    BranchExplorationOutcome,
    ExplorationRequest,
    MultiPerspectiveConfig,
    MultiPerspectiveOutcome,
    SharedFrontierExchange,
    run_multi_perspective_exploration,
)
from vulnagent.research.threat_surface import build_or_load_threat_surface
from vulnagent.research.tiered_escalation import (
    EscalationPolicy,
    assess_escalation_triggers,
    build_compact_escalation_digest,
    maybe_run_tiered_escalation,
)


def _create_fastapi_sample_repo(root: Path) -> None:
    """Create a realistic FastAPI repo with guarded + unguarded routers and sinks."""
    (root / "app" / "routers").mkdir(parents=True, exist_ok=True)
    (root / "app" / "services").mkdir(parents=True, exist_ok=True)

    (root / "app" / "main.py").write_text(
        "\n".join([
            "from fastapi import Depends, FastAPI",
            "from app.routers.admin import router as admin_router",
            "from app.routers.public import router as public_router",
            "",
            "def require_admin():",
            "    return True",
            "",
            "app = FastAPI()",
            "app.include_router(admin_router, prefix='/admin', dependencies=[Depends(require_admin)])",
            "app.include_router(public_router, prefix='/public')",
            "",
        ]),
        encoding="utf-8",
    )
    (root / "app" / "routers" / "admin.py").write_text(
        "\n".join([
            "from fastapi import APIRouter",
            "from app.services.files import safe_read_file",
            "",
            "router = APIRouter()",
            "",
            "@router.get('/secret')",
            "def get_secret(name: str):",
            "    return safe_read_file(name)",
            "",
        ]),
        encoding="utf-8",
    )
    (root / "app" / "routers" / "public.py").write_text(
        "\n".join([
            "from fastapi import APIRouter",
            "from app.services.files import unsafe_read_file",
            "",
            "router = APIRouter()",
            "",
            "@router.get('/download')",
            "def download_file(name: str):",
            "    return unsafe_read_file(name)",
            "",
        ]),
        encoding="utf-8",
    )
    (root / "app" / "services" / "files.py").write_text(
        "\n".join([
            "import os",
            "",
            "BASE_DIR = '/srv/data'",
            "",
            "def safe_read_file(name: str) -> str:",
            "    target = os.path.realpath(os.path.join(BASE_DIR, name))",
            "    if not target.startswith(BASE_DIR):",
            "        raise ValueError('forbidden')",
            "    with open(target, 'r', encoding='utf-8') as fh:",
            "        return fh.read()",
            "",
            "def unsafe_read_file(name: str) -> str:",
            "    target = os.path.join(BASE_DIR, name)",
            "    with open(target, 'r', encoding='utf-8') as fh:",
            "        return fh.read()",
            "",
        ]),
        encoding="utf-8",
    )


def test_threat_surface_build_and_disk_cache_hit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "ts_cache"
    _create_fastapi_sample_repo(repo)
    browser = WorkspaceCodeBrowser(repo)

    first = build_or_load_threat_surface(browser, cache_dir=cache_dir)
    assert first.from_cache is False
    assert first.repo_fingerprint
    assert "app/routers/admin.py" in first.guarded_route_files
    assert "app/routers/public.py" in first.unguarded_route_files
    brief = first.render_compact_brief(max_chars=700)
    assert "REPO THREAT SURFACE" in brief
    assert "app/routers/public.py" in brief

    second = build_or_load_threat_surface(browser, cache_dir=cache_dir)
    assert second.from_cache is True
    assert second.repo_fingerprint == first.repo_fingerprint
    assert second.guarded_route_files == first.guarded_route_files
    assert second.unguarded_route_files == first.unguarded_route_files


class _NativePrefixRecorderLLM(BaseLLM):
    """Fake native-tool LLM that records exact message snapshots across turns."""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.snapshots: list[list[tuple[str, str, str | None, str | None]]] = []
        self.provider = "fake"
        self.model = "fake-native-p3"

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(native_tool_calling=True)

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return "{}"

    async def chat_with_tools(
        self,
        messages: list[LLMMessage] | tuple[LLMMessage, ...],
        tools: list[LLMToolDefinition] | tuple[LLMToolDefinition, ...],
        *,
        max_tokens: int = 2048,
        temperature: float = 0.0,
    ) -> LLMResponse:
        del tools, max_tokens, temperature
        self.snapshots.append([
            (m.role, m.content, m.tool_call_id, m.name)
            for m in messages
        ])
        return self._responses.pop(0)


def test_frontier_exchange_native_mode_preserves_kv_prefix(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_fastapi_sample_repo(repo)
    browser = WorkspaceCodeBrowser(repo)

    fake_llm = _NativePrefixRecorderLLM([
        LLMResponse(
            text="Inspecting files.py",
            tool_calls=(
                LLMToolCall(
                    id="tc_1",
                    name="code.read_lines",
                    arguments={"relpath": "app/services/files.py", "start_line": 1, "end_line": 20},
                ),
            ),
            usage=LLMUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120),
        ),
        LLMResponse(
            text="Inspecting public.py",
            tool_calls=(
                LLMToolCall(
                    id="tc_2",
                    name="code.read_lines",
                    arguments={"relpath": "app/routers/public.py", "start_line": 1, "end_line": 12},
                ),
            ),
            usage=LLMUsage(prompt_tokens=200, cached_prompt_tokens=100, completion_tokens=20, total_tokens=220),
        ),
        LLMResponse(
            text="",
            tool_calls=(
                LLMToolCall(
                    id="tc_3",
                    name="finish_investigation",
                    arguments={
                        "answer": {
                            "findings": [{
                                "entry_point": {"file": "app/routers/public.py", "line": 7},
                                "critical_operation": {"file": "app/services/files.py", "line": 14},
                                "rationale": "unguarded download reads arbitrary path",
                            }]
                        },
                        "rationale": "verified unguarded download",
                    },
                ),
            ),
            usage=LLMUsage(prompt_tokens=300, cached_prompt_tokens=200, completion_tokens=30, total_tokens=330),
        ),
    ])

    def _peer_hint(turn: int, worker: str, graph: LayeredFactGraph) -> str:
        del worker, graph
        if turn == 2:
            return "[Peer Frontier (top_down_entry): sym:app/routers/public.py:download_file]"
        return ""

    loop = InteractiveAgentLoop(
        fake_llm,
        browser.as_async_tools(),
        tool_descriptions=browser.tool_descriptions(),
        tool_schemas=browser.tool_schemas(),
        config=InteractiveLoopConfig(max_turns=4, use_native_tools=True),
        worker_name="bottom_up_sink",
    )
    res = asyncio.run(
        loop.run(
            objective="Find unguarded file read.",
            frontier_exchange=_peer_hint,
        )
    )
    assert res.stop_reason == "finished"
    assert res.telemetry["protocol_mode"] == "native_tools"
    assert res.telemetry["frontier_hints_received"] == 1
    assert len(fake_llm.snapshots) == 3

    # Strict KV-cache invariant: every prior message is 100% byte-identical!
    for i in range(1, len(fake_llm.snapshots)):
        prev = fake_llm.snapshots[i - 1]
        curr = fake_llm.snapshots[i]
        assert len(curr) > len(prev)
        assert curr[: len(prev)] == prev

    # And the peer hint was appended ONLY to the newly created Turn 2 role='tool' message.
    turn3_msgs = fake_llm.snapshots[2]
    assert any(
        role == "tool" and "[Peer Frontier (top_down_entry): sym:app/routers/public.py:download_file]" in content
        for role, content, _, _ in turn3_msgs
    )


def test_shared_frontier_exchange_delivers_peer_symbols_once() -> None:
    fx = SharedFrontierExchange(sync_turn=2, max_items=3)
    ga = LayeredFactGraph()
    ga.upsert_node(FactNode(
        fact_id="sym:app/services/files.py:unsafe_read_file",
        kind=FactKind.CODE_LOCATION.value,
        title="unsafe_read_file",
        summary="sink",
        metadata={"file": "app/services/files.py"},
    ))
    gb = LayeredFactGraph()
    gb.upsert_node(FactNode(
        fact_id="sym:app/routers/public.py:download_file",
        kind=FactKind.CODE_LOCATION.value,
        title="download_file",
        summary="route",
        metadata={"file": "app/routers/public.py"},
    ))

    # Turn 1: publish only, no delivery yet.
    assert fx.exchange(1, "bottom_up_sink", ga) == ""
    assert fx.exchange(1, "top_down_entry", gb) == ""
    assert fx.exchanges_delivered == 0

    # Turn 2: each branch receives the peer's symbols exactly once.
    hint_for_a = fx.exchange(2, "bottom_up_sink", ga)
    hint_for_b = fx.exchange(2, "top_down_entry", gb)
    assert "sym:app/routers/public.py:download_file" in hint_for_a
    assert "sym:app/services/files.py:unsafe_read_file" in hint_for_b
    assert fx.exchanges_delivered == 2

    # Turn 3: already delivered -> returns empty string.
    assert fx.exchange(3, "bottom_up_sink", ga) == ""
    assert fx.exchange(3, "top_down_entry", gb) == ""
    assert fx.exchanges_delivered == 2


def test_guard_falsifier_scopes_and_bypass_safety(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_fastapi_sample_repo(repo)
    browser = WorkspaceCodeBrowser(repo)

    # 1. Parent-router auth guard on a missing-auth advisory -> strongly_guarded (-2.0)
    res_auth = audit_candidate_guards(
        browser,
        "app/routers/admin.py",
        7,
        "app/services/files.py",
        9,
        objective_summary="Missing authentication on secret endpoint",
        category_clues="Broken Access Control / Missing Auth",
    )
    assert res_auth.verdict == "strongly_guarded"
    assert res_auth.score_delta == -2.0
    assert any(g.scope == "parent_router" for g in res_auth.guards)

    # 2. Path canonicalization + startswith containment on path-traversal advisory -> strongly_guarded (-2.0)
    res_path = audit_candidate_guards(
        browser,
        "app/routers/admin.py",
        7,
        "app/services/files.py",
        9,
        objective_summary="Arbitrary file read via path traversal",
        category_clues="Path Traversal",
    )
    assert res_path.verdict == "strongly_guarded"
    assert res_path.score_delta == -2.0
    assert any(g.guard_kind == "path_containment_guard" for g in res_path.guards)

    # 3. Unguarded public route + unguarded open() -> unguarded (+0.5)
    res_vuln = audit_candidate_guards(
        browser,
        "app/routers/public.py",
        7,
        "app/services/files.py",
        14,
        objective_summary="Arbitrary file read via path traversal",
        category_clues="Path Traversal",
    )
    assert res_vuln.verdict == "unguarded"
    assert res_vuln.score_delta == 0.5
    assert res_vuln.guards == ()

    # 4. Bypass advisory MUST NOT penalize candidates with guards!
    assert is_bypass_advisory("Path traversal filter bypass in safe_read_file")
    res_bypass = audit_candidate_guards(
        browser,
        "app/routers/admin.py",
        7,
        "app/services/files.py",
        9,
        objective_summary="Path traversal filter bypass via prefix confusion",
        category_clues="Path Traversal",
    )
    assert res_bypass.verdict == "guard_present_check_for_bypass"
    assert res_bypass.score_delta == 0.0
    assert res_bypass.is_bypass_advisory is True
    assert len(res_bypass.guards) >= 1


class _DualScriptedJsonLLM(BaseLLM):
    """Fake JSON-mode LLM driving both bottom_up_sink and top_down_entry branches."""

    def __init__(self, final_findings: list[dict[str, Any]]) -> None:
        self._findings = final_findings
        self.calls = 0

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.calls += 1
        return json.dumps({
            "action": "finish",
            "phase": "synthesize",
            "rationale": "verified candidates",
            "answer": {"findings": self._findings},
        })


def test_guard_falsifier_demotes_guarded_route_in_dual_parallel_adapter(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_fastapi_sample_repo(repo)
    # Give guarded candidate rank 0 and unguarded candidate rank 1 in LLM output;
    # deterministic guard falsifier should demote admin->safe_read_file below public->unsafe_read_file.
    llm = _DualScriptedJsonLLM([
        {
            "entry_point": {"file": "app/routers/admin.py", "line": 7},
            "critical_operation": {"file": "app/services/files.py", "line": 9},
            "rationale": "admin endpoint reads file",
        },
        {
            "entry_point": {"file": "app/routers/public.py", "line": 7},
            "critical_operation": {"file": "app/services/files.py", "line": 14},
            "rationale": "public endpoint reads file without guard",
        },
    ])
    public = {
        "repo_url": "https://example.invalid/repo",
        "commit": "deadbeef",
        "vuln_title": "Arbitrary file read via path traversal in download endpoint",
        "vuln_category_l1": "Injection",
        "vuln_category_l2": "Path Traversal",
    }
    findings, trace = asyncio.run(
        interactive_localize_with_code_browser(
            public,
            repo,
            llm,
            localization_strategy="dual_parallel",
            dual_max_turns=2,
            enable_guard_falsifier=True,
            enable_frontier_exchange=True,
        )
    )
    assert len(findings) >= 2
    # Unguarded public/unsafe_read_file must outrank guarded admin/safe_read_file!
    assert findings[0]["entry_point"]["file"] == "app/routers/public.py"
    assert findings[0]["critical_operation"]["line"] == 14
    gf = trace["guard_falsifier_summary"]
    assert gf["enabled"] is True
    assert gf["strongly_guarded"] >= 1
    assert gf["unguarded"] >= 1
    assert trace["telemetry"]["threat_surface_enabled"] is True


class _CountingArbitratorLLM(BaseLLM):
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.calls = 0
        self.last_prompt = ""

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.calls += 1
        self.last_prompt = prompt
        return json.dumps(self._payload)

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        text = await self.generate(prompt, **kwargs)
        return LLMResponse(
            text=text,
            usage=LLMUsage(prompt_tokens=400, completion_tokens=80, total_tokens=480, cost=0.001),
        )


def test_tiered_escalation_triggers_digest_bound_and_selective_call(tmp_path: Path) -> None:
    req = ExplorationRequest(
        source_root=tmp_path,
        objective_summary="Missing auth in admin export handler",
        category_clues="Broken Access Control",
    )

    def _make_outcome(
        *,
        jaccard: float,
        shared_nodes: int,
        cross_mitm: int,
        stop_a: str = "finished",
        answer_a: dict[str, Any] | None = None,
    ) -> MultiPerspectiveOutcome:
        g = LayeredFactGraph()
        g.upsert_node(FactNode(
            fact_id="sym:app/export.py:export_all",
            kind=FactKind.CODE_LOCATION.value,
            title="export_all",
            summary="exports database rows",
        ))
        ba = BranchExplorationOutcome(
            agent_id="bottom_up_sink",
            tool_profile="bottom_up",
            status="ok",
            stop_reason=stop_a,
            turns_executed=3,
            tool_calls_executed=4,
            final_answer=answer_a if answer_a is not None else {"findings": [{"note": "x" * 4000}]},
            fact_graph=g,
            read_memory=ReadCoverageMemory(),
            dead_ends=DeadEndLedger(),
        )
        bb = BranchExplorationOutcome(
            agent_id="top_down_entry",
            tool_profile="top_down",
            status="ok",
            stop_reason="finished",
            turns_executed=3,
            tool_calls_executed=4,
            final_answer={"findings": [{"note": "y" * 4000}]},
            fact_graph=g,
            read_memory=ReadCoverageMemory(),
            dead_ends=DeadEndLedger(),
        )
        return MultiPerspectiveOutcome(
            strategy_used="dual_parallel",
            repo_shape="service",
            branches=(ba, bb),
            merged_graph=g,
            meet_in_the_middle_paths=(),
            merged_read_memory=ReadCoverageMemory(),
            merged_dead_ends=DeadEndLedger(),
            telemetry={
                "file_jaccard_ab": jaccard,
                "shared_canonical_nodes": shared_nodes,
                "cross_branch_mitm_count": cross_mitm,
            },
        )

    # Case 1: Healthy overlapping branches -> NO trigger, 0 arbitrator calls.
    healthy = _make_outcome(jaccard=0.5, shared_nodes=2, cross_mitm=1)
    arb = _CountingArbitratorLLM({"findings": [{"ok": True}]})
    esc_none = asyncio.run(maybe_run_tiered_escalation(healthy, req, arb))
    assert esc_none.triggered is False
    assert esc_none.escalated is False
    assert arb.calls == 0

    # Case 2: Disjoint branches + stalled + all strongly guarded -> triggers fire.
    hard = _make_outcome(jaccard=0.0, shared_nodes=0, cross_mitm=0, stop_a="stall_stop_loss")
    trig, reasons = assess_escalation_triggers(
        hard, guard_verdicts=("strongly_guarded", "strongly_guarded"),
    )
    assert trig is True
    assert "disjoint_perspectives_no_overlap" in reasons
    assert "branch_degraded_or_stalled" in reasons
    assert "all_candidates_strongly_guarded" in reasons

    # Digest is strictly bounded despite giant branch answers!
    digest = build_compact_escalation_digest(hard, req, max_chars=2500)
    assert len(digest) <= 2500

    # With escalation_llm=None -> records trigger without making any LLM call.
    esc_dry = asyncio.run(maybe_run_tiered_escalation(hard, req, None))
    assert esc_dry.triggered is True
    assert esc_dry.escalated is False
    assert esc_dry.digest_chars > 0

    # With escalation_llm provided -> runs exactly 1 bounded arbitration call.
    esc_run = asyncio.run(
        maybe_run_tiered_escalation(
            hard, req, arb, policy=EscalationPolicy(max_digest_chars=2500),
        )
    )
    assert esc_run.triggered is True
    assert esc_run.escalated is True
    assert arb.calls == 1
    assert esc_run.refined_answer == {"findings": [{"ok": True}]}
    assert esc_run.usage.total_tokens == 480


def test_multi_perspective_explorer_wires_optional_escalation_llm(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_fastapi_sample_repo(repo)
    fast_llm = _DualScriptedJsonLLM([])  # empty answers -> triggers branch_degraded_or_stalled
    strong_llm = _CountingArbitratorLLM({
        "findings": [{
            "entry_point": {"file": "app/routers/public.py", "line": 7},
            "critical_operation": {"file": "app/services/files.py", "line": 14},
            "rationale": "arbitrated",
        }]
    })
    req = ExplorationRequest(
        source_root=repo,
        objective_summary="Path traversal in public download",
    )
    outcome = asyncio.run(
        run_multi_perspective_exploration(
            req,
            fast_llm,
            config=MultiPerspectiveConfig(strategy="dual_parallel", max_turns_per_agent=2),
            escalation_llm=strong_llm,
        )
    )
    assert outcome.telemetry["escalation_triggered"] is True
    assert outcome.telemetry["escalation_executed"] is True
    assert strong_llm.calls == 1
    assert outcome.escalation["escalated"] is True


class _ToolListConstancyLLM(BaseLLM):
    """Records exact tool-name list passed on every turn (including Turn max_turns)."""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.tool_lists: list[list[str]] = []
        self.provider = "fake"
        self.model = "fake-const-tools"

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(native_tool_calling=True)

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return "{}"

    async def chat_with_tools(
        self,
        messages: list[LLMMessage] | tuple[LLMMessage, ...],
        tools: list[LLMToolDefinition] | tuple[LLMToolDefinition, ...],
        *,
        max_tokens: int = 2048,
        temperature: float = 0.0,
    ) -> LLMResponse:
        del messages, max_tokens, temperature
        self.tool_lists.append([t.name for t in tools])
        return self._responses.pop(0)


def test_native_loop_keeps_tool_defs_constant_on_final_turn_and_grounds_truncated_results(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _create_fastapi_sample_repo(repo)
    browser = WorkspaceCodeBrowser(repo)

    # Emit a double-underscore tool name on Turn 2 (== max_turns) to verify:
    # 1) tool_defs stays 100% constant across Turn 1, Turn 2, and forced Turn 3;
    # 2) fallback decoding maps code__read_lines -> code.read_lines without 'denied';
    # 3) ReadCoverageMemory still records the read even under tight truncation.
    fake_llm = _ToolListConstancyLLM([
        LLMResponse(
            text="",
            tool_calls=(
                LLMToolCall(
                    id="tc_1",
                    name="code.read_lines",
                    arguments={"relpath": "app/services/files.py", "start_line": 1, "end_line": 18},
                ),
            ),
        ),
        LLMResponse(
            text="",
            tool_calls=(
                LLMToolCall(
                    id="tc_2",
                    name="code__read_lines",
                    arguments={"relpath": "app/routers/public.py", "start_line": 1, "end_line": 10},
                ),
            ),
        ),
        LLMResponse(
            text="",
            tool_calls=(
                LLMToolCall(
                    id="tc_3",
                    name="finish_investigation",
                    arguments={"answer": {"findings": []}, "rationale": "done"},
                ),
            ),
        ),
    ])
    loop = InteractiveAgentLoop(
        fake_llm,
        browser.as_async_tools(),
        tool_descriptions=browser.tool_descriptions(),
        tool_schemas=browser.tool_schemas(),
        config=InteractiveLoopConfig(
            max_turns=2,
            max_tool_output_chars=260,
            use_native_tools=True,
        ),
        worker_name="bottom_up_sink",
    )
    res = asyncio.run(loop.run(objective="Check constant tool_defs and raw grounding"))
    assert len(fake_llm.tool_lists) == 3
    # KV-cache invariant: tool list stays 100% identical on Turn 1 through Turn max_turns;
    # fallback recovery turn restricts strictly to finish_investigation so it never returns {}.
    assert fake_llm.tool_lists[0] == fake_llm.tool_lists[1]
    assert fake_llm.tool_lists[2] == ["finish_investigation"]
    # Fallback double-underscore tool call succeeded instead of 'denied'!
    assert all(
        c["status"] == "ok"
        for tr in res.trace
        for c in tr.tool_calls
    )
    # ReadCoverageMemory captured both files despite tiny max_tool_output_chars=260!
    assert res.telemetry["unique_files_read"] == 2
    # And for truncated content, ReadCoverageMemory only marks actually-delivered lines,
    # NOT the truncated tail!
    files_cov = (res.read_coverage.get("files") or {}).get("app/services/files.py") or {}
    delivered_ranges = files_cov.get("ranges") or []
    assert delivered_ranges and delivered_ranges[0][1] < 18


def test_versioned_api_router_mount_guard_and_authn_vs_authz_distinction(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "api" / "routes").mkdir(parents=True)
    (repo / "api" / "routes" / "__init__.py").write_text(
        "\n".join([
            "from cadwyn import VersionedAPIRouter",
            "from fastapi import APIRouter",
            "from api.deps import JWTBearerDep",
            "from api.routes import health, items",
            "",
            "public_router = APIRouter()",
            "public_router.include_router(health.router, prefix='/health')",
            "authenticated_router = VersionedAPIRouter(dependencies=[JWTBearerDep])",
            "authenticated_router.include_router(items.router, prefix='/items')",
            "",
        ]),
        encoding="utf-8",
    )
    (repo / "api" / "routes" / "health.py").write_text(
        "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/ping')\ndef ping(): return {'ok': True}\n",
        encoding="utf-8",
    )
    (repo / "api" / "routes" / "items.py").write_text(
        "from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/{item_id}')\ndef update_item(item_id: str):\n    return {'id': item_id}\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(repo)
    # Exercises RLock re-entrancy when list_entrypoints populates mount_tree internally.
    ep1 = browser.list_entrypoints(kind="all", limit=20)
    ep2 = browser.list_entrypoints(kind="route", limit=20)
    assert ep1["total_matched"] >= 2
    assert ep2["total_matched"] >= 2

    mt = browser.get_route_mount_tree()
    assert "auth_middleware" in mt["api/routes/items.py"].inherited_guards
    assert not mt["api/routes/health.py"].inherited_guards

    # Missing authentication advisory -> parent JWTBearerDep is strongly_guarded (-2.0)
    r_authn = audit_candidate_guards(
        browser, "api/routes/items.py", 4, "api/routes/items.py", 5,
        objective_summary="Missing authentication on item update endpoint",
    )
    assert r_authn.verdict == "strongly_guarded"
    assert r_authn.score_delta == -2.0

    # IDOR / broken access control advisory -> bare JWT authn is only partially_guarded (-0.5)
    r_idor = audit_candidate_guards(
        browser, "api/routes/items.py", 4, "api/routes/items.py", 5,
        objective_summary="IDOR broken access control allows modifying other users items",
    )
    assert r_idor.verdict == "partially_guarded"
    assert r_idor.score_delta == -0.5

    # Chinese IDOR / 越权 advisory -> MUST also treat bare authn as partially_guarded, not strongly_guarded!
    r_idor_zh = audit_candidate_guards(
        browser, "api/routes/items.py", 4, "api/routes/items.py", 5,
        objective_summary="缺少归属校验导致越权文件覆写（RAG 投毒）",
        category_clues="Authentication / Access Control",
    )
    assert r_idor_zh.verdict == "partially_guarded"
    assert r_idor_zh.score_delta == -0.5


def test_read_symbol_surfaces_late_security_ops_even_when_truncated(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "svc").mkdir(parents=True)
    body_lines = ["def long_pipeline(data, collection):"]
    for i in range(1, 60):
        body_lines.append(f"    step_{i} = sanitize_text_for_db(data)  # padding line {i}")
    body_lines.append("    VECTOR_DB_CLIENT.insert(collection, data)")
    body_lines.append("    db.commit()")
    body_lines.append("    return True")
    (repo / "svc" / "pipeline.py").write_text("\n".join(body_lines) + "\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(repo)
    assert "code.inspect_function_ops" not in browser.as_async_tools(profile="top_down")

    sym_out = browser.read_symbol("svc/pipeline.py", "long_pipeline")
    sec_ops = sym_out.get("symbol_security_ops") or []
    assert any("VECTOR_DB_CLIENT.insert" in item for item in sec_ops)
    assert any("db.commit" in item for item in sec_ops)

    # Even when InteractiveAgentLoop truncates content at 900 chars, symbol_security_ops survives!
    loop = InteractiveAgentLoop(
        None,
        browser.as_async_tools(profile="top_down"),
        config=InteractiveLoopConfig(max_tool_output_chars=900),
    )
    status, serialized, _, _ = asyncio.run(
        loop._invoke_tool_with_raw(
            "code.read_symbol",
            {"relpath": "svc/pipeline.py", "symbol": "long_pipeline"},
        )
    )
    assert status == "ok"
    parsed = json.loads(serialized)
    assert parsed.get("truncated") is True
    assert any("VECTOR_DB_CLIENT.insert" in item for item in (parsed.get("symbol_security_ops") or []))


