"""Phase 2 & Phase 3 unit tests: pre-briefing, 2-hop backtrack, and EndpointGroundingVerifier.

Covers:
1. Penultimate-turn soft convergence reminder in InteractiveAgentLoop.
2. Title-referenced file outline pre-briefing (excludes test files, respects
   character cap, strict public-title-only, disabled cleanly by flag).
3. 2-hop deterministic caller backtrack (helper -> service -> @router.post).
4. EndpointGroundingVerifier:
   - Adaptive skip when Explorer already converged with grounded boundary + counter_evidence;
   - Ungrounded file triggers Critic read + line repair + FactGraph edges;
   - Internal helper triggers Critic boundary lifting via find_callers;
   - Lossless degradation when Critic fails or emits invalid/empty findings;
   - End-to-end usage record aggregation across Stage-1 Explorer + Stage-2 Verifier.
5. CLI ablation switches and _implementation_identity() coverage of localization_critic.py.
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
    InteractiveTurnRecord,
)
from vulnagent.agent_runtime.working_memory import ReadCoverageMemory
from vulnagent.benchmark.course_vulngym_batch import (
    CourseVulnGymBatchRunner,
    _build_parser,
)
from vulnagent.benchmark.course_vulngym_localize import (
    _build_title_file_prebrief,
    interactive_localize_with_code_browser,
)
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.localization_critic import (
    audit_candidates_grounding,
    verify_and_rerank_candidates,
)


class _QueuedLLM(BaseLLM):
    """Scripted fake LLM supporting normal JSON replies and injected exceptions."""

    def __init__(self, responses: list[dict[str, Any] | Exception]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        res = await self.generate_with_usage(prompt, **kwargs)
        return res.text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.prompts.append(prompt)
        if not self._responses:
            return LLMResponse(
                text=json.dumps({"action": "finish", "answer": {"findings": []}}),
                usage=LLMUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return LLMResponse(
            text=json.dumps(nxt, ensure_ascii=False),
            usage=LLMUsage(
                prompt_tokens=200,
                completion_tokens=80,
                total_tokens=280,
                cost=0.001,
                currency="USD",
                cost_is_estimate=True,
            ),
        )


@pytest.mark.asyncio
async def test_penultimate_turn_convergence_hint_injected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    llm = _QueuedLLM([
        {"action": "call_tool", "tool_calls": [{"tool": "code.list_files", "args": {}}]},
        {"action": "call_tool", "tool_calls": [{"tool": "code.get_outline", "args": {"relpath": "a.py"}}]},
        {"action": "call_tool", "tool_calls": [{"tool": "code.read_symbol", "args": {"relpath": "a.py", "symbol": "f"}}]},
        {"action": "finish", "answer": {"findings": []}},
    ])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=4, max_tool_calls_per_turn=2),
    )
    res = await loop.run(objective="Check convergence hint")
    assert res.stop_reason == "finished"
    assert len(llm.prompts) == 4
    assert "PENULTIMATE TURN" not in llm.prompts[1]
    assert "PENULTIMATE TURN" in llm.prompts[2]
    assert "FINAL TURN" in llm.prompts[3]


def test_title_file_prebrief_excludes_tests_and_caps_chars(tmp_path: Path) -> None:
    prod = tmp_path / "src" / "api" / "routes.py"
    prod.parent.mkdir(parents=True)
    prod.write_text(
        "@router.post('/upload')\n"
        "async def upload_file(req):\n"
        "    return req\n"
        "\n"
        "def helper_save(path):\n"
        "    return path\n",
        encoding="utf-8",
    )
    test_f = tmp_path / "tests" / "routes.py"
    test_f.parent.mkdir(parents=True)
    test_f.write_text("def test_upload():\n    pass\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    text, files = _build_title_file_prebrief(
        "Path traversal in routes.py file upload handler",
        browser,
        max_chars=400,
    )
    assert files == ["src/api/routes.py"]
    assert "TITLE-REFERENCED FILE OUTLINES:" in text
    assert "upload_file" in text
    assert "tests/routes.py" not in text
    assert len(text) <= 400


@pytest.mark.asyncio
async def test_two_hop_caller_backtrack_reaches_external_route(tmp_path: Path) -> None:
    # 3-layer chain: api/routes.py (@router.post) -> core/service.py -> core/helper.py (sink)
    (tmp_path / "core").mkdir(parents=True)
    (tmp_path / "api").mkdir(parents=True)
    (tmp_path / "core" / "helper.py").write_text(
        "import subprocess\n"
        "def exec_unsafe(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "core" / "service.py").write_text(
        "from core.helper import exec_unsafe\n"
        "def dispatch_job(job_cmd):\n"
        "    return exec_unsafe(job_cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "api" / "routes.py").write_text(
        "from core.service import dispatch_job\n"
        "@router.post('/jobs')\n"
        "def create_job(req):\n"
        "    return dispatch_job(req.cmd)\n",
        encoding="utf-8",
    )

    # Explorer stops at helper.py; Verifier disabled to test deterministic 2-hop backtrack in isolation.
    llm = _QueuedLLM([
        {
            "action": "call_tool",
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "core/helper.py", "start_line": 1, "end_line": 10}},
            ],
        },
        {
            "action": "finish",
            "counter_evidence": "no sanitization in helper",
            "answer": {
                "findings": [
                    {
                        "entry_point": {"file": "core/helper.py", "line": 2},
                        "critical_operation": {"file": "core/helper.py", "line": 3},
                        "rationale": "command injection in exec_unsafe",
                    }
                ]
            },
        },
    ])
    public = {
        "repo_url": "https://example.invalid/repo",
        "commit": "abc123",
        "project": "demo",
        "vuln_title": "Command injection in exec_unsafe",
        "vuln_category_l1": "Injection",
        "vuln_category_l2": "CMDI",
    }
    findings, trace = await interactive_localize_with_code_browser(
        public,
        tmp_path,
        llm,
        max_turns=4,
        max_findings=20,
        enable_verifier=False,
    )
    assert trace["caller_backtrack_hop1_added"] >= 1
    assert trace["caller_backtrack_hop2_added"] >= 1
    origins = {item["origin"] for item in findings}
    assert "interactive_code_browser:caller_backtrack_hop1" in origins
    assert "interactive_code_browser:caller_backtrack_hop2" in origins
    hop2_entries = [
        item["entry_point"]["file"]
        for item in findings
        if item["origin"] == "interactive_code_browser:caller_backtrack_hop2"
    ]
    assert "api/routes.py" in hop2_entries


@pytest.mark.asyncio
async def test_verifier_adaptive_skip_when_already_grounded(tmp_path: Path) -> None:
    routes = tmp_path / "api" / "routes.py"
    routes.parent.mkdir(parents=True)
    routes.write_text(
        "@router.get('/secret')\n"
        "def get_secret():\n"
        "    return read_db()\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    mem = ReadCoverageMemory()
    mem.record_read("api/routes.py", 1, 3, total_lines=3)
    graph = LayeredFactGraph()

    candidates = [
        {
            "repo_url": "https://example.invalid/repo",
            "commit": "abc",
            "origin": "interactive_code_browser",
            "note": "missing auth",
            "entry_point": {"file": "api/routes.py", "line": 2},
            "critical_operation": {"file": "api/routes.py", "line": 3},
        }
    ]
    llm = _QueuedLLM([RuntimeError("should not be called")])
    outcome = await verify_and_rerank_candidates(
        public={"vuln_title": "Missing auth on /secret"},
        candidates=candidates,
        browser=browser,
        graph=graph,
        read_memory=mem,
        llm=llm,
        explorer_stop_reason="finished",
        explorer_trace=[
            InteractiveTurnRecord(
                turn=1, action="finish", rationale="ok", counter_evidence="checked router.use",
            )
        ],
    )
    assert outcome.status == "skipped_already_grounded"
    assert outcome.pre_audit.should_invoke is False
    assert len(llm.prompts) == 0
    assert outcome.candidates == candidates


@pytest.mark.asyncio
async def test_verifier_grounds_ungrounded_and_lifts_boundary(tmp_path: Path) -> None:
    (tmp_path / "core").mkdir(parents=True)
    (tmp_path / "api").mkdir(parents=True)
    (tmp_path / "core" / "manager.py").write_text(
        "def run_action(cmd):\n"
        "    # line 2\n"
        "    return eval(cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "api" / "routes.py").write_text(
        "from core.manager import run_action\n"
        "@router.post('/eval')\n"
        "def eval_route(req):\n"
        "    return run_action(req.cmd)\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    # Explorer NEVER read manager.py or routes.py (simulating hallucinated guess).
    mem = ReadCoverageMemory()
    graph = LayeredFactGraph()

    explorer_candidates = [
        {
            "repo_url": "https://example.invalid/repo",
            "commit": "abc",
            "origin": "interactive_code_browser",
            "note": "guessed from search snippet",
            "entry_point": {"file": "core/manager.py", "line": 1},
            "critical_operation": {"file": "core/manager.py", "line": 2},
        }
    ]

    audit = audit_candidates_grounding(
        explorer_candidates, mem, tmp_path, explorer_stop_reason="max_turns",
    )
    assert audit.should_invoke is True
    assert audit.top5_ungrounded_count == 1
    assert audit.top5_boundary_count == 0

    llm = _QueuedLLM([
        # Verifier Turn 1: reads ungrounded manager.py + finds callers of run_action.
        {
            "action": "call_tool",
            "phase": "trace",
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "core/manager.py", "start_line": 1, "end_line": 10}},
                {"tool": "code.find_callers", "args": {"symbol": "run_action", "def_file": "core/manager.py"}},
            ],
        },
        # Verifier Turn 2: reads caller route file and emits lifted + repaired finding.
        {
            "action": "call_tool",
            "phase": "critique",
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "api/routes.py", "start_line": 1, "end_line": 10}},
            ],
        },
        {
            "action": "finish",
            "phase": "synthesize",
            "counter_evidence": "no auth middleware on /eval",
            "answer": {
                "findings": [
                    {
                        "entry_point": {"file": "api/routes.py", "line": 3},
                        "critical_operation": {"file": "core/manager.py", "line": 3},
                        "rationale": "POST /eval -> run_action -> eval(cmd)",
                    }
                ],
                "dropped_indices": [0],
            },
        },
    ])
    outcome = await verify_and_rerank_candidates(
        public={"repo_url": "https://example.invalid/repo", "commit": "abc", "vuln_title": "Eval in routes.py"},
        candidates=explorer_candidates,
        browser=browser,
        graph=graph,
        read_memory=mem,
        llm=llm,
        explorer_stop_reason="max_turns",
        max_turns=3,
    )
    assert outcome.status == "verified"
    assert outcome.lifted_count == 1
    assert outcome.grounded_repaired_count == 1
    assert len(outcome.candidates) == 1
    assert outcome.candidates[0]["origin"] == "interactive_code_browser:verifier_lifted"
    assert outcome.candidates[0]["entry_point"] == {"file": "api/routes.py", "line": 3}
    assert outcome.candidates[0]["critical_operation"] == {"file": "core/manager.py", "line": 3}
    assert len(outcome.usage_records) == 3
    assert graph.get("cand:verifier:1") is not None


@pytest.mark.asyncio
async def test_verifier_degrades_losslessly_on_error(tmp_path: Path) -> None:
    f = tmp_path / "pkg" / "mod.py"
    f.parent.mkdir(parents=True)
    f.write_text("def vuln(x):\n    return eval(x)\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    mem = ReadCoverageMemory()
    graph = LayeredFactGraph()

    explorer_candidates = [
        {
            "repo_url": "https://example.invalid/repo",
            "commit": "abc",
            "origin": "interactive_code_browser",
            "note": "kept on degradation",
            "entry_point": {"file": "pkg/mod.py", "line": 1},
            "critical_operation": {"file": "pkg/mod.py", "line": 2},
        }
    ]
    llm = _QueuedLLM([TimeoutError("provider timeout")])
    outcome = await verify_and_rerank_candidates(
        public={"vuln_title": "Eval bug"},
        candidates=explorer_candidates,
        browser=browser,
        graph=graph,
        read_memory=mem,
        llm=llm,
        explorer_stop_reason="max_turns",
        max_turns=2,
    )
    assert outcome.status == "degraded"
    # Explorer candidates MUST be preserved 100% intact.
    assert outcome.candidates == explorer_candidates


def test_phase2_phase3_cli_flags_and_code_identity(tmp_path: Path) -> None:
    parser = _build_parser()
    defaults = parser.parse_args(["--vendor", str(tmp_path), "--out", str(tmp_path / "o")])
    assert defaults.interactive_max_turns == 10
    assert defaults.enable_title_prebrief is True
    assert defaults.enable_verifier is True
    assert defaults.verifier_max_turns == 3

    ablated = parser.parse_args([
        "--vendor", str(tmp_path),
        "--out", str(tmp_path / "o"),
        "--interactive-max-turns", "8",
        "--no-title-prebrief",
        "--no-verifier",
        "--verifier-max-turns", "2",
    ])
    assert ablated.interactive_max_turns == 8
    assert ablated.enable_title_prebrief is False
    assert ablated.enable_verifier is False
    assert ablated.verifier_max_turns == 2

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "data" / "entries.jsonl").write_text("", encoding="utf-8")
    (vendor / "evaluate.py").write_text("", encoding="utf-8")
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor,
        out_dir=tmp_path / "run",
        case_history_root=tmp_path / "hist",
        use_model=False,
    )
    hashed_files = set(runner._implementation_identity()["files"].keys())
    assert "src/vulnagent/research/localization_critic.py" in hashed_files


@pytest.mark.asyncio
async def test_interactive_localize_with_verifier_enabled_merges_usage(tmp_path: Path) -> None:
    (tmp_path / "core").mkdir(parents=True)
    (tmp_path / "api").mkdir(parents=True)
    (tmp_path / "core" / "worker.py").write_text(
        "def run_job(cmd):\n    return eval(cmd)\n", encoding="utf-8",
    )
    (tmp_path / "api" / "routes.py").write_text(
        "from core.worker import run_job\n"
        "@router.post('/jobs')\n"
        "def job_route(req):\n"
        "    return run_job(req.cmd)\n",
        encoding="utf-8",
    )
    # Stage-1 Explorer guesses without reading; Stage-2 Verifier reads & lifts to api/routes.py.
    llm = _QueuedLLM([
        {
            "action": "finish",
            "answer": {
                "findings": [
                    {
                        "entry_point": {"file": "core/worker.py", "line": 1},
                        "critical_operation": {"file": "core/worker.py", "line": 2},
                        "rationale": "unverified guess",
                    }
                ]
            },
        },
        {
            "action": "call_tool",
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "core/worker.py", "start_line": 1, "end_line": 10}},
                {"tool": "code.read_lines", "args": {"relpath": "api/routes.py", "start_line": 1, "end_line": 10}},
            ],
        },
        {
            "action": "finish",
            "counter_evidence": "checked route auth",
            "answer": {
                "findings": [
                    {
                        "entry_point": {"file": "api/routes.py", "line": 3},
                        "critical_operation": {"file": "core/worker.py", "line": 2},
                        "rationale": "POST /jobs -> run_job -> eval",
                    }
                ],
                "dropped_indices": [0],
            },
        },
    ])
    public = {
        "repo_url": "https://example.invalid/repo",
        "commit": "abc",
        "project": "demo",
        "vuln_title": "Eval in routes.py job handler",
        "vuln_category_l1": "Injection",
        "vuln_category_l2": "Code Injection",
    }
    findings, trace = await interactive_localize_with_code_browser(
        public,
        tmp_path,
        llm,
        max_turns=3,
        max_findings=12,
        enable_title_prebrief=True,
        enable_verifier=True,
        verifier_max_turns=3,
    )
    assert trace["prebrief_files"] == ["api/routes.py"]
    assert trace["endpoint_verifier"]["status"] == "verified"
    assert len(trace["llm_usage_records"]) == 3
    assert findings[0]["origin"] == "interactive_code_browser:verifier_lifted"
    assert findings[0]["entry_point"] == {"file": "api/routes.py", "line": 3}

