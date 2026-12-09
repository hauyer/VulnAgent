"""Offline regression tests for the 4 engineering bugs found in the 20-case VulnGym audit.

Covers:
1. ``_extract_finish_answer`` JSON-string, raw_arguments, and double-nested unwrapping;
2. Forced final-turn ``tool_choice={"type": "function", ...}`` wire mapping + trace logging
   + 1-shot JSON recovery fallback when the forced turn still emits a non-finish tool call;
3. ``WorkspaceCodeBrowser`` production-first two-bucket indexing (``max_files=50_000``)
   and safe ``search_text`` regex-alternation fallback;
4. ``_build_title_file_prebrief`` multi-match disambiguation for generic basenames
   (e.g., ``routes.py``, ``service.go``) using ``seed_hits`` and title tokens.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Sequence

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.benchmark.vulngym.interactive_adapter import (
    _build_title_file_prebrief,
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
from vulnagent.llm.openai_compatible import OpenAICompatibleLLM
from vulnagent.research.code_browser import WorkspaceCodeBrowser


class _FinishPayloadFakeLLM(BaseLLM):
    """Fake native-tool LLM that returns caller-specified finish_investigation calls."""

    def __init__(self, tool_call: LLMToolCall) -> None:
        self._tc = tool_call

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(
            structured_json=True,
            native_tool_calling=True,
        )

    async def generate(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.2,
    ) -> str:
        return "{}"

    async def generate_with_usage(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.2,
        response_format: dict[str, Any] | None = None,
    ) -> LLMResponse:
        return LLMResponse(text="{}", usage=LLMUsage(prompt_tokens=10, completion_tokens=5))

    async def chat_with_tools(
        self,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolDefinition] = (),
        max_tokens: int = 2048,
        temperature: float = 0.2,
        response_format: dict[str, Any] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse:
        return LLMResponse(
            text="",
            tool_calls=(self._tc,),
            usage=LLMUsage(prompt_tokens=50, completion_tokens=30),
        )


def test_extract_finish_answer_unwraps_json_string_and_double_nesting() -> None:
    """JSON-string answer, raw_arguments recovery, and double-nested answer all unwrap."""
    inner_findings = [
        {
            "entry_point": "app.py:handle_upload",
            "critical_operation": "app.py:write_file",
            "rationale": "Arbitrary path write",
        }
    ]

    # Case A: args["answer"] is a JSON string (exact failure observed on GHSA-R5H9)
    tc_json_str = LLMToolCall(
        id="call_1",
        name="finish_investigation",
        arguments={
            "answer": json.dumps({"findings": inner_findings}),
            "rationale": "done",
        },
    )
    loop_a = InteractiveAgentLoop(
        _FinishPayloadFakeLLM(tc_json_str),
        tools={"code.list_files": lambda **kw: {"files": ["app.py"]}},
        config=InteractiveLoopConfig(max_turns=2),
    )
    res_a = asyncio.run(loop_a.run(objective="find vuln", system_prompt="sys"))
    assert res_a.stop_reason == "finished"
    assert res_a.final_answer.get("findings") == inner_findings

    # Case B: empty arguments dict + double-nested JSON in raw_arguments
    tc_raw = LLMToolCall(
        id="call_2",
        name="finish_investigation",
        arguments={},
        raw_arguments=json.dumps({
            "answer": {
                "answer": json.dumps({"findings": inner_findings}),
            },
            "rationale": "recovered from raw",
        }),
    )
    loop_b = InteractiveAgentLoop(
        _FinishPayloadFakeLLM(tc_raw),
        tools={"code.list_files": lambda **kw: {"files": ["app.py"]}},
        config=InteractiveLoopConfig(max_turns=2),
    )
    res_b = asyncio.run(loop_b.run(objective="find vuln", system_prompt="sys"))
    assert res_b.stop_reason == "finished"
    assert res_b.final_answer.get("findings") == inner_findings


class _StubbornToolLoopFakeLLM(BaseLLM):
    """Fake LLM that always emits a read tool call (even on forced final turn),
    then returns a valid JSON answer on the 1-shot JSON recovery call."""

    def __init__(self) -> None:
        self.chat_calls: list[dict[str, Any]] = []
        self.json_recovery_calls: list[dict[str, Any]] = []

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(
            structured_json=True,
            native_tool_calling=True,
        )

    async def generate(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.2,
    ) -> str:
        return "{}"

    async def generate_with_usage(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.2,
        response_format: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.json_recovery_calls.append({
            "prompt": prompt,
            "response_format": response_format,
        })
        return LLMResponse(
            text=json.dumps({
                "findings": [
                    {
                        "entry_point": "server.py:do_exec",
                        "critical_operation": "server.py:run_cmd",
                    }
                ]
            }),
            usage=LLMUsage(prompt_tokens=80, completion_tokens=40),
        )

    async def chat_with_tools(
        self,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolDefinition] = (),
        max_tokens: int = 2048,
        temperature: float = 0.2,
        response_format: dict[str, Any] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse:
        idx = len(self.chat_calls) + 1
        self.chat_calls.append({
            "turn": idx,
            "tool_names": [t.name for t in tools],
            "tool_choice": tool_choice,
        })
        # Deliberately ignore finish_investigation and emit another read tool call
        return LLMResponse(
            text="",
            tool_calls=(
                LLMToolCall(
                    id=f"c_{idx}",
                    name="code.list_files",
                    arguments={"directory": f"dir_{idx}"},
                ),
            ),
            usage=LLMUsage(prompt_tokens=60, completion_tokens=20),
        )


def test_forced_final_turn_sets_tool_choice_logs_trace_and_recovers_via_json() -> None:
    """When forced Turn N+1 still returns a non-finish tool call, record trace and recover via JSON."""
    llm = _StubbornToolLoopFakeLLM()
    loop = InteractiveAgentLoop(
        llm,
        tools={"code.list_files": lambda directory="": {"files": [f"{directory}/a.py"]}},
        config=InteractiveLoopConfig(max_turns=2),
    )
    res = asyncio.run(loop.run(objective="find vuln", system_prompt="sys"))

    # 2 normal turns + 1 forced final turn
    assert len(llm.chat_calls) == 3
    forced_call = llm.chat_calls[2]
    assert forced_call["tool_names"] == ["finish_investigation"]
    assert forced_call["tool_choice"] == {
        "type": "function",
        "function": {"name": "finish_investigation"},
    }
    # 1-shot JSON fallback must have fired and recovered findings
    assert len(llm.json_recovery_calls) == 1
    assert llm.json_recovery_calls[0]["response_format"] == {"type": "json_object"}
    assert res.final_answer.get("findings") == [
        {
            "entry_point": "server.py:do_exec",
            "critical_operation": "server.py:run_cmd",
        }
    ]
    assert res.stop_reason == "max_turns"
    # Forced turn must be visible in trace (not silently dropped)
    assert len(res.trace) >= 3


def test_openai_compatible_chat_with_tools_maps_dict_tool_choice_to_wire_name() -> None:
    """OpenAICompatibleLLM.chat_with_tools maps logical function tool_choice to wire name."""
    captured: list[dict[str, Any]] = []

    class _CapturingOpenAI(OpenAICompatibleLLM):
        async def _dispatch_chat_payload(
            self,
            payload: dict[str, Any],
            **kwargs: Any,
        ) -> LLMResponse:
            captured.append(payload)
            return LLMResponse(text="{}", usage=LLMUsage(prompt_tokens=1, completion_tokens=1))

    client = _CapturingOpenAI(api_key="test-key", base_url="http://127.0.0.1:9/v1", model="m")
    asyncio.run(
        client.chat_with_tools(
            [LLMMessage(role="user", content="hi")],
            tools=[
                LLMToolDefinition(
                    name="code.read_lines",
                    description="read",
                    parameters={"type": "object", "properties": {}},
                ),
                LLMToolDefinition(
                    name="finish_investigation",
                    description="finish",
                    parameters={"type": "object", "properties": {}},
                ),
            ],
            tool_choice={"type": "function", "function": {"name": "code.read_lines"}},
        )
    )
    assert len(captured) == 1
    assert captured[0]["tool_choice"] == {
        "type": "function",
        "function": {"name": "code__read_lines"},
    }


def test_code_browser_prioritizes_prod_files_and_supports_regex_alternation_fallback(
    tmp_path: Path,
) -> None:
    """Production files must never be truncated by earlier test/JSON files, and
    alternation queries like ``execFile|spawn|execSync`` must fall back to regex."""
    # Default max_files raised to 50_000 for giant monorepos
    default_browser = WorkspaceCodeBrowser(tmp_path)
    assert default_browser.max_files == 50_000

    # Alphabetically earlier secondary files (a*.json, a_test.py, examples/)
    for i in range(6):
        (tmp_path / f"a{i}.json").write_text('{"k": "v"}\n', encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "a_test.py").write_text("def test_x(): pass\n", encoding="utf-8")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "demo.py").write_text("print('hi')\n", encoding="utf-8")

    # Alphabetically late production files (z_*)
    (tmp_path / "packages" / "nodes-base" / "nodes" / "Xml").mkdir(parents=True)
    (tmp_path / "packages" / "nodes-base" / "nodes" / "Xml" / "Xml.node.ts").write_text(
        "import { spawn } from 'child_process';\n"
        "export function runXml(cmd: string) {\n"
        "  return spawn(cmd, []);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "z_handler.py").write_text("def handle(): return 1\n", encoding="utf-8")

    # Even with tiny max_files=4, both production files MUST be indexed ahead of JSON/tests
    browser = WorkspaceCodeBrowser(tmp_path, max_files=4)
    indexed_files = browser.list_files(limit=20)["files"]
    assert "packages/nodes-base/nodes/Xml/Xml.node.ts" in indexed_files
    assert "z_handler.py" in indexed_files
    assert len(indexed_files) == 4

    # Alternation query without regex=True triggers safe regex fallback
    res = browser.search_text("execFile|spawn|execSync|child_process")
    assert res.get("regex_fallback") is True
    assert any(
        h["file"] == "packages/nodes-base/nodes/Xml/Xml.node.ts"
        for h in res["hits"]
    )

    # Invalid regex metacharacter fails gracefully without raising
    bad = browser.search_text("[unclosed_regex_group")
    assert bad["hits"] == []
    assert "regex_fallback" not in bad


def test_title_file_prebrief_disambiguates_generic_basenames(tmp_path: Path) -> None:
    """When a generic basename like ``routes.py`` matches >5 production files,
    disambiguate via title tokens or seed_hits instead of dropping all matches."""
    subdirs = [
        "alpha",
        "beta",
        "gamma",
        "delta",
        "epsilon",
        "zeta",
        "blocks/installation",
    ]
    for sub in subdirs:
        p = tmp_path / "services" / sub / "routes.py"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            f"def handle_{sub.replace('/', '_')}(req):\n"
            f"    return req\n",
            encoding="utf-8",
        )

    browser = WorkspaceCodeBrowser(tmp_path)

    # Disambiguation via distinctive title token ("installation")
    brief_title, files_title = _build_title_file_prebrief(
        "AutoGPT BlockInstallation bypass via routes.py",
        browser,
    )
    assert brief_title
    assert "services/blocks/installation/routes.py" in files_title

    # Disambiguation via seed_hits when title lacks subdir name
    brief_seed, files_seed = _build_title_file_prebrief(
        "Arbitrary code execution in routes.py",
        browser,
        seed_hits=[SimpleNamespace(relpath="services/zeta/routes.py", score=12)],
    )
    assert brief_seed
    assert files_seed[0] == "services/zeta/routes.py"
