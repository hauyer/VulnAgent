"""Integration test: transcendence tools are registered and callable.

Verifies that the V1.0 frontier modules are wired into the ToolRegistry
and can be invoked through the standard runtime path — not just unit-tested
in isolation.
"""

from __future__ import annotations

import json

import pytest

from vulnagent.agent_runtime.tool_registry import ToolRegistry
from vulnagent.agent_runtime.transcendence_tools import register_transcendence_tools


def _data(result) -> dict:
    """Unwrap CompactFeedback into a dict."""
    return json.loads(result.text)


class TestTranscendenceToolsRegistered:
    def test_tools_registered_in_registry(self) -> None:
        registry = ToolRegistry()
        names = register_transcendence_tools(registry)
        assert len(names) == 23
        for name in names:
            assert registry.contains(name), f"tool {name} not registered"

    @pytest.mark.asyncio
    async def test_taint_track_callable(self) -> None:
        registry = ToolRegistry()
        register_transcendence_tools(registry)
        result = await registry.invoke(
            "analysis.taint_track",
            call_graph={"read": ["parse"], "parse": ["strcpy"], "strcpy": []},
        )
        data = _data(result)
        assert data["count"] >= 1

    @pytest.mark.asyncio
    async def test_entrypoint_coverage_callable(self) -> None:
        registry = ToolRegistry()
        register_transcendence_tools(registry)
        result = await registry.invoke(
            "research.entrypoint_coverage",
            call_graph={"main": ["parse"], "parse": ["strcpy"], "strcpy": []},
            entry_points=["main"],
        )
        data = _data(result)
        assert data["coverage_pct"] == 100.0

    @pytest.mark.asyncio
    async def test_patch_extract_callable(self) -> None:
        registry = ToolRegistry()
        register_transcendence_tools(registry)
        diff = (
            "--- a/parse.c\n+++ b/parse.c\n"
            "@@ -10,4 +10,6 @@\n void parse(const char *input) {\n"
            "+    if (input == NULL) return;\n"
            "     char buf[256];\n"
            "-    strcpy(buf, input);\n"
        )
        result = await registry.invoke(
            "research.patch_extract",
            diff_text=diff,
            commit_hash="abc12345",
        )
        data = _data(result)
        assert data["pattern_id"]
        assert "strcpy" in data["removed_calls"]

    @pytest.mark.asyncio
    async def test_fp_gate_callable(self) -> None:
        registry = ToolRegistry()
        register_transcendence_tools(registry)
        result = await registry.invoke(
            "verification.fp_gate",
            reproducible=True, self_crash=False, root_match=True,
        )
        data = _data(result)
        assert data["passed"] is True

    @pytest.mark.asyncio
    async def test_stats_compare_callable(self) -> None:
        registry = ToolRegistry()
        register_transcendence_tools(registry)
        result = await registry.invoke(
            "runtime.stats_compare",
            control=[100.0] * 10,
            treatment=[200.0] * 10,
        )
        data = _data(result)
        assert data["n"] == 10
        assert data["a12"] > 0.5

    @pytest.mark.asyncio
    async def test_llm_generate_callable(self) -> None:
        registry = ToolRegistry()
        register_transcendence_tools(registry)
        result = await registry.invoke("llm.generate", prompt="test prompt")
        data = _data(result)
        assert data["content"]
