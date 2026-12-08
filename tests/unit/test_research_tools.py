"""Stage I-4: research tool registration tests."""

from __future__ import annotations

import pytest

from vulnagent.agent_runtime.tool_registry import ToolRegistry
from vulnagent.agent_runtime.research_tools import register_research_tools
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="f.c", line_start=1, line_end=1, file_hash="h"),
            SymbolRef(name="cJSON_Parse", qualified_name="cJSON_Parse", kind="function",
                      file="f.c", line_start=2, line_end=120, file_hash="h"),
        ),
        call_graph={"cJSON_Parse": ("strcpy",)},
        entry_points=({"name": "cJSON_Parse"},),
    )


class TestResearchTools:
    def test_registers_all_research_tools(self) -> None:
        reg = ToolRegistry()
        names = register_research_tools(reg)
        assert len(names) == 24
        assert "research.code_get_outline" in names
        assert "research.code_read_symbol" in names
        for n in names:
            assert reg.contains(n)

    @pytest.mark.asyncio
    async def test_invoke_coverage_profile(self) -> None:
        reg = ToolRegistry()
        register_research_tools(reg)
        out = await reg.invoke("research.coverage_profile", _pm())
        # CompactFeedback wraps the dict; the head carries the summary.
        assert "complex_functions" in out.text or "reachable" in out.text

    @pytest.mark.asyncio
    async def test_invoke_reachability(self) -> None:
        reg = ToolRegistry()
        register_research_tools(reg)
        out = await reg.invoke(
            "research.reachability_classify", _pm(), ["strcpy"], covered=[]
        )
        assert out.text

    @pytest.mark.asyncio
    async def test_invoke_root_cause(self) -> None:
        reg = ToolRegistry()
        register_research_tools(reg)
        out = await reg.invoke(
            "research.analyze_root_cause",
            ["#0 0x111 in strcpy at string.c:120"],
            "",
        )
        assert out.text
