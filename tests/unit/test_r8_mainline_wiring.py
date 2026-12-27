"""R8 mainline wiring tests: the formal research consumers actually use the
convergent, reachability-filtered, Top-K-capped candidate layer.

Deterministic fake ProgramMap + injected fuzz runner; no real model / network.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from vulnagent.agent_runtime.tool_registry import ToolRegistry
from vulnagent.agent_runtime.research_tools import register_research_tools
from vulnagent.research.loop_executor import run_auto_loop
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.reflexion_loop import FuzzOutcome


def _pm_with_dead_sink() -> ProgramMap:
    """One reachable dangerous call (parse_buf->strcpy) and one unreachable
    dangerous call (debug_fn->memcpy) that NO external entry can reach."""

    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="http_parse", qualified_name="http_parse",
                      kind="function", file="http.c", line_start=1,
                      line_end=10, file_hash="h1"),
            SymbolRef(name="parse_buf", qualified_name="parse_buf",
                      kind="function", file="parse.c", line_start=20,
                      line_end=40, file_hash="h2"),
            SymbolRef(name="debug_fn", qualified_name="debug_fn",
                      kind="function", file="debug.c", line_start=5,
                      line_end=9, file_hash="h3"),
        ),
        call_graph={
            "http_parse": ("parse_buf",),
            "parse_buf": ("strcpy",),
            "debug_fn": ("memcpy",),
        },
        entry_points=({"name": "http_parse", "file": "http.c", "line": 1},),
    )


class TestGenerateHypothesesTool:
    @pytest.mark.asyncio
    async def test_tool_filters_no_path_pair_and_adds_causal_fields(self) -> None:
        reg = ToolRegistry()
        register_research_tools(reg)
        out = await reg.invoke("research.generate_hypotheses", _pm_with_dead_sink())
        text = out.text
        # old key preserved
        assert "hypotheses" in text
        # new convergent fields present
        assert "localized_candidates" in text
        assert "selection_report" in text

        # Re-invoke directly to read the structured dict.
        from vulnagent.agent_runtime.research_tools import _generate_hypotheses
        res = await _generate_hypotheses(_pm_with_dead_sink())
        # the unreachable debug_fn memcpy pair is dropped
        assert res["selection_report"]["dropped_unreachable"] >= 1
        # kept candidates all have causal evidence
        for c in res["localized_candidates"]:
            assert c["reachability"] in {"reachable", "unknown"}
            assert c["rationale"]
            # reachable candidates carry a real propagation path
            if c["reachability"] == "reachable":
                assert c["propagation_path"]
        # the reachable strcpy candidate is kept
        sinks = {c["sink"] for c in res["localized_candidates"]}
        assert "strcpy" in sinks
        # the unreachable memcpy behind debug_fn is NOT in the kept set
        assert not any(c["enclosing"] == "debug_fn" for c in res["localized_candidates"])

    @pytest.mark.asyncio
    async def test_invalid_llm_picks_rejected(self) -> None:
        from vulnagent.agent_runtime.research_tools import _generate_hypotheses
        picks = [
            # valid: entry real, sink resolved by callee (fallback; no exact line)
            {"entry": "http_parse", "sink_file": "", "sink_line": 0,
             "sink_callee": "strcpy", "confidence": 0.9},
            # hallucinated entry + nonexistent file
            {"entry": "nope", "sink_file": "ghost.c", "sink_line": 1,
             "sink_callee": "memcpy", "confidence": 0.99},
        ]
        res = await _generate_hypotheses(_pm_with_dead_sink(), llm_picks=picks)
        # hallucinated entry/file rejected regardless of 0.99 confidence
        assert res["selection_report"]["rejected_invalid"] == 1


class TestAutoLoopConsumesRanked:
    def test_loop_drops_unreachable_and_reports(self, tmp_path: Path) -> None:
        pm = _pm_with_dead_sink()
        inp = tmp_path / "i.bin"
        inp.write_bytes(b"\x41" * 32)
        san = tmp_path / "san.txt"
        san.write_text("ERROR: AddressSanitizer: heap-buffer-overflow\n")

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(
                True, True, source="real",
                harness_calls_target=True, fault_consistent=True,
                artifacts=(
                    {"kind": "input", "path": str(inp),
                     "hash": hashlib.sha256(inp.read_bytes()).hexdigest()[:16]},
                    {"kind": "sanitizer", "path": str(san),
                     "hash": hashlib.sha256(san.read_bytes()).hexdigest()[:16]},
                ),
            )

        out = run_auto_loop(pm, runner, task_id="t", target_id="tgt")
        # selection report surfaced on the loop output
        loc = out.localization
        assert loc["dropped_unreachable"] >= 1
        assert loc["kept"] >= 1
        # kept candidates carry causal evidence
        for c in loc["candidates"]:
            assert "reachability" in c
            assert c["rationale"]
        # the unreachable debug_fn sink was never turned into a hypothesis lead
        assert not any(c["enclosing"] == "debug_fn" for c in loc["candidates"])
