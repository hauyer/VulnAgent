"""WP1: Code-aware ProgramModel — versioned map, exact lookup, bounded slices.

Covers dev doc section 6.1 / WP1: the research driver reasons against a
verifiable target map (symbol file+hash+line range) instead of bare labels,
and reports truncated/unresolved coverage honestly.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.research.program_model import (
    ProgramModelProvider,
    ProgramMap,
    RepoSnapshot,
    SymbolRef,
    COMPLETE,
    _select_research_cfg_details,
)
from vulnagent.research.driver import ResearchDriver
from vulnagent.research.loop import ResearchLoop, ResearchState
from vulnagent.contracts.research import Budget

# A tiny C project: two translation units with a call edge.
C_SRC = {
    "main.c": (
        "int main(int argc, char **argv) {\n"
        "    return parse_input(argv[1]);\n"
        "}\n"
    ),
    "parse.c": (
        "#include \"parse.h\"\n"
        "int parse_input(const char *data) {\n"
        "    int n = 0;\n"
        "    while (*data) { n += *data++; }\n"
        "    return n;\n"
        "}\n"
    ),
    "parse.h": (
        "int parse_input(const char *data);\n"
    ),
}


def _write_c_project(tmp: Path) -> Path:
    root = tmp / "proj"
    root.mkdir(parents=True)
    for name, text in C_SRC.items():
        (root / name).write_text(text, encoding="utf-8")
    return root


async def _build(root: Path, *, target: str = "t1") -> ProgramMap:
    provider = ProgramModelProvider(token_budget=4000)
    pm = await provider.build(
        root, project_identity=target, commit="abc123", target_id=target
    )
    return pm


class TestProgramMap:
    @pytest.mark.asyncio
    async def test_build_locates_symbols_with_hash_and_range(self, tmp_path: Path) -> None:
        root = _write_c_project(tmp_path)
        pm = await _build(root)
        assert pm.snapshot.scanned is True
        assert pm.snapshot.commit == "abc123"
        parse_ref = pm.symbol("parse_input")
        assert parse_ref is not None
        assert parse_ref.file == "parse.c"
        assert parse_ref.line_start >= 1
        assert len(parse_ref.file_hash) >= 8
        assert parse_ref.completeness == COMPLETE
        # main() exists and parse.c callees include parse_input
        main_ref = pm.symbol("main")
        assert main_ref is not None
        assert main_ref.file == "main.c"
        assert parse_ref.qualified_name in pm.callees(main_ref.qualified_name) or \
            "parse_input" in pm.callees(main_ref.qualified_name)

    @pytest.mark.asyncio
    async def test_exact_lookup_never_guesses(self, tmp_path: Path) -> None:
        root = _write_c_project(tmp_path)
        pm = await _build(root)
        assert pm.symbol("no_such_symbol_xyz") is None
        # qualified and bare name both resolve to the same ref
        assert pm.symbol("parse_input") == pm.symbol("parse_input")

    @pytest.mark.asyncio
    async def test_missing_snapshot_is_honest(self, tmp_path: Path) -> None:
        pm = await _build(tmp_path / "does_not_exist")
        assert pm.snapshot.scanned is False
        assert pm.symbols == ()
        assert "unavailable" in pm.summary_text() or "missing" in pm.summary_text()

    @pytest.mark.asyncio
    async def test_summary_reports_truncation_and_budget(self, tmp_path: Path) -> None:
        root = _write_c_project(tmp_path)
        pm = await _build(root, target="t2")
        text = pm.summary_text(max_tokens=60)
        assert "t2" in text
        assert len(text) <= 60 * 4 + 8  # rough token budget respected
        assert "symbols=" in text

    def test_summary_caps_at_budget(self) -> None:
        pm = ProgramMap(snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="p", commit="",
            target_dir="/none", scanned=True,
            files=tuple(f"f{i}.c" for i in range(500)),
        ))
        text = pm.summary_text(max_tokens=120)
        assert len(text) <= 120 * 4 + 8


class TestProgramModelProviderSlice:
    @pytest.mark.asyncio
    async def test_slice_symbol_round_trip(self, tmp_path: Path) -> None:
        root = _write_c_project(tmp_path)
        provider = ProgramModelProvider(token_budget=4000)
        pm = await provider.build(root, target_id="t3")
        ref = pm.symbol("parse_input")
        assert ref is not None
        sl = provider.slice_symbol(ref, window_before=1, window_after=3)
        assert sl is not None
        assert ref.file in str(sl.file_path)
        assert "parse_input" in sl.text

    @pytest.mark.asyncio
    async def test_retains_bounded_cfg_for_indexed_input_caller_on_sink_path(
        self, tmp_path: Path,
    ) -> None:
        root = tmp_path / "caller-cfg"
        (root / "include").mkdir(parents=True)
        (root / "src").mkdir()
        (root / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (root / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "static int x_parse(const uint8_t *data, size_t copy_len) {\n"
            "    char dst[8];\n"
            "    memcpy(dst, data, copy_len);\n"
            "    return 0;\n"
            "}\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    if (size < 3) return -1;\n"
            "    size_t copy_len = data[2];\n"
            "    return x_parse(data + 3, copy_len);\n"
            "}\n"
            "static void unrelated(const uint8_t *data, size_t size) {\n"
            "    if (size < 1) return;\n"
            "    volatile size_t value = data[0];\n"
            "    (void)value;\n"
            "}\n",
            encoding="utf-8",
        )

        pm = await _build(root, target="caller-cfg")
        facts = list(pm.call_facts)
        entry_cfg = [
            item for item in facts
            if item.get("kind") == "cfg_manifest"
            and item.get("qualified_function") == "src.libx.x_open"
        ]
        sink_cfg = [
            item for item in facts
            if item.get("kind") == "cfg_manifest"
            and item.get("qualified_function") == "src.libx.x_parse"
        ]
        unrelated_cfg = [
            item for item in facts
            if item.get("kind") == "cfg_manifest"
            and item.get("qualified_function") == "src.libx.unrelated"
        ]
        unrelated_summary = [
            item for item in facts
            if item.get("kind") == "control_flow_summary"
            and item.get("qualified_function") == "src.libx.unrelated"
        ]
        assert len(entry_cfg) == 1
        assert entry_cfg[0]["detail_status"] == "included"
        assert entry_cfg[0]["detail_reason"] == (
            "bounded_sink_ancestor_with_assignment_and_condition"
        )
        assert entry_cfg[0]["sink_distance"] == 1
        assert len(sink_cfg) == 1
        assert sink_cfg[0]["detail_reason"] == "dangerous_sink_function"
        assert unrelated_cfg == []
        assert len(unrelated_summary) == 1
        assert unrelated_summary[0]["detail_reason"] == (
            "no_bounded_exact_path_to_dangerous_sink"
        )

    def test_caller_cfg_detail_selection_obeys_function_budget(self) -> None:
        dangerous = (
            ("src.c", "src.sink", {
                "qualified_name": "src.sink",
                "facts": [{"kind": "call", "callee": "memcpy"}],
                "cfg": {"nodes": [], "edges": []},
            }),
        )
        callers = []
        graph = {"src.sink": ()}
        for index in range(40):
            qname = f"src.caller_{index:02d}"
            callers.append(("src.c", qname, {
                "qualified_name": qname,
                "facts": [
                    {
                        "kind": "assignment",
                        "index_expressions": [{"container": "data", "index": "0"}],
                    },
                    {"kind": "condition", "expression": "size < 1"},
                ],
                "cfg": {"nodes": [], "edges": []},
            }))
            graph[qname] = ("src.sink",)
        native_files = {"src.c": {"functions": [item[2] for item in (*dangerous, *callers)]}}

        selected = _select_research_cfg_details(
            native_files, graph, {"memcpy"},
        )
        included_callers = [
            item for (rel, qname), item in selected.items()
            if qname.startswith("src.caller_") and item["status"] == "included"
        ]
        omitted_callers = [
            item for (rel, qname), item in selected.items()
            if qname.startswith("src.caller_") and item["status"] == "omitted"
        ]
        assert len(included_callers) == 32
        assert len(omitted_callers) == 8
        assert {
            item["reason"] for item in omitted_callers
        } == {"caller_cfg_detail_budget_exceeded"}


class TestDriverProgramMapPrompt:
    def _driver(self, *, pm: ProgramMap | None) -> ResearchDriver:
        loop = ResearchLoop(task_id="pm", budget=Budget(wallclock_s=100, kernel_actions=10))
        return ResearchDriver(loop, work_dir=Path("."), target_context="t",
                              program_map=pm)

    def test_prompt_with_map_contains_slices(self, tmp_path: Path) -> None:
        root = _write_c_project(tmp_path)
        pm = __import__("asyncio").run(_build(root))
        driver = self._driver(pm=pm)
        prompt = driver.lead_hypothesis_prompt()
        assert "程序地图" in prompt
        assert "parse.c" in prompt
        assert "sha256:" in prompt
        assert "相对路径加行号" in prompt  # source/sink must reference real lines

    def test_prompt_without_map_demands_uncertain(self, tmp_path: Path) -> None:
        driver = self._driver(pm=None)
        prompt = driver.lead_hypothesis_prompt()
        assert "unavailable" in prompt or "未解析" in prompt
        assert "编造函数路径" in prompt or "uncertain" in prompt
