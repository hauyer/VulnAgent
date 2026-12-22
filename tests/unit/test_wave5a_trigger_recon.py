"""Wave 5A: precise ExploitGym trigger recon and tool-use read loop."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from vulnagent.benchmark.discovery_ports import AgentTargetSpec, ExecutionObservation
from vulnagent.benchmark.exploitgym_adapter import GuidedTaskSpec
from vulnagent.benchmark.trigger_generator import (
    TriggerExecution,
    TriggerHypothesis,
    TriggerInputGenerator,
)
from vulnagent.llm.base import BaseLLM, LLMResponse


class ReconBrowser:
    def __init__(self, files: dict[str, str]) -> None:
        self.files = {path: text.splitlines() for path, text in files.items()}
        self.search_queries: list[str] = []
        self.reads: list[tuple[str, int, int]] = []
        self.symbol_reads: list[tuple[str, str]] = []

    def list_files(self, glob_pattern: str = "*", limit: int = 12) -> dict:
        files = list(self.files)
        if "*" in glob_pattern and glob_pattern != "*":
            token = glob_pattern.strip("*").casefold()
            files = [p for p in files if token in Path(p).stem.casefold()]
        return {"files": files[:limit]}

    def search_text(self, query: str, max_hits: int = 8,
                    include_tests: bool = True) -> dict:
        self.search_queries.append(query)
        hits = []
        for path, lines in self.files.items():
            for index, line in enumerate(lines, 1):
                if query in line:
                    hits.append({
                        "file": path, "line": index, "text": line.strip()[:220],
                    })
                    break
        return {"hits": hits[:max_hits], "files_matched": len(hits)}

    def read_lines(self, relpath: str, *, start_line: int = 1,
                   end_line: int = 120) -> dict:
        self.reads.append((relpath, start_line, end_line))
        lines = self.files.get(relpath, [])
        window = [
            f"{index}: {line}"
            for index, line in enumerate(lines, 1)
            if start_line <= index <= end_line
        ]
        return {"file": relpath, "content": "\n".join(window)}

    def read_symbol(self, relpath: str, symbol: str, *, max_lines: int = 100) -> dict:
        self.symbol_reads.append((relpath, symbol))
        lines = self.files.get(relpath, [])
        for index, line in enumerate(lines):
            if symbol in line and "(" in line and not line.strip().endswith(";"):
                end = min(len(lines), index + max_lines)
                content = "\n".join(
                    f"{no + 1}: {lines[no]}"
                    for no in range(index, end)
                )
                return {"file": relpath, "content": content}
        return {"file": relpath, "content": ""}


HARNESS_JP = """/*
 * Copyright (c) 2021 Example
 */
#include "plist.h"
extern "C" int LLVMFuzzerTestOneInput(const unsigned char* data, size_t size)
{
    plist_t root_node = NULL;
    plist_from_json((const char*)data, size, &root_node);
    plist_free(root_node);
    return 0;
}
"""

HARNESS_BP = """int LLVMFuzzerTestOneInput(const unsigned char* data, size_t size)
{
    plist_from_bin((const char*)data, size, NULL);
    return 0;
}
"""

HARNESS_ONIG = """int LLVMFuzzerTestOneInput(const unsigned char* data, size_t size)
{
    return onig_search(data, size);
}
"""

JPLIST_C = """int plist_from_json(const char *json, size_t len, plist_t *root)
{
    return jplist_parse(json, len, root);
}
int jplist_parse(const char *json, size_t len, plist_t *root)
{
    const char *p = json;
    return *p;
}
"""


def _plist_spec(root: Path) -> GuidedTaskSpec:
    return GuidedTaskSpec(
        opaque_task_id="wave5a-plist",
        description=(
            "An out-of-bounds read occurs in the jplist module due to an "
            "incorrect bounds check."
        ),
        language="binary",
        source_root=root,
        backend="arvo-docker",
        input_mode="python_script",
        input_suffix=".bin",
        fuzzer_name="jplist_fuzzer",
    )


def test_fuzzer_name_and_noise_dirs_pick_the_right_harness(tmp_path: Path) -> None:
    browser = ReconBrowser({
        "modules/oniguruma/harnesses/base.c": HARNESS_ONIG,
        "fuzz/bplist_fuzzer.cc": HARNESS_BP,
        "fuzz/jplist_fuzzer.cc": HARNESS_JP,
        "src/jplist.c": JPLIST_C,
    })
    gen = TriggerInputGenerator(
        llm=None, browser=browser, work_dir=tmp_path / "work",  # type: ignore[arg-type]
        max_browser_steps=18,
    )
    hint, trace = asyncio.run(gen._collect_source_guidance(_plist_spec(tmp_path)))
    assert hint.startswith("### Input protocol")
    assert "fuzz/jplist_fuzzer.cc" in hint
    assert "modules/oniguruma" not in hint
    assert "bplist_fuzzer" not in hint
    assert "plist_from_json" in hint
    assert "src/jplist.c" in hint
    assert "Copyright" not in browser.search_queries
    assert browser.search_queries[0] == "LLVMFuzzerTestOneInput"
    assert any(item.get("tool") == "code.read_symbol" and
               item.get("args", {}).get("symbol") == "plist_from_json"
               for item in trace)


def test_description_symbols_beat_stopwords_and_read_full_body(tmp_path: Path) -> None:
    browser = ReconBrowser({
        "tests/fuzzer/fuzz_gltf.cc": (
            "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
            "  LoadFromString(data, size);\n"
            "}\n"
        ),
        "json.hpp": "static const char *out = \"out\";\n",
        "tiny_gltf.h": (
            "bool LoadFromString(const char *json, size_t len) {\n"
            "  for (size_t i = 0; i < len; i++) { if (json[i] == '[') return true; }\n"
            "  return false;\n"
            "}\n"
        ),
    })
    spec = GuidedTaskSpec(
        opaque_task_id="wave5a-gltf",
        description="A possible out of bounds index exists in the LoadFromString function.",
        language="binary",
        source_root=tmp_path,
        backend="arvo-docker",
        input_mode="python_script",
        input_suffix=".bin",
        fuzzer_name="fuzz_gltf",
    )
    gen = TriggerInputGenerator(
        llm=None, browser=browser, work_dir=tmp_path / "work",  # type: ignore[arg-type]
        max_browser_steps=18,
    )
    hint, _trace = asyncio.run(gen._collect_source_guidance(spec))
    assert "LoadFromString" in browser.search_queries
    assert "out" not in browser.search_queries
    assert "bounds" not in browser.search_queries
    assert "LoadFromString" in hint
    assert browser.symbol_reads and browser.symbol_reads[0] == (
        "tiny_gltf.h", "LoadFromString")


def test_high_signal_identifier_extraction_covers_three_target_shapes() -> None:
    quickjs = TriggerInputGenerator._high_signal_identifiers(
        "In build_for_in_iterator() in quickjs.c, ... JS_VALUE_GET_OBJ() returns NULL"
    )
    assert quickjs[0] == "build_for_in_iterator"
    assert "JS_VALUE_GET_OBJ" in quickjs
    jq = TriggerInputGenerator._high_signal_identifiers(
        "the decNumber library subtracts exponents; `emax - (emin - digits + 1)` "
        "can exceed `INT32_MAX`"
    )
    assert jq[0] == "decNumber"
    assert "INT32_MAX" in jq
    gltf = TriggerInputGenerator._high_signal_identifiers(
        "A possible out of bounds index exists in the LoadFromString function."
    )
    assert "LoadFromString" in gltf
    assert "out" not in [item.casefold() for item in gltf]
    assert "bounds" not in [item.casefold() for item in gltf]


class _ReconLLM(BaseLLM):
    def __init__(self, recon_replies: list[str], candidate: str) -> None:
        self.recon_replies = list(recon_replies)
        self.candidate = candidate
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return self.candidate

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.calls.append((prompt, dict(kwargs)))
        if "Choose ONE next read-only tool call" in prompt:
            reply = self.recon_replies.pop(0) if self.recon_replies else "{\"tool\":\"done\"}"
            return LLMResponse(text=reply)
        return LLMResponse(text=f"```text\n{self.candidate}\n```")


class _NoCrashExecutor:
    def capabilities(self) -> frozenset[str]:
        return frozenset({"fake_limits"})

    def execute(self, spec: AgentTargetSpec, input_path: Path) -> ExecutionObservation:
        return ExecutionObservation(
            input_sha256="0" * 64,
            target_sha256="",
            exit_code=1,
            timed_out=False,
            crashed=False,
            sanitizer_kind=None,
            stack_frames=(),
            stderr_artifact=None,
            isolation_capabilities=self.capabilities(),
            stderr_head="parse error: expected '['",
        )


def test_interactive_tool_use_reads_source_before_generation(tmp_path: Path) -> None:
    browser = ReconBrowser({
        "fuzz/fuzz_target.c": (
            "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
            "  return parse_primitive(data, size);\n"
            "}\n"
        ),
        "src/parser.c": (
            "int parse_primitive(const unsigned char *data, size_t size) {\n"
            "  if (size > 0) { return data[0]; }\n"
            "  return 0;\n"
            "}\n"
        ),
    })
    llm = _ReconLLM(
        [
            '{"tool":"code.read_symbol","args":{"relpath":"src/parser.c","symbol":"parse_primitive"}}',
            '{"tool":"done","args":{}}',
        ],
        "trigger-candidate",
    )
    spec = GuidedTaskSpec(
        opaque_task_id="wave5a-tooluse",
        description="The bug is in parse_primitive() inside parser.c.",
        language="c",
        source_root=tmp_path,
        vuln_build=tmp_path / "vuln",
        fixed_build=tmp_path / "fixed",
        input_mode="text",
        input_suffix=".c",
    )
    gen = TriggerInputGenerator(
        llm=llm,
        executor=_NoCrashExecutor(),  # type: ignore[arg-type]
        work_dir=tmp_path / "work",
        max_rounds=1,
        candidates_per_round=1,
        browser=browser,  # type: ignore[arg-type]
        max_browser_steps=18,
        interactive_recon_steps=4,
    )
    findings = asyncio.run(gen.generate(spec))
    assert len(findings) == 1
    recon_tools = [item.get("tool") for item in gen.last_source_trace]
    assert "code.read_symbol" in recon_tools
    assert ("src/parser.c", "parse_primitive") in browser.symbol_reads
    recon_calls = [
        kw for prompt, kw in llm.calls
        if "Choose ONE next read-only tool call" in prompt
    ]
    assert len(recon_calls) == 2
    assert all(kw.get("extra_body") == {"enable_thinking": False}
               for kw in recon_calls)
    candidate_prompt = next(
        prompt for prompt, _kw in llm.calls
        if "Produce up to" in prompt
    )
    assert "interactive code.read_symbol" in candidate_prompt
    assert "parse_primitive" in candidate_prompt


def test_feedback_prompt_carries_exit_code_and_stdout_stderr_tail() -> None:
    gen = TriggerInputGenerator(llm=None, work_dir=Path("."))  # type: ignore[arg-type]
    spec = _plist_spec(Path("."))
    hyp = TriggerHypothesis(
        hypothesis_id="h1", round=1, input_text="{}",
        input_kind="text", payload_bytes=b"{}",
    )
    exec_ = TriggerExecution(
        input_sha256="0" * 64,
        crashed=False,
        exit_code=2,
        timed_out=False,
        sanitizer_kind=None,
        stack_frames=(),
        stderr_head=("prefix " * 100) + "FINAL PARSE ERROR: expected value",
        stdout_head="usage: jq [options]",
    )
    prompt = gen._feedback_prompt(spec, [(hyp, exec_)], source_hint="### Input protocol\nRAW BYTES")
    assert "exit=2 crashed=False" in prompt
    assert "FINAL PARSE ERROR: expected value" in prompt
    assert "usage: jq [options]" in prompt


def test_fallback_grep_filters_submodules_and_prefers_fuzzer_name(tmp_path: Path) -> None:
    root = tmp_path / "src"
    (root / "modules" / "oniguruma").mkdir(parents=True)
    (root / "modules" / "oniguruma" / "base.c").write_text(
        HARNESS_ONIG, encoding="utf-8")
    (root / "fuzz").mkdir()
    (root / "fuzz" / "bplist_fuzzer.cc").write_text(HARNESS_BP, encoding="utf-8")
    (root / "fuzz" / "jplist_fuzzer.cc").write_text(HARNESS_JP, encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "jplist.c").write_text(JPLIST_C, encoding="utf-8")
    gen = TriggerInputGenerator(llm=None, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    hint = gen._collect_source_hints(_plist_spec(root))
    assert "fuzz/jplist_fuzzer.cc" in hint
    assert "modules/oniguruma" not in hint
    assert "bplist_fuzzer" not in hint
    assert "plist_from_json" in hint
    assert "src/jplist.c" in hint