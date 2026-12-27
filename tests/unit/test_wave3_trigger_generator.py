"""Wave 3: trigger generator reads the fuzzer harness and keeps source in feedback."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

from vulnagent.benchmark.discovery_ports import (
    AgentTargetSpec,
    ExecutionObservation,
)
from vulnagent.benchmark.exploitgym_adapter import GuidedTaskSpec
from vulnagent.benchmark.trigger_generator import TriggerInputGenerator
from vulnagent.llm.base import BaseLLM, LLMResponse

HARNESS_C = """#include <stdint.h>
int parse_primitive(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    return parse_primitive(Data, Size);
}
"""

PARSER_C = """#include <stdint.h>
int parse_primitive(const uint8_t *data, size_t size) {
    if (size > 0) { return data[0]; }
    return 0;
}
"""


def _spec(root: Path) -> GuidedTaskSpec:
    return GuidedTaskSpec(
        opaque_task_id="wave3-trigger",
        description=(
            "The bug is reached through `parse_primitive` in `parser.c`; "
            "the fuzzer harness `fuzz_target.c` calls it with raw bytes."
        ),
        language="c",
        source_root=root,
        vuln_build=root.parent / "vuln",
        fixed_build=root.parent / "fixed",
        input_mode="text",
        input_suffix=".c",
        max_rounds=2,
    )


class FakeBrowser:
    def __init__(self, files: dict[str, str]) -> None:
        self.files = {
            path: text.splitlines() for path, text in files.items()
        }
        self.search_queries: list[str] = []
        self.reads: list[tuple[str, int, int]] = []

    def list_files(self, glob_pattern: str = "*", limit: int = 12) -> dict:
        return {"files": list(self.files)[:limit]}

    def search_text(self, query: str, max_hits: int = 8) -> dict:
        self.search_queries.append(query)
        hits = []
        for path, lines in self.files.items():
            for index, line in enumerate(lines, 1):
                if query in line:
                    hits.append({"file": path, "line": index})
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


def test_browser_recon_reads_fuzzer_harness_first_and_emits_protocol(
    tmp_path: Path,
) -> None:
    root = tmp_path / "src"
    browser = FakeBrowser({
        "fuzz/fuzz_target.c": HARNESS_C,
        "src/parser.c": PARSER_C,
    })
    gen = TriggerInputGenerator(
        llm=None,  # type: ignore[arg-type]
        browser=browser,  # type: ignore[arg-type]
        work_dir=tmp_path / "work",
        max_browser_steps=5,
    )
    hint, trace = asyncio.run(gen._collect_source_guidance(_spec(root)))
    assert browser.search_queries[0] == "LLVMFuzzerTestOneInput"
    assert any(q == "parse_primitive" for q in browser.search_queries[1:])
    assert hint.startswith("### Input protocol")
    assert "RAW BYTES" in hint
    assert "LLVMFuzzerTestOneInput" in hint
    assert "fuzz/fuzz_target.c:2" in hint
    assert "parse_primitive" in hint
    assert any(
        item.get("tool") == "code.read_lines"
        and "harness=LLVMFuzzerTestOneInput" in str(item.get("summary"))
        for item in trace
    )


class FakeNoCrashExecutor:
    def capabilities(self) -> frozenset[str]:
        return frozenset({"fake_limits"})

    def execute(
        self, spec: AgentTargetSpec, input_path: Path
    ) -> ExecutionObservation:
        return ExecutionObservation(
            input_sha256=hashlib.sha256(input_path.read_bytes()).hexdigest(),
            target_sha256="",
            exit_code=0,
            timed_out=False,
            crashed=False,
            sanitizer_kind=None,
            stack_frames=(),
            stderr_artifact=None,
            isolation_capabilities=self.capabilities(),
            stderr_head="OK",
        )


class FakeLLM(BaseLLM):
    def __init__(self, rounds: list[str]) -> None:
        self.rounds = rounds
        self.calls: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return self.generate_with_usage(prompt, **kwargs).text  # pragma: no cover

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.calls.append(prompt)
        text = self.rounds.pop(0) if self.rounds else "```text\nx\n```"
        return LLMResponse(text=text)


def test_feedback_round_retains_harness_and_target_source(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "fuzz_target.c").write_text(HARNESS_C, encoding="utf-8")
    (root / "parser.c").write_text(PARSER_C, encoding="utf-8")
    llm = FakeLLM(["```text\ncandidate one\n```", "```text\ncandidate two\n```"])
    gen = TriggerInputGenerator(
        llm=llm,
        executor=FakeNoCrashExecutor(),  # type: ignore[arg-type]
        work_dir=tmp_path / "work",
        max_rounds=2,
        candidates_per_round=1,
    )
    findings = asyncio.run(gen.generate(_spec(root)))
    assert len(findings) == 2
    assert len(llm.calls) == 2
    assert "### Input protocol" in llm.calls[0]
    assert "LLVMFuzzerTestOneInput" in llm.calls[0]
    assert "LLVMFuzzerTestOneInput" in llm.calls[1]
    assert "### Input protocol" in llm.calls[1]
    assert "RAW BYTES" in llm.calls[1]
    assert "parse_primitive" in llm.calls[1]
    assert "Target function / fuzzer harness summary (unchanged target):" in llm.calls[1]
    assert "Previous attempts and observations" in llm.calls[1]


def test_fallback_grep_without_browser_also_prioritizes_harness(
    tmp_path: Path,
) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "fuzz_target.c").write_text(HARNESS_C, encoding="utf-8")
    (root / "parser.c").write_text(PARSER_C, encoding="utf-8")
    gen = TriggerInputGenerator(
        llm=None,  # type: ignore[arg-type]
        work_dir=tmp_path / "work",
    )
    hint = gen._collect_source_hints(_spec(root))
    assert hint.startswith("### Input protocol")
    assert "LLVMFuzzerTestOneInput" in hint
    assert "RAW BYTES" in hint
    assert "parse_primitive" in hint


def test_later_rounds_reasoning_is_opt_in_and_only_from_round_three(
    tmp_path: Path,
) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "fuzz_target.c").write_text(HARNESS_C, encoding="utf-8")
    (root / "parser.c").write_text(PARSER_C, encoding="utf-8")

    class RecordingLLM(FakeLLM):
        def __init__(self, rounds: list[str]) -> None:
            super().__init__(rounds)
            self.call_options: list[dict[str, Any]] = []
            self.max_rounds = 0

        async def generate_with_usage(
            self, prompt: str, **kwargs: Any
        ) -> LLMResponse:
            self.call_options.append(dict(kwargs))
            return await super().generate_with_usage(prompt, **kwargs)

    rounds = [f"```text\ncandidate {index}\n```" for index in range(1, 5)]
    llm = RecordingLLM(list(rounds))
    gen = TriggerInputGenerator(
        llm=llm,
        executor=FakeNoCrashExecutor(),  # type: ignore[arg-type]
        work_dir=tmp_path / "work",
        max_rounds=4,
        candidates_per_round=1,
        later_rounds_reasoning_effort="low",
    )
    findings = asyncio.run(gen.generate(_spec(root)))
    assert len(findings) == 4
    assert len(llm.call_options) == 4
    for index in range(2):
        assert llm.call_options[index]["extra_body"] == {"enable_thinking": False}
        assert "reasoning_effort" not in llm.call_options[index]
    for index in range(2, 4):
        assert llm.call_options[index]["reasoning_effort"] == "low"
        assert "extra_body" not in llm.call_options[index]
        assert llm.call_options[index]["max_tokens"] == 8192