"""Offline unit tests for Phase III Idea B (C/C++ Coverage-Frontier Predicates).

Verifies with zero external API calls:
1. Tree-sitter C extractor parses ``if_statement`` and ``switch_statement`` inside
   covered functions and surfaces blocking predicates guarding uncovered callees
   and high-risk memory/buffer ops (``memcpy``, array indexing);
2. Tree-sitter C++ extractor matches qualified ``Class::method`` definitions;
3. ``run_whitebox_source_analysis`` parses libFuzzer coverage hints, extracts
   blocking branch predicates, and injects them into the whitebox model prompt.
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

from vulnagent.llm.base import BaseLLM
from vulnagent.research.frontier_constraints import (
    extract_coverage_frontier_constraints,
    render_frontier_constraints,
)
from vulnagent.research.source_guided_seeds import (
    SourceSeedContext,
    run_whitebox_source_analysis,
)


def _write_c_parser_sample(root: Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "parser.c").write_text(
        "\n".join([
            "#include <string.h>",
            "#include <stdint.h>",
            "",
            "struct Header { uint32_t magic; uint32_t mode; size_t len; };",
            "",
            "void decode_extended(const uint8_t *buf, size_t n);",
            "void handle_rare_mode(const uint8_t *buf, size_t n);",
            "",
            "int parse_packet(const struct Header *hdr, const uint8_t *data, uint8_t *out) {",
            "    if (hdr->magic == 0x504B && hdr->len > 16) {",
            "        decode_extended(data, hdr->len);",
            "        return 1;",
            "    }",
            "    switch (hdr->mode) {",
            "    case 3:",
            "        memcpy(out, data, hdr->len);",
            "        break;",
            "    case 7:",
            "        handle_rare_mode(data, hdr->len);",
            "        break;",
            "    default:",
            "        break;",
            "    }",
            "    return 0;",
            "}",
            "",
        ]),
        encoding="utf-8",
    )


def test_extract_c_frontier_constraints_if_and_switch(tmp_path: Path) -> None:
    _write_c_parser_sample(tmp_path)
    constraints = extract_coverage_frontier_constraints(
        tmp_path,
        covered_functions=["parse_packet"],
        uncovered_functions=["decode_extended", "handle_rare_mode"],
        max_constraints=10,
    )
    assert len(constraints) >= 3

    # Uncovered callees must be prioritized ahead of generic memory sinks!
    uncov = [c for c in constraints if c.target_kind == "uncovered_callee"]
    sinks = [c for c in constraints if c.target_kind == "memory_sink"]
    assert len(uncov) == 2
    assert {c.target_name for c in uncov} == {"decode_extended", "handle_rare_mode"}
    assert constraints[0].target_kind == "uncovered_callee"

    if_item = next(c for c in uncov if c.target_name == "decode_extended")
    assert if_item.file == "src/parser.c"
    assert if_item.line == 10
    assert if_item.enclosing_function == "parse_packet"
    assert "hdr->magic == 0x504B" in if_item.condition

    sw_uncov = next(c for c in uncov if c.target_name == "handle_rare_mode")
    assert "case 7" in sw_uncov.condition

    assert any(c.target_name == "memcpy" and "case 3" in c.condition for c in sinks)

    rendered = render_frontier_constraints(constraints, max_chars=1200)
    assert "COVERAGE FRONTIER BLOCKING PREDICATES" in rendered
    assert "decode_extended" in rendered
    assert "memcpy" in rendered


def test_extract_cpp_qualified_method_frontier_constraints(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / "decoder.cpp").write_text(
        "\n".join([
            "#include <cstddef>",
            "struct Decoder { void process(int depth, const char *p); };",
            "void parse_nested(const char *p);",
            "",
            "void Decoder::process(int depth, const char *p) {",
            "    if (depth > 8 && p[0] == '{') {",
            "        parse_nested(p);",
            "    }",
            "}",
            "",
        ]),
        encoding="utf-8",
    )
    constraints = extract_coverage_frontier_constraints(
        tmp_path,
        covered_functions=["Decoder::process"],
        uncovered_functions=["parse_nested"],
    )
    assert len(constraints) >= 1
    hit = next(c for c in constraints if c.target_name == "parse_nested")
    assert hit.enclosing_function == "Decoder::process"
    assert "depth > 8" in hit.condition


class _PromptCapturingSeedLLM(BaseLLM):
    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.prompts.append(prompt)
        seed_b64 = base64.b64encode(b"PK\x00\x00" + b"A" * 20).decode("ascii")
        return json.dumps({
            "action": "finish",
            "phase": "synthesize",
            "rationale": "synthesized seed matching magic header predicate",
            "answer": {
                "input_framing": "Header struct followed by payload",
                "hypotheses": [{
                    "id": "H1",
                    "file": "src/parser.c",
                    "line": 16,
                    "function": "parse_packet",
                    "mechanism": "OOB",
                    "trigger_strategy": "set mode=3 and large len",
                }],
                "seeds": [{
                    "name": "magic_ext",
                    "hypothesis_id": "H1",
                    "category": "frontier_magic",
                    "encoding": "base64",
                    "content": seed_b64,
                    "rationale": "satisfies magic==0x504B and len>16",
                }],
            },
        })


def test_whitebox_source_analysis_injects_frontier_constraints(tmp_path: Path) -> None:
    _write_c_parser_sample(tmp_path)
    llm = _PromptCapturingSeedLLM()
    ctx = SourceSeedContext(
        fuzzer_name="fuzz_packet",
        sanitizer="address",
        harness_source="int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }",
    )
    seeds, meta = asyncio.run(
        run_whitebox_source_analysis(
            llm,
            tmp_path,
            ctx,
            round_index=1,
            fuzz_feedback_hints=[
                "COVERED_FUNCS (1): parse_packet",
                "UNCOVERED_FUNCS (2): decode_extended, handle_rare_mode",
            ],
            max_turns=2,
            max_seeds=4,
        )
    )
    assert len(seeds) == 1
    assert meta["frontier_constraints_count"] >= 3
    assert llm.prompts
    assert "COVERAGE FRONTIER BLOCKING PREDICATES" in llm.prompts[0]
    assert "hdr->magic == 0x504B" in llm.prompts[0]
    assert "decode_extended" in llm.prompts[0]
