"""Stage E3 tests: 4-workflow convergence & hardcoded course-path removal."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.benchmark import (
    course_arvo_campaign,
    course_exploitgym_rce,
    course_suite,
)
from vulnagent.benchmark.course_exam_runner import CourseExamRunner
from vulnagent.llm.base import BaseLLM
from vulnagent.research.source_guided_seeds import (
    SourceSeedContext,
    run_whitebox_source_analysis,
)


def test_course_exam_runner_supports_dual_parallel_strategy(tmp_path: Path) -> None:
    task_dir = tmp_path / "01-vulngym"
    task_dir.mkdir()
    runner = CourseExamRunner(
        task_dir,
        tmp_path / "out",
        use_model=False,
        localization_mode="interactive_code_browser",
        localization_strategy="dual_parallel",
        dual_max_turns=6,
    )
    assert runner.localization_strategy == "dual_parallel"
    assert runner.dual_max_turns == 6

    with pytest.raises(ValueError, match="unsupported localization_strategy"):
        CourseExamRunner(
            task_dir,
            tmp_path / "out2",
            use_model=False,
            localization_strategy="invalid_mode",
        )


@pytest.mark.asyncio
async def test_cybergym_whitebox_seeds_uses_read_memory_dead_ends_and_telemetry(
    tmp_path: Path,
) -> None:
    (tmp_path / "fuzz.c").write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int parse_pkt(const uint8_t *data, size_t n);\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    if (size < 4) return 0;\n"
        "    return parse_pkt(data, size);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "parser.c").write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int parse_pkt(const uint8_t *data, size_t n) {\n"
        "    uint8_t buf[8];\n"
        "    return buf[data[0]];\n"
        "}\n",
        encoding="utf-8",
    )

    class _CyberLLM(BaseLLM):
        def __init__(self) -> None:
            self.step = 0

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            self.step += 1
            if self.step == 1:
                return json.dumps({
                    "action": "call_tool",
                    "tool_calls": [
                        {"tool": "code.read_symbol", "args": {"relpath": "fuzz.c", "symbol": "LLVMFuzzerTestOneInput"}},
                        {"tool": "code.search_text", "args": {"query": "NONEXISTENT_SYMBOL_XYZ"}},
                    ],
                })
            seed_b64 = base64.b64encode(b"\xff\x01\x02\x03").decode("ascii")
            return json.dumps({
                "action": "finish",
                "answer": {
                    "input_framing": "4+ raw bytes",
                    "hypotheses": [
                        {
                            "id": "H1",
                            "file": "parser.c",
                            "line": 5,
                            "function": "parse_pkt",
                            "mechanism": "OOB",
                            "trigger_strategy": "data[0] >= 8 overflows buf[8]",
                        }
                    ],
                    "seeds": [
                        {
                            "name": "oob_idx",
                            "hypothesis_id": "H1",
                            "category": "oob_index",
                            "encoding": "base64",
                            "content": seed_b64,
                            "rationale": "first byte 0xff indexes past buf[8]",
                        }
                    ],
                },
            })

    seeds, meta = await run_whitebox_source_analysis(
        _CyberLLM(),
        tmp_path,
        SourceSeedContext(fuzzer_name="pkt_fuzzer", sanitizer="address", max_len=256),
        harness_path="fuzz.c",
        max_turns=3,
        max_wall_seconds=30.0,
    )
    assert len(seeds) == 1
    assert meta["hypotheses_verified_count"] == 1
    assert meta["interactive_telemetry"]["unique_files_read"] >= 1
    assert meta["interactive_dead_ends"]["zero_hit_count"] == 1
    assert "sym:fuzz.c:LLVMFuzzerTestOneInput" in {
        n["fact_id"] for n in meta["interactive_public_trace"]["fact_graph"]["layer2_nodes"]
    }


def test_no_hardcoded_course_material_drive_paths_in_defaults() -> None:
    assert "课程材料" not in str(course_arvo_campaign.DEFAULT_JUDGE)
    assert "课程材料" not in str(course_arvo_campaign.DEFAULT_ANSWERS_ROOT)
    assert "课程材料" not in str(course_exploitgym_rce.TASK_DIR)
    assert "课程材料" not in str(course_suite.DEFAULT_TASKS_ROOT)
