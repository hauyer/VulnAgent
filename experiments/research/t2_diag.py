"""Diagnose T2 JSON truncation: print raw length and tail."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.research.driver import ResearchDriver  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402


async def main() -> None:
    loop = ResearchLoop(task_id="t2-diag", budget=None)
    loop.state = ResearchState.HYPOTHESIZE
    driver = ResearchDriver(
        loop, work_dir=REPO / "artifacts" / "t2-diag",
        target_context="target=lifecycle bench sanitizer-build",
    )
    provider = ProgramModelProvider(token_budget=2000)
    pm = await provider.build(
        REPO / "benchmarks" / "lifecycle",
        project_identity="lifecycle-bench", commit="local", target_id="lifecycle",
    )
    driver.program_map = pm
    driver.program_provider = provider

    # canned notes (deterministic, no second LLM call)
    notes = (
        "越界读 | parse_header(oob_001_vulnerable.c:18) | payload=total-len 未校验 "
        "hdr 可读长度 | ASan 短 hdr+len<=total 应报 heap-buffer-overflow read。\n"
        "释放后使用 | buffer_free(uaf_001_vulnerable.c:21) | 释放后未清空指针 | "
        "ASan 释放后读 b->data 应报 use-after-free。"
    )
    prompt = driver.lead_hypothesis_prompt(notes)
    t2 = driver._default_llm()
    resp = await t2.generate_with_usage(prompt, max_tokens=8192, temperature=0.0)
    raw = resp.text or ""
    print("T2 raw length:", len(raw))
    print("T2 tail (last 400):", repr(raw[-400:]))
    print("has_closing_brace:", raw.rstrip().endswith("}"))


if __name__ == "__main__":
    asyncio.run(main())
