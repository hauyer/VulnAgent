"""Locate which ParsedHypothesis field fails sanitization (live T2)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.research.driver import (  # noqa: E402
    ParsedHypothesis,
    ResearchDriver,
)
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402


async def main() -> None:
    loop = ResearchLoop(task_id="t2-san-diag", budget=None)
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

    notes = await driver._ask_text(
        driver._reasoner(), driver.reasoner_notes_prompt(), max_tokens=8192,
        system_prompt="你是漏洞研究推理器。直接输出最终答案正文，禁止只思考不回答。",
    )
    data = await driver._ask_json(
        driver._default_llm(), driver.lead_hypothesis_prompt(notes)
    )
    parsed = ParsedHypothesis(
        cwe_id=data.get("cwe_id"),
        title=str(data.get("title", "")),
        source=str(data.get("source", "")),
        sink=str(data.get("sink", "")),
        presumed_path=list(data.get("presumed_path", [])),
        rationale=str(data.get("rationale", "")),
        falsification_criteria=[
            str(c) for c in data.get("falsification_criteria", [])
        ],
    )
    from vulnagent.research.driver import _CVE_ID

    blob = f"{parsed.title} {parsed.rationale} {parsed.source} {parsed.sink}"
    print("cve_hit:", bool(_CVE_ID.search(blob)))
    for token in ("CONFIRMED", "exploit", "0day"):
        if token in blob:
            print("token_hit:", token)
    import re
    locator = re.compile(r"^[\w./\\-]+:\d+$")
    print("--- per field ---")
    for label, value in (
        ("title", parsed.title), ("source", parsed.source), ("sink", parsed.sink),
    ):
        print(f"{label}: len={len(value)} repr={value[:130]!r}")
    print("source_locator:", bool(locator.match(parsed.source)))
    print("sink_locator:", bool(locator.match(parsed.sink)))
    for i, p in enumerate(parsed.presumed_path):
        ctrl = any(ord(ch) < 32 for ch in p)
        print(f"path[{i}]: len={len(p)} ctrl={ctrl} repr={p[:150]!r}")
    print("sanitized:", parsed.sanitized())


if __name__ == "__main__":
    asyncio.run(main())
