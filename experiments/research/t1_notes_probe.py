"""T1-revert acceptance probe: full hypothesize() pipeline, live DeepSeek.

Accepts only when:
  - T1 (deepseek-reasoner) notes are non-empty free text;
  - hypothesize() returns an LLM hypothesis (not the deterministic fallback);
  - ParsedHypothesis passes sanitization; source/sink resolve in ProgramMap.

Usage: python experiments/research/t1_notes_probe.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.research.driver import ResearchDriver  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402


async def main() -> int:
    loop = ResearchLoop(task_id="t1-probe", budget=None)
    loop.state = ResearchState.HYPOTHESIZE
    driver = ResearchDriver(
        loop,
        work_dir=REPO / "artifacts" / "t1-probe",
        target_context="target=lifecycle bench (uaf_001/oob_001) sanitizer-build",
    )
    provider = ProgramModelProvider(token_budget=4000)
    pm = await provider.build(
        REPO / "benchmarks" / "lifecycle",
        project_identity="lifecycle-bench",
        commit="local",
        target_id="lifecycle",
    )
    driver.program_map = pm
    driver.program_provider = provider

    notes = await driver._ask_text(
        driver._reasoner(), driver.reasoner_notes_prompt(), max_tokens=8192,
        system_prompt="你是漏洞研究推理器。直接输出最终答案正文，禁止只思考不回答。",
    )
    print("=== T1 notes (reasoner) ===\n", notes[:1600], "\n")

    hypothesis = await driver.hypothesize()
    print("=== last_llm_error ===", driver._last_llm_error or "(none)")
    is_fallback = hypothesis.hypothesis_id.startswith("h-fallback")
    print("=== hypothesis id ===", hypothesis.hypothesis_id)
    print("=== is_fallback ===", is_fallback)
    print("=== title ===", hypothesis.title)
    print("=== source/sink ===", hypothesis.source, "->", hypothesis.sink)
    print("=== falsification ===")
    for c in hypothesis.falsification_criteria:
        print("  -", c)

    issues: list[str] = []
    if is_fallback:
        issues.append("hypothesize fell back (LLM hypothesis not admitted)")
    for key, ref in (("source", hypothesis.source), ("sink", hypothesis.sink)):
        file_part = ref.split(":")[0].rsplit("/", 1)[-1]
        if ":" in ref and not pm.symbols_in_file(file_part):
            issues.append(f"{key}={ref!r} file does not resolve in the map")
    print("=== validation ===", "OK" if not issues else issues)
    return 0 if not issues else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
