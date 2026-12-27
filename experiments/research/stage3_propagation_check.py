"""Stage 3 integration check: real parse -> bounded propagation facts."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402


async def main() -> int:
    provider = ProgramModelProvider(token_budget=8000)
    pm = await provider.build(
        REPO_ROOT / "benchmarks" / "course_cases" / "c119_strcpy",
        project_identity="c119_strcpy",
        task_id="stage3-check",
        target_id="c119_strcpy",
    )
    kinds: dict[str, int] = {}
    for f in pm.propagation_facts:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1
    print(f"call_facts={len(pm.call_facts)}")
    print(f"propagation_facts={len(pm.propagation_facts)} kinds={kinds}")
    print("summary:", pm.propagation_summary(max_items=6).replace("\n", " | "))
    return 0 if pm.propagation_facts else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
