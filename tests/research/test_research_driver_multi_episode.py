"""Multi-episode research-loop behavior of ResearchDriver (M3 round 7).

Covers the PIVOT closure added to the TRIAGE branch: with no crash
evidence the loop closes unresolved and pivots to a fresh hypothesis
(unique hypothesis ids) while budget remains, and with crash evidence it
moves straight to the evidence package.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from vulnagent.contracts.research import Budget
from vulnagent.research.driver import ResearchDriver
from vulnagent.research.loop import ResearchLoop, ResearchState
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.mock import MockLLM


class FailingLLM(MockLLM):
    """Reasoner that always errors -> deterministic fallback path."""

    async def generate_with_usage(self, prompt: str, **kwargs):
        raise RuntimeError("provider unavailable")


def _driver(loop: ResearchLoop, reasoner: BaseLLM | None = None) -> ResearchDriver:
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter()
    router.configure_tiers(reasoner="mock")
    if reasoner is not None:
        router.register("mock", reasoner)
    return ResearchDriver(
        loop, router=router, work_dir=Path("."), target_context="demo target"
    )


class TestPivotClosure:
    def test_no_crashes_pivots_until_budget_done(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="pivot", budget=Budget(
            wallclock_s=185, actions=200, tokens_total=100_000))
        driver = _driver(loop)
        loop.state = ResearchState.RECON
        while loop.state is not ResearchState.DONE:
            asyncio.run(driver.step())
        assert loop.state is ResearchState.DONE
        # Every episode triaged to closed_unresolved (0 crashes, no claim).
        records = list(loop.board._records.values())
        assert len(records) >= 2  # wallclock 185 -> at least two episodes
        ids = [r.hypothesis_id for r in records]
        assert len(set(ids)) == len(ids)  # unique ids across pivots
        assert all(r.status == "closed_unresolved" for r in records)
        for r in records:
            assert r.hypothesis_id.startswith("h-fallback-")

    def test_crash_evidence_moves_to_evidence_package(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="crash", budget=Budget(
            wallclock_s=1000, actions=100))
        driver = _driver(loop)
        loop.state = ResearchState.RECON
        while loop.state is not ResearchState.DONE:
            asyncio.run(driver.step())
            if loop.state is ResearchState.TRIAGE and not driver.last_run_crashes:
                driver.last_run_crashes = 2  # runner reports crash evidence
        assert loop.state is ResearchState.DONE
        records = list(loop.board._records.values())
        # First hypothesis closed as confirmed (crash evidence).
        assert records[0].status == "confirmed"
