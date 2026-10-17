"""Symbol-grounding gate + pre-admission Critic tests (round 2).

Deterministic anti-invention: with a real program map, a Lead hypothesis
whose source/sink resolve to no mapped symbol is rejected to the fallback;
when it resolves, the hypothesis is admitted and carries critic notes.
With no map, the gate is skipped so the honest fallback path still works.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from vulnagent.contracts.research import Budget
from vulnagent.llm.base import LLMResponse, LLMUsage
from vulnagent.llm.mock import MockLLM
from vulnagent.research.driver import ParsedHypothesis, ResearchDriver
from vulnagent.research.loop import ResearchLoop
from vulnagent.research.program_model import (
    ProgramMap,
    RepoSnapshot,
    SymbolRef,
)


class _JsonLLM(MockLLM):
    """Returns one structured hypothesis for notes / json / critic calls."""

    def __init__(self, source: str, sink: str) -> None:
        self._payload = (
            '{"title": "bounded read hypothesis", "cwe_id": "CWE-787", '
            f'"source": "{source}", "sink": "{sink}", '
            '"presumed_path": ["parse", "emit"], '
            '"rationale": "falsifiable probe of a bounded parse path", '
            '"falsification_criteria": ["60s run yields 0 crashes"]}'
        )

    async def generate_with_usage(self, prompt: str, **kwargs):
        return LLMResponse(
            text=self._payload,
            usage=LLMUsage(prompt_tokens=10, completion_tokens=20),
        )


def _driver(llm: MockLLM, program_map: ProgramMap | None) -> ResearchDriver:
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter()
    router.configure_tiers(reasoner="mock", default="mock")
    router.register("mock", llm)
    loop = ResearchLoop(task_id="ground-test", budget=Budget(
        wallclock_s=600, actions=100))
    return ResearchDriver(
        loop, router=router, work_dir=Path("tmp"),
        target_context="demo target", program_map=program_map,
    )


def _map() -> ProgramMap:
    snap = RepoSnapshot(
        snapshot_id="snap-test", project_identity="t", commit="",
        target_dir=".", scanned=True,
    )
    sym = SymbolRef(
        name="parse", qualified_name="parse", kind="function",
        file="src/parser.c", line_start=100, line_end=120, file_hash="x",
    )
    return ProgramMap(snapshot=snap, symbols=(sym,))


def _parsed(source: str, sink: str) -> ParsedHypothesis:
    return ParsedHypothesis(
        cwe_id="CWE-787", title="bounded read hypothesis",
        source=source, sink=sink, presumed_path=["parse", "emit"],
        rationale="falsifiable probe",
        falsification_criteria=["60s run yields 0 crashes"],
    )


class TestGroundingGate:
    def test_no_map_skips_gate(self) -> None:
        driver = _driver(_JsonLLM("x.c:1", "x.c:2"), None)
        ok, note = driver.grounding(_parsed("x.c:1", "x.c:2"))
        assert ok is True
        assert "skipped" in note

    def test_locator_resolves_to_symbol(self) -> None:
        driver = _driver(_JsonLLM("x", "x"), _map())
        assert driver._locator_resolves("src/parser.c:105") is True
        assert driver._locator_resolves("src/parser.c:99") is True  # ±3
        assert driver._locator_resolves("src/parser.c:300") is False
        assert driver._locator_resolves("src/other.c:105") is False

    def test_grounded_when_at_least_one_resolves(self) -> None:
        driver = _driver(_JsonLLM("x", "x"), _map())
        ok, _ = driver.grounding(_parsed("src/parser.c:110", "src/other.c:9"))
        assert ok is True

    def test_rejected_when_neither_resolves(self) -> None:
        driver = _driver(_JsonLLM("x", "x"), _map())
        ok, note = driver.grounding(_parsed("src/other.c:5", "src/other.c:9"))
        assert ok is False
        assert "invented" in note


class TestHypothesizeWithMap:
    def test_grounded_hypothesis_admitted_with_critic(self) -> None:
        driver = _driver(
            _JsonLLM("src/parser.c:105", "src/parser.c:115"), _map()
        )
        rec = asyncio.run(driver.hypothesize())
        assert rec.hypothesis_id.startswith("h-lead-")
        # grounding + critic notes were attached to the board record.
        assert any("grounded" in n for n in rec.critic_notes)

    def test_invented_hypothesis_falls_back(self) -> None:
        driver = _driver(
            _JsonLLM("src/ghost.c:5", "src/ghost.c:9"), _map()
        )
        rec = asyncio.run(driver.hypothesize())
        assert rec.hypothesis_id.startswith("h-fallback-")


class TestDriverInputFeedback:
    def test_first_input_is_planned(self) -> None:
        from vulnagent.research.input_recipe import (
            InputRecipe, capacity_boundaries,
        )
        driver = _driver(_JsonLLM("x", "x"), _map())
        recipe = InputRecipe(recipe_id="r", length_partitions=(15, 16, 17))
        decision = driver.plan_next_input(
            recipe, None, lengths=capacity_boundaries(16)
        )
        assert decision.mode == "planned_sequence"

    def test_next_input_feedback_driven(self) -> None:
        from vulnagent.research.input_recipe import (
            InputRecipe, Observation, capacity_boundaries,
        )
        driver = _driver(_JsonLLM("x", "x"), _map())
        recipe = InputRecipe(recipe_id="r", length_partitions=(15, 16, 17))
        prior = Observation(
            input_hash="h1", callsite_reached=True, predicate=False,
            coverage_delta=5,
        )
        decision = driver.plan_next_input(
            recipe, prior, lengths=capacity_boundaries(16)
        )
        assert decision.mode == "feedback_driven"
        assert decision.length == 16
        assert decision.parent_hash == "h1"
