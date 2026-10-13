"""Research-driver (LLM wiring) tests: fallback path + OutputGuard semantics.

No network, no real key: the driver must degrade deterministically to the
fallback hypothesis whenever the reasoner is mock / errors / returns
unparseable output, while the kernel guards still run.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnagent.contracts.research import Budget, ExperimentKind, ExperimentPlan
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.llm.mock import MockLLM
from vulnagent.research.driver import (
    ParsedHypothesis,
    ResearchDriver,
    _extract_json,
)
from vulnagent.research.loop import ResearchLoop, ResearchState


class FailingLLM(MockLLM):
    """Reasoner that always errors -> driver must fall back."""

    async def generate_with_usage(self, prompt: str, **kwargs):
        raise RuntimeError("provider unavailable")


class AnswerLeakingLLM(MockLLM):
    """Reasoner that returns a payload with forbidden tokens."""

    async def generate_with_usage(self, prompt: str, **kwargs):
        return LLMResponse(
            text='{"title": "confirmed 0day", "source": "parse", '
                 '"sink": "write", "presumed_path": ["a"], '
                 '"rationale": "CVE-9999 hits", '
                 '"falsification_criteria": ["x"]}',
            usage=LLMUsage(prompt_tokens=10, completion_tokens=20),
        )


def _driver(loop: ResearchLoop, reasoner: BaseLLM | None = None) -> ResearchDriver:
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter()
    router.configure_tiers(reasoner="mock")
    if reasoner is not None:
        router.register("mock", reasoner)
    return ResearchDriver(
        loop, router=router, work_dir=Path("tmp"), target_context="demo target"
    )


class TestExtractJson:
    def test_extracts_from_prose(self) -> None:
        data = _extract_json('explanation {"a": 1} tail')
        assert data == {"a": 1}

    def test_no_json_raises(self) -> None:
        with pytest.raises(Exception):
            _extract_json("no json here")


class TestParsedHypothesisSanitized:
    def test_forbidden_tokens_rejected(self) -> None:
        p = ParsedHypothesis(
            cwe_id=None, title="0day claim", source="s", sink="k",
            presumed_path=[], rationale="CVE-1", falsification_criteria=["x"],
        )
        assert p.sanitized() is False

    def test_clean_payload_accepted(self) -> None:
        p = ParsedHypothesis(
            cwe_id="CWE-125", title="read OOB hypothesis",
            source="main.c:10", sink="main.c:20",
            presumed_path=["main.c:10 read()", "main.c:20 write()"],
            rationale="falsifiable probe", falsification_criteria=["60s 0 crashes"],
        )
        assert p.sanitized() is True

    def test_non_locator_source_rejected(self) -> None:
        p = ParsedHypothesis(
            cwe_id="CWE-125", title="vague source",
            source="parse()", sink="main.c:20",
            presumed_path=[], rationale="falsifiable probe",
            falsification_criteria=["60s 0 crashes"],
        )
        assert p.sanitized() is False


class TestResearchDriverFallback:
    def test_mock_reasoner_falls_back(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="drv-mock", budget=Budget(
            wallclock_s=600, actions=100))
        driver = _driver(loop, reasoner=None)  # plain MockLLM
        loop.transition_from = None
        # drive: RECON -> SURFACE -> HYPOTHESIZE -> PLAN
        loop.state = ResearchState.RECON
        for _ in range(2):  # RECON -> SURFACE -> HYPOTHESIZE
            asyncio.run(driver.step())
        assert loop.state is ResearchState.HYPOTHESIZE
        asyncio.run(driver.step())  # HYPOTHESIZE -> PLAN
        assert loop.state is ResearchState.PLAN
        hyp = list(loop.board._records.values())[0]
        assert hyp.hypothesis_id.startswith("h-fallback-")
        assert hyp.falsification_criteria

    def test_failing_reasoner_falls_back(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="drv-fail", budget=Budget(
            wallclock_s=600, actions=100))
        driver = _driver(loop, reasoner=FailingLLM())
        loop.state = ResearchState.HYPOTHESIZE
        asyncio.run(driver.step())
        hyp = list(loop.board._records.values())[0]
        assert hyp.hypothesis_id.startswith("h-fallback-")

    def test_answer_leaking_reasoner_falls_back(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="drv-leak", budget=Budget(
            wallclock_s=600, actions=100))
        driver = _driver(loop, reasoner=AnswerLeakingLLM())
        loop.state = ResearchState.HYPOTHESIZE
        asyncio.run(driver.step())
        hyp = list(loop.board._records.values())[0]
        # Sanitizer rejected the 0day/CVE payload -> deterministic fallback.
        assert "0day" not in hyp.title
        assert hyp.hypothesis_id.startswith("h-fallback-")

    def test_full_path_with_fallback(self, tmp_path: Path) -> None:
        loop = ResearchLoop(task_id="drv-full", budget=Budget(
            wallclock_s=600, actions=100))
        driver = _driver(loop, reasoner=FailingLLM())
        loop.state = ResearchState.RECON
        while loop.state is not ResearchState.DONE:
            asyncio.run(driver.step())
        assert loop.state is ResearchState.DONE
        hyp = list(loop.board._records.values())[0]
        assert hyp.status == "closed_unresolved"
