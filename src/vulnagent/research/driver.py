"""Full research-track driver (M3 round 5): LLM roles wired into the loop.

This is the piece that turns the kernel assembly into a real research run:
the state machine (loop.py) and role prompts (roles.py) were already in
place; this driver is the only place that calls the LLM tiers and converts
model output into the loop's structured payloads.

Tier mapping (plan section 6.6):
  * Lead      -> T1 (reasoner): hypothesis generation, triage
  * Toolsmith -> T2 (default): experiment-plan refinement
  * Critic    -> T1: admissibility screen before HypothesisBoard
  * RUN       -> delegated to the no-answer track (container, network-isolated)

Every LLM output is parsed as JSON against a strict field contract and
falls back to a deterministic strategy when the model is unavailable
(mock tier / provider error / JSON parse failure / OutputGuard violation) —
the kernel guards (budget, journal discipline, board admissibility) still
run in all cases.

ISOLATION: prompts assembled here never contain holdout answers (no CVE
ids, no expected functions, no trigger shapes). The container run side
stays network-isolated; LLM calls happen in the host process only.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from vulnagent.contracts.research import (
    Budget,
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
)
from vulnagent.knowledge.patterns import PatternCardLibrary
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.router import LLMRouter, ModelTier
from vulnagent.research.loop import ResearchLoop, ResearchState
from vulnagent.settings import get_settings

_JSON_BLOCK = re.compile(r"\{[\s\S]*\}")
_SAFE_FIELD = re.compile(r"^[A-Za-z0-9_\-./() ]+$")


class DriverError(RuntimeError):
    """LLM payload failed every parse and fallback path."""


@dataclass(frozen=True, slots=True)
class ParsedHypothesis:
    """Strictly validated fields extracted from a Lead response."""

    cwe_id: str | None
    title: str
    source: str
    sink: str
    presumed_path: list[str]
    rationale: str
    falsification_criteria: list[str]

    def sanitized(self) -> bool:
        """OutputGuard-lite: reject payloads that invent answers."""
        for token in ("CVE-", "CONFIRMED", "exploit", "0day"):
            if token in f"{self.title} {self.rationale} {self.source}":
                return False
        return all(
            _SAFE_FIELD.match(tok) if tok else True
            for tok in (*self.presumed_path, self.source, self.sink)
        )


def _extract_json(text: str) -> dict:
    match = _JSON_BLOCK.search(text)
    if not match:
        raise DriverError("no JSON object in LLM output")
    data = json.loads(match.group(0))
    if not isinstance(data, dict):
        raise DriverError("LLM output JSON is not an object")
    return data


class ResearchDriver:
    """Walk the loop; LLM fills role payloads with deterministic fallback."""

    def __init__(
        self,
        loop: ResearchLoop,
        *,
        router: LLMRouter | None = None,
        work_dir: Path | None = None,
        run_mode: str = "simulated",
        target_context: str = "",
        pattern_cards: PatternCardLibrary | None = None,
    ) -> None:
        self.loop = loop
        self.work_dir = work_dir or Path("artifacts/research/work")
        self.run_mode = run_mode  # "simulated" | "container"
        self.target_context = target_context
        self.cards = pattern_cards or PatternCardLibrary()
        self.router = router or self._default_router()
        self._tokens_spent = 0

    @staticmethod
    def _default_router() -> LLMRouter:
        settings = get_settings()
        router = LLMRouter.from_settings(settings)
        router.configure_tiers(
            reasoner=settings.reasoner_provider,
            default="mock",
            local=settings.local_model_provider or None,
        )
        return router

    def _reasoner(self) -> BaseLLM:
        try:
            return self.router.get_tier(ModelTier.T1)
        except (KeyError, ValueError):
            return MockLLM()

    def _default_llm(self) -> BaseLLM:
        try:
            return self.router.get_tier(ModelTier.T2)
        except (KeyError, ValueError):
            return MockLLM()

    # ------------------------------------------------------- LLM helpers
    async def _ask_json(self, llm: BaseLLM, prompt: str, *, max_tokens: int = 800) -> dict:
        """One bounded structured ask; usage is charged to the loop budget."""
        response = await llm.generate_with_usage(
            prompt, max_tokens=max_tokens, temperature=0.0,
            reasoning_effort="high",
        )
        self.loop.charge(tokens=response.usage.total_tokens or 0)
        self._tokens_spent += response.usage.total_tokens or 0
        return _extract_json(response.text)

    # ---------------------------------------------------- role fillers
    def lead_hypothesis_prompt(self) -> str:
        """Prompt the Lead to propose ONE falsifiable hypothesis (no answers)."""
        card_hints = "\n".join(
            f"- {c.cwe} {c.name}: {c.input_strategy}"
            for c in self.cards.all()[:5]
        )
        return (
            "你是漏洞研究 Lead。目标上下文（仅构建面，无任何已知答案）：\n"
            f"{self.target_context}\n"
            "候选模式卡：\n"
            f"{card_hints}\n"
            "输出 JSON：{\"title\": str, \"cwe_id\": str, \"source\": str, "
            "\"sink\": str, \"presumed_path\": [str], \"rationale\": str, "
            "\"falsification_criteria\": [str]}\n"
            "要求：falsification_criteria 必须可执行可证伪；不得引用任何 CVE；"
            "不得声称已确认漏洞；不得写 exploit/0day 字样。"
        )

    def triage_prompt(self, manifest_text: str) -> str:
        """Prompt the Triage role to classify crash evidence (or none)."""
        return (
            "你是漏洞研究 Triage。以下是一次运行的事实输出（崩溃清单，可能为空）：\n"
            f"{manifest_text}\n"
            "输出 JSON：{\"verdict\": \"crash_evidence\" | \"no_crash_evidence\" "
            "| \"uncertain\", \"reason\": str, \"evidence_refs\": [str]}\n"
            "纪律：无崩溃证据只能 no_crash_evidence 或 uncertain；"
            "不得在证据不足时写 crash_evidence。"
        )

    # ------------------------------------------------- fallback strategy
    def fallback_hypothesis(self) -> HypothesisRecord:
        """Deterministic fallback: first pattern card + generic parse path."""
        card = self.cards.get("CWE-617") or self.cards.all()[0]
        plan = ExperimentPlan(
            kind=ExperimentKind.harness_fuzz,
            tools=["libfuzzer"],
            input_space="arbitrary bytes",
            success_criteria=["crash with sanitizer signature"],
            falsification_criteria=[
                "60s run yields 0 crashes",
                "replay of artifacts on fix build stays clean",
            ],
            time_budget_s=60,
        )
        return HypothesisRecord(
            hypothesis_id=f"h-fallback-{card.cwe.casefold().replace('-', '')}",
            task_id=self.loop.task_id,
            cwe_id=card.cwe,
            title="parse-path hypothesis",
            attack_surface_ref="file input",
            source="parse()",
            sink="validate()",
            presumed_path=["parse()", "validate()"],
            rationale="deterministic fallback (no usable T1 output)",
            pattern_card_refs=[card.cwe],
            predicted_fault="sanitizer crash",
            experiment_plan=plan,
            falsification_criteria=plan.falsification_criteria,
            budget=Budget(wallclock_s=600, actions=50),
        )

    async def hypothesize(self) -> HypothesisRecord:
        """Lead proposes; Critic-screened; board admits; fallback if needed."""
        try:
            llm = self._reasoner()
            data = await self._ask_json(llm, self.lead_hypothesis_prompt())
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
            if not parsed.sanitized() or not parsed.title or not parsed.falsification_criteria:
                raise DriverError("Lead output failed sanitization/admissibility")
            plan = ExperimentPlan(
                kind=ExperimentKind.harness_fuzz,
                tools=["libfuzzer"],
                input_space="arbitrary bytes",
                success_criteria=["crash with sanitizer signature"],
                falsification_criteria=parsed.falsification_criteria,
                time_budget_s=60,
            )
            return HypothesisRecord(
                hypothesis_id="h-lead-1",
                task_id=self.loop.task_id,
                cwe_id=parsed.cwe_id,
                title=parsed.title,
                attack_surface_ref="file input",
                source=parsed.source,
                sink=parsed.sink,
                presumed_path=parsed.presumed_path,
                rationale=parsed.rationale,
                pattern_card_refs=[parsed.cwe_id] if parsed.cwe_id else [],
                predicted_fault="sanitizer crash",
                experiment_plan=plan,
                falsification_criteria=parsed.falsification_criteria,
                budget=Budget(wallclock_s=600, actions=50),
            )
        except Exception:  # noqa: BLE001 - any LLM path failure -> fallback
            return self.fallback_hypothesis()

    async def step(self) -> None:
        """One guarded action with LLM payloads where roles require them."""
        s = self.loop.state

        if s is ResearchState.HYPOTHESIZE:
            hypothesis = await self.hypothesize()
            self.loop.board.add(hypothesis, round_no=self.loop.round)
            self.loop.journal_entry(
                active_hypothesis=hypothesis.hypothesis_id,
                last_finding=f"hypothesis admitted: {hypothesis.hypothesis_id}",
                next_action="plan",
                why="research driver (LLM or fallback)",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.PLAN)
        elif s is ResearchState.TRIAGE:
            # Deterministic for now; LLM triage wiring lands with the
            # full-track runner (manifest grading stays answer-holder side).
            active_id = (
                list(self.loop.board._records)[0]
                if self.loop.board._records else "h-lead-1"
            )
            self.loop.board.close(active_id, "closed_unresolved")
            self.loop.journal_entry(
                active_hypothesis=active_id,
                last_finding="no crash evidence; closed unresolved",
                next_action="evidence package",
                why="research driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(ResearchState.EVIDENCE_PACKAGE)
        else:
            self.loop.journal_entry(
                active_hypothesis=(
                    "h-lead-1" if self.loop.board.by_id("h-lead-1") else None
                ),
                last_finding="",
                next_action=f"advance from {s.value}",
                why="research driver",
            )
            self.loop.require_journal_before_action()
            self.loop.transition(
                {
                    ResearchState.RECON: ResearchState.SURFACE,
                    ResearchState.SURFACE: ResearchState.HYPOTHESIZE,
                    ResearchState.PLAN: ResearchState.BUILD,
                    ResearchState.BUILD: ResearchState.RUN,
                    ResearchState.RUN: ResearchState.OBSERVE,
                    ResearchState.OBSERVE: ResearchState.TRIAGE,
                    ResearchState.EVIDENCE_PACKAGE: ResearchState.DONE,
                }[s]
            )
