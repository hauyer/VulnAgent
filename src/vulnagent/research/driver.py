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
    FaultClass,
    FaultObservation,
    HYPOTHESIS_ACCEPTED,
    HYPOTHESIS_CLOSED_UNRESOLVED,
    HYPOTHESIS_ENV_BLOCKED,
    HYPOTHESIS_OBSERVED_FAULT,
    HypothesisRecord,
)
from vulnagent.knowledge.patterns import PatternCardLibrary
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.router import LLMRouter, ModelTier
from vulnagent.research.loop import ResearchLoop, ResearchState
from vulnagent.research.program_model import (
    ProgramMap,
    ProgramModelProvider,
    SymbolRef,
)
from vulnagent.settings import get_settings

_JSON_BLOCK = re.compile(r"\{[\s\S]*\}")
# OutputGuard field charset: Unicode word chars (includes CJK), spaces,
# common punctuation and path-ish symbols; no newlines/control characters.
# Over-permissive earlier ASCII-only charset silently rejected valid
# Chinese hypothesis payloads from the T1 reasoner.
_SAFE_FIELD = re.compile(
    r"^[\w\s\-./()，。；：、（）「」【】《》·%+*<>=!?]{0,160}$"
)
# A real CVE reference is a numbered id; the bare word "CVE" may appear in
# rationale as a prohibition restatement and is not itself an answer leak.
_CVE_ID = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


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
        blob = f"{self.title} {self.rationale} {self.source} {self.sink}"
        if _CVE_ID.search(blob):
            return False
        for token in ("CONFIRMED", "exploit", "0day"):
            if token in blob:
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
        program_map: ProgramMap | None = None,
        program_provider: ProgramModelProvider | None = None,
    ) -> None:
        self.loop = loop
        self.work_dir = work_dir or Path("artifacts/research/work")
        self.run_mode = run_mode  # "simulated" | "container"
        self.target_context = target_context
        self.cards = pattern_cards or PatternCardLibrary()
        # WP1: the Lead sees a versioned program map + bounded source slices
        # (never whole files, never answers). Missing map -> the prompt
        # demands blocked/uncertain instead of invented paths.
        self.program_map = program_map
        self.program_provider = program_provider
        if program_map is not None and program_provider is None:
            provider = ProgramModelProvider(token_budget=8000)
            provider.attach(program_map)
            self.program_provider = provider
        self.router = router or self._default_router()
        self._tokens_spent = 0
        self._last_llm_error = ""
        self._llm_retries = 0
        # Crash count of the most recent RUN episode; set by the runner
        # before TRIAGE. 0 -> triage closes unresolved and pivots while
        # budget remains; >0 -> the observation moves to the evidence
        # package as an UNVERIFIED observation (WP0: crashes > 0 never
        # auto-confirm a hypothesis or a vulnerability).
        self.last_run_crashes = 0
        # WP0: classified outcome of the last RUN (runner fills kind,
        # first_target_frame, build/run identity). If None the driver uses
        # a best-effort UNKNOWN classification from the crash count.
        self.last_observation: FaultObservation | None = None
        # WP0: runner sets True when the environment (build/harness/
        # sanitizer/container) failed so the run cannot produce evidence.
        # The episode then closes as environment_blocked instead of being
        # counted as a zero-finding run.
        self.environment_blocked = False
        # Pattern-card window offset for the next Lead call (each episode
        # rotates the card subset so pivots propose fresh hypotheses).
        self.card_offset = 0

    @staticmethod
    def _default_router() -> LLMRouter:
        from vulnagent.llm.openai_compatible import OpenAICompatibleLLM

        settings = get_settings()
        router = LLMRouter.from_settings(settings)
        router.configure_tiers(
            reasoner=settings.reasoner_provider,
            default="mock",
            local=settings.local_model_provider or None,
        )
        # reasoner_model overrides the provider-default model for the T1
        # tier (settings.reasoner_model is otherwise unused anywhere), and
        # the reasoner needs a longer wall-clock timeout than the default
        # 30s (deepseek-reasoner regularly exceeds 30s on one hypothesis).
        if settings.reasoner_provider not in ("", "mock"):
            try:
                provider = router.get(settings.reasoner_provider)
            except (KeyError, ValueError):
                provider = None
            if isinstance(provider, OpenAICompatibleLLM):
                if settings.reasoner_model:
                    provider.model = settings.reasoner_model
                provider.timeout_seconds = 120.0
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
    async def _ask_json(self, llm: BaseLLM, prompt: str, *, max_tokens: int = 8192) -> dict:
        """One bounded structured ask; usage is charged to the loop budget.

        deepseek-reasoner caps output at 8192 and consumes most of it on
        the reasoning chain before emitting content (800/1600/4096 all
        produced empty content on the long Chinese hypothesis prompt; a
        short prompt succeeded at 4096). The default is therefore the
        reasoner's max (8192), one bounded retry covers intermittence, and
        a second failure propagates to the deterministic fallback.
        """
        from vulnagent.llm.openai_compatible import LLMProviderError

        last_error: Exception | None = None
        for attempt in range(2):
            try:
                response = await llm.generate_with_usage(
                    prompt, max_tokens=max_tokens, temperature=0.0,
                )
                self.loop.charge(tokens=response.usage.total_tokens or 0)
                self._tokens_spent += response.usage.total_tokens or 0
                return _extract_json(response.text)
            except LLMProviderError as exc:
                last_error = exc
                self._llm_retries = attempt + 1
        assert last_error is not None
        raise last_error

    # ---------------------------------------------------- role fillers
    def lead_hypothesis_prompt(self) -> str:
        """Prompt the Lead to propose ONE falsifiable hypothesis (no answers)."""
        # Only 3 cards: the reasoner's reasoning chain grows with prompt
        # length, and a long prompt repeatedly exhausted max_tokens before
        # content was emitted. The window rotates per episode
        # (self.card_offset) so pivots surface fresh hypothesis directions.
        cards = self.cards.all()
        card_hints = "\n".join(
            f"- {c.cwe} {c.name}: {c.input_strategy}"
            for c in cards[self.card_offset:self.card_offset + 3]
        )
        return (
            "你是漏洞研究 Lead。目标上下文（仅构建面，无任何已知答案）：\n"
            f"{self.target_context}\n"
            f"{self._program_map_prompt_block()}\n"
            "候选模式卡（最多选 1 张）：\n"
            f"{card_hints}\n"
            "输出 JSON：{\"title\": str, \"cwe_id\": str, \"source\": str, "
            "\"sink\": str, \"presumed_path\": [str], \"rationale\": str, "
            "\"falsification_criteria\": [str]}\n"
            "要求：falsification_criteria 必须可执行可证伪；source/sink 应指向"
            "程序地图中真实存在的符号（格式 file:line），不得编造；不要引用任何"
            "公开编号；不得声称已确认漏洞；不要写 exploit/0day 字样；"
            "只输出一个 JSON 对象。"
        )

    # ------------------------------------------------------ WP1 helpers
    def _program_map_prompt_block(self, max_tokens: int = 1800) -> str:
        """Bounded, code-aware context for the Lead (dev doc §6.1 / WP1).

        Attaches the versioned map digest plus a few bounded source slices
        (entry files and early symbols only — deterministic, no answers).
        When the map is missing or a symbol cannot be located, the block
        explicitly demands blocked/uncertain instead of invented paths.
        """
        pm = self.program_map
        if pm is None or not pm.snapshot.scanned:
            return (
                "程序地图：unavailable（未解析或缺失）。禁止编造函数路径；"
                "若无法从源码定位 source/sink，rationale 必须注明 uncertain，"
                "falsification_criteria 仍保持可执行可证伪。"
            )
        budget_chars = max_tokens * 4
        chunks: list[str] = [pm.summary_text(max_tokens=400)]
        used = sum(len(c) for c in chunks)
        seen: set[str] = set()

        def add_slice(ref: SymbolRef, window_before: int = 3, window_after: int = 8) -> None:
            nonlocal used
            key = f"{ref.file}:{ref.line_start}"
            if key in seen or used >= budget_chars:
                return
            seen.add(key)
            if self.program_provider is None:
                return
            sl = self.program_provider.slice_symbol(
                ref, window_before=window_before, window_after=window_after
            )
            if sl is None:
                return
            head = (
                f"--- {sl.file_path} 行 {sl.start_line}-{sl.end_line} "
                f"(sha256:{ref.file_hash[:8]}) ---"
            )
            body = sl.text[: max(120, budget_chars - used - len(head))]
            chunks.append(f"{head}\n{body}")
            used += len(head) + len(body)

        for ep in pm.entry_points[:2]:
            rel = str(ep.get("file", ""))
            if not rel or rel in seen:
                continue
            refs = pm.symbols_in_file(rel)
            if refs:
                add_slice(refs[0])
        for ref in pm.symbols[:2]:
            add_slice(ref)
        block = "\n".join(chunks)
        return block[:budget_chars] + (
            "\n... (程序地图预算截断，未读范围见摘要 truncated/unresolved；"
            "不得把不完整地图当完整仓库)" if len(block) > budget_chars else ""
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
        n = len(self.loop.board) + 1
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
            hypothesis_id=f"h-fallback-{n}-{card.cwe.casefold().replace('-', '')}",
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
        self._last_llm_error = ""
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
                hypothesis_id=f"h-lead-{len(self.loop.board) + 1}",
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
        except Exception as exc:  # noqa: BLE001 - any LLM path failure -> fallback
            self._last_llm_error = f"{type(exc).__name__}: {exc}"[:300]
            return self.fallback_hypothesis()

    async def step(self) -> None:
        """One guarded action with LLM payloads where roles require them."""
        s = self.loop.state
        if s is ResearchState.DONE:
            return  # idempotent: runners may over-call after a forced closure

        if s is ResearchState.HYPOTHESIZE:
            hypothesis = await self.hypothesize()
            hypothesis.status = HYPOTHESIS_ACCEPTED  # WP0 lifecycle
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
            # WP0 triage: observations never auto-confirm. Only the
            # Verification layer may write CONFIRMED/REJECTED on public
            # candidates; the board closes the hypothesis with a bounded,
            # honest status instead:
            #   environment blocked  -> environment_blocked (stop, keep log)
            #   crashes > 0          -> observed_fault (unverified, evidence
            #                            package; classification pending)
            #   no crashes + budget  -> closed_unresolved (not_observed;
            #                            no falsification is claimed)
            active_id = (
                list(self.loop.board._records)[-1]
                if self.loop.board._records else "h-lead-1"
            )
            if self.environment_blocked:
                self.loop.board.close(active_id, HYPOTHESIS_ENV_BLOCKED)
                self.loop.journal_entry(
                    active_hypothesis=active_id,
                    last_finding=(
                        "environment_blocked: build/harness/sanitizer/container "
                        "failure prevents evidence; run is not a zero-finding "
                        "outcome"
                    ),
                    next_action="evidence package",
                    why="research driver (environment blocked)",
                )
                next_state = ResearchState.EVIDENCE_PACKAGE
            elif self.last_run_crashes and self.last_run_crashes > 0:
                obs = self.last_observation
                obs_kind = obs.kind.value if obs else FaultClass.UNKNOWN.value
                self.loop.board.close(active_id, HYPOTHESIS_OBSERVED_FAULT)
                self.loop.journal_entry(
                    active_hypothesis=active_id,
                    last_finding=(
                        f"{self.last_run_crashes} unique crash(es) observed "
                        f"(kind={obs_kind}); unverified — classification and "
                        "independent replay/root-cause pending"
                    ),
                    next_action="evidence package",
                    why="research driver (crash observed, not confirmed)",
                )
                next_state = ResearchState.EVIDENCE_PACKAGE
            elif self.loop.budget_exhausted():
                self.loop.board.close(active_id, HYPOTHESIS_CLOSED_UNRESOLVED)
                self.loop.journal_entry(
                    active_hypothesis=active_id,
                    last_finding=(
                        "not_observed: no crash in this run and budget "
                        "exhausted; absence of a crash does not refute the "
                        "hypothesis"
                    ),
                    next_action="evidence package",
                    why="research driver",
                )
                next_state = ResearchState.EVIDENCE_PACKAGE
            else:
                self.loop.board.close(active_id, HYPOTHESIS_CLOSED_UNRESOLVED)
                self.loop.journal_entry(
                    active_hypothesis=active_id,
                    last_finding=(
                        "not_observed: no crash in this run; entry coverage / "
                        "harness health unchecked — pivoting without claiming "
                        "falsification"
                    ),
                    next_action="pivot",
                    why="research driver",
                )
                next_state = ResearchState.PIVOT
            self.loop.require_journal_before_action()
            self.loop.charge(wallclock_s=60, actions=1)
            self.loop.transition(next_state)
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
                    ResearchState.BLOCKED_BUDGET: ResearchState.EVIDENCE_PACKAGE,
                    ResearchState.PIVOT: ResearchState.HYPOTHESIZE,
                }[s]
            )
