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

_JSON_BLOCK: re.Pattern[str] | None = None  # replaced by _extract_json scan
# A real CVE reference is a numbered id; the bare word "CVE" may appear in
# rationale as a prohibition restatement and is not itself an answer leak.
_CVE_ID = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
# A file:line locator the Lead emits for source/sink, e.g.
# "src/parse.c:120" or "parse.c:42 read()".
_LOCATOR_RE = re.compile(r"^\s*(?P<file>.+?):(?P<line>\d+)(?:\s|$)")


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
        """OutputGuard-lite: reject payloads that invent answers.

        Blob check covers every field (incl. presumed_path) against answer
        leaks; source/sink must be strict ``file:line`` locators; path items
        are bounded printable text (no control characters). A permissive
        charset whitelist proved too brittle against CJK code-referencing
        sentences from the T1/T2 pipeline (brackets, colons, math symbols).
        """
        blob = " ".join(
            [
                self.title,
                self.rationale,
                self.source,
                self.sink,
                *self.presumed_path,
            ]
        )
        if _CVE_ID.search(blob):
            return False
        for token in ("CONFIRMED", "exploit", "0day"):
            if token in blob:
                return False
        # source/sink: path:line (optionally followed by a function-name
        # annotation the model tends to append); anti-invention relies on
        # the later "must resolve in ProgramMap" gate, not on the regex.
        locator = re.compile(r"^.+:\d+(\s+\S+)*$")
        if not (
            len(self.source) <= 200
            and len(self.sink) <= 200
            and locator.match(self.source)
            and locator.match(self.sink)
        ):
            return False
        return all(
            len(p) <= 200 and not any(ord(ch) < 32 for ch in p)
            for p in self.presumed_path
        )


def _extract_json(text: str) -> dict:
    """Locate the outermost balanced JSON object in LLM output.

    Greedy ``{...}`` can swallow trailing prose; a balanced-brace scan from
    the first ``{`` finds the true outermost object even when the model
    appends explanations (or a Markdown fence) after the JSON.
    """
    start = text.find("{")
    if start < 0:
        raise DriverError("no JSON object in LLM output")
    depth = 0
    in_string = False
    escape = False
    end = -1
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end < 0:
        raise DriverError("unbalanced JSON object in LLM output")
    data = json.loads(text[start:end + 1])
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

        # T1 and T2 must be independent adapter instances when they share a
        # provider but need different models. Mutating the single registered
        # instance's model previously clobbered the T2 standard tier: with
        # REASONER_PROVIDER==LLM_PROVIDER, T2 also called deepseek-reasoner
        # (unstable JSON) instead of the standard chat model. Pin a dedicated
        # reasoner instance under a distinct alias so T2 keeps its default
        # model. reasoner_model is the only place that overrides a model.
        reasoner_name = settings.reasoner_provider
        if reasoner_name not in ("", "mock") and settings.reasoner_model:
            try:
                base = router.get(reasoner_name)
            except (KeyError, ValueError):
                base = None
            if (
                isinstance(base, OpenAICompatibleLLM)
                and base.model != settings.reasoner_model
            ):
                alias = f"{reasoner_name}-reasoner"
                router.register(
                    alias,
                    base.with_model(settings.reasoner_model, timeout_seconds=120.0),
                )
                reasoner_name = alias

        router.configure_tiers(
            reasoner=reasoner_name,
            default=settings.llm_provider or "mock",
            local=settings.local_model_provider or None,
        )
        # The reasoner and the standard tier both need a longer wall-clock
        # timeout than the default 30s (deepseek-reasoner regularly exceeds
        # 30s on one hypothesis). The reasoner alias is already pinned at 120.
        for provider_name in (reasoner_name, settings.llm_provider):
            if provider_name in ("", "mock"):
                continue
            try:
                provider = router.get(provider_name)
            except (KeyError, ValueError):
                continue
            if isinstance(provider, OpenAICompatibleLLM):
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

        WP5 T1-revert (dev doc §7.1): the reasoner tier now produces free
        text notes (never JSON — reasoner JSON output is what emptied
        content), and the standard tier structures them into JSON.
        """
        from vulnagent.llm.openai_compatible import LLMProviderError, OpenAICompatibleLLM

        last_error: Exception | None = None
        for attempt in range(2):
            try:
                options: dict[str, object] = {
                    "max_tokens": max_tokens,
                    "temperature": 0.0,
                }
                if isinstance(llm, OpenAICompatibleLLM):
                    # deepseek-chat / glm / kimi support strict json mode,
                    # which removes Markdown fences and trailing prose.
                    options["response_format"] = {"type": "json_object"}
                    # T2 is a *structuring* tier: it maps T1 notes into the
                    # hypothesis JSON, it must not reason. A reasoning-capable
                    # standard model (e.g. deepseek-v4-flash) otherwise spends
                    # the entire token budget on reasoning_tokens and returns
                    # finish_reason=length with EMPTY content (observed:
                    # 16000 reasoning tokens, 0 content) -> JSON parse failure.
                    # Disabling thinking emits the JSON directly (105 tokens).
                    if not getattr(llm, "omit_thinking", False):
                        options["thinking"] = {"type": "disabled"}
                response = await llm.generate_with_usage(prompt, **options)
                self.loop.charge(tokens=response.usage.total_tokens or 0)
                self._tokens_spent += response.usage.total_tokens or 0
                return _extract_json(response.text)
            except (LLMProviderError, DriverError) as exc:
                last_error = exc
                self._llm_retries = attempt + 1
        assert last_error is not None
        raise last_error

    async def _ask_text(
        self,
        llm: BaseLLM,
        prompt: str,
        *,
        max_tokens: int = 8192,
        system_prompt: str | None = None,
    ) -> str:
        """Bounded free-text ask (T1 reasoning notes). Empty content raises.

        max_tokens must stay at the reasoner's ceiling (8192): probing
        (2026-10-13) showed 4096 yields empty content while 8192 plus an
        explicit 'answer directly' system prompt reliably returns notes.
        """
        from vulnagent.llm.openai_compatible import LLMProviderError

        last_error: Exception | None = None
        for attempt in range(2):
            try:
                response = await llm.generate_with_usage(
                    prompt,
                    max_tokens=max_tokens,
                    temperature=0.0,
                    system_prompt=system_prompt,
                )
                self.loop.charge(tokens=response.usage.total_tokens or 0)
                self._tokens_spent += response.usage.total_tokens or 0
                text = (response.text or "").strip()
                if text:
                    return text
                raise LLMProviderError("T1 returned empty content")
            except LLMProviderError as exc:
                last_error = exc
                self._llm_retries = attempt + 1
        assert last_error is not None
        raise last_error

    # ---------------------------------------------------- role fillers
    def reasoner_notes_prompt(self) -> str:
        """T1 reasoning-notes ask: FREE TEXT only (no JSON, no answers).

        Short on purpose: a long prompt made the reasoner burn its budget
        on the reasoning chain and emit empty content; a short one reliably
        returns notes. The standard tier structures these notes into the
        hypothesis JSON afterwards.
        """
        return (
            "你是漏洞研究推理器。目标上下文（仅构建面，无已知答案）：\n"
            f"{self.target_context}\n"
            f"{self._program_map_prompt_block(max_tokens=900)}\n"
            "列出 3 个最值得动态验证的风险点。每条只写一行："
            "风险点 | 可疑函数(file:line) | 一句话理由 | 一个可证伪观察。"
            "不要 JSON，不要引用公开编号，不要写 0day/exploit。"
        )

    def lead_hypothesis_prompt(self, notes: str | None = None) -> str:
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
        notes_block = ""
        if notes and notes.strip():
            notes_block = (
                "研究笔记（推理模型产出，仅线索，须对照源码核实）：\n"
                f"{notes.strip()[:1200]}\n"
            )
        return (
            "你是漏洞研究 Lead。目标上下文（仅构建面，无任何已知答案）：\n"
            f"{self.target_context}\n"
            f"{self._program_map_prompt_block()}\n"
            f"{notes_block}"
            "候选模式卡（最多选 1 张）：\n"
            f"{card_hints}\n"
            "输出 JSON：{\"title\": str, \"cwe_id\": str, \"source\": str, "
            "\"sink\": str, \"presumed_path\": [str], \"rationale\": str, "
            "\"falsification_criteria\": [str]}\n"
            "要求：falsification_criteria 必须可执行可证伪；source/sink 只写"
            "仓库相对路径加行号（如 benchmarks/lifecycle/oob_001_vulnerable.c:18，"
            "不要附加函数名或绝对路径），必须对应程序地图真实符号；"
            "不得编造；不要引用任何公开编号；不得声称已确认漏洞；"
            "不要写 exploit/0day 字样；只输出一个 JSON 对象。"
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
        # Stage 3: bounded propagation leads (parameter origins, assignment
        # flows, length relations, lifecycle adjacency). Explicitly leads,
        # not taint paths.
        if pm.propagation_facts:
            chunks.append(pm.propagation_summary(max_items=8))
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

    # ------------------------------------------- WP1 symbol grounding gate
    def _parse_locator(self, locator: str) -> tuple[str, int] | None:
        match = _LOCATOR_RE.match(locator.strip())
        if not match:
            return None
        return match.group("file").strip(), int(match.group("line"))

    def _locator_resolves(self, locator: str) -> bool:
        """True if a file:line locator lands on a mapped symbol (±3 lines)."""
        pm = self.program_map
        if pm is None or not pm.snapshot.scanned:
            return False
        parsed = self._parse_locator(locator)
        if parsed is None:
            return False
        file_part, line = parsed
        norm = file_part.replace("\\", "/").strip().casefold()
        base = Path(file_part).name.casefold()
        for ref in pm.symbols:
            same_file = (
                ref.file.casefold().endswith(norm)
                or Path(ref.file).name.casefold() == base
            )
            if not same_file:
                continue
            if ref.line_start - 3 <= line <= ref.line_end + 3:
                return True
        return False

    def grounding(self, parsed: ParsedHypothesis) -> tuple[bool, str]:
        """Deterministic anti-invention gate.

        When a real program map is present, at least one of source/sink must
        land on a mapped symbol; otherwise the model invented locations and
        the hypothesis is rejected to the deterministic fallback. When the
        map is unavailable (None / not scanned) the gate is skipped so the
        honest mock/no-source fallback path still works.
        """
        pm = self.program_map
        if pm is None or not pm.snapshot.scanned:
            return True, "program_map unavailable; symbol grounding skipped"
        src_ok = self._locator_resolves(parsed.source)
        sink_ok = self._locator_resolves(parsed.sink)
        if src_ok or sink_ok:
            return (
                True,
                f"grounded: source={'yes' if src_ok else 'no'} "
                f"sink={'yes' if sink_ok else 'no'}",
            )
        return (
            False,
            "neither source nor sink resolves to a mapped symbol "
            "(locations possibly invented)",
        )

    # ------------------------------------------------------- WP1 Critic
    def critic_prompt(self, parsed: ParsedHypothesis,
                      grounding_note: str) -> str:
        """T1 admissibility screen, run AFTER the hypothesis is structured.

        Advisory only: the deterministic gates (sanitization, grounding,
        falsifiability) decide admissibility; the Critic supplies short
        model_reasoning_summary-grade notes recorded on the board.
        """
        criteria = "; ".join(parsed.falsification_criteria[:3])
        return (
            "你是漏洞研究 Critic。候选假设入板前做可采纳性核查，仅依据结构化"
            "候选与接地说明，输出 1-3 行中文短评：(1) 是否可执行可证伪；"
            "(2) source/sink 是否真实接地；(3) 是否有明显编造。"
            "不得确认漏洞，不得写 0day/exploit/公开编号。\n"
            f"候选：title={parsed.title} cwe_id={parsed.cwe_id or '?'}\n"
            f"source={parsed.source} sink={parsed.sink}\n"
            f"接地：{grounding_note}\n"
            f"可证伪准则：{criteria}\n"
        )

    async def critic_review(
        self, parsed: ParsedHypothesis, grounding_note: str
    ) -> list[str]:
        """Run the T1 critic screen; always non-blocking.

        Any provider error / empty output / mock tier is recorded as a
        'skipped' note and never blocks admission (the deterministic gates
        remain authoritative).
        """
        try:
            reasoner = self._reasoner()
            text = await self._ask_text(
                reasoner,
                self.critic_prompt(parsed, grounding_note),
                max_tokens=2048,
                system_prompt="你是漏洞研究 Critic，直接输出 1-3 行短评，不要只思考。",
            )
            notes = [ln.strip(" -*\t") for ln in text.splitlines() if ln.strip()]
            notes = [ln for ln in notes if ln][:3]
            notes.append(grounding_note)
            return notes
        except Exception as exc:  # noqa: BLE001 - critic is advisory
            return [f"critic skipped ({type(exc).__name__}); {grounding_note}"]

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
            budget=Budget(wallclock_s=600, kernel_actions=50),
        )

    async def hypothesize(self) -> HypothesisRecord:
        """T1 reasoner notes -> T2 structured hypothesis; fallback if either
        tier fails. WP5 T1-revert: the reasoner no longer produces JSON
        directly (that was the empty-content path); it produces short free
        text notes that the standard tier structures into the hypothesis."""
        self._last_llm_error = ""
        try:
            notes = ""
            reasoner = self._reasoner()
            notes = await self._ask_text(
                reasoner,
                self.reasoner_notes_prompt(),
                max_tokens=8192,
                system_prompt="你是漏洞研究推理器。直接输出最终答案正文，禁止只思考不回答。",
            )
            llm = self._default_llm()
            data = await self._ask_json(llm, self.lead_hypothesis_prompt(notes))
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
            # Deterministic anti-invention gate against the program map.
            grounded, grounding_note = self.grounding(parsed)
            if not grounded:
                raise DriverError(
                    "Lead hypothesis failed symbol grounding: " + grounding_note
                )
            # Advisory T1 critic screen before admitting to the board.
            critic_notes = await self.critic_review(parsed, grounding_note)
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
                budget=Budget(wallclock_s=600, kernel_actions=50),
                critic_notes=critic_notes,
            )
        except Exception as exc:  # noqa: BLE001 - any LLM path failure -> fallback
            self._last_llm_error = f"{type(exc).__name__}: {exc}"[:300]
            return self.fallback_hypothesis()

    def plan_next_input(self, recipe, prior_observation, *, lengths):
        """WP4: select the next input from the prior observation.

        This is the driver's input-selection capability (not a standalone
        script): the next input either advances an edge because of a recorded
        observation (feedback-driven) or is the first value of a planned
        partition. The returned decision carries the explicit causal
        justification and the parent input hash.
        """
        from vulnagent.research.input_recipe import select_next_input

        return select_next_input(recipe, prior_observation, lengths=lengths)

    def next_feedback_input(self, recipe, prior_observation, *, lengths):
        """P1-A closed loop: Observation -> Decision -> materialized input.

        Returns ``(data_bytes, provenance, decision)``. The provenance records
        the recipe id, the concrete length, the content hash, the parent input
        hash, and the mode/justification -- so a later episode can prove that
        round N+1's input was caused by round N's observation rather than a
        preselected sequence.
        """
        from vulnagent.research.input_recipe import (
            InputProvenance,
            InputSource,
            hash_bytes,
            materialize,
            select_next_input,
        )

        decision = select_next_input(recipe, prior_observation, lengths=lengths)
        data = materialize(recipe, length=decision.length)
        source = (
            InputSource.PREV_MUTATION
            if decision.mode == "feedback_driven"
            else InputSource.RECIPE
        )
        provenance = InputProvenance(
            source=source,
            content_hash=hash_bytes(data),
            parent_hash=decision.parent_hash,
            generation_params={
                "length": decision.length,
                "mode": decision.mode,
                "justification": decision.justification,
            },
            recipe_id=recipe.recipe_id,
        )
        return data, provenance, decision

    def analyze_crash(
        self, *, stack_frames, target_symbols, fault_signature,
        neighbors=(), access="unknown", controllable_offset=False,
        environment_failure=False,
    ):
        """Frontier-parity: classify -> root-cause -> exploitability.

        Deterministic pipeline inside the main loop. The crash is first
        classified (target/harness/env/unknown), then a root cause is
        attributed from neighboring probes, then exploitability is assessed
        (no weaponization; never writes CONFIRMED).
        """
        from vulnagent.research.crash_analysis import (
            assess_exploitability,
            attribute_root_cause,
            classify_crash,
        )
        classification = classify_crash(
            stack_frames=tuple(stack_frames),
            target_symbols=tuple(target_symbols),
            environment_failure=environment_failure,
            fault_signature=fault_signature,
        )
        root_cause = None
        exploitability = None
        if classification.kind.value == "target_vuln":
            root_cause = attribute_root_cause(
                crash_signature=fault_signature,
                neighbors=tuple(neighbors),
                access=access,
            )
            exploitability = assess_exploitability(
                signature=fault_signature, access=access,
                target_frame=classification.target_frame,
                controllable_offset=controllable_offset,
                stable=root_cause.stable,
            )
        return classification, root_cause, exploitability

    def enumerate_surface(self, *, entries, reach_map, reachable_map=None):
        """Frontier-parity: enumerate and rank the attack surface."""
        from vulnagent.research.attack_surface import enumerate_attack_surface

        return enumerate_attack_surface(
            entries=tuple(entries), reach_map=reach_map,
            reachable_map=reachable_map,
        )

    def run_zero_day(self, **kwargs):
        """0day upgrade: run the orchestrated zero-day study.

        Delegates to :func:`zero_day.run_zero_day_study`, which composes
        attack-surface enumeration, syntax inference, patch-diff leads,
        deep-path inputs, crash classification/root-cause/exploitability and
        evidence-chain collection — all inside the main loop.
        """
        from vulnagent.research.zero_day import run_zero_day_study

        return run_zero_day_study(**kwargs)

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
                        "not_observed: no crash in this run; next pivot must "
                        "re-check entry reachability, syntax validity and branch "
                        "predicates before adjusting input or harness "
                        "(§6.3 branch 1); boundary/lifecycle conditions stay "
                        "under limited uncertainty, without claiming "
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
