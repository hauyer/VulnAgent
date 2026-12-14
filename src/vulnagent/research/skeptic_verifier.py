"""Evidence-driven adversarial Skeptic for already-ranked candidates.

The adversarial principle is inherited from
:mod:`vulnagent.verification.adversarial`: a model may not change a verdict by
assertion. Here the model only *proposes* a refutation; a deterministic Python
check then re-opens the cited file and requires the quoted text to really occur
inside ``evidence_line ± 2``. A refutation that cannot be located on disk is
downgraded to ``uncertain`` (never to "refuted"), so a hallucinated guard cannot
kill a real vulnerability, and a genuine auth/sanitizer check can still be
demoted out of the top-5.

Scope and budget: only the top ``max_top`` (default 8) candidates are reviewed,
one model call per candidate, and at most ``max_tool_calls`` read-only browser
reads in total.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from vulnagent.llm.base import LLMMessage, LLMToolDefinition, LLMUsage

__all__ = [
    "REFUTATION_KINDS",
    "SkepticCandidate",
    "SkepticReview",
    "SkepticVerdict",
    "SkepticVerifier",
    "extract_json_object",
    "verify_quote_on_disk",
]

VERDICT_SUPPORTED = "supported"
VERDICT_REFUTED = "refuted"
VERDICT_UNCERTAIN = "uncertain"
REFUTATION_KINDS = (
    "auth_guard",
    "input_sanitizer",
    "unreachable_param",
    "test_or_dead_code",
    "runtime_probe_refuted",
    "none",
)
_QUOTE_WINDOW = 2
_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)
_SKIPPED = object()

_VERDICT_TOOL = LLMToolDefinition(
    name="submit_verdict",
    description="Submit the adjudication for this one finding.",
    parameters={
        "type": "object",
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["supported", "refuted", "uncertain"],
            },
            "refutation_kind": {
                "type": "string",
                "enum": list(REFUTATION_KINDS),
            },
            "evidence_file": {"type": "string"},
            "evidence_line": {"type": "integer"},
            "evidence_quote": {"type": "string"},
        },
        "required": [
            "verdict",
            "refutation_kind",
            "evidence_file",
            "evidence_line",
            "evidence_quote",
        ],
    },
)


@dataclass(frozen=True, slots=True)
class SkepticCandidate:
    """One ranked candidate handed to the Skeptic."""

    candidate_id: str
    entry_file: str = ""
    entry_line: int = 0
    sink_file: str = ""
    sink_line: int = 0
    claim_brief: str = ""
    #: Runtime arbitration already performed by the real MicroPoC sandbox.
    #: Only ``confirmed``/``refuted`` skip the LLM; ``unavailable``, timeout,
    #: invalid probes and empty values must still go through the Skeptic.
    runtime_status: str = ""
    runtime_evidence: dict[str, Any] = field(default_factory=dict)
    #: Zero-LLM on-disk guard context (call chain + middleware + sandbox
    #: observation) assembled by the deterministic L3 stage. It is quoted as
    #: evidence, never as a model conclusion.
    guard_context: str = ""


@dataclass(frozen=True, slots=True)
class SkepticVerdict:
    """Model proposal plus the outcome of the deterministic re-check."""

    candidate_id: str
    verdict: str
    refutation_kind: str = "none"
    evidence_file: str = ""
    evidence_line: int = 0
    evidence_quote: str = ""
    quote_verified: bool = False
    downgraded: bool = False
    reason: str = ""
    source: str = "llm"

    @property
    def demotable(self) -> bool:
        """Only a verified, mechanism-named refutation may leave the top-5."""
        return (
            self.verdict == VERDICT_REFUTED
            and self.quote_verified
            and self.refutation_kind != "none"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "verdict": self.verdict,
            "refutation_kind": self.refutation_kind,
            "evidence_file": self.evidence_file,
            "evidence_line": self.evidence_line,
            "evidence_quote": self.evidence_quote,
            "quote_verified": self.quote_verified,
            "downgraded": self.downgraded,
            "reason": self.reason,
            "source": self.source,
        }


@dataclass(slots=True)
class SkepticReview:
    """Per-case review outcome: verdicts, the demoted tail and its telemetry."""

    verdicts: dict[str, SkepticVerdict] = field(default_factory=dict)
    demoted_ids: list[str] = field(default_factory=list)
    tool_calls: int = 0
    model_calls: int = 0
    errors: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    budget_exhausted: int = 0
    timed_out: int = 0
    arbitration_calls: int = 0
    arbitration_corrected: int = 0
    runtime_skipped: int = 0
    # Provider usage for every logical call this review issued. Without this the
    # Skeptic spent quota the run manifest never counted (COST-04).
    usage_records: list[LLMUsage] = field(default_factory=list)

    @property
    def telemetry(self) -> dict[str, Any]:
        counts = {VERDICT_SUPPORTED: 0, VERDICT_REFUTED: 0, VERDICT_UNCERTAIN: 0}
        for verdict in self.verdicts.values():
            counts[verdict.verdict] = counts.get(verdict.verdict, 0) + 1
        return {
            "enabled": True,
            "reviewed": len(self.verdicts),
            "supported": counts[VERDICT_SUPPORTED],
            "refuted": counts[VERDICT_REFUTED],
            "uncertain": counts[VERDICT_UNCERTAIN],
            "demoted": len(self.demoted_ids),
            "tool_calls": self.tool_calls,
            "model_calls": self.model_calls,
            "metered_calls": sum(
                1 for usage in self.usage_records if usage.available),
            "usage_records": len(self.usage_records),
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "budget_exhausted": self.budget_exhausted,
            "timed_out": self.timed_out,
            "arbitration_calls": self.arbitration_calls,
            "arbitration_corrected": self.arbitration_corrected,
            "runtime_skipped": self.runtime_skipped,
            "errors": list(self.errors[-4:]),
        }


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Return the first JSON object in a model answer, or ``None``."""
    if not text:
        return None
    match = _JSON_RE.search(text)
    if match is None:
        return None
    try:
        value = json.loads(match.group(0))
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def verify_quote_on_disk(
    browser: Any,
    *,
    evidence_file: str,
    evidence_line: int,
    evidence_quote: str,
    window: int = _QUOTE_WINDOW,
) -> tuple[bool, str]:
    """Re-read ``evidence_file`` and require the quote inside ``line ± window``.

    Returns ``(verified, reason)``. Nothing about the model's answer is trusted:
    an empty quote, a non-positive line or a file the browser refuses all fail.
    """
    quote = (evidence_quote or "").strip()
    if not quote:
        return False, "empty_quote"
    if int(evidence_line) <= 0:
        return False, "invalid_line"
    if browser is None:
        return False, "no_browser"
    start = max(1, int(evidence_line) - window)
    end = int(evidence_line) + window
    result = browser.read_lines(evidence_file, start_line=start, end_line=end)
    content = result.get("content") or ""
    if not content:
        return False, str(result.get("error") or "unreadable_file")
    for raw in content.splitlines():
        _, _, body = raw.partition(": ")
        if quote in body:
            return True, ""
    return False, "quote_not_found_in_window"


def build_skeptic_prompt(
    candidate: SkepticCandidate, *, claimed: str = "", max_claimed_chars: int = 500
) -> str:
    """Compose the one-shot adjudication prompt for a single candidate.

    The prompt is deliberately compact: the gateway's ``deepseek-v4*`` models
    always emit ``reasoning_content`` and the gateway ignores both
    ``thinking={"type":"disabled"}`` and ``reasoning_effort``, so every extra
    paragraph of context is paid for twice (reasoning tokens *and* answer
    budget). A measured 2,979-character prompt burned the whole 1,200-token
    budget on reasoning and returned no content at all.
    """
    parts = [
        "Adversarial review of one static-analysis finding: is the sink "
        "reachable and unsafe, or does an existing guard/sanitizer/test-only "
        "path already neutralise it?",
        f"Candidate: {candidate.candidate_id}",
        f"Entry: {candidate.entry_file}:{candidate.entry_line or '?'}",
        f"Sink: {candidate.sink_file}:{candidate.sink_line or '?'}",
        f"Claim: {candidate.claim_brief or '(none)'}",
    ]
    files = [p for p in (candidate.entry_file, candidate.sink_file) if p]
    if files:
        parts.append("Files you may cite: " + ", ".join(dict.fromkeys(files)))
    if claimed:
        parts.append("Locator excerpt:")
        parts.append(claimed.strip()[: max(0, int(max_claimed_chars))])
    if candidate.guard_context:
        parts.append("Deterministic on-disk guard context (quoted, not a verdict):")
        parts.append(candidate.guard_context.strip()[:650])
    if candidate.runtime_evidence:
        status = str(candidate.runtime_evidence.get("status") or "")
        kind = str(candidate.runtime_evidence.get("kind") or "")
        if status and status not in {"confirmed", "refuted"}:
            parts.append(
                f"Sandbox control: status={status} kind={kind} "
                f"observed={json.dumps(candidate.runtime_evidence.get('observed') or {}, ensure_ascii=False)[:240]}"
            )
        if candidate.runtime_evidence.get("scope") == "generic_guard_control_not_target":
            parts.append(
                "Sandbox control scope: generic isolated guard probe; it never "
                "accesses the target and is not a target-vulnerability verdict."
            )
    parts.extend([
        "Answer with ONE JSON object and nothing else:",
        '{"verdict": "supported|refuted|uncertain", '
        '"refutation_kind": "auth_guard|input_sanitizer|unreachable_param|'
        'test_or_dead_code|runtime_probe_refuted|none", "evidence_file": "path", '
        '"evidence_line": 123, "evidence_quote": "exact substring of that line"}',
        "Rules: cite evidence only from the files above; evidence_quote must be "
        "copied character-for-character from the cited line; a refutation "
        "without a verifiable guard or sanitizer must be reported as uncertain.",
    ])
    return "\n".join(parts)


class SkepticVerifier:
    """Review the top candidates and demote only disk-verified refutations."""

    def __init__(
        self,
        *,
        llm: Any = None,
        browser: Any = None,
        max_top: int = 8,
        max_contested: int = 5,
        max_tool_calls: int = 4,
        max_output_tokens: int = 3072,
        retry_max_output_tokens: int = 4096,
        reasoning_effort: str | None = None,
        per_candidate_timeout_seconds: float = 20.0,
        total_timeout_seconds: float = 90.0,
        max_concurrency: int = 3,
        prefetch_excerpt: bool = False,
        excerpt_radius: int = 3,
        excerpt_max_chars: int = 900,
        debate_enabled: bool = True,
        arbitration_max_tokens: int = 1024,
    ) -> None:
        self.llm = llm
        self.browser = browser
        self.max_top = max(1, int(max_top))
        self.max_contested = max(0, min(int(max_contested), self.max_top))
        self.max_tool_calls = max(0, int(max_tool_calls))
        # Measured on the BUPT gateway: deepseek-v4-flash always emits
        # ``reasoning_content`` (4-11k characters) and the gateway honours
        # neither ``thinking={"type":"disabled"}`` nor ``reasoning_effort``.
        # With a 1,200-token budget the reasoning consumed the whole answer
        # and every call came back as ``finish_reason=length`` with no content
        # ("reasoning-only"). A 2,560-token budget with a compact prompt
        # returns the JSON object in 1.5-3.8s; the retry doubles the budget
        # once for the rare candidate that reasons longer.
        self.max_output_tokens = max(512, int(max_output_tokens))
        self.retry_max_output_tokens = max(
            self.max_output_tokens, int(retry_max_output_tokens)
        )
        self.reasoning_effort = reasoning_effort
        self.per_candidate_timeout_seconds = max(1.0, float(per_candidate_timeout_seconds))
        self.total_timeout_seconds = max(1.0, float(total_timeout_seconds))
        # Measured on the P6 uncovered20 run (2026-12-11): with two explorer
        # passes in flight and 6 concurrent verdict calls the gateway queued
        # hard enough that 44/151 forced-tool calls exceeded the 20s per-call
        # cap, and every one of them was silently skipped as "uncertain" —
        # i.e. the whole stage looked inert. Three-way concurrency keeps each
        # call inside the measured 1.4-4s range, so the reviewer actually
        # renders verdicts instead of timing out.
        self.max_concurrency = max(1, int(max_concurrency))
        # Without the code the reviewer cannot cite anything, so every answer
        # came back ``uncertain`` and the whole stage was inert. When enabled,
        # the entry/sink windows are read from disk and quoted in the prompt;
        # these reads are deterministic context, not part of ``max_tool_calls``.
        self.prefetch_excerpt = bool(prefetch_excerpt)
        self.excerpt_radius = max(1, int(excerpt_radius))
        self.excerpt_max_chars = max(200, int(excerpt_max_chars))
        # 1.5-round protocol: one primary verdict plus at most one corrective
        # arbitration call when a claimed refutation fails the disk re-check.
        self.debate_enabled = bool(debate_enabled)
        self.arbitration_max_tokens = max(256, int(arbitration_max_tokens))
        # Per-review buffer; assigned to ``SkepticReview.usage_records`` at the
        # end so the run manifest can account these calls.
        self._usage_records: list[LLMUsage] = []

    def _note_usage(self, response: Any) -> None:
        """Keep provider usage from one logical call (never inferred tokens)."""

        usage = getattr(response, "usage", None)
        if isinstance(usage, LLMUsage):
            self._usage_records.append(usage)

    def _excerpt_for(self, candidate: SkepticCandidate) -> str:
        """Entry/sink windows read from disk, for the model to quote from."""
        if not self.prefetch_excerpt or self.browser is None:
            return ""
        chunks: list[str] = []
        seen: set[tuple[str, int]] = set()
        for file, line in (
            (candidate.entry_file, candidate.entry_line),
            (candidate.sink_file, candidate.sink_line),
        ):
            if not file or int(line or 0) <= 0 or (file, line) in seen:
                continue
            seen.add((file, line))
            result = self.browser.read_lines(
                file,
                start_line=max(1, int(line) - self.excerpt_radius),
                end_line=int(line) + self.excerpt_radius,
            )
            content = (result or {}).get("content") or ""
            if content:
                chunks.append(f"--- {file}:{line} ---\n{content}")
        text = "\n".join(chunks)
        return text[: self.excerpt_max_chars]

    async def review(
        self, candidates: Sequence[SkepticCandidate]
    ) -> SkepticReview:
        """Judge up to ``max_top`` candidates, ``max_concurrency`` at a time.

        Each candidate is one independent bounded call, so they are issued
        concurrently: the earlier 8-call sequential loop paid 9-15s per
        candidate and blew the per-case wall clock. Nothing is written until a
        verdict returns, so ordering in ``review.verdicts`` stays deterministic
        (candidate order), not completion order.
        """
        review = SkepticReview()
        if self.llm is None:
            review.errors.append("no_llm")
            return review
        self._usage_records = []
        selected: list[SkepticCandidate] = []
        for candidate in list(candidates)[: self.max_top]:
            status = str(candidate.runtime_status or "").strip().lower()
            if status == "confirmed":
                review.verdicts[candidate.candidate_id] = SkepticVerdict(
                    candidate_id=candidate.candidate_id,
                    verdict=VERDICT_SUPPORTED,
                    quote_verified=True,
                    reason="micro_poc_runtime_confirmed",
                    source="micro_poc",
                )
                review.runtime_skipped += 1
                continue
            if status == "refuted":
                verdict = SkepticVerdict(
                    candidate_id=candidate.candidate_id,
                    verdict=VERDICT_REFUTED,
                    refutation_kind="runtime_probe_refuted",
                    quote_verified=True,
                    reason="micro_poc_runtime_refuted",
                    source="micro_poc",
                )
                review.verdicts[candidate.candidate_id] = verdict
                review.runtime_skipped += 1
                if verdict.demotable:
                    review.demoted_ids.append(candidate.candidate_id)
                continue
            selected.append(candidate)
        # Only the still-contested candidates pay for an LLM review; runtime
        # adjudication already settled confirmed/refuted candidates.
        selected = selected[: self.max_contested]
        started = time.monotonic()
        deadline = started + self.total_timeout_seconds
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _one(candidate: SkepticCandidate) -> Any:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                review.budget_exhausted += 1
                return _SKIPPED
            async with semaphore:
                review.model_calls += 1
                try:
                    payload = await asyncio.wait_for(
                        self._judge(candidate),
                        timeout=min(remaining, self.per_candidate_timeout_seconds),
                    )
                    if (
                        isinstance(payload, dict)
                        and str(payload.get("verdict", "")).casefold() == VERDICT_REFUTED
                        and self.debate_enabled
                    ):
                        primary = self._decide(candidate, payload, review)
                        if (
                            primary.downgraded
                            and primary.reason.startswith("deterministic_check_failed")
                        ):
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                review.budget_exhausted += 1
                                return primary
                            review.arbitration_calls += 1
                            review.model_calls += 1
                            try:
                                corrected = await asyncio.wait_for(
                                    self._arbitrate(
                                        candidate, payload, primary.reason),
                                    timeout=min(
                                        remaining, self.per_candidate_timeout_seconds),
                                )
                            except asyncio.TimeoutError:
                                # The primary verdict remains authoritative; the
                                # extra half-round is reported as timed out, not
                                # silently merged into a successful correction.
                                review.timed_out += 1
                                corrected = None
                            if corrected is not None:
                                review.arbitration_corrected += 1
                                return self._decide(candidate, corrected, review)
                        return primary
                    return payload
                except asyncio.TimeoutError:
                    # A timeout is not a budget decision: keep them apart so the
                    # ablation table can tell "the case total ran out" from "this
                    # single candidate was slower than the per-candidate cap".
                    review.timed_out += 1
                    review.errors.append(f"candidate_timeout:{candidate.candidate_id}")
                    return _SKIPPED
                except Exception as exc:  # noqa: BLE001 - a review must not abort a run
                    review.errors.append(f"{type(exc).__name__}: {exc}")
                    return _SKIPPED

        payloads = await asyncio.gather(*(_one(c) for c in selected))
        # Decisions (tool budget + disk re-read) stay strictly sequential so the
        # read cap and the demotion order do not depend on completion order.
        for candidate, payload in zip(selected, payloads):
            if payload is _SKIPPED:
                # Never judged (timeout/error): the candidate keeps its rank and
                # the miss is reported instead of being counted as reviewed.
                # The reason itself was already recorded by ``_one`` so this
                # loop must not add a second, ambiguous counter.
                continue
            verdict = (
                payload if isinstance(payload, SkepticVerdict)
                else self._decide(candidate, payload, review)
            )
            review.verdicts[candidate.candidate_id] = verdict
            if verdict.demotable:
                review.demoted_ids.append(candidate.candidate_id)
        review.elapsed_seconds = time.monotonic() - started
        review.usage_records = list(self._usage_records)
        return review

    async def _ask(self, prompt: str, budget: int) -> str:
        """One bounded call; returns the final content or ``""``.

        ``generate_with_usage`` is preferred when the provider exposes it, so
        the tokens this reviewer spends become part of the run's usage ledger
        instead of silently disappearing from the manifest (COST-04).
        """
        kwargs: dict[str, Any] = {"max_tokens": budget}
        if self.reasoning_effort is not None:
            kwargs["reasoning_effort"] = self.reasoning_effort
        metered = getattr(self.llm, "generate_with_usage", None)
        if callable(metered):
            try:
                response = await asyncio.wait_for(
                    metered(prompt, **kwargs),
                    timeout=self.per_candidate_timeout_seconds,
                )
            except (TypeError, ValueError):
                response = await asyncio.wait_for(
                    metered(prompt),
                    timeout=self.per_candidate_timeout_seconds,
                )
            self._note_usage(response)
            return str(getattr(response, "text", response) or "")
        try:
            raw = await asyncio.wait_for(
                self.llm.generate(prompt, **kwargs),
                timeout=self.per_candidate_timeout_seconds,
            )
        except (TypeError, ValueError):
            # Minimal providers accept the prompt only.
            raw = await asyncio.wait_for(
                self.llm.generate(prompt),
                timeout=self.per_candidate_timeout_seconds,
            )
        return str(getattr(raw, "text", raw) or "")

    async def _arbitrate(
        self,
        candidate: SkepticCandidate,
        previous: dict[str, Any],
        failure: str,
    ) -> dict[str, Any] | None:
        """One corrective call when the deterministic quote check failed.

        This is the half-round in the 1.5-round protocol: it may repair a bad
        quote or explicitly retreat to ``uncertain``; it cannot introduce a new
        refutation mechanism that was not in the primary answer.
        """
        if not self.debate_enabled:
            return None
        prompt = (
            "Your previous refutation failed the deterministic disk re-check "
            f"({failure}). Re-read the cited file window and either:\n"
            "1) return the same refutation with a verbatim quote from that line, or\n"
            "2) return verdict=uncertain and refutation_kind=none.\n"
            "Do not invent a new file, line, or mechanism.\n"
            f"Candidate: {candidate.candidate_id}\n"
            f"Entry: {candidate.entry_file}:{candidate.entry_line}\n"
            f"Sink: {candidate.sink_file}:{candidate.sink_line}\n"
            f"Previous JSON: {json.dumps(previous, ensure_ascii=False)[:1200]}\n"
            + (
                "Deterministic on-disk guard context:\n"
                f"{candidate.guard_context.strip()[:650]}\n"
                if candidate.guard_context else ""
            )
            + 'Return one JSON object: {"verdict":"refuted|uncertain",'
            '"refutation_kind":"auth_guard|input_sanitizer|unreachable_param|'
            'test_or_dead_code|none","evidence_file":"...","evidence_line":1,'
            '"evidence_quote":"..."}'
        )
        try:
            text = await self._ask(prompt, self.arbitration_max_tokens)
        except Exception:  # noqa: BLE001 - arbitration is best effort
            return None
        corrected = extract_json_object(text)
        if corrected is None:
            return None
        if str(corrected.get("verdict", "")).casefold() != VERDICT_REFUTED:
            # The primary verdict already carries the deterministic downgrade
            # reason; an empty or unparsable retreat must not erase it.
            return None
        previous_kind = str(previous.get("refutation_kind", "none")).casefold()
        corrected_kind = str(corrected.get("refutation_kind", "none")).casefold()
        if corrected_kind != previous_kind:
            return None
        return corrected

    async def _judge(self, candidate: SkepticCandidate) -> dict[str, Any] | None:
        """Model stage only: one structured call, one bigger-budget retry.

        Preferred transport is a *forced* single function call: measured on the
        BUPT gateway this answers in 1.3-1.8s with ~50 characters of reasoning,
        while the same prompt asked as free text spent 4-11k characters of
        ``reasoning_content`` and took 9-20s (often timing out). The JSON-text
        path is kept only for providers without native tool calling.
        """
        prompt = build_skeptic_prompt(candidate, claimed=self._excerpt_for(candidate))
        if hasattr(self.llm, "chat_with_tools"):
            payload = await self._judge_forced_tool(prompt)
            if payload is not None:
                return payload
        payload = None
        for budget in (self.max_output_tokens, self.retry_max_output_tokens):
            text = await self._ask(prompt, budget)
            candidate_payload = extract_json_object(text)
            if candidate_payload is not None and "verdict" in candidate_payload:
                payload = candidate_payload
                break
            if budget == self.retry_max_output_tokens:
                break
        return payload

    async def _judge_forced_tool(self, prompt: str) -> dict[str, Any] | None:
        """One forced ``submit_verdict`` call; ``None`` on any transport issue."""
        try:
            response = await self.llm.chat_with_tools(
                [LLMMessage(role="user", content=prompt)],
                tools=[_VERDICT_TOOL],
                max_tokens=self.max_output_tokens,
                tool_choice={"type": "function", "function": {"name": "submit_verdict"}},
            )
        except Exception:  # noqa: BLE001 - fall back to the JSON-text path
            return None
        self._note_usage(response)
        calls = getattr(response, "tool_calls", ()) or ()
        for call in calls:
            if getattr(call, "name", "") != "submit_verdict":
                continue
            arguments = getattr(call, "arguments", None)
            if isinstance(arguments, dict) and "verdict" in arguments:
                return arguments
        # Some gateways put the arguments in ``text`` when the tool is forced.
        return extract_json_object(getattr(response, "text", "") or "")

    def _decide(
        self,
        candidate: SkepticCandidate,
        payload: dict[str, Any] | None,
        review: SkepticReview,
    ) -> SkepticVerdict:
        """Deterministic stage: apply the rules and re-read the cited line."""
        if payload is None:
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=VERDICT_UNCERTAIN,
                reason="unparsable_answer",
            )
        verdict = str(payload.get("verdict", "")).strip().lower()
        kind = str(payload.get("refutation_kind", "none")).strip().lower()
        if verdict not in (VERDICT_SUPPORTED, VERDICT_REFUTED, VERDICT_UNCERTAIN):
            verdict = VERDICT_UNCERTAIN
        if kind not in REFUTATION_KINDS:
            kind = "none"
        try:
            line = int(payload.get("evidence_line") or 0)
        except (TypeError, ValueError):
            line = 0
        file = str(payload.get("evidence_file") or "").strip()
        quote = str(payload.get("evidence_quote") or "")

        if verdict != VERDICT_REFUTED:
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=verdict,
                refutation_kind=kind,
                evidence_file=file,
                evidence_line=line,
                evidence_quote=quote,
            )
        if kind == "none":
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=VERDICT_UNCERTAIN,
                refutation_kind=kind,
                evidence_file=file,
                evidence_line=line,
                evidence_quote=quote,
                downgraded=True,
                reason="refutation_without_mechanism",
            )
        if review.tool_calls >= self.max_tool_calls:
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=VERDICT_UNCERTAIN,
                refutation_kind=kind,
                evidence_file=file,
                evidence_line=line,
                evidence_quote=quote,
                downgraded=True,
                reason="tool_budget_exhausted",
            )
        review.tool_calls += 1
        ok, why = verify_quote_on_disk(
            self.browser,
            evidence_file=file,
            evidence_line=line,
            evidence_quote=quote,
        )
        if not ok:
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=VERDICT_UNCERTAIN,
                refutation_kind=kind,
                evidence_file=file,
                evidence_line=line,
                evidence_quote=quote,
                downgraded=True,
                reason=f"deterministic_check_failed:{why}",
            )
        return SkepticVerdict(
            candidate_id=candidate.candidate_id,
            verdict=VERDICT_REFUTED,
            refutation_kind=kind,
            evidence_file=file,
            evidence_line=line,
            evidence_quote=quote,
            quote_verified=True,
        )


def demote_verified_refutations(
    ranked: Sequence[Any],
    review: SkepticReview,
    *,
    id_of: Any = None,
) -> tuple[list[Any], list[Any]]:
    """Move verified-refuted candidates to the tail, preserving order.

    Nothing is dropped: the demoted candidates stay in the returned list (and in
    ``review.verdicts``) so the decision remains auditable.
    """
    key = id_of or (lambda item: getattr(item, "candidate_id", str(item)))
    demoted_ids = set(review.demoted_ids)
    kept: list[Any] = []
    tail: list[Any] = []
    for item in ranked:
        if key(item) in demoted_ids:
            tail.append(item)
        else:
            kept.append(item)
    return kept + tail, tail