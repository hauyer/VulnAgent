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
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from vulnagent.llm.base import (
    LLMMessage,
    LLMToolCall,
    LLMToolDefinition,
    LLMUsage,
    provider_attempt_dicts,
)
from vulnagent.llm.refusals import classify_refusal, is_refusal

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
    description=(
        "Submit the structured three-question adjudication for this finding: "
        "source-to-sink linkage, blocking-guard verification, and CWE semantics."
    ),
    parameters={
        "type": "object",
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["supported", "refuted", "uncertain"],
            },
            "source_to_sink_linked": {
                "type": "object",
                "properties": {
                    "value": {"type": "boolean"},
                    "evidence": {
                        "type": "string",
                        "description": "brief line-number evidence for the linkage",
                    },
                },
                "required": ["value", "evidence"],
            },
            "blocking_guard_verified": {
                "type": "object",
                "properties": {
                    "value": {"type": "boolean"},
                    "guard_function": {"type": "string"},
                    "evidence_line": {"type": "integer"},
                },
                "required": ["value", "guard_function", "evidence_line"],
            },
            "cwe_semantics_match": {
                "type": "object",
                "properties": {
                    "value": {"type": "boolean"},
                    "reason": {"type": "string"},
                },
                "required": ["value", "reason"],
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
            "source_to_sink_linked",
            "blocking_guard_verified",
            "cwe_semantics_match",
            "refutation_kind",
            "evidence_file",
            "evidence_line",
            "evidence_quote",
        ],
    },
)

_READ_LINES_TOOL = LLMToolDefinition(
    name="code_read_lines",
    description=(
        "Read a bounded line-numbered slice of a repository file before "
        "submitting the verdict (at most 2 probe calls total)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "relpath": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
        },
        "required": ["relpath", "start_line", "end_line"],
    },
)

_READ_SYMBOL_TOOL = LLMToolDefinition(
    name="code_read_symbol",
    description="Read one named function/method with line numbers (read-only).",
    parameters={
        "type": "object",
        "properties": {
            "relpath": {"type": "string"},
            "symbol": {"type": "string"},
            "occurrence": {"type": "integer"},
            "max_lines": {"type": "integer"},
        },
        "required": ["relpath", "symbol"],
    },
)

_FIND_CALLERS_TOOL = LLMToolDefinition(
    name="code_find_callers",
    description=(
        "Locate definitions and cross-file call sites for a symbol to verify "
        "a guard/authentication helper (read-only)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "symbol": {"type": "string"},
            "max_hits": {"type": "integer"},
            "prefer_dir": {"type": "string"},
            "def_file": {"type": "string"},
        },
        "required": ["symbol"],
    },
)
_GUARD_PROBE_TOOLS = (
    _READ_LINES_TOOL,
    _READ_SYMBOL_TOOL,
    _FIND_CALLERS_TOOL,
)
_GUARD_PROBE_TOOL_NAMES = {tool.name for tool in _GUARD_PROBE_TOOLS}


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
    #: Normalized three-question answers when the model used the structured
    #: protocol; empty for legacy JSON-text/stub payloads.
    three_questions: dict[str, Any] = field(default_factory=dict)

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
            "three_questions": dict(self.three_questions),
        }


@dataclass(slots=True)
class SkepticReview:
    """Per-case review outcome: verdicts, the demoted tail and its telemetry."""

    verdicts: dict[str, SkepticVerdict] = field(default_factory=dict)
    demoted_ids: list[str] = field(default_factory=list)
    tool_calls: int = 0
    model_calls: int = 0
    errors: list[str] = field(default_factory=list)
    #: Paid-call refusals (policy/budget) kept separate from ordinary transport
    #: or parse failures; a refused candidate is unjudged, never "uncertain".
    refused_calls: int = 0
    refusals: list[dict[str, Any]] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    budget_exhausted: int = 0
    timed_out: int = 0
    arbitration_calls: int = 0
    arbitration_corrected: int = 0
    runtime_skipped: int = 0
    #: Bounded read-only browser probe calls executed by the Skeptic before
    #: submit_verdict (at most 2 per candidate). Separate from ``tool_calls``,
    #: which counts deterministic quote-verification disk reads.
    readonly_probe_calls: int = 0
    fast_model_calls: int = 0
    escalation_model_calls: int = 0
    escalated_ids: list[str] = field(default_factory=list)
    structured_verdicts: int = 0
    # Provider usage for every logical call this review issued. Without this the
    # Skeptic spent quota the run manifest never counted (COST-04).
    usage_records: list[LLMUsage] = field(default_factory=list)
    # Real provider-attempt lists aligned one-to-one with ``usage_records``.
    provider_attempt_records: list[list[dict[str, Any]]] = field(default_factory=list)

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
            "readonly_probe_calls": self.readonly_probe_calls,
            "model_calls": self.model_calls,
            "refused_calls": self.refused_calls,
            "refusals": list(self.refusals),
            "fast_model_calls": self.fast_model_calls,
            "escalation_model_calls": self.escalation_model_calls,
            "escalation_candidates": len(self.escalated_ids),
            "structured_verdicts": self.structured_verdicts,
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
            "verdicts_summary": [
                {
                    "candidate_id": verdict.candidate_id,
                    "verdict": verdict.verdict,
                    "reason": verdict.reason,
                    "refutation_kind": verdict.refutation_kind,
                    "quote_verified": bool(verdict.quote_verified),
                    "downgraded": bool(verdict.downgraded),
                }
                for verdict in self.verdicts.values()
            ],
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
    candidate: SkepticCandidate,
    *,
    claimed: str = "",
    max_claimed_chars: int = 500,
    enable_guard_probes: bool = False,
) -> str:
    """Compose the compact adjudication prompt for a single candidate.

    The three-question protocol asks the model to answer linkage, guard and
    CWE semantics explicitly; Python still re-reads the cited line on disk so
    a model cannot refute by assertion.  When read-only probes are enabled,
    the model may inspect at most two symbols/caller sites before submitting.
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
    if enable_guard_probes:
        parts.append(
            "Before submit_verdict you may make at most 2 read-only tool calls "
            "(code_read_symbol, code_find_callers, code_read_lines) to verify a "
            "cross-file authentication, global/route middleware, or resource "
            "ownership guard. For authorization/CWE-862/863/287 findings you "
            "must check both global/route middleware and ownership checks; "
            "demote a finding when a real guard is located. Do not request more."
        )
    else:
        parts.append(
            "For authorization/CWE-862/863/287 findings, inspect the supplied "
            "call chain and guard context for global/route middleware and "
            "resource ownership checks; demote a finding when a real guard is "
            "present. Do not request tools in this fast pass."
        )
    parts.extend([
        "Answer with ONE JSON object and nothing else:",
        '{"verdict": "supported|refuted|uncertain", '
        '"source_to_sink_linked": {"value": true, "evidence": "line-number evidence"}, '
        '"blocking_guard_verified": {"value": false, "guard_function": "", "evidence_line": 0}, '
        '"cwe_semantics_match": {"value": true, "reason": "why CWE semantics match"}, '
        '"refutation_kind": "auth_guard|input_sanitizer|unreachable_param|'
        'test_or_dead_code|runtime_probe_refuted|none", "evidence_file": "path", '
        '"evidence_line": 123, "evidence_quote": "exact substring of that line"}',
        "Rules: cite evidence only from the files above; evidence_quote must be "
        "copied character-for-character from the cited line. Verdict rules: "
        "Return verdict='supported' when source_to_sink_linked=true, "
        "blocking_guard_verified=false, and cwe_semantics_match=true based on "
        "the provided code/call-chain. "
        "Return verdict='refuted' ONLY when you verify a concrete blocking "
        "guard/sanitizer or broken source-to-sink linkage with a verbatim "
        "evidence_quote from the cited line. "
        "Return verdict='uncertain' ONLY when the provided context is "
        "genuinely insufficient or contradictory to decide either supported "
        "or refuted.",
    ])
    return "\n".join(parts)


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1"}:
            return True
        if lowered in {"false", "no", "0"}:
            return False
    return None


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _extract_three_questions(payload: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Normalize nested or flat three-question fields.

    The tool schema uses nested objects; the parser also accepts flat aliases
    so a gateway that flattens tool arguments does not lose the arbitration.
    """
    keys = (
        "source_to_sink_linked", "blocking_guard_verified",
        "cwe_semantics_match",
    )
    present = any(key in payload for key in keys)
    if not present:
        return False, {}
    q1_raw = payload.get("source_to_sink_linked")
    q1_value: Any = None
    q1_evidence = ""
    if isinstance(q1_raw, dict):
        q1_value = _as_bool(q1_raw.get("value", q1_raw.get("linked")))
        q1_evidence = str(
            q1_raw.get("evidence")
            or q1_raw.get("evidence_line")
            or q1_raw.get("reason")
            or ""
        )
    else:
        q1_value = _as_bool(q1_raw)
        q1_evidence = str(
            payload.get("source_to_sink_evidence")
            or payload.get("linkage_evidence")
            or ""
        )
    q2_raw = payload.get("blocking_guard_verified")
    q2_value: Any = None
    q2_guard = ""
    q2_line = 0
    if isinstance(q2_raw, dict):
        q2_value = _as_bool(q2_raw.get("value", q2_raw.get("verified")))
        q2_guard = str(
            q2_raw.get("guard_function") or q2_raw.get("guard") or ""
        ).strip()
        q2_line = _as_int(
            q2_raw.get("evidence_line")
            or q2_raw.get("guard_evidence_line")
            or q2_raw.get("line")
        )
    else:
        q2_value = _as_bool(q2_raw)
        q2_guard = str(
            payload.get("guard_function") or payload.get("guard_name") or ""
        ).strip()
        q2_line = _as_int(
            payload.get("guard_evidence_line")
            or payload.get("guard_line")
        )
    q3_raw = payload.get("cwe_semantics_match")
    q3_value: Any = None
    q3_reason = ""
    if isinstance(q3_raw, dict):
        q3_value = _as_bool(q3_raw.get("value", q3_raw.get("match")))
        q3_reason = str(
            q3_raw.get("reason") or q3_raw.get("evidence") or ""
        )
    else:
        q3_value = _as_bool(q3_raw)
        q3_reason = str(
            payload.get("cwe_reason")
            or payload.get("cwe_semantics_reason")
            or ""
        )
    normalized = {
        "source_to_sink_linked": {
            "value": q1_value,
            "evidence": q1_evidence[:400],
        },
        "blocking_guard_verified": {
            "value": q2_value,
            "guard_function": q2_guard[:120],
            "evidence_line": q2_line,
        },
        "cwe_semantics_match": {
            "value": q3_value,
            "reason": q3_reason[:400],
        },
    }
    return True, normalized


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
        escalation_llm: Any = None,
        enable_guard_probes: bool = False,
        max_guard_probes: int = 2,
        escalation_max_fraction: float = 0.30,
    ) -> None:
        self.llm = llm
        self.escalation_llm = escalation_llm
        self.browser = browser
        self.enable_guard_probes = bool(enable_guard_probes)
        self.max_guard_probes = max(0, min(int(max_guard_probes), 2))
        self.escalation_max_fraction = max(
            0.0, min(float(escalation_max_fraction), 1.0))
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
        self._provider_attempt_records: list[list[dict[str, Any]]] = []

    def _note_usage(self, response: Any) -> None:
        """Keep provider usage and real attempt records from one logical call."""

        usage = getattr(response, "usage", None)
        if isinstance(usage, LLMUsage):
            self._usage_records.append(usage)
            self._provider_attempt_records.append(provider_attempt_dicts(
                getattr(response, "provider_attempts", ())))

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

    def _escalation_difficulty(self, candidate: SkepticCandidate) -> int:
        """Heuristic difficulty/conflict score for the 70/30 model routing.

        Routine candidates stay on the fast ``llm``. Only top-10 candidates
        with runtime ambiguity, cross-file linkage or explicit guard conflict
        are eligible for the bounded escalation slice.
        """
        score = 0
        status = str(candidate.runtime_status or "").strip().lower()
        if status in {"uncertain", "unavailable", "timeout", "error", "inconclusive"}:
            score += 2
        evidence_status = str(
            (candidate.runtime_evidence or {}).get("status") or ""
        ).strip().lower()
        if evidence_status and evidence_status not in {"confirmed", "refuted"}:
            score += 1
        text = f"{candidate.claim_brief} {candidate.guard_context}".lower()
        if any(token in text for token in (
            "conflict", "contradict", "bypass", "ambiguous", "missing guard",
            "guard", "sanitiz", "auth", "permission", "traversal",
            "command injection", "ssrf",
        )):
            score += 1
        if (
            candidate.entry_file
            and candidate.sink_file
            and candidate.entry_file != candidate.sink_file
        ):
            score += 1
        return score

    def _route_llms(
        self, selected: Sequence[SkepticCandidate]
    ) -> list[tuple[Any, str]]:
        """Assign each selected candidate its fast or escalation reviewer.

        At most ``ceil(30%)`` of the selected (Top-10) candidates with
        difficulty >= 2 are routed to ``escalation_llm`` when one is injected;
        the remaining candidates always use the fast ``self.llm``.
        """
        routes: list[tuple[Any, str]] = [(self.llm, "fast")] * len(selected)
        if self.escalation_llm is None or not selected:
            return routes
        eligible = [
            (idx, self._escalation_difficulty(candidate))
            for idx, candidate in enumerate(selected[:10])
            if self._escalation_difficulty(candidate) >= 2
        ]
        if not eligible:
            return routes
        cap = max(
            1,
            int(math.ceil(len(selected[:10]) * self.escalation_max_fraction)),
        )
        ranked = sorted(eligible, key=lambda item: (-item[1], item[0]))[:cap]
        for idx, _score in ranked:
            routes[idx] = (self.escalation_llm, "escalation")
        return routes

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
        self._provider_attempt_records = []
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
        routes = self._route_llms(selected)
        for candidate, (route_llm, route_name) in zip(selected, routes):
            if route_name == "escalation":
                review.escalation_model_calls += 1
                review.escalated_ids.append(candidate.candidate_id)
            else:
                review.fast_model_calls += 1
        started = time.monotonic()
        deadline = started + self.total_timeout_seconds
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _one(candidate: SkepticCandidate, judge_llm: Any) -> Any:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                review.budget_exhausted += 1
                return _SKIPPED
            async with semaphore:
                review.model_calls += 1
                try:
                    candidate_deadline = min(
                        deadline,
                        time.monotonic() + self.per_candidate_timeout_seconds,
                    )
                    payload = await asyncio.wait_for(
                        self._judge(
                            candidate,
                            llm=judge_llm,
                            review=review,
                            candidate_deadline=candidate_deadline,
                        ),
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
                            remaining = min(
                                deadline - time.monotonic(),
                                candidate_deadline - time.monotonic(),
                            )
                            min_retry = min(45.0, self.per_candidate_timeout_seconds * 0.35)
                            if remaining < min_retry:
                                review.budget_exhausted += 1
                                return primary
                            review.arbitration_calls += 1
                            review.model_calls += 1
                            try:
                                corrected = await asyncio.wait_for(
                                    self._arbitrate(
                                        candidate, payload, primary.reason,
                                        llm=judge_llm),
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
                    refusal = classify_refusal(exc)
                    if refusal is not None:
                        review.refused_calls += 1
                        review.budget_exhausted += 1
                        review.refusals.append({
                            "candidate_id": candidate.candidate_id,
                            "error_type": type(exc).__name__,
                            **refusal,
                        })
                        review.errors.append(
                            "spend_blocked:"
                            f"{candidate.candidate_id}:{type(exc).__name__}"
                        )
                    else:
                        review.errors.append(
                            f"{type(exc).__name__}: {exc}")
                    return _SKIPPED

        payloads = await asyncio.gather(*(
            _one(candidate, route_llm)
            for candidate, (route_llm, _route_name) in zip(selected, routes)
        ))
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
            if verdict.three_questions:
                review.structured_verdicts += 1
            if verdict.demotable:
                review.demoted_ids.append(candidate.candidate_id)
        review.elapsed_seconds = time.monotonic() - started
        review.usage_records = list(self._usage_records)
        review.provider_attempt_records = [
            list(records) for records in self._provider_attempt_records
        ]
        return review

    async def _ask(self, prompt: str, budget: int, *, llm: Any = None) -> str:
        """One bounded call; returns the final content or ``""``.

        ``generate_with_usage`` is preferred when the provider exposes it, so
        the tokens this reviewer spends become part of the run's usage ledger
        instead of silently disappearing from the manifest (COST-04).
        """
        target_llm = llm if llm is not None else self.llm
        kwargs: dict[str, Any] = {"max_tokens": budget}
        if self.reasoning_effort is not None:
            kwargs["reasoning_effort"] = self.reasoning_effort
        metered = getattr(target_llm, "generate_with_usage", None)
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
                target_llm.generate(prompt, **kwargs),
                timeout=self.per_candidate_timeout_seconds,
            )
        except (TypeError, ValueError):
            # Minimal providers accept the prompt only.
            raw = await asyncio.wait_for(
                target_llm.generate(prompt),
                timeout=self.per_candidate_timeout_seconds,
            )
        return str(getattr(raw, "text", raw) or "")

    async def _chat_with_tools(
        self,
        llm: Any,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolDefinition],
        max_tokens: int,
        tool_choice: Any,
    ) -> Any:
        """Native tool call with optional logical reasoning budget."""

        base_kwargs: dict[str, Any] = {
            "tools": list(tools),
            "max_tokens": max_tokens,
            "tool_choice": tool_choice,
        }
        if self.reasoning_effort is not None:
            try:
                return await asyncio.wait_for(
                    llm.chat_with_tools(
                        messages,
                        reasoning_effort=self.reasoning_effort,
                        **base_kwargs,
                    ),
                    timeout=self.per_candidate_timeout_seconds,
                )
            except TypeError:
                # Minimal test/providers may not accept reasoning_effort.
                pass
        return await asyncio.wait_for(
            llm.chat_with_tools(messages, **base_kwargs),
            timeout=self.per_candidate_timeout_seconds,
        )

    async def _arbitrate(
        self,
        candidate: SkepticCandidate,
        previous: dict[str, Any],
        failure: str,
        *,
        llm: Any = None,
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
            '"evidence_quote":"...",'
            '"source_to_sink_linked":{"value":true,"evidence":"..."},'
            '"blocking_guard_verified":{"value":true,"guard_function":"...","evidence_line":1},'
            '"cwe_semantics_match":{"value":true,"reason":"..."}}'
        )
        try:
            text = await self._ask(
                prompt, self.arbitration_max_tokens, llm=llm)
        except Exception as exc:  # noqa: BLE001 - arbitration is best effort
            if is_refusal(exc):
                raise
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

    def _supports_guard_probes(self) -> bool:
        browser = self.browser
        if browser is None:
            return False
        return any(
            callable(getattr(browser, name, None))
            for name in ("read_lines", "read_symbol", "find_callers")
        )

    @staticmethod
    def _normalize_tool_calls(raw_calls: Sequence[Any]) -> list[LLMToolCall]:
        normalized: list[LLMToolCall] = []
        for idx, call in enumerate(raw_calls or ()):
            name = str(getattr(call, "name", "") or "")
            args = getattr(call, "arguments", None)
            raw_arguments = str(getattr(call, "raw_arguments", "") or "")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except (TypeError, ValueError):
                    args = {}
            if not isinstance(args, dict):
                args = {}
            call_id = str(getattr(call, "id", "") or f"probe_{idx + 1}")
            normalized_name = name.replace(".", "_") if name.startswith("code.") else name
            normalized.append(LLMToolCall(
                id=call_id,
                name=normalized_name,
                arguments=args,
                raw_arguments=raw_arguments,
            ))
        return normalized

    def _execute_guard_probe(self, name: str, args: dict[str, Any]) -> Any:
        """Execute one bounded read-only browser probe; never writes."""

        try:
            probe_name = str(name or "").replace(".", "_")
            if probe_name == "code_read_lines":
                fn = getattr(self.browser, "read_lines", None)
                if not callable(fn):
                    return {"error": "read_lines_unavailable"}
                relpath = str(args.get("relpath") or args.get("file") or "")
                start = max(1, _as_int(args.get("start_line") or 1))
                end = max(start, min(
                    _as_int(args.get("end_line") or start + 40), start + 120))
                result = fn(relpath, start_line=start, end_line=end)
            elif probe_name == "code_read_symbol":
                fn = getattr(self.browser, "read_symbol", None)
                if not callable(fn):
                    return {"error": "read_symbol_unavailable"}
                relpath = str(args.get("relpath") or args.get("file") or "")
                symbol = str(args.get("symbol") or "")
                kwargs: dict[str, Any] = {}
                if args.get("occurrence") not in (None, ""):
                    kwargs["occurrence"] = max(1, _as_int(args.get("occurrence")))
                if args.get("max_lines") not in (None, ""):
                    kwargs["max_lines"] = max(
                        1, min(_as_int(args.get("max_lines")), 120))
                result = fn(relpath, symbol, **kwargs)
            elif probe_name == "code_find_callers":
                fn = getattr(self.browser, "find_callers", None)
                if not callable(fn):
                    return {"error": "find_callers_unavailable"}
                symbol = str(args.get("symbol") or "")
                kwargs = {}
                for key in ("max_hits", "prefer_dir", "def_file"):
                    if args.get(key) not in (None, ""):
                        kwargs[key] = args[key]
                result = fn(symbol, **kwargs)
            else:
                return {"error": "tool_not_allowed"}
        except Exception as exc:  # noqa: BLE001 - a failed probe returns error text
            return {"error": f"{type(exc).__name__}: {str(exc)[:180]}"}
        if not isinstance(result, (dict, list)):
            result = {"result": result}
        try:
            rendered = json.dumps(result, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return {"error": "unserializable_result"}
        if len(rendered) > 2400:
            return {"truncated": True, "text": rendered[:2400]}
        return result

    async def _judge_with_probes(
        self,
        prompt: str,
        llm: Any,
        review: SkepticReview | None,
    ) -> dict[str, Any] | None:
        """Let the model make <=2 read-only probes before submit_verdict."""

        messages: list[LLMMessage] = [LLMMessage(role="user", content=prompt)]
        tools = [*_GUARD_PROBE_TOOLS, _VERDICT_TOOL]
        probe_budget = max(0, min(self.max_guard_probes, 2))
        remaining = probe_budget
        # At most two probe rounds plus one forced submit round (three calls).
        for _round_index in range(probe_budget + 1):
            force_submit = remaining <= 0
            tool_choice: Any = (
                {"type": "function", "function": {"name": "submit_verdict"}}
                if force_submit else "auto"
            )
            try:
                response = await self._chat_with_tools(
                    llm,
                    messages,
                    tools=tools,
                    max_tokens=self.max_output_tokens,
                    tool_choice=tool_choice,
                )
            except Exception as exc:  # noqa: BLE001 - normal errors fall back to one-shot path
                if is_refusal(exc):
                    raise
                if review is not None:
                    review.errors.append(
                        f"probe_transport_error:{type(exc).__name__}:{exc}")
                return None
            self._note_usage(response)
            calls = self._normalize_tool_calls(
                list(getattr(response, "tool_calls", ()) or ()))
            for call in calls:
                if call.name == "submit_verdict" and "verdict" in call.arguments:
                    return call.arguments
            if not calls:
                extracted = extract_json_object(
                    getattr(response, "text", "") or "")
                if extracted is not None and "verdict" in extracted:
                    return extracted
                if remaining <= 0:
                    return None
                messages.append(LLMMessage(
                    role="assistant",
                    content=str(getattr(response, "text", "") or ""),
                ))
                remaining = 0
                continue
            tool_messages: list[LLMMessage] = []
            executed_probe = False
            for call in calls:
                if call.name in _GUARD_PROBE_TOOL_NAMES and remaining > 0:
                    result = self._execute_guard_probe(
                        call.name, dict(call.arguments))
                    remaining -= 1
                    executed_probe = True
                    if review is not None:
                        review.readonly_probe_calls += 1
                    content = json.dumps(result, ensure_ascii=False, default=str)
                elif call.name in _GUARD_PROBE_TOOL_NAMES:
                    content = json.dumps({
                        "error": "readonly_probe_budget_exhausted",
                        "max_guard_probes": self.max_guard_probes,
                    })
                else:
                    content = json.dumps({"error": "tool_not_allowed"})
                tool_messages.append(LLMMessage(
                    role="tool",
                    content=content[:2400],
                    tool_call_id=call.id,
                    name=call.name or "tool",
                ))
            messages.append(LLMMessage(
                role="assistant",
                content=str(getattr(response, "text", "") or ""),
                tool_calls=tuple(calls),
            ))
            messages.extend(tool_messages)
            if not executed_probe and remaining > 0:
                # The model asked for an unsupported/over-budget tool; force
                # the final submit on the next bounded round.
                remaining = 0
        return None

    async def _judge(
        self,
        candidate: SkepticCandidate,
        *,
        llm: Any = None,
        review: SkepticReview | None = None,
        candidate_deadline: float | None = None,
    ) -> dict[str, Any] | None:
        """Model stage only: one structured call, one bigger-budget retry.

        Preferred transport is a structured function call. When read-only
        probes are enabled, the model may first inspect up to two symbols or
        caller sites and then submit the three-question verdict. JSON-text is
        kept as the fallback for providers without native tool calling.
        """
        target_llm = llm if llm is not None else self.llm
        probes_active = (
            self.enable_guard_probes
            and self.max_guard_probes > 0
            and self._supports_guard_probes()
            and hasattr(target_llm, "chat_with_tools")
        )
        prompt = build_skeptic_prompt(
            candidate,
            claimed=self._excerpt_for(candidate),
            enable_guard_probes=probes_active,
        )
        if hasattr(target_llm, "chat_with_tools"):
            if probes_active:
                payload = await self._judge_with_probes(
                    prompt, target_llm, review)
                if payload is not None:
                    return payload
                # The probe loop already performed the single forced submit;
                # do not multiply calls beyond the 2-probe + 1-submit budget.
                return None
            else:
                payload = await self._judge_forced_tool(
                    prompt, target_llm, review=review)
                if payload is not None:
                    return payload
                if (
                    candidate_deadline is not None
                    and (candidate_deadline - time.monotonic())
                    < min(45.0, self.per_candidate_timeout_seconds * 0.35)
                ):
                    return None
        payload = None
        min_retry = min(45.0, self.per_candidate_timeout_seconds * 0.35)
        for idx, budget in enumerate((self.max_output_tokens, self.retry_max_output_tokens)):
            if idx > 0 and candidate_deadline is not None and (candidate_deadline - time.monotonic()) < min_retry:
                break
            text = await self._ask(prompt, budget, llm=target_llm)
            candidate_payload = extract_json_object(text)
            if candidate_payload is not None and "verdict" in candidate_payload:
                payload = candidate_payload
                break
            if budget == self.retry_max_output_tokens:
                break
        return payload

    async def _judge_forced_tool(
        self,
        prompt: str,
        llm: Any = None,
        *,
        review: SkepticReview | None = None,
    ) -> dict[str, Any] | None:
        """One forced ``submit_verdict`` call; ``None`` on transport issue.

        Policy/budget refusals propagate unchanged so ``_one`` records them as
        refusals rather than disguising them as an uncertain verdict.  Other
        transport errors are recorded in ``review.errors`` before fallback.
        """
        target_llm = llm if llm is not None else self.llm
        try:
            response = await self._chat_with_tools(
                target_llm,
                [LLMMessage(role="user", content=prompt)],
                tools=[_VERDICT_TOOL],
                max_tokens=self.max_output_tokens,
                tool_choice={
                    "type": "function",
                    "function": {"name": "submit_verdict"},
                },
            )
        except Exception as exc:  # noqa: BLE001 - fall back to the JSON-text path
            if is_refusal(exc):
                raise
            if review is not None:
                review.errors.append(
                    f"forced_tool_transport_error:{type(exc).__name__}:{exc}")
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
        """Deterministic stage: apply three-question rules and disk re-check."""
        if payload is None:
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=VERDICT_UNCERTAIN,
                reason="unparsable_answer",
            )
        three_present, three = _extract_three_questions(payload)
        q1 = three.get("source_to_sink_linked") or {}
        q2 = three.get("blocking_guard_verified") or {}
        q3 = three.get("cwe_semantics_match") or {}
        verdict = str(payload.get("verdict", "")).strip().lower()
        kind = str(payload.get("refutation_kind", "none")).strip().lower()
        if kind not in REFUTATION_KINDS:
            kind = "none"
        if verdict not in (VERDICT_SUPPORTED, VERDICT_REFUTED, VERDICT_UNCERTAIN):
            if three_present:
                if (q1.get("value") is True and q2.get("value") is False
                        and q3.get("value") is True):
                    verdict = VERDICT_SUPPORTED
                elif q2.get("value") is True:
                    verdict = VERDICT_REFUTED
                    if kind == "none":
                        kind = "auth_guard"
                elif q1.get("value") is False:
                    verdict = VERDICT_REFUTED
                    if kind == "none":
                        kind = "unreachable_param"
                else:
                    verdict = VERDICT_UNCERTAIN
            else:
                verdict = VERDICT_UNCERTAIN
        try:
            line = int(payload.get("evidence_line") or 0)
        except (TypeError, ValueError):
            line = 0
        file = str(payload.get("evidence_file") or "").strip()
        quote = str(payload.get("evidence_quote") or "")
        if q2.get("evidence_line"):
            q2_line = _as_int(q2.get("evidence_line"))
            if line <= 0:
                line = q2_line

        def _base(verdict_value: str, **extra: Any) -> SkepticVerdict:
            return SkepticVerdict(
                candidate_id=candidate.candidate_id,
                verdict=verdict_value,
                refutation_kind=extra.pop("refutation_kind", kind),
                evidence_file=file,
                evidence_line=line,
                evidence_quote=quote,
                three_questions=three,
                **extra,
            )

        if verdict == VERDICT_SUPPORTED:
            if three_present and not (
                q1.get("value") is True
                and q2.get("value") is False
                and q3.get("value") is True
            ):
                return _base(
                    VERDICT_UNCERTAIN,
                    downgraded=True,
                    reason="three_question_contradiction",
                )
            return _base(VERDICT_SUPPORTED)
        if verdict == VERDICT_UNCERTAIN:
            return _base(VERDICT_UNCERTAIN)
        if kind == "none":
            return _base(
                VERDICT_UNCERTAIN,
                downgraded=True,
                reason="refutation_without_mechanism",
            )
        if three_present:
            if q2.get("value") is True:
                if kind not in {"auth_guard", "input_sanitizer"}:
                    return _base(
                        VERDICT_UNCERTAIN,
                        downgraded=True,
                        reason="refutation_kind_mismatch_guard",
                    )
                if not str(q2.get("guard_function") or "").strip():
                    return _base(
                        VERDICT_UNCERTAIN,
                        downgraded=True,
                        reason="guard_function_missing",
                    )
                q2_line = _as_int(q2.get("evidence_line"))
                if q2_line and int(payload.get("evidence_line") or 0) and (
                    q2_line != int(payload.get("evidence_line") or 0)
                ):
                    return _base(
                        VERDICT_UNCERTAIN,
                        downgraded=True,
                        reason="guard_evidence_line_mismatch",
                    )
                if q2_line and line <= 0:
                    line = q2_line
            elif q1.get("value") is False:
                if kind not in {"unreachable_param", "test_or_dead_code"}:
                    return _base(
                        VERDICT_UNCERTAIN,
                        downgraded=True,
                        reason="refutation_kind_mismatch_unreachable",
                    )
                if not str(q1.get("evidence") or "").strip():
                    return _base(
                        VERDICT_UNCERTAIN,
                        downgraded=True,
                        reason="source_to_sink_evidence_missing",
                    )
            elif q3.get("value") is False:
                # A CWE mismatch alone does not prove the code path safe.
                return _base(
                    VERDICT_UNCERTAIN,
                    downgraded=True,
                    reason="three_question_uncertain",
                )
            else:
                return _base(
                    VERDICT_UNCERTAIN,
                    downgraded=True,
                    reason="three_question_contradiction",
                )
        if review.tool_calls >= self.max_tool_calls:
            return _base(
                VERDICT_UNCERTAIN,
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
            return _base(
                VERDICT_UNCERTAIN,
                downgraded=True,
                reason=f"deterministic_check_failed:{why}",
            )
        return _base(VERDICT_REFUTED, quote_verified=True)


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