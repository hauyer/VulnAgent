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

import json
import re
from dataclasses import dataclass, field
from typing import Any, Sequence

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
    "none",
)
_QUOTE_WINDOW = 2
_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


@dataclass(frozen=True, slots=True)
class SkepticCandidate:
    """One ranked candidate handed to the Skeptic."""

    candidate_id: str
    entry_file: str = ""
    entry_line: int = 0
    sink_file: str = ""
    sink_line: int = 0
    claim_brief: str = ""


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
        }


@dataclass(slots=True)
class SkepticReview:
    """Per-case review outcome: verdicts, the demoted tail and its telemetry."""

    verdicts: dict[str, SkepticVerdict] = field(default_factory=dict)
    demoted_ids: list[str] = field(default_factory=list)
    tool_calls: int = 0
    model_calls: int = 0
    errors: list[str] = field(default_factory=list)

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


def build_skeptic_prompt(candidate: SkepticCandidate, *, claimed: str = "") -> str:
    """Compose the one-shot adjudication prompt for a single candidate."""
    parts = [
        "You are an adversarial reviewer of one static-analysis finding.",
        "Decide whether the claimed sink is actually reachable and unsafe, or "
        "whether an existing guard/sanitizer/test-only path already neutralises it.",
        "",
        f"Candidate: {candidate.candidate_id}",
        f"Entry: {candidate.entry_file}:{candidate.entry_line or '?'}",
        f"Sink: {candidate.sink_file}:{candidate.sink_line or '?'}",
        f"Claim: {candidate.claim_brief or '(none)'}",
    ]
    files = [p for p in (candidate.entry_file, candidate.sink_file) if p]
    if files:
        parts.append("Files you may cite: " + ", ".join(dict.fromkeys(files)))
    if claimed:
        parts.extend(["", "Already claimed by the locator:", claimed.strip()[:2000]])
    parts.extend([
        "",
        "Answer with ONE JSON object and nothing else:",
        '{"verdict": "supported|refuted|uncertain", '
        '"refutation_kind": "auth_guard|input_sanitizer|unreachable_param|'
        'test_or_dead_code|none", "evidence_file": "path", '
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
        max_tool_calls: int = 4,
        max_output_tokens: int = 1200,
        reasoning_effort: str = "off",
    ) -> None:
        self.llm = llm
        self.browser = browser
        self.max_top = max(1, int(max_top))
        self.max_tool_calls = max(0, int(max_tool_calls))
        # A reviewer answer is one small JSON object. Without an explicit
        # budget the thinking model spends the whole output on reasoning and
        # returns no final content (seen on 4/8 calls of the first run); at
        # ``low`` it still burned minutes per call, so the review runs with
        # reasoning off and a fixed 1200-token answer budget.
        self.max_output_tokens = max(64, int(max_output_tokens))
        self.reasoning_effort = reasoning_effort

    async def review(
        self, candidates: Sequence[SkepticCandidate]
    ) -> SkepticReview:
        """Judge up to ``max_top`` candidates with at most one call each."""
        review = SkepticReview()
        if self.llm is None:
            review.errors.append("no_llm")
            return review
        for candidate in list(candidates)[: self.max_top]:
            try:
                verdict = await self._judge(candidate, review)
            except Exception as exc:  # noqa: BLE001 - a review must not abort a run
                review.errors.append(f"{type(exc).__name__}: {exc}")
                continue
            review.verdicts[candidate.candidate_id] = verdict
            if verdict.demotable:
                review.demoted_ids.append(candidate.candidate_id)
        return review

    async def _judge(
        self, candidate: SkepticCandidate, review: SkepticReview
    ) -> SkepticVerdict:
        prompt = build_skeptic_prompt(candidate)
        review.model_calls += 1
        kwargs: dict[str, Any] = {
            "max_tokens": self.max_output_tokens,
            "reasoning_effort": self.reasoning_effort,
            # The reviewer's whole answer is one JSON object. Asking for a
            # JSON response stops the gateway from returning reasoning only.
            "response_format": {"type": "json_object"},
        }
        try:
            raw = await self.llm.generate(prompt, **kwargs)
        except (TypeError, ValueError):
            # Minimal providers accept the prompt only; the budget is then
            # whatever the provider defaults to.
            raw = await self.llm.generate(prompt)
        text = getattr(raw, "text", raw) or ""
        payload = extract_json_object(text)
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