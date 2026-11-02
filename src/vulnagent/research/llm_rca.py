"""LLM-assisted crash root-cause analysis with honest rule-based degradation.

After fuzzing produces a crash, we want a first-pass root-cause hypothesis
(CWE, location, mechanism, confidence) that can be written into
``VulnerabilityCandidate.metadata`` to guide verification and reporting.

Two layers, never a hard failure:

1. If an ``llm_generate`` callable is injected, we feed it the sanitizer header
   and the top stack frames and ask for a strict JSON object. The reply is
   parsed with :func:`json.loads`; any parse error, missing field, or
   out-of-range confidence falls through to the rule baseline.
2. The rule baseline reuses :func:`vulnagent.research.root_cause.analyze_root_cause`,
   which is the deterministic, tested first pass.

The LLM is injected as ``Callable[[str], str] | None``. This module never
imports ollama, never opens a socket, and never raises out of
:func:`analyze_crash_root_cause` -- a crashed LLM backend must not take down
the fuzz pipeline.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from typing import Callable

from vulnagent.research.root_cause import analyze_root_cause

__all__ = [
    "LLMRootCause", "analyze_crash_root_cause",
    "build_root_cause_prompt_with_context",
]

logger = logging.getLogger(__name__)

_CWE_RE = re.compile(r"CWE-\d+")
_STACK_FRAME_LIMIT = 20
_CRASH_LOG_TAIL_CHARS = 2000

#: Map the rule baseline's coarse confidence words to a float in [0, 1] so the
#: LLM and the rule path share one numeric schema for candidate metadata.
_RULE_CONFIDENCE_FLOAT = {"low": 0.3, "medium": 0.6, "high": 0.9}


@dataclass(frozen=True, slots=True)
class LLMRootCause:
    """Structured root-cause hypothesis attached to a fuzzing candidate.

    Attributes:
        cwe_id: ``"CWE-120"`` style id, or ``None`` when neither the LLM nor
            the rule baseline could pin one down.
        location: ``file:line`` or function name where the fault is suspected.
        mechanism: one-sentence human-readable description of the bug class.
        confidence: float in ``[0.0, 1.0]``.
        reasoning: short provenance / raw reasoning string, for debugging.
        source: ``"llm"`` when the LLM produced a valid JSON answer, else
            ``"rule_fallback"``.
    """

    cwe_id: str | None
    location: str
    mechanism: str
    confidence: float
    reasoning: str
    source: str  # "llm" | "rule_fallback"


def _sha256_text(value: str) -> str:
    """Hash text without retaining it in the resulting context metadata."""

    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def build_root_cause_prompt_with_context(
    crash_log: str, top_frames: list[str],
) -> tuple[str, dict[str, object]]:
    """Build the exact root-cause prompt and a metadata-only input ledger.

    The ledger fingerprints the bounded crash-log tail and stack-frame subset
    without storing either source text or the resulting prompt.
    """

    log_tail = (
        crash_log[-_CRASH_LOG_TAIL_CHARS:]
        if len(crash_log) > _CRASH_LOG_TAIL_CHARS else crash_log
    )
    selected_frames = top_frames[:_STACK_FRAME_LIMIT]
    frames = "\n".join(selected_frames)
    prompt = (
        "You are analyzing a sanitizer crash from a libFuzzer run. "
        "Identify the most likely root cause.\n"
        "Output ONLY a single JSON object, no prose, no markdown, exactly this shape:\n"
        '{"cwe_id":"CWE-xxx" or "", "location":"file:line or function name", '
        '"mechanism":"one-sentence root cause", "confidence":0.0}\n'
        "Rules: cwe_id must look like CWE-120 / CWE-119 / CWE-416 ... or be an empty "
        "string if unknown; confidence is a float in [0.0, 1.0]. Do not provide "
        "private chain-of-thought; provide only the requested concise mechanism.\n"
        f"=== sanitizer header ===\n{log_tail}\n"
        f"=== top stack frames ===\n{frames}\n"
    )
    frame_material = "\n".join(selected_frames)
    context: dict[str, object] = {
        "schema": "root_cause_prompt_context/1",
        "prompt_template_version": "sanitizer_root_cause/1",
        "prompt_sha256": _sha256_text(prompt),
        "prompt_characters": len(prompt),
        "inputs": {
            "sanitizer_log_tail": {
                "sha256": _sha256_text(log_tail),
                "source_text_sha256": _sha256_text(crash_log),
                "included_characters": len(log_tail),
                "source_characters": len(crash_log),
                "omitted_prefix_characters": len(crash_log) - len(log_tail),
            },
            "top_stack_frames": {
                "sha256": _sha256_text(frame_material),
                "source": "derived_from_sanitizer_log",
                "available_count": len(top_frames),
                "included_count": len(selected_frames),
                "max_frames": _STACK_FRAME_LIMIT,
            },
        },
        "source_excerpt_text_persisted": False,
        "raw_prompt_persisted": False,
    }
    return prompt, context


def _build_prompt(crash_log: str, top_frames: list[str]) -> str:
    """Backward-compatible prompt-only projection."""

    return build_root_cause_prompt_with_context(crash_log, top_frames)[0]


def _coerce_cwe(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    return s if _CWE_RE.fullmatch(s) else None


def _parse_llm_reply(raw: str) -> LLMRootCause | None:
    """Best-effort parse; return ``None`` on any schema violation."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    location = data.get("location")
    mechanism = data.get("mechanism")
    confidence = data.get("confidence")
    if not isinstance(location, str) or not isinstance(mechanism, str):
        return None
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        return None
    conf_f = float(confidence)
    if not (0.0 <= conf_f <= 1.0):
        return None
    return LLMRootCause(
        cwe_id=_coerce_cwe(data.get("cwe_id")),
        location=location.strip() or "<unknown>",
        mechanism=mechanism.strip() or "unknown",
        confidence=conf_f,
        reasoning=raw.strip()[:500],
        source="llm",
    )


def _rule_fallback(top_frames: list[str]) -> LLMRootCause:
    rc = analyze_root_cause(top_frames, nearby_source="")
    conf = _RULE_CONFIDENCE_FLOAT.get(rc.confidence, 0.2)
    return LLMRootCause(
        cwe_id=_coerce_cwe(rc.suspected_cwe),
        location=rc.location,
        mechanism=rc.description,
        confidence=conf,
        reasoning=(
            f"rule-based first pass (fault_api={rc.fault_api}, "
            f"patch_hint={rc.candidate_patch_hint})"
        ),
        source="rule_fallback",
    )


def analyze_crash_root_cause(
    *,
    llm_generate: Callable[[str], str] | None,
    crash_log: str,
    top_frames: list[str],
) -> LLMRootCause:
    """Produce a root-cause hypothesis for one crash.

    Args:
        llm_generate: injected sync LLM callable; ``None`` skips the LLM and
            goes straight to the rule baseline.
        crash_log: the sanitizer / fuzzer stderr (only the tail is used).
        top_frames: symbolicated stack frames, deepest first.

    Never raises. On any LLM failure (call error, bad JSON, out-of-range
    confidence, missing fields) it logs and falls back to the rule baseline.
    """
    if llm_generate is None:
        return _rule_fallback(top_frames)
    prompt = _build_prompt(crash_log, top_frames)
    try:
        raw = llm_generate(prompt)
    except Exception as exc:  # noqa: BLE001 - backend must never take down fuzzing
        logger.warning("llm root-cause call failed (%s); using rule fallback", exc)
        return _rule_fallback(top_frames)
    parsed = _parse_llm_reply(raw)
    if parsed is None:
        logger.info("llm root-cause reply unparseable; using rule fallback")
        return _rule_fallback(top_frames)
    return parsed
