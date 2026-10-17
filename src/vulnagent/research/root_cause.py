"""Stage D2: rule-based root-cause attribution (roadmap §2 D2).

Roadmap D2 says root-cause is currently a *stub*. This module replaces that
stub with a transparent, rule-based first pass: given a crash stack and the
source around the fault, it produces a structured root-cause record:

  * the dangerous call at/near the fault (e.g. ``strcpy``, ``memcpy``);
  * the location (file:line) where that call appears;
  * a *suspected* CWE mapped from the dangerous-call family;
  * a human-readable description and a candidate patch direction.

It is deliberately conservative: it emits a *hypothesis*, never a verdict.
Only the Verification layer may write CONFIRMED / REJECTED (project rules),
and this record carries no CVE id or answer-holder artifact. The LLM can
later refine it; this is the deterministic, testable baseline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["RootCause", "analyze_root_cause", "DANGEROUS_CALLS"]


#: Dangerous call -> (suspected CWE, patch-direction hint).
DANGEROUS_CALLS: dict[str, tuple[str, str]] = {
    "strcpy": ("CWE-120", "bound the destination buffer; use strncpy_s/strlcpy"),
    "strcat": ("CWE-120", "bound the destination buffer; check lengths before append"),
    "sprintf": ("CWE-120", "use snprintf with an explicit size; avoid unbounded writes"),
    "vsprintf": ("CWE-120", "use vsnprintf with an explicit size"),
    "gets": ("CWE-120", "never use gets(); use fgets with a bounded size"),
    "scanf": ("CWE-120", "width-limit the format; never read into an unbounded buffer"),
    "sscanf": ("CWE-120", "width-limit the format; validate parsed lengths"),
    "memcpy": ("CWE-119", "verify the length argument against the destination capacity"),
    "memmove": ("CWE-119", "verify the length argument against the destination capacity"),
    "bcopy": ("CWE-119", "verify the length argument against the destination capacity"),
    "printf": ("CWE-134", "never pass user input as the format string; use printf(\"%s\", x)"),
    "fprintf": ("CWE-134", "never pass user input as the format string"),
    "malloc": ("CWE-190", "check for integer overflow before sizing the allocation"),
    "calloc": ("CWE-190", "check for overflow of (nmemb * size) before allocation"),
    "realloc": ("CWE-190", "check size arithmetic against the existing allocation"),
    "free": ("CWE-415", "null the pointer after free; avoid double-free"),
}


@dataclass(frozen=True, slots=True)
class RootCause:
    """Structured first-pass root cause for one crash."""

    fault_api: str
    location: str
    suspected_cwe: str
    description: str
    candidate_patch_hint: str
    confidence: str  # low | medium | high (rule-based is always low/medium)


def _find_dangerous_call(stack: list[str]) -> str | None:
    for frame in stack:
        for api in DANGEROUS_CALLS:
            if re.search(rf"\b{re.escape(api)}\b", frame):
                return api
    return None


def _find_in_source(api: str, source: str) -> str:
    """Locate the first occurrence of ``api(`` in the nearby source; return
    a 'file:line' style location (line number within the snippet)."""
    pattern = re.compile(rf"\b{re.escape(api)}\s*\(")
    for lineno, line in enumerate(source.splitlines(), start=1):
        if pattern.search(line):
            return f"<nearby_source>:{lineno}"
    return "<nearby_source>:?"


def analyze_root_cause(stack: list[str], nearby_source: str) -> RootCause:
    """Produce a structured root-cause hypothesis from stack + nearby source."""
    api = _find_dangerous_call(stack)
    if api is None:
        return RootCause(
            fault_api="unknown",
            location="<unknown>",
            suspected_cwe="CWE-unknown",
            description="No recognized dangerous call in stack; root cause unresolved.",
            candidate_patch_hint="manual review required",
            confidence="low",
        )

    cwe, patch = DANGEROUS_CALLS[api]
    location = _find_in_source(api, nearby_source)
    description = (
        f"Fault near dangerous call '{api}' (suspected {cwe}). "
        "Rule-based first pass; LLM may refine with nearby source context."
    )
    return RootCause(
        fault_api=api,
        location=location,
        suspected_cwe=cwe,
        description=description,
        candidate_patch_hint=patch,
        confidence="medium",
    )
