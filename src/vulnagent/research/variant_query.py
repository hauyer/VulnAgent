"""Stage D3: variant-analysis query generator (roadmap §2 D3).

Once a root cause is CONFIRMED, the next leverage is *variant analysis*: sweep
the rest of the codebase for the same bug class and turn one confirmed bug
into N candidate spots. This module turns a root-cause *family* into concrete,
ready-to-run queries:

  * a ``ripgrep`` regular expression matching the same dangerous call family;
  * a ``Semgrep`` rule skeleton (id / languages / message / severity / pattern)
    that can be dropped into a Semgrep run.

It is deliberately narrow and generic: it emits search templates, it does not
itself confirm or dismiss anything (only the Verification layer may write
CONFIRMED / REJECTED, per project rules). The input family is a *bug-class*
label, never a CVE id or an answer-holder artifact.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["VariantQuery", "build_variant_query", "KNOWN_FAMILIES"]


#: Bug-class family -> sibling dangerous APIs that share the root-cause shape.
VULN_FAMILIES: dict[str, dict[str, object]] = {
    "strcpy-family": {
        "apis": ["strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf"],
        "description": "Unbounded string writes / reads (classic buffer overflow family).",
    },
    "memcpy-family": {
        "apis": ["memcpy", "memmove", "bcopy", "strncpy"],
        "description": "Raw memory copies where length is attacker-controlled or mismatched.",
    },
    "format-string": {
        "apis": ["printf", "fprintf", "sprintf", "snprintf", "syslog"],
        "description": "Format-string sinks: user input used as the format argument.",
    },
    "alloc-overflow": {
        "apis": ["malloc", "calloc", "realloc", "xalloc", "malloc_size"],
        "description": "Allocation size computed from attacker input (integer overflow -> under-allocation).",
    },
}

KNOWN_FAMILIES = tuple(sorted(VULN_FAMILIES))


@dataclass(frozen=True, slots=True)
class VariantQuery:
    """A ready-to-run variant sweep for one root-cause bug class."""

    family: str
    description: str
    ripgrep: str
    semgrep_rule: dict[str, object]


def _ripgrep_for(apis: list[str]) -> str:
    # Match "<api>(" across the source, tolerant of whitespace.
    return r"\b(" + "|".join(apis) + r")\s*\("


def build_variant_query(family: str) -> VariantQuery:
    """Build ripgrep + Semgrep queries for a known root-cause family.

    Raises:
        KeyError: if ``family`` is not one of ``KNOWN_FAMILIES``.
    """
    if family not in VULN_FAMILIES:
        raise KeyError(
            f"unknown variant family {family!r}; choose one of {KNOWN_FAMILIES}"
        )
    spec = VULN_FAMILIES[family]
    apis = list(spec["apis"])
    description = str(spec["description"])
    ripgrep = _ripgrep_for(apis)
    semgrep_rule = {
        "id": f"vulnagent.variant.{family}",
        "languages": ["c", "cpp"],
        "severity": "WARNING",
        "message": (
            f"Suspected {family}: sibling of a confirmed root cause. "
            "Review whether the buffer/length is attacker-controlled."
        ),
        "pattern": _pattern_for(apis),
    }
    return VariantQuery(
        family=family,
        description=description,
        ripgrep=ripgrep,
        semgrep_rule=semgrep_rule,
    )


def _pattern_for(apis: list[str]) -> str:
    # Semgrep elliptic pattern matching any call to the family.
    return "$X = " + apis[0] + "(...)"
