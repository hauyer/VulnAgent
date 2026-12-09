"""Evidence independence evaluation (V0.5 Evidence Provenance).

The verifier must not treat three evidence pieces from the *same* analysis
family (e.g. native-taint emitting SOURCE_LOCATION + CODE_SNIPPET + TAINT_PATH)
as three independent sources.

Independence is derived from the producing ``Evidence.source``, not from a
string the producer can set for itself.  A producer that writes
``provenance.independence_group`` to something different from its own source
family is treated as a *conflict*: the derived value wins and the conflict is
reported, so "three independent sources" can never be claimed by relabelling.

Backwards compatibility: legacy evidence without provenance metadata falls back
to its evidence type, which reproduces the pre-V0.5 behaviour.
"""
from typing import Any

from vulnagent.contracts import Evidence

PROVENANCE_KEY = "provenance"

#: Ordered prefix/fragment rules mapping a producer name to an analysis family.
#: The family — not the individual tool — is what counts as "independent".
_SOURCE_FAMILIES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("review", "critic", "judge", "debate", "refute"), "review"),
    (("fuzz", "afl", "libfuzzer", "sanitizer", "crash", "replay", "runtime",
      "docker", "poc", "dynamic"), "dynamic_execution"),
    (("taint", "index", "static", "program", "ast", "slic", "source", "code"),
     "static_source"),
    (("report",), "report"),
    (("model", "llm", "reasoning"), "model"),
)


def _family_of(source: str) -> str | None:
    lowered = (source or "").strip().lower()
    if not lowered:
        return None
    for fragments, family in _SOURCE_FAMILIES:
        if any(fragment in lowered for fragment in fragments):
            return family
    return None


def provenance_of(evidence: Evidence) -> dict[str, Any]:
    """Return the provenance dict carried on a legacy Evidence (may be empty)."""
    data = evidence.data or {}
    provenance = data.get(PROVENANCE_KEY)
    if isinstance(provenance, dict):
        return provenance
    return {}


def declared_group_of(evidence: Evidence) -> str | None:
    """The group the producer *claims* (may be absent or wrong)."""
    provenance = provenance_of(evidence)
    group = provenance.get("independence_group")
    if group:
        return str(group)
    direct = (evidence.data or {}).get("independence_group")
    if direct:
        return str(direct)
    return None


def independence_group_of(evidence: Evidence) -> str:
    """Resolve the independence group from the producer, not its self-report.

    Resolution order:
      1. when a group is declared, the analysis family derived from
         ``evidence.source`` wins if the producer name resolves to a known
         family; otherwise the declared label is kept (tool-level labels);
      2. evidence without a declared group falls back to its evidence type —
         the pre-V0.5 legacy behaviour, byte-for-byte.

    A producer that declares a group different from its own source family is
    a conflict: the derived family wins (see :meth:`conflicts`), so relabelling
    one analyzer's output cannot manufacture "independent sources".
    """
    declared = declared_group_of(evidence)
    if declared:
        return _family_of(evidence.source) or declared
    return evidence.evidence_type.value


class EvidenceIndependenceEvaluator:
    """Counts distinct independent sources among a set of evidence items."""

    def independent_sources(self, items: list[Evidence]) -> list[str]:
        """Return the ordered list of distinct independence groups."""
        seen: dict[str, bool] = {}
        ordered: list[str] = []
        for item in items:
            group = independence_group_of(item)
            if group not in seen:
                seen[group] = True
                ordered.append(group)
        return ordered

    def count(self, items: list[Evidence]) -> int:
        """Number of distinct independent sources (fallback: distinct types)."""
        return len(self.independent_sources(items))

    def conflicts(self, items: list[Evidence]) -> list[dict[str, Any]]:
        """Producer-declared groups that disagree with the derived family."""
        out: list[dict[str, Any]] = []
        for item in items:
            declared = declared_group_of(item)
            derived = independence_group_of(item)
            if declared and declared != derived:
                out.append({
                    "evidence_id": item.evidence_id,
                    "source": item.source,
                    "declared_group": declared,
                    "derived_group": derived,
                })
        return out


__all__ = [
    "EvidenceIndependenceEvaluator",
    "declared_group_of",
    "independence_group_of",
    "provenance_of",
]