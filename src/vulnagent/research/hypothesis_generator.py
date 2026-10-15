"""Stage 0day: coverage-feedback-driven hypothesis generator.

A 0-day system cannot rely on hand-written hypotheses. This generator turns a
ProgramMap + coverage profile into a queue of testable hypotheses, prioritized
by:
  * reachable-but-uncalled sinks (highest — near the bug surface);
  * high-complexity functions not yet covered;
  * dangerous calls in functions with many callers (blast radius).

It also consumes coverage feedback: after a round, edges that were *partially*
covered (the fuzzer reached the function but not the sink) get a higher priority
next round — the system learns where to look, not just what to test.

Batch B (course guide §4.B): hypotheses are now keyed by the *stable call-site
id*, not by the callee name. Two concrete call points that invoke the same
dangerous API (in different functions, files or lines) produce two independent
hypotheses; a dangerous API name alone never auto-promotes to a vuln type.
"""

from __future__ import annotations

from vulnagent.research.call_site import extract_call_sites
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.program_model import ProgramMap

__all__ = ["generate_hypotheses", "reorder_by_feedback"]

#: The dangerous call surface the discovery layer cares about. Kept in sync
#: with the sink catalog; this is a *lead surface*, not a vuln verdict.
DANGEROUS = {
    "strcpy", "strcat", "sprintf", "memcpy", "memmove", "free", "malloc",
}


def generate_hypotheses(pm: ProgramMap, *, covered: set[str] | None = None) -> list[Hypothesis]:
    """Auto-generate a prioritized hypothesis queue from the program map.

    Args:
        pm: built ProgramMap.
        covered: function names observed in coverage (functions the fuzz hit).

    Returns:
        One hypothesis per concrete dangerous call site, deduped by the
        stable call-site id (not by callee name). Ordered: reachable-uncalled
        sites first, then uncovered high-complexity functions.
    """
    covered = covered or set()
    hypotheses: list[Hypothesis] = []

    # Batch B: enumerate concrete call sites (AST facts first, call-graph
    # fallback) and dedup by stable site id. The old code deduped by callee
    # name, which collapsed every strcpy call in the target into one
    # hypothesis.
    sites = extract_call_sites(pm, DANGEROUS)
    seen: set[str] = set()

    for cs in sites:
        if cs.site_id in seen:
            continue
        seen.add(cs.site_id)
        reached = cs.enclosing_symbol in covered
        hypotheses.append(
            Hypothesis(
                hypothesis_id=f"h-auto-{cs.site_id}",
                cwe=_cwe_for(cs.resolved_callee),
                target_sink=cs.resolved_callee,
                reach_chain=(cs.enclosing_symbol, cs.resolved_callee),
                needed_seed_features=(),
                expected_coverage_gain=(
                    f"expect to reach {cs.resolved_callee} at {cs.enclosing_symbol}"
                ),
                falsification=(
                    f"if {cs.resolved_callee} at {cs.enclosing_symbol} "
                    f"({cs.evidence_ref}) remains uncovered after budget, "
                    "this hypothesis is not_observed"
                ),
                callsite=cs.evidence_ref,
            )
        )

    # Prioritize: sinks in functions already reached (closer to bug surface).
    hypotheses.sort(key=lambda h: (
        h.reach_chain[0] in covered,  # reached caller first
        h.target_sink,
    ), reverse=True)
    return hypotheses


def reorder_by_feedback(
    hypotheses: list[Hypothesis],
    *,
    newly_covered: set[str],
) -> list[Hypothesis]:
    """Re-rank hypotheses after a coverage round.

    Hypotheses whose caller was newly covered move up — the fuzzer is now
    closer to that sink, so it is the most promising next target.
    """
    return sorted(
        hypotheses,
        key=lambda h: (h.reach_chain and h.reach_chain[0] in newly_covered),
        reverse=True,
    )


def _cwe_for(sink: str) -> str:
    table = {
        "strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-120",
        "memcpy": "CWE-119", "memmove": "CWE-119",
        "free": "CWE-415", "malloc": "CWE-190",
    }
    return table.get(sink, "CWE-unknown")
