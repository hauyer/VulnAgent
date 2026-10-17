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
from vulnagent.research.localized_candidates import (
    CandidateBudget,
    DangerSiteFact,
    EntryFact,
    LocalizationFacts,
    LocalizedCandidate,
    build_static_candidates,
    select_top_k,
    validate_llm_picks,
)
from vulnagent.research.program_model import ProgramMap

__all__ = [
    "generate_hypotheses",
    "reorder_by_feedback",
    "build_localization_facts",
    "localize_ranked_candidates",
]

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


# ---------------------------------------------------------------------------
# R8: evidence-bound, budgeted localization candidates (the convergent layer
# that feeds the R4 hypothesis queue instead of an unbounded cartesian product).
# ---------------------------------------------------------------------------


def build_localization_facts(
    pm: ProgramMap,
    *,
    covered: set[str] | None = None,
    context_hints: set[str] | None = None,
) -> LocalizationFacts:
    """Adapt a :class:`ProgramMap` into the R8 convergence facts.

    Entry points come from ``pm.entry_points``; dangerous call sites come from
    the stable call-site extraction. Reachability is recomputed over the real
    static call graph -- never assumed.
    """

    covered = covered or set()
    entries: list[EntryFact] = []
    for ep in pm.entry_points:
        name = ep.get("name") or ep.get("qualified_name") or ep.get("symbol")
        if isinstance(name, str) and name:
            entries.append(
                EntryFact(
                    name=name,
                    file=str(ep.get("file", "")),
                    line=int(ep.get("line") or 0),
                )
            )
    sites: list[DangerSiteFact] = []
    for cs in extract_call_sites(pm, DANGEROUS):
        sites.append(
            DangerSiteFact(
                site_id=cs.site_id,
                enclosing=cs.enclosing_symbol,
                callee=cs.resolved_callee,
                file=cs.file,
                line=cs.line or 0,
            )
        )
    return LocalizationFacts(
        call_graph={k: tuple(v) for k, v in pm.call_graph.items()},
        entries=tuple(entries),
        sites=tuple(sites),
        covered=frozenset(covered),
        context_hints=frozenset(context_hints or ()),
    )


def localize_ranked_candidates(
    pm: ProgramMap,
    *,
    covered: set[str] | None = None,
    context_hints: set[str] | None = None,
    budget: CandidateBudget | None = None,
    llm_picks: list[dict] | None = None,
) -> tuple[list[LocalizedCandidate], object]:
    """R8 entry point: evidence-bound, Top-K-capped localization candidates.

    Returns ``(kept_candidates, selection_report)``. Pairs no external entry can
    reach are dropped and counted; optional ``llm_picks`` are cross-validated
    against program facts (hallucinated files/entries rejected regardless of
    confidence) and merged. The kept set is capped at ``budget.top_k`` and is
    directly projectable onto the R4 hypothesis queue via
    :meth:`LocalizedCandidate.to_hypothesis`.
    """

    budget = budget or CandidateBudget()
    facts = build_localization_facts(pm, covered=covered, context_hints=context_hints)
    generated, dropped = build_static_candidates(facts)
    rejected = 0
    if llm_picks:
        validated = validate_llm_picks(llm_picks, facts)
        rejected = len(validated.unknown)
        merged = list(generated) + list(validated.accepted)
        merged.sort(key=lambda c: c.ranking_score, reverse=True)
        generated = merged
    kept, report = select_top_k(
        generated, budget, dropped_unreachable=dropped, rejected_invalid=rejected
    )
    return kept, report
