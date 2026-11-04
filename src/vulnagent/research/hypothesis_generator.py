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

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath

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
from vulnagent.research.program_index import ProgramIndex
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.sink_catalog import DANGEROUS_SINKS, SINK_BY_NAME
from vulnagent.research.taint import STORE_CALLSITE_PREFIX, TaintSummary

__all__ = [
    "generate_hypotheses",
    "reorder_by_feedback",
    "build_localization_facts",
    "localize_ranked_candidates",
    "build_pre_execution_hypothesis_set",
    "PreExecutionHypothesisSet",
    "scope_hypotheses_to_instrumented_universe",
]

#: The dangerous call surface the discovery layer cares about. Derived from the
#: sink catalog (tiers ``write``/``exec``), so the catalog stays the single
#: source of truth; this is a *lead surface*, not a vuln verdict. The legacy
#: seven names are kept explicitly: the derivation only ever adds names.
DANGEROUS: set[str] = {
    "strcpy", "strcat", "sprintf", "memcpy", "memmove", "free", "malloc",
} | {sink.name for sink in DANGEROUS_SINKS if sink.tier in {"write", "exec"}}

_NON_PRODUCT_PATH_PARTS = frozenset({
    "test", "tests", "testdata", "test_data", "test-utils", "test_utils",
    "testsuite", "fuzz", "fuzzers", "oss-fuzz", "ossfuzz", "benchmark",
    "benchmarks", "example", "examples", "sample", "samples",
})


def _is_product_callsite_path(file_path: str) -> bool:
    """Exclude test fixtures and harness glue from product hypotheses."""

    path = PurePosixPath(str(file_path).replace("\\", "/"))
    parts = tuple(part.casefold() for part in path.parts)
    if any(part in _NON_PRODUCT_PATH_PARTS for part in parts[:-1]):
        return False
    name = path.name.casefold()
    return not (
        name.startswith(("test_", "tests_", "fuzz_"))
        or name.endswith(("_test.c", "_test.cc", "_test.cpp", ".test.c", ".spec.c"))
        or "fuzzer" in name
    )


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
                callsite_id=cs.site_id,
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
    """CWE lead for a callee: the sink catalog is authoritative, the legacy
    name table is only a fallback for names the catalog does not carry."""
    entry = SINK_BY_NAME.get(sink.casefold())
    if entry is not None:
        return entry.cwe
    table = {
        "strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-120",
        "memcpy": "CWE-119", "memmove": "CWE-119",
        "free": "CWE-415", "malloc": "CWE-190",
    }
    return table.get(sink.casefold(), "CWE-unknown")


#: AUD-15: tier priority for ranking leads. Higher tiers first; the catalog
#: is the authority. Unknown/missing tiers sort last but are never dropped.
_TIER_PRIORITY = {"write": 0, "exec": 1, "leak": 2, "read": 3}


def _tier_rank(tier: str) -> int:
    return _TIER_PRIORITY.get(tier, len(_TIER_PRIORITY))


def _taint_annotation(
    summary: TaintSummary | None,
    *,
    callsite_id: str,
    callee: str,
    function: str = "",
) -> dict:
    """Project one callsite's taint status WITHOUT deciding anything.

    Every status is preserved verbatim (``no_path`` stays ``no_path`` and
    ``budget_exhausted`` keeps its counter reason); nothing here filters a
    lead, maps a status to a vulnerability verdict, or bypasses the
    ``type_origin`` / ``harness_validity`` gates (this layer has no verdict
    vocabulary at all).
    """
    sink = SINK_BY_NAME.get(callee.casefold())
    annotation = {
        "taint_status": "unknown",
        "taint_path": (),
        "source_kind": "",
        "sink_tier": sink.tier if sink is not None else "",
        "sink_subtype": sink.subtype if sink is not None else "",
        # T11: store-shape labels observed in the same function. Annotation
        # only -- they never re-rank, filter or drop this lead.
        "store_subtypes": (),
        "taint_confidence": "unknown",
        "taint_reason": "",
        "path_id": "",
        "driven_by": "",
        "argument_index": None,
        "field": "",
    }
    if summary is None:
        return annotation

    if function:
        annotation["store_subtypes"] = tuple(sorted({
            path.sink.subtype
            for path in summary.paths
            if path.sink.callsite_id.startswith(STORE_CALLSITE_PREFIX)
            and path.sink.function == function
        }))

    status = summary.paths_by_callsite.get(callsite_id, "")
    if not status:
        # A summary-level failure closes the whole analysis: a callsite it
        # never classified must inherit ``budget_exhausted`` / ``unavailable``
        # rather than fall through to a fabricated "no flow".
        status = (
            summary.status
            if summary.status in {"budget_exhausted", "unavailable"}
            else "unknown"
        )
    annotation["taint_status"] = status
    if status in {"budget_exhausted", "unavailable"}:
        # Keep the raw reason so a budget hit is never read as "no flow".
        annotation["taint_reason"] = summary.reason
    if status != "path_found":
        return annotation

    candidates = [
        path for path in summary.paths
        if path.sink.callsite_id == callsite_id
    ]
    if not candidates:
        # Fail closed rather than claim a path the DTO does not carry.
        annotation["taint_status"] = "unknown"
        return annotation
    best = min(
        candidates,
        key=lambda path: (_tier_rank(path.sink.tier), path.path_len, path.path_id),
    )
    annotation.update({
        "taint_path": tuple(
            f"{step.function}@{step.file}:{step.line}" for step in best.steps
        ),
        "source_kind": best.source.kind,
        "sink_tier": best.sink.tier,
        "sink_subtype": best.sink.subtype,
        "taint_confidence": best.confidence,
        "path_id": best.path_id,
        # T12: enough to explain the lead -- which shape drove it, which
        # argument position, and the concrete field/argument text.
        "driven_by": best.sink.driven_by,
        "argument_index": best.sink.argument_index,
        "field": best.sink.field,
    })
    return annotation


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


# ---------------------------------------------------------------------------
# Stage C1: the bounded pre-execution candidate hypothesis set.
#
# Built from ProgramIndex facts BEFORE the first fuzz/build/exec action and
# persisted as the FIRST decision-trace record. Each hypothesis is a structured
# lead (target sink + input control path + preconditions + expected observation
# + falsification + evidence ref + kept_unknown) -- never a bare CWE label.
# It stays a lead: nothing here promotes anything to CONFIRMED.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PreExecutionHypothesisSet:
    """The bounded set of candidate hypotheses established before execution."""

    hypotheses: tuple[Hypothesis, ...]
    source_snapshot_id: str
    entries: tuple[str, ...]
    bounded_by: int
    #: evidence references per hypothesis: stable callsite id / file:line / file hash.
    evidence_refs: tuple[dict, ...]
    #: free-text honest unknowns that no static scan can resolve yet.
    kept_unknowns: tuple[str, ...]
    #: Dangerous call sites ignored because they belong to test/harness paths.
    excluded_non_product_site_count: int = 0

    def to_dict(self) -> dict:
        return {
            "source_snapshot_id": self.source_snapshot_id,
            "declared_entries": list(self.entries),
            "bounded_by": self.bounded_by,
            "size": len(self.hypotheses),
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "evidence_refs": [dict(r) for r in self.evidence_refs],
            "kept_unknowns": list(self.kept_unknowns),
            "excluded_non_product_site_count": self.excluded_non_product_site_count,
            "established_before_first_execution": True,
        }


def scope_hypotheses_to_instrumented_universe(
    hypotheses: tuple[Hypothesis, ...],
    *,
    callsite_functions: Mapping[str, str],
    callsite_files: Mapping[str, str] | None = None,
    function_source_files: Mapping[str, Iterable[str]] | None = None,
    coverage_status: str,
    instrumented_universe: frozenset[str] | set[str],
    coverage_identity: Mapping[str, str],
) -> tuple[tuple[Hypothesis, ...], dict[str, object]]:
    """Select execution leads proven to belong to the current fuzz binary.

    The pre-execution set remains immutable evidence. This function only scopes
    which of those leads may receive function-focused execution for one measured
    build. Unknown coverage, incomplete identity, or unresolved callsites fail
    open: retain the lead and record why it could not be scoped.
    """
    required_identity = ("build_hash", "source_hash", "binary_hash", "harness_hash")
    missing_identity = [
        name for name in required_identity
        if not coverage_identity.get(name)
        or coverage_identity.get(name) == "unknown"
    ]
    if coverage_status != "ok":
        reason = f"coverage_{coverage_status}"
    elif missing_identity:
        reason = "coverage_identity_incomplete"
    elif not instrumented_universe:
        reason = "instrumented_universe_empty"
    else:
        reason = ""

    if reason:
        return tuple(hypotheses), {
            "status": "unknown",
            "reason": reason,
            "coverage_identity": dict(coverage_identity),
            "required_identity_fields": list(required_identity),
            "missing_identity_fields": missing_identity,
            "instrumented_function_count": len(instrumented_universe),
            "selected_hypothesis_ids": [h.hypothesis_id for h in hypotheses],
            "excluded": [],
            "retained_unknown": [
                {"hypothesis_id": h.hypothesis_id,
                 "callsite_id": h.callsite_id,
                 "reason": "execution scope unavailable; retained as unknown"}
                for h in hypotheses
            ],
        }

    symbols = set(instrumented_universe)
    selected: list[Hypothesis] = []
    excluded: list[dict[str, str]] = []
    retained_unknown: list[dict[str, str]] = []
    symbol_matches: list[dict[str, str]] = []
    for hypothesis in hypotheses:
        callsite_id = str(hypothesis.callsite_id or "")
        function = str(callsite_functions.get(callsite_id) or "")
        if not function:
            selected.append(hypothesis)
            retained_unknown.append({
                "hypothesis_id": hypothesis.hypothesis_id,
                "callsite_id": callsite_id,
                "reason": "callsite enclosing function unresolved; retained as unknown",
            })
            continue

        source_file = str((callsite_files or {}).get(callsite_id) or "")
        match_status, symbol, match_reason = _match_instrumented_function(
            function, source_file, symbols,
            known_source_files=(function_source_files or {}).get(
                _short_function_name(function), (),
            ),
        )
        if match_status == "matched":
            selected.append(hypothesis)
            symbol_matches.append({
                "hypothesis_id": hypothesis.hypothesis_id,
                "callsite_id": callsite_id,
                "source_file": source_file,
                "enclosing_function": function,
                "instrumented_symbol": symbol,
                "match_method": match_reason,
            })
        elif match_status == "absent":
            excluded.append({
                "hypothesis_id": hypothesis.hypothesis_id,
                "callsite_id": callsite_id,
                "enclosing_function": function,
                "reason": "enclosing function absent from current instrumented binary",
            })
        else:
            selected.append(hypothesis)
            retained_unknown.append({
                "hypothesis_id": hypothesis.hypothesis_id,
                "callsite_id": callsite_id,
                "reason": match_reason,
            })

    return tuple(selected), {
        "status": "measured",
        "reason": "",
        "coverage_identity": dict(coverage_identity),
        "required_identity_fields": list(required_identity),
        "missing_identity_fields": [],
        "instrumented_function_count": len(instrumented_universe),
        "selected_hypothesis_ids": [h.hypothesis_id for h in selected],
        "symbol_matches": symbol_matches,
        "excluded": excluded,
        "retained_unknown": retained_unknown,
    }


def _match_instrumented_function(
    function: str,
    source_file: str,
    instrumented_universe: set[str],
    *,
    known_source_files: Iterable[str] = (),
) -> tuple[str, str, str]:
    """Match a ProgramIndex function to one llvm-cov symbol conservatively.

    llvm-cov commonly exports both a bare name and a ``basename:function``
    name. Prefer the source-qualified identity. A short-name match is accepted
    only when it identifies one function in the measured binary; collisions
    remain unknown so they cannot create a false execution exclusion.
    """
    requested = _short_function_name(function)
    if not requested:
        return "ambiguous", "", "function name could not be normalized; retained as unknown"

    source_path = _normalized_path(source_file)
    source_basename = _source_basename(source_path)
    known_paths = {
        _normalized_path(path) for path in known_source_files
        if _normalized_path(path)
    }
    if source_path:
        known_paths.add(source_path)
    qualified: list[tuple[str, str]] = []
    bare: list[str] = []
    for symbol in instrumented_universe:
        symbol_function, symbol_file = _coverage_symbol_parts(symbol)
        if symbol_function != requested:
            continue
        if symbol_file:
            qualified.append((symbol, symbol_file))
        else:
            bare.append(symbol)

    if source_basename:
        same_file = [
            symbol for symbol, filename in qualified
            if _coverage_path_matches(
                filename, source_path, source_basename, known_paths,
            )
        ]
        if len(same_file) == 1:
            symbol_path = _coverage_symbol_parts(same_file[0])[1]
            method = (
                "source_path_and_function" if "/" in symbol_path
                else "unique_source_basename_and_function"
            )
            return "matched", same_file[0], method
        if len(same_file) > 1:
            return "ambiguous", "", "multiple coverage symbols match source file and function; retained as unknown"
        if qualified:
            return "ambiguous", "", "function exists in coverage under a different source file; retained as unknown"
        if len(bare) == 1:
            return "matched", bare[0], "unique_unqualified_function"
        if len(bare) > 1:
            return "ambiguous", "", "multiple unqualified coverage symbols match function; retained as unknown"
        return "absent", "", ""

    identities = {filename.casefold() for _, filename in qualified}
    if len(qualified) == 1:
        return "matched", qualified[0][0], "unique_source_qualified_function"
    if len(identities) == 1 and qualified:
        # Multiple spellings for one source/function may include a bare alias.
        return "matched", sorted(symbol for symbol, _ in qualified)[0], "unique_source_qualified_function"
    if qualified:
        return "ambiguous", "", "function name maps to multiple coverage files; retained as unknown"
    if len(bare) == 1:
        return "matched", bare[0], "unique_unqualified_function"
    if len(bare) > 1:
        return "ambiguous", "", "multiple unqualified coverage symbols match function; retained as unknown"
    return "absent", "", ""


def _short_function_name(value: str) -> str:
    """Normalize ProgramIndex and llvm-cov function spellings for lookup."""
    name = str(value or "").strip().split("(", 1)[0]
    if ":" in name:
        prefix, suffix = name.rsplit(":", 1)
        if _source_basename(prefix):
            name = suffix
    return name.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()


def _source_basename(value: str) -> str:
    return PurePosixPath(_normalized_path(value)).name if value else ""


def _normalized_path(value: str) -> str:
    normalized = str(value or "").strip().replace("\\", "/")
    if len(normalized) >= 2 and normalized[1] == ":":
        normalized = normalized[2:]
    return str(PurePosixPath(normalized)) if normalized else ""


def _coverage_path_matches(
    coverage_file: str,
    source_path: str,
    source_basename: str,
    known_source_files: set[str],
) -> bool:
    """Match llvm-cov's source token without guessing basename collisions."""
    coverage_path = _normalized_path(coverage_file).lstrip("/")
    target_path = source_path.lstrip("/")
    if "/" in coverage_path:
        return (
            coverage_path.casefold() == target_path.casefold()
            or coverage_path.casefold().endswith("/" + target_path.casefold())
            or target_path.casefold().endswith("/" + coverage_path.casefold())
        )
    candidates = {
        path for path in known_source_files
        if _source_basename(path).casefold() == coverage_path.casefold()
    }
    return (
        len(candidates) == 1
        and source_basename.casefold() == coverage_path.casefold()
        and source_path in candidates
    )


def _coverage_symbol_parts(symbol: str) -> tuple[str, str]:
    """Return function name and optional source basename from llvm-cov name."""
    value = str(symbol or "").strip().split("(", 1)[0]
    if ":" in value:
        prefix, suffix = value.rsplit(":", 1)
        basename = _source_basename(prefix)
        if PurePosixPath(basename).suffix.casefold() in {
            ".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cxx", ".hxx", ".m", ".mm",
        }:
            return _short_function_name(suffix), _normalized_path(prefix)
    return _short_function_name(value), ""


def build_pre_execution_hypothesis_set(
    program_index: ProgramIndex,
    *,
    run_id: str,
    max_hypotheses: int = 8,
    reachability: ReachabilitySummary | None = None,
    taint: TaintSummary | None = None,
) -> PreExecutionHypothesisSet:
    """Assemble the bounded candidate hypothesis set from ProgramIndex facts.

    Runs on the immutable source snapshot ONLY: no fuzz, no build, no model, no
    dynamic observation may happen before this set is established and persisted.

    Ranking: sink tier first (``write`` > ``exec`` > ``leak`` > ``read``), then
    call sites with an explicit entry-to-site path, then call sites whose
    callee is statically reachable from a declared entry even though the
    concrete path is unresolved, then direct declared-entry sites, then sites
    whose path remains unresolved. Reachability only re-orders leads:
    ``unknown`` never lowers a site and never removes a hypothesis.

    ``taint`` (defaults to ``program_index.taint``) is written as an annotation
    only: every taint status -- including ``no_path`` and ``budget_exhausted``
    -- keeps its lead. Nothing here maps taint to a vulnerability verdict, and
    the ``type_origin`` / ``harness_validity`` gates are untouched.

    The set is hard-capped at ``max_hypotheses`` -- the unbounded cartesian
    product is exactly what C1 forbids.
    """
    summary = taint if taint is not None else program_index.taint
    entries = program_index.entry_api_names
    reachable_sinks = (
        {name.casefold() for name in reachability.reachable_sinks}
        if reachability is not None else set()
    )
    site_ids: set[str] = set()
    ranked: list = []
    excluded_non_product_site_count = 0
    for ref in program_index.call_sites:
        if ref.callee_name.casefold() not in DANGEROUS:
            continue
        if not _is_product_callsite_path(ref.file):
            excluded_non_product_site_count += 1
            continue
        sid = ref.stable_callsite_id
        if not sid or sid in site_ids:
            continue
        site_ids.add(sid)
        enc = ref.enclosing_function or ""
        if getattr(ref, "path_resolved", False):
            rank = 0
        elif ref.callee_name.casefold() in reachable_sinks:
            rank = 1
        elif enc in entries:
            rank = 2
        else:
            rank = 3
        annotation = _taint_annotation(
            summary, callsite_id=sid, callee=ref.callee_name,
            function=enc,
        )
        ranked.append((_tier_rank(annotation["sink_tier"]), rank, annotation, ref))
    ranked.sort(key=lambda t: (t[0], t[1], t[3].file, t[3].line or 0))

    hypotheses: list[Hypothesis] = []
    evidence_refs: list[dict] = []
    for n, (_tier, _rank, annotation, ref) in enumerate(ranked[:max_hypotheses]):
        loc = f"{ref.file}:{ref.line}" if ref.file and ref.line else (
            ref.enclosing_function or ref.callee_name)
        enc = ref.enclosing_function or "unknown"
        static_path = tuple(getattr(ref, "entry_to_callsite_path", ()) or ())
        resolved_path = bool(static_path)
        reach_chain = (
            (*static_path, ref.callee_name) if resolved_path else tuple(entries)
        )
        if resolved_path:
            path_text = " -> ".join((*static_path, ref.callee_name))
            required_conditions = (
                "parser-derived static path to this callsite (a lead, not runtime "
                f"proof): {path_text}; fuzz input must still satisfy the parser's "
                "runtime conditions"
            )
            kept_unknown = (
                "entry-to-callsite path is parser-derived; actual input reachability, "
                "state constraints and trigger condition remain unknown until observed"
            )
        else:
            required_conditions = (
                f"fuzz bytes enter through declared public entry(s) "
                f"[{', '.join(entries) or 'unknown'}] via the lifecycle harness; "
                f"the statically-scanned call edge entry -> {enc} is NOT resolved "
                "by the regex-static program facts (unknown control path, not assumed)"
            )
            kept_unknown = (
                "entry->sink call edge unproven by the synchronous scan; coverage "
                "availability unmeasured until the first coverage-instrumented run"
            )
        hypotheses.append(Hypothesis(
            hypothesis_id=f"hyp-pre-{run_id}-{n + 1}",
            cwe=_cwe_for(ref.callee_name),
            target_sink=ref.callee_name,
            reach_chain=reach_chain,
            callsite=loc,
            callsite_id=ref.stable_callsite_id,
            required_conditions=required_conditions,
            expected_observation=(
                f"a sanitizer fault at {loc} ({ref.callee_name} in {enc}), or "
                f"measurable new target coverage of {enc} after a bounded fuzz block"
            ),
            falsification=(
                f"after a bounded fuzz on this build: no fault at {loc} AND no "
                f"observed coverage growth of {enc} -- lead not_observed. Budget "
                "exhaustion / coverage unavailable is under-observation, NOT a "
                "refutation"
            ),
            kept_unknown=kept_unknown,
            reachability_status=(
                "reachable"
                if ref.callee_name.casefold() in reachable_sinks
                else "unknown"
            ),
            # AUD-15 T6: taint is an annotation, never a verdict. The status is
            # copied verbatim so ``no_path`` and ``budget_exhausted`` stay
            # distinguishable for every consumer.
            taint_status=annotation["taint_status"],
            taint_path=annotation["taint_path"],
            source_kind=annotation["source_kind"],
            sink_tier=annotation["sink_tier"],
            sink_subtype=annotation["sink_subtype"],
            store_subtypes=annotation["store_subtypes"],
            taint_confidence=annotation["taint_confidence"],
            taint_reason=annotation["taint_reason"],
        ))
        evidence_refs.append({
            "hypothesis_id": f"hyp-pre-{run_id}-{n + 1}",
            "callsite_id": ref.stable_callsite_id,
            "file": ref.file, "line": ref.line,
            "file_hash": ref.file_hash,
            "callee": ref.callee_name,
            "enclosing_function": enc,
            "resolution_status": ref.resolution_status,
            "entry_api": str(getattr(ref, "entry_api", "") or ""),
            "entry_to_callsite_path": list(static_path),
            "path_resolved": resolved_path,
            "reachability_status": (
                "reachable"
                if ref.callee_name.casefold() in reachable_sinks
                else "unknown"
            ),
            "semantic_context": program_index.semantic_context_for_callsite(
                ref.stable_callsite_id,
            ),
            # AUD-15 T6: keep the raw taint status + reason on the evidence
            # ref so downstream (report/verification) never folds a budget hit
            # into ``no_path``.
            "taint": {
                "taint_status": annotation["taint_status"],
                "path_id": annotation["path_id"],
                "source_kind": annotation["source_kind"],
                "sink_tier": annotation["sink_tier"],
                "confidence": annotation["taint_confidence"],
                "reason": annotation["taint_reason"],
                # T11/T12: annotation-only explanation fields.
                "sink_subtype": annotation["sink_subtype"],
                "store_subtypes": list(annotation["store_subtypes"]),
                "driven_by": annotation["driven_by"],
                "argument_index": annotation["argument_index"],
                "field": annotation["field"],
            },
        })

    unknowns: list[str] = []
    if not program_index.call_sites:
        unknowns.append(
            "no concrete call sites found by the synchronous scan; "
            "hypothesis set rests on declared entries only (leads stay weak)"
        )
    elif not ranked:
        unknowns.append(
            "no dangerous call sites were retained from production source; "
            "test and harness call sites are excluded from product hypotheses"
        )
    if excluded_non_product_site_count:
        unknowns.append(
            f"excluded {excluded_non_product_site_count} dangerous call sites "
            "from test, example, benchmark, or fuzz-harness paths"
        )
    if not entries:
        unknowns.append("no declared public entries; input control path is unknown")
    return PreExecutionHypothesisSet(
        hypotheses=tuple(hypotheses),
        source_snapshot_id=program_index.source_snapshot_id,
        entries=tuple(entries),
        bounded_by=int(max_hypotheses),
        evidence_refs=tuple(evidence_refs),
        kept_unknowns=tuple(unknowns),
        excluded_non_product_site_count=excluded_non_product_site_count,
    )
