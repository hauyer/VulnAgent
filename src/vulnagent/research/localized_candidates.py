"""R8: converge localization candidates and prove model contribution.

The old localization layer emitted an *unbounded cartesian product* of
``entry_point x critical_operation`` pairs (see
``benchmark/course_vulngym_localize.synthesize_findings``): 27,960 candidates
on 30 VulnGym entries, of which the ``llm`` origin contributed 80 picks that
matched **0** ground-truth lines. Recall-only scoring never penalized this, so
"more candidates" looked like "better localization". R8 fixes that.

This module is the convergent, evidence-bound candidate layer. Every emitted
source/sink pair carries *reviewable causal evidence*:

  * ``propagation_path`` -- the static call chain from an external entry to the
    enclosing function of the dangerous call (``()`` = unknown, never a guessed
    chain);
  * ``control_conditions`` -- length/index guards near the sink (from bounded
    propagation facts), recorded as leads, not as a verdict;
  * ``reachability`` -- ``reachable`` / ``unreachable`` / ``unknown``;
  * an interpretable ``ranking_score = reach x input_control x danger x context``.

Pairs with **no propagation path from any external entry to the sink** are
dropped (counted in the report), not silently emitted. Pairs whose reachability
is unknown are kept but scored low and flagged -- they are leads, not findings.

Every candidate has a downstream consumer: :meth:`LocalizedCandidate.to_hypothesis`
projects it onto the research :class:`~vulnagent.research.hypothesis.Hypothesis`
queue that the R4 bounded research loop consumes. Nothing here promotes a
candidate to ``CONFIRMED``; Verification remains the only status boundary.

This is research-internal. The frozen public contracts are untouched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.sink_catalog import (
    DANGEROUS_SINKS,
    SINK_BY_NAME,
    SINK_TIER_ORDER,
)

__all__ = [
    "EntryFact",
    "DangerSiteFact",
    "LocalizationFacts",
    "LocalizedCandidate",
    "CandidateBudget",
    "CandidateSelectionReport",
    "ValidatedLLMPicks",
    "build_static_candidates",
    "select_top_k",
    "build_function_frontier",
    "FunctionFrontier",
    "FunctionFrontierEntry",
    "validate_llm_picks",
    "llm_pick_to_candidate",
    "boost_by_coverage",
    "REACH_REACHABLE",
    "REACH_UNREACHABLE",
    "REACH_UNKNOWN",
]

REACH_REACHABLE = "reachable"
REACH_UNREACHABLE = "unreachable"
REACH_UNKNOWN = "unknown"

#: Dangerous callee -> coarse CWE lead (same table as hypothesis_generator).
_CWE_FOR_CALLEE = {
    "strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-120",
    "memcpy": "CWE-119", "memmove": "CWE-119",
    "free": "CWE-415", "malloc": "CWE-190",
}

#: danger weight per dangerous callee (0..1); unknown callee -> mid weight.
_DANGER_WEIGHT: dict[str, float] = {
    s.name: min(1.0, 0.45 + 0.1 * i) for i, s in enumerate(DANGEROUS_SINKS)
}
_DEFAULT_DANGER = 0.5


@dataclass(frozen=True, slots=True)
class EntryFact:
    """One externally reachable program entry (public API / route handler)."""

    name: str
    file: str = ""
    line: int = 0
    #: True when this is an attacker-reachable public entry; False for internal
    #: helpers / debug-only paths that an external input cannot reach directly.
    external: bool = True


@dataclass(frozen=True, slots=True)
class DangerSiteFact:
    """One concrete dangerous call (the candidate *sink*)."""

    site_id: str
    enclosing: str  # business function containing the dangerous call
    callee: str  # dangerous API name
    file: str = ""
    line: int = 0


@dataclass(frozen=True, slots=True)
class LocalizationFacts:
    """Minimal, program-agnostic program facts for candidate convergence.

    Deliberately small so the same layer serves the C ProgramMap path and the
    multilingual VulnGym localizer. ``call_graph`` maps function -> callees.
    ``covered`` is the set of function names observed dynamically (feedback).
    ``context_hints`` are repo-relative files named by the public advisory.
    """

    call_graph: dict[str, tuple[str, ...]] = field(default_factory=dict)
    entries: tuple[EntryFact, ...] = ()
    sites: tuple[DangerSiteFact, ...] = ()
    covered: frozenset[str] = frozenset()
    #: length/index guards near a sink, keyed by enclosing function name.
    control_conditions: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: files named in the public advisory (context bonus).
    context_hints: frozenset[str] = frozenset()

    def external_entries(self) -> tuple[EntryFact, ...]:
        return tuple(e for e in self.entries if e.external)


# ---------------------------------------------------------------------------
# reachability: shortest call chain from an external entry to a sink's function
# ---------------------------------------------------------------------------


def _shortest_path(
    call_graph: dict[str, tuple[str, ...]], src: str, dst: str, *, max_depth: int = 16
) -> tuple[str, ...] | None:
    """BFS shortest call chain ``src -> ... -> dst``. ``None`` when unreachable."""

    if src == dst:
        return (src,)
    visited = {src}
    prev: dict[str, str | None] = {src: None}
    depth = {src: 0}
    queue: list[str] = [src]
    while queue:
        cur = queue.pop(0)
        if depth[cur] >= max_depth:
            continue
        for nxt in call_graph.get(cur, ()):
            if nxt in visited:
                continue
            visited.add(nxt)
            prev[nxt] = cur
            depth[nxt] = depth[cur] + 1
            if nxt == dst:
                path = [dst]
                p: str | None = cur
                while p is not None:
                    path.append(p)
                    p = prev[p]
                return tuple(reversed(path))
            queue.append(nxt)
    return None


def _best_chain(
    facts: LocalizationFacts, sink_fn: str
) -> tuple[str, tuple[str, ...]]:
    """Return ``(reachability, chain)`` for a sink's enclosing function.

    Picks the *shortest* chain among all external entries. No path from any
    external entry -> ``unreachable``. No entries at all -> ``unknown`` (we
    cannot say unreachable either).
    """

    ext = facts.external_entries()
    if not ext:
        return REACH_UNKNOWN, ()
    best: tuple[str, ...] | None = None
    for e in ext:
        chain = _shortest_path(facts.call_graph, e.name, sink_fn)
        if chain is not None and (best is None or len(chain) < len(best)):
            best = chain
    if best is None:
        return REACH_UNREACHABLE, ()
    return REACH_REACHABLE, best


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------


def _danger_weight(callee: str) -> float:
    return _DANGER_WEIGHT.get(callee, _DEFAULT_DANGER)


def _components(
    facts: LocalizationFacts,
    entry: EntryFact,
    site: DangerSiteFact,
    chain: tuple[str, ...],
    reach: str,
) -> dict[str, float]:
    """The four interpretable factors (all in [0, 1])."""

    # reach: reachable=1.0, unknown=0.45, unreachable=0.0. Shorter chain -> bonus.
    if reach == REACH_REACHABLE:
        reach_comp = 1.0 / (1.0 + 0.1 * max(0, len(chain) - 1))
    elif reach == REACH_UNKNOWN:
        reach_comp = 0.45
    else:
        reach_comp = 0.0

    # input control: external entry = direct; decays with call depth.
    base = 1.0 if entry.external else 0.3
    depth = max(0, len(chain) - 1) if chain else 2
    input_comp = base / (1.0 + 0.15 * depth)

    # danger convergence: sink severity * how broadly external input converges
    # on this sink's enclosing function.
    ext = facts.external_entries()
    converging = 0
    if ext:
        for e in ext:
            if _shortest_path(facts.call_graph, e.name, site.enclosing) is not None:
                converging += 1
    conv_ratio = converging / len(ext) if ext else 0.0
    danger_comp = _danger_weight(site.callee) * (0.5 + 0.5 * conv_ratio)

    # context: advisory-named file or the sink file itself is a hint.
    ctx = 0.5
    if site.file and site.file in facts.context_hints:
        ctx = 1.0
    elif entry.file and entry.file in facts.context_hints:
        ctx = 0.8
    return {
        "reachability": reach_comp,
        "input_control": input_comp,
        "danger_convergence": danger_comp,
        "context": ctx,
    }


@dataclass(frozen=True, slots=True)
class LocalizedCandidate:
    """One evidence-bound source/sink localization candidate.

    ``origin`` records which arm produced it: ``static`` (no model), ``llm``
    (model pick, cross-validated), ``static_model`` (merged+ranked),
    ``full_feedback`` (re-ordered by coverage feedback).
    """

    candidate_id: str
    entry: EntryFact
    sink: DangerSiteFact
    propagation_path: tuple[str, ...]
    reachability: str
    control_conditions: tuple[str, ...]
    components: dict[str, float]
    ranking_score: float
    origin: str
    rationale: str

    @property
    def path_resolved(self) -> bool:
        return bool(self.propagation_path)

    def to_hypothesis(self, *, task_id: str = "research") -> Hypothesis:
        """Project onto the R4 research-loop hypothesis queue (the consumer)."""

        loc = f"{self.sink.file}:{self.sink.line}" if self.sink.file else self.sink.enclosing
        chain = self.propagation_path or (self.entry.name, self.sink.enclosing)
        return Hypothesis(
            hypothesis_id=f"h-r8-{self.candidate_id}",
            cwe=_CWE_FOR_CALLEE.get(self.sink.callee, "CWE-unknown"),
            target_sink=self.sink.callee,
            reach_chain=chain,
            needed_seed_features=(),
            expected_coverage_gain=(
                f"expect external entry {self.entry.name} to reach "
                f"{self.sink.callee} at {loc}"
            ),
            falsification=(
                f"if {self.sink.callee} at {loc} stays unreached after budget, "
                "this localization is not_observed"
            ),
            callsite=loc,
            required_conditions="; ".join(self.control_conditions),
            expected_observation=(
                f"target fault at {self.sink.callee} along "
                + "->".join(chain)
            ),
        )


# ---------------------------------------------------------------------------
# static candidate generation
# ---------------------------------------------------------------------------


def build_static_candidates(
    facts: LocalizationFacts, *, origin: str = "static"
) -> tuple[list[LocalizedCandidate], int]:
    """Generate evidence-bound (entry, sink) candidates.

    Only pairs with a real call chain from an external entry to the sink are
    emitted as ``reachable``. Sinks no external entry can reach are *dropped*
    and counted (second return value) -- this is the R8 fix for the unbounded
    entry x sink cartesian product. Sinks with no entry info at all stay
    ``unknown`` and are kept low-scored (never guessed reachable).
    """

    out: list[LocalizedCandidate] = []
    dropped_unreachable = 0
    n = 0
    for site in facts.sites:
        reach, chain = _best_chain(facts, site.enclosing)
        if reach == REACH_UNREACHABLE:
            dropped_unreachable += 1
            continue
        # Pair the sink with the entry that owns the shortest chain.
        if reach == REACH_REACHABLE:
            entry_name = chain[0]
            entry = next(
                (e for e in facts.entries if e.name == entry_name),
                EntryFact(name=entry_name),
            )
        else:
            # Unknown reachability: keep the first external entry as a lead.
            entry = facts.entries[0] if facts.entries else EntryFact(name="?")
        comps = _components(facts, entry, site, chain, reach)
        score = comps["reachability"] * comps["input_control"] * comps[
            "danger_convergence"
        ] * comps["context"]
        conds = facts.control_conditions.get(site.enclosing, ())
        out.append(
            LocalizedCandidate(
                candidate_id=f"c-{n}",
                entry=entry,
                sink=site,
                propagation_path=chain,
                reachability=reach,
                control_conditions=conds,
                components=comps,
                ranking_score=round(score, 6),
                origin=origin,
                rationale=(
                    f"{entry.name} -> {site.callee}@{site.enclosing} "
                    f"[{reach}]"
                ),
            )
        )
        n += 1
    out.sort(key=lambda c: c.ranking_score, reverse=True)
    return out, dropped_unreachable


# ---------------------------------------------------------------------------
# budget / Top-K selection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CandidateBudget:
    """Per-target candidate quota. ``top_k`` bounds the emitted set."""

    top_k: int = 10
    min_score: float = 0.0


@dataclass(frozen=True, slots=True)
class CandidateSelectionReport:
    """What the Top-K selection did -- never silently over-reported."""

    total_generated: int
    dropped_unreachable: int
    rejected_invalid: int
    kept: int
    top_k: int
    review_effort: int  # = kept; every kept candidate needs human/audit review
    #: candidates pushed out by the quota (still true leads, just not emitted).
    truncated_to_quota: int
    dev_set: bool = True  # GT-aware tuning is development set, never holdout.


def select_top_k(
    candidates: list[LocalizedCandidate],
    budget: CandidateBudget,
    *,
    rejected_invalid: int = 0,
    dropped_unreachable: int = 0,
) -> tuple[list[LocalizedCandidate], CandidateSelectionReport]:
    """Cap the candidate set at ``top_k``; record what was dropped and why."""

    eligible = [c for c in candidates if c.ranking_score >= budget.min_score]
    eligible.sort(key=lambda c: c.ranking_score, reverse=True)
    kept = eligible[: budget.top_k]
    report = CandidateSelectionReport(
        total_generated=len(candidates),
        dropped_unreachable=dropped_unreachable,
        rejected_invalid=rejected_invalid,
        kept=len(kept),
        top_k=budget.top_k,
        review_effort=len(kept),
        truncated_to_quota=max(0, len(eligible) - budget.top_k),
    )
    return kept, report


# ---------------------------------------------------------------------------
# R1: function-centric frontier (read-only projection)
# ---------------------------------------------------------------------------


_REACH_RANK: dict[str, int] = {
    REACH_REACHABLE: 0,
    REACH_UNKNOWN: 1,
    REACH_UNREACHABLE: 2,
}
_TIER_RANK: dict[str, int] = {
    tier: index for index, tier in enumerate(SINK_TIER_ORDER)
}


def _sink_tier(callee: str) -> str:
    """Read the catalog tier for a callee; unknown names stay ``unknown``."""
    sink = SINK_BY_NAME.get(callee)
    return sink.tier if sink is not None else "unknown"


@dataclass(frozen=True, slots=True)
class FunctionFrontierEntry:
    """One function in the function-level frontier.

    This is a *projection* over already-selected candidates.  It never changes
    a candidate's score, status, or ordering; it only groups them by
    ``sink.enclosing`` so a planner can ask "which functions deserve the next
    deep look" without re-reading every (entry, sink) pair.
    """

    function: str
    file: str
    top_score: float
    sink_tiers: tuple[str, ...]
    reachability: tuple[str, ...]
    coverage_gap: str  # covered | uncovered | unknown
    candidate_ids: tuple[str, ...]
    locations: tuple[str, ...]

    @property
    def best_reachability(self) -> str:
        if not self.reachability:
            return REACH_UNKNOWN
        return min(
            self.reachability,
            key=lambda item: _REACH_RANK.get(item, len(_REACH_RANK)),
        )

    @property
    def best_tier(self) -> str:
        if not self.sink_tiers:
            return "unknown"
        return min(
            self.sink_tiers,
            key=lambda item: _TIER_RANK.get(item, len(_TIER_RANK)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "file": self.file,
            "top_score": self.top_score,
            "sink_tiers": list(self.sink_tiers),
            "reachability": list(self.reachability),
            "best_reachability": self.best_reachability,
            "best_tier": self.best_tier,
            "coverage_gap": self.coverage_gap,
            "candidate_ids": list(self.candidate_ids),
            "locations": list(self.locations),
        }


@dataclass(frozen=True, slots=True)
class FunctionFrontier:
    """Top-N functions plus the honest denominators behind the projection."""

    entries: tuple[FunctionFrontierEntry, ...]
    total_functions: int
    total_candidates: int
    top_n: int
    truncated_functions: int
    coverage_known: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "total_functions": self.total_functions,
            "total_candidates": self.total_candidates,
            "top_n": self.top_n,
            "truncated_functions": self.truncated_functions,
            "coverage_known": self.coverage_known,
        }


def build_function_frontier(
    candidates: list[LocalizedCandidate],
    *,
    covered: frozenset[str] | set[str] | None = None,
    top_n: int = 10,
) -> FunctionFrontier:
    """Aggregate selected candidates by enclosing function (read-only).

    ``covered`` is the dynamically observed function set, when available.  When
    it is ``None`` every entry reports ``coverage_gap="unknown"`` rather than
    pretending the function is uncovered.  Candidates are grouped by
    ``(sink.enclosing, sink.file)`` because the same function name can exist in
    different files.

    The projection keeps the original candidate ids as back-pointers, so a
    report can still count vulnerabilities rather than functions.
    """

    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in candidates:
        function = candidate.sink.enclosing
        file = candidate.sink.file or candidate.entry.file or ""
        key = (function, file)
        group = groups.setdefault(
            key,
            {
                "score": float("-inf"),
                "tiers": [],
                "reachability": [],
                "candidate_ids": [],
                "locations": [],
            },
        )
        group["score"] = max(group["score"], candidate.ranking_score)
        group["tiers"].append(_sink_tier(candidate.sink.callee))
        group["reachability"].append(candidate.reachability)
        group["candidate_ids"].append(candidate.candidate_id)
        if candidate.sink.file:
            location = f"{candidate.sink.file}:{candidate.sink.line}"
        else:
            location = function
        group["locations"].append(location)

    entries: list[FunctionFrontierEntry] = []
    for (function, file), group in groups.items():
        if covered is None:
            coverage_gap = "unknown"
        elif function in covered:
            coverage_gap = "covered"
        else:
            coverage_gap = "uncovered"
        tiers = tuple(
            sorted(
                set(group["tiers"]),
                key=lambda item: _TIER_RANK.get(item, len(_TIER_RANK)),
            )
        )
        reachability = tuple(
            sorted(
                set(group["reachability"]),
                key=lambda item: _REACH_RANK.get(item, len(_REACH_RANK)),
            )
        )
        entries.append(
            FunctionFrontierEntry(
                function=function,
                file=file,
                top_score=round(group["score"], 6),
                sink_tiers=tiers,
                reachability=reachability,
                coverage_gap=coverage_gap,
                candidate_ids=tuple(dict.fromkeys(group["candidate_ids"])),
                locations=tuple(dict.fromkeys(group["locations"])),
            )
        )

    entries.sort(
        key=lambda entry: (
            -entry.top_score,
            _REACH_RANK.get(entry.best_reachability, len(_REACH_RANK)),
            _TIER_RANK.get(entry.best_tier, len(_TIER_RANK)),
            entry.function,
            entry.file,
        )
    )
    total_functions = len(entries)
    emitted = tuple(entries[: max(0, top_n)])
    return FunctionFrontier(
        entries=emitted,
        total_functions=total_functions,
        total_candidates=len(candidates),
        top_n=top_n,
        truncated_functions=total_functions - len(emitted),
        coverage_known=covered is not None,
    )


# ---------------------------------------------------------------------------
# LLM candidate structural validation + program-fact cross-check
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ValidatedLLMPicks:
    """Outcome of cross-validating model picks against program facts.

    ``accepted`` picks are real, locatable candidates (the model only SUPPLEMENTS
    the static set; ProgramIndex/source facts are what ground them). ``unknown``
    picks carry NO program evidence (ungrounded): hallucinated files/entries or
    ambiguously-resolved sinks. They are NEVER emitted as fuzz targets,
    regardless of the model's confidence. ``corrections`` are structured
    re-prompt requests.
    """

    accepted: tuple[LocalizedCandidate, ...]
    unknown: tuple[dict[str, Any], ...]
    corrections: tuple[str, ...]

    @property
    def ungrounded(self) -> tuple[dict[str, Any], ...]:
        """The rejected model picks, labelled ungrounded -- not fuzz targets."""
        return self.unknown


def _resolve_entry(facts: LocalizationFacts, name: str) -> EntryFact | None:
    for e in facts.entries:
        if e.name == name:
            return e
    return None


def _resolve_site(facts: LocalizationFacts, file: str, line: int) -> DangerSiteFact | None:
    for s in facts.sites:
        if file and s.file == file and line and s.line == line:
            return s
    # Fall back to enclosing-function name match when line is off.
    for s in facts.sites:
        if s.enclosing == file or s.callee == file:
            return s
    return None


def validate_llm_picks(
    picks: list[dict[str, Any]],
    facts: LocalizationFacts,
    *,
    origin: str = "llm",
) -> ValidatedLLMPicks:
    """Structurally validate model (entry, sink) picks against program facts.

    A pick is accepted only when BOTH the entry and the sink resolve to real
    program symbols / call sites. A hallucinated file or function, or a callsite
    that does not exist, becomes a ``corrections`` re-prompt or an ``unknown``
    lead -- never a confident candidate, regardless of the model's confidence.
    """

    accepted: list[LocalizedCandidate] = []
    unknown: list[dict[str, Any]] = []
    corrections: list[str] = []
    n = 0
    for pick in picks:
        entry_name = str(pick.get("entry", "")).strip()
        sink_file = str(pick.get("sink_file", "")).strip()
        sink_line = int(pick.get("sink_line", 0) or 0)
        sink_callee = str(pick.get("sink_callee", "")).strip()

        entry = _resolve_entry(facts, entry_name)
        # Resolve the sink. When the model names an explicit file, the file
        # MUST exist in the program facts -- we do NOT fall back to a callee
        # name, or a hallucinated file would silently resolve to a real sink.
        site = None
        if sink_file and sink_line:
            site = next(
                (
                    s
                    for s in facts.sites
                    if s.file == sink_file and s.line == sink_line
                ),
                None,
            )
            if site is None:
                # File named but no callsite there -> the location is invented.
                corrections.append(
                    f"sink {sink_file}:{sink_line} not a registered callsite "
                    "(file does not match program facts); do not invent locations"
                )
                unknown.append({**pick, "_rejected_reason": "ungrounded"})
                continue
        elif sink_callee:
            # No file given: resolve by callee. This is grounding by weak
            # evidence -- accept ONLY when exactly one registered callsite has
            # this callee. Multiple sites with the same name means the model
            # cannot point at a location; that pick is ungrounded, never an
            # arbitrary first-site guess.
            matches = [s for s in facts.sites if s.callee == sink_callee]
            if len(matches) == 1:
                site = matches[0]
            elif len(matches) > 1:
                corrections.append(
                    f"sink callee '{sink_callee}' is ambiguous: it appears at "
                    f"{len(matches)} registered callsites; give an explicit "
                    "file:line to ground this pick"
                )
                unknown.append({**pick, "_rejected_reason": "ungrounded"})
                continue
            else:
                site = None

        if entry is None:
            corrections.append(
                f"entry '{entry_name}' not in program facts; revise entry or "
                "drop the pick"
            )
            unknown.append({**pick, "_rejected_reason": "ungrounded"})
            continue
        if site is None:
            corrections.append(
                f"sink {sink_file}:{sink_line} ({sink_callee}) not a registered "
                "callsite; do not invent locations"
            )
            unknown.append({**pick, "_rejected_reason": "ungrounded"})
            continue

        reach, chain = _best_chain(facts, site.enclosing)
        if reach == REACH_UNREACHABLE:
            # Model named a sink no external input can reach -> low-confidence
            # lead, not a confident finding.
            reach = REACH_UNKNOWN
            chain = ()
        comps = _components(facts, entry, site, chain, reach)
        score = comps["reachability"] * comps["input_control"] * comps[
            "danger_convergence"
        ] * comps["context"]
        accepted.append(
            LocalizedCandidate(
                candidate_id=f"llm-c-{n}",
                entry=entry,
                sink=site,
                propagation_path=chain,
                reachability=reach,
                control_conditions=facts.control_conditions.get(site.enclosing, ()),
                components=comps,
                ranking_score=round(score, 6),
                origin=origin,
                rationale=(
                    f"model pick cross-validated against program facts; "
                    f"confidence ignored, reach={reach}"
                ),
            )
        )
        n += 1
    return ValidatedLLMPicks(
        accepted=tuple(accepted),
        unknown=tuple(unknown),
        corrections=tuple(corrections),
    )


def llm_pick_to_candidate(
    pick: dict[str, Any], facts: LocalizationFacts
) -> LocalizedCandidate | None:
    """Single-pick convenience wrapper (raw arm B: NO cross-validation)."""

    res = validate_llm_picks([pick], facts)
    return res.accepted[0] if res.accepted else None


# ---------------------------------------------------------------------------
# coverage feedback (arm D)
# ---------------------------------------------------------------------------


def boost_by_coverage(
    candidates: list[LocalizedCandidate], *, newly_covered: frozenset[str]
) -> list[LocalizedCandidate]:
    """Re-rank: candidates whose sink function was newly covered move up.

    This is the arm-D feedback loop: a round that reached a function puts its
    dangerous calls back in focus. The underlying score is unchanged; only the
    order reflects observation.
    """

    return sorted(
        candidates,
        key=lambda c: (
            c.sink.enclosing in newly_covered,
            c.ranking_score,
        ),
        reverse=True,
    )
