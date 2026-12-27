"""Deterministic cross-route fusion for multi-pass vulnerability localization.

A single sampling pass of a code-exploration model misses vulnerabilities that a
second, differently-seeded or differently-modelled pass finds: measured on the
VulnGym ``uncovered20`` slice, one ``deepseek-v4-flash`` pass recovered 4-5 of
20 advisories while the *union* of two independent passes recovered 8. The two
passes disagree on both which pairs to emit and where inside a function to point,
so merging them needs a rule that is deterministic, auditable, and independent of
any provider.

This module provides that rule as pure functions:

1. :func:`cluster_candidates` groups candidates that describe the same defect.
   Two candidates belong together when they share the entry file and the sink
   file and are within ``tolerance`` lines on both ends -- the evaluator's own
   "within a few lines" notion of the same location.
2. :func:`fuse_rankings` scores clusters by Reciprocal Rank Fusion (RRF) over
   every route's ranking, then adds bounded, named bonuses: cross-route
   agreement, agreement across *passes* (a different model/sampling regime is
   stronger evidence than two perspectives of the same one), a value-propagated
   ``relation_status == "sliced"`` static path, and a guard-falsifier verdict of
   ``unguarded``.

Architectural boundary: task-agnostic, stdlib only, no model calls, no filesystem
access, and never imports ``benchmark``/``verification``/``agents``/``core``. It
never assigns a vulnerability status; it only orders evidence.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

ENSEMBLE_FUSION_SCHEMA = "ensemble-fusion/1"

#: Line tolerance used to decide that two candidates describe one location.
DEFAULT_TOLERANCE = 5

#: RRF damping constant. ``1/(k + rank)``: a top-1 hit in one route is worth
#: about as much as a top-3 hit in another, which keeps fusion from letting a
#: single over-confident route dominate.
DEFAULT_RRF_K = 20.0

#: Bounded, named bonuses. Kept small on purpose: fusion must reorder near-ties,
#: not overrule an actually verified location.
CONSENSUS_WEIGHT = 1.6
CROSS_PASS_WEIGHT = 1.4
SLICED_BONUS = 0.8
UNGUARDED_BONUS = 0.4
MAX_CONSENSUS_ROUTES = 3


@dataclass(frozen=True, slots=True)
class RouteCandidate:
    """One ``entry_point -> critical_operation`` pair emitted by one route."""

    entry_file: str
    entry_line: int
    sink_file: str
    sink_line: int
    pass_index: int = 1
    model: str = ""
    relation_status: str = ""
    guard_verdict: str = ""
    origin: str = ""

    def coordinates(self) -> tuple[str, int, str, int]:
        return (self.entry_file, self.entry_line, self.sink_file, self.sink_line)


@dataclass(frozen=True, slots=True)
class RouteRanking:
    """One route's ordered candidates (rank = position, starting at 1)."""

    route: str
    candidates: tuple[RouteCandidate, ...] = ()
    model: str = ""
    pass_index: int = 1

    def __post_init__(self) -> None:
        if self.pass_index < 1:
            raise ValueError("pass_index must be >= 1")


@dataclass(frozen=True, slots=True)
class FusedCandidate:
    """One clustered location with fused score and full provenance."""

    entry_file: str
    entry_line: int
    sink_file: str
    sink_line: int
    routes: tuple[str, ...]
    ranks: dict[str, int]
    passes: tuple[int, ...]
    models: tuple[str, ...]
    score: float
    components: dict[str, float] = field(default_factory=dict)
    relation_status: str = ""
    guard_verdict: str = ""
    origin: str = ""

    @property
    def coordinates(self) -> tuple[str, int, str, int]:
        return (self.entry_file, self.entry_line, self.sink_file, self.sink_line)

    @property
    def cross_route(self) -> bool:
        return len(self.routes) > 1

    @property
    def cross_pass(self) -> bool:
        return len(self.passes) > 1

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "entry_point": {"file": self.entry_file, "line": self.entry_line},
            "critical_operation": {"file": self.sink_file, "line": self.sink_line},
            "routes": list(self.routes),
            "ranks": dict(self.ranks),
            "passes": list(self.passes),
            "models": list(self.models),
            "score": self.score,
            "components": dict(self.components),
            "relation_status": self.relation_status,
            "guard_verdict": self.guard_verdict,
        }


def _coerce_candidate(raw: Any, *, pass_index: int, model: str) -> RouteCandidate | None:
    """Accept either a :class:`RouteCandidate` or a light mapping."""
    if isinstance(raw, RouteCandidate):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        entry_file = str(raw.get("entry_file") or "")
        sink_file = str(raw.get("sink_file") or "")
        entry_line = int(raw.get("entry_line") or 0)
        sink_line = int(raw.get("sink_line") or 0)
    except (TypeError, ValueError):
        return None
    if not entry_file or not sink_file or entry_line < 1 or sink_line < 1:
        return None
    return RouteCandidate(
        entry_file=entry_file,
        entry_line=entry_line,
        sink_file=sink_file,
        sink_line=sink_line,
        pass_index=int(raw.get("pass_index") or pass_index),
        model=str(raw.get("model") or model),
        relation_status=str(raw.get("relation_status") or ""),
        guard_verdict=str(raw.get("guard_verdict") or ""),
        origin=str(raw.get("origin") or ""),
    )


def _coerce_ranking(ranking: Any) -> RouteRanking:
    if isinstance(ranking, RouteRanking):
        return ranking
    if isinstance(ranking, dict):
        route = str(ranking.get("route") or "")
        pass_index = int(ranking.get("pass_index") or 1)
        model = str(ranking.get("model") or "")
        coerced = [
            c for c in (
                _coerce_candidate(item, pass_index=pass_index, model=model)
                for item in ranking.get("candidates") or ()
            ) if c is not None
        ]
        return RouteRanking(
            route=route, candidates=tuple(coerced), model=model, pass_index=pass_index,
        )
    raise TypeError(f"unsupported ranking type: {type(ranking).__name__}")


@dataclass(slots=True)
class CandidateCluster:
    members: list[tuple[str, int, RouteCandidate]] = field(default_factory=list)

    @property
    def representative(self) -> RouteCandidate:
        ordered = sorted(self.members, key=lambda m: (m[1], m[0]))
        return ordered[0][2]


def cluster_candidates(
    rankings: Iterable[Any], *, tolerance: int = DEFAULT_TOLERANCE,
) -> list[CandidateCluster]:
    """Greedy, order-stable clustering of candidates into one-location groups.

    Candidates are consumed in ranking order (route order, then rank), so the
    result does not depend on dictionary or filesystem ordering. A candidate
    joins the first cluster whose representative files match and whose
    entry/sink lines are within ``tolerance``.
    """
    tol = max(0, int(tolerance))
    clusters: list[CandidateCluster] = []
    for ranking in rankings:
        parsed = _coerce_ranking(ranking)
        for rank, candidate in enumerate(parsed.candidates, start=1):
            target: CandidateCluster | None = None
            for cluster in clusters:
                rep = cluster.representative
                if rep.entry_file != candidate.entry_file:
                    continue
                if rep.sink_file != candidate.sink_file:
                    continue
                if abs(rep.entry_line - candidate.entry_line) > tol:
                    continue
                if abs(rep.sink_line - candidate.sink_line) > tol:
                    continue
                target = cluster
                break
            if target is None:
                clusters.append(CandidateCluster(members=[(parsed.route, rank, candidate)]))
            else:
                target.members.append((parsed.route, rank, candidate))
    return clusters


def _score_cluster(
    cluster: CandidateCluster,
    *,
    rrf_k: float,
    consensus_weight: float,
    cross_pass_weight: float,
    sliced_bonus: float,
    unguarded_bonus: float,
) -> FusedCandidate:
    rep = cluster.representative
    ranks: dict[str, int] = {}
    models: list[str] = []
    for route, rank, candidate in cluster.members:
        previous = ranks.get(route)
        ranks[route] = rank if previous is None else min(previous, rank)
        if candidate.model and candidate.model not in models:
            models.append(candidate.model)
    routes = tuple(sorted(ranks))
    passes = tuple(sorted({member[2].pass_index for member in cluster.members}))

    rrf = sum(1.0 / (rrf_k + float(rank)) for rank in ranks.values())
    consensus = consensus_weight * (min(len(routes), MAX_CONSENSUS_ROUTES) - 1)
    cross_pass = cross_pass_weight if len(passes) > 1 else 0.0
    sliced = sliced_bonus if any(
        member[2].relation_status == "sliced" for member in cluster.members) else 0.0
    unguarded = unguarded_bonus if any(
        member[2].guard_verdict == "unguarded" for member in cluster.members) else 0.0

    components = {
        "rrf": round(rrf, 6),
        "consensus": round(consensus, 6),
        "cross_pass": round(cross_pass, 6),
        "sliced": round(sliced, 6),
        "unguarded": round(unguarded, 6),
    }
    best_member = sorted(cluster.members, key=lambda m: (m[1], m[0]))[0]
    return FusedCandidate(
        entry_file=rep.entry_file,
        entry_line=rep.entry_line,
        sink_file=rep.sink_file,
        sink_line=rep.sink_line,
        routes=routes,
        ranks=ranks,
        passes=passes,
        models=tuple(models),
        score=round(sum(components.values()), 6),
        components=components,
        relation_status=(
            "sliced" if sliced
            else (best_member[2].relation_status or "")
        ),
        guard_verdict=(
            "unguarded" if unguarded
            else (best_member[2].guard_verdict or "")
        ),
        origin=best_member[2].origin,
    )


def fuse_rankings(
    rankings: Sequence[Any],
    *,
    tolerance: int = DEFAULT_TOLERANCE,
    rrf_k: float = DEFAULT_RRF_K,
    consensus_weight: float = CONSENSUS_WEIGHT,
    cross_pass_weight: float = CROSS_PASS_WEIGHT,
    sliced_bonus: float = SLICED_BONUS,
    unguarded_bonus: float = UNGUARDED_BONUS,
    max_findings: int | None = None,
) -> list[FusedCandidate]:
    """Fuse per-route rankings into one deterministic, RRF-weighted order."""
    if rrf_k <= 0:
        raise ValueError("rrf_k must be positive")
    clusters = cluster_candidates(rankings, tolerance=tolerance)
    fused = [
        _score_cluster(
            cluster,
            rrf_k=float(rrf_k),
            consensus_weight=float(consensus_weight),
            cross_pass_weight=float(cross_pass_weight),
            sliced_bonus=float(sliced_bonus),
            unguarded_bonus=float(unguarded_bonus),
        )
        for cluster in clusters
    ]
    fused.sort(key=lambda item: (
        -item.score, item.entry_file, item.entry_line, item.sink_file, item.sink_line,
    ))
    if max_findings is not None:
        fused = fused[: max(0, int(max_findings))]
    return fused


def fusion_telemetry(
    rankings: Sequence[Any], fused: Sequence[FusedCandidate],
) -> dict[str, Any]:
    """Compact, auditable summary of one fusion call (no prompts, no reasoning)."""
    parsed = [_coerce_ranking(ranking) for ranking in rankings]
    return {
        "schema": ENSEMBLE_FUSION_SCHEMA,
        "routes": [
            {
                "route": r.route,
                "pass": r.pass_index,
                "model": r.model,
                "candidates": len(r.candidates),
            }
            for r in parsed
        ],
        "clusters": len(fused),
        "cross_route_clusters": sum(1 for item in fused if item.cross_route),
        "cross_pass_clusters": sum(1 for item in fused if item.cross_pass),
        "passes": sorted({r.pass_index for r in parsed}),
        "top": [item.to_public_dict() for item in fused[:5]],
    }


__all__ = [
    "CONSENSUS_WEIGHT",
    "CROSS_PASS_WEIGHT",
    "DEFAULT_RRF_K",
    "DEFAULT_TOLERANCE",
    "ENSEMBLE_FUSION_SCHEMA",
    "CandidateCluster",
    "FusedCandidate",
    "RouteCandidate",
    "RouteRanking",
    "SLICED_BONUS",
    "UNGUARDED_BONUS",
    "cluster_candidates",
    "fuse_rankings",
    "fusion_telemetry",
]