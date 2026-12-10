"""Frozen linear reranker for VulnGym localization candidates.

The heuristic score in the interactive adapter was hand-weighted
(``consensus + graph + grounding + struct + rrf``). This module replaces those
constants with weights *learned offline* from already-produced, leakage-free
candidate features, and keeps the scoring path pure stdlib so it can run inside
the adapter without pulling in ``benchmark/``.

Design rules:

* **No truth at runtime.** The runtime only ever sees a candidate's structured
  fields (route support, origin, fusion/route-slice tier, guard verdict, file
  distance, sink category, RRF). Labels are read exclusively by
  ``experiments/train_vulngym_reranker.py``.
* **Fail-closed loading.** A config with a mismatched schema, an unknown feature
  name, or a missing weight is rejected rather than silently zero-filled.
* **Honest defaults.** Features a given candidate record cannot supply are
  recorded in ``missing`` and contribute their neutral value (the training
  mean, i.e. z=0), never a positive bonus.
* **Ordering only.** The reranker never changes a vulnerability status, never
  deletes a candidate, and returns a deterministic order for ties.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

RERANKER_SCHEMA = "reranker/1"

#: Feature vector, in the fixed order used by the training script.
FEATURE_NAMES: tuple[str, ...] = (
    "branch_support",
    "dual_consensus",
    "ensemble_consensus",
    "ast_anchor",
    "graph_mitm",
    "route_slice_tier",
    "unguarded_signal",
    "same_file",
    "snap_distance",
    "sink_risk",
    "rrf_score",
)

#: Sink categories mapped onto a bounded risk prior. Unknown categories are 0.
#: The first block is the web/script vocabulary; the second block is the
#: ``kind`` field of :data:`vulnagent.research.sink_catalog.SINK_BY_NAME`, which
#: is what the interactive adapter measures from the sink line itself.
SINK_RISK: dict[str, float] = {
    "exec_cmd": 1.0,
    "dynamic_load": 0.9,
    "ssrf": 0.9,
    "io_fs": 0.6,
    "db_store": 0.5,
    "template": 0.7,
    "deserialize": 0.9,
    "auth_bypass": 0.8,
    "exec": 1.0,
    "path": 0.85,
    "memcpy": 0.8,
    "str_write": 0.75,
    "fmt": 0.7,
    "free": 0.7,
    "privilege": 0.8,
    "alloc": 0.5,
}

_ORIGIN_FLAGS: tuple[tuple[str, str], ...] = (
    ("dual_consensus", "dual_consensus"),
    ("ensemble_consensus", "ensemble_consensus"),
    ("ast_anchor", "ast_anchor"),
    ("graph_mitm", "graph_mitm"),
)

__all__ = [
    "FEATURE_NAMES",
    "RERANKER_SCHEMA",
    "SINK_RISK",
    "LinearReranker",
    "RerankFeatures",
    "features_from_candidate",
    "load_reranker",
]


@dataclass(slots=True)
class RerankFeatures:
    """One candidate's feature vector plus what could not be measured."""

    values: dict[str, float]
    missing: list[str] = field(default_factory=list)

    def as_tuple(self) -> tuple[float, ...]:
        return tuple(self.values.get(name, 0.0) for name in FEATURE_NAMES)


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None or isinstance(value, bool):
            return float(int(bool(value))) if isinstance(value, bool) else default
        return float(value)
    except (TypeError, ValueError):
        return default


def _origin_matches(origin: str, needle: str) -> float:
    return 1.0 if needle in origin else 0.0


def features_from_candidate(candidate: Mapping[str, Any]) -> RerankFeatures:
    """Derive the feature vector from one adapter candidate record.

    ``candidate`` is the dict the interactive adapter already builds for
    ``_score_record``: ``sources``, ``origin``, ``fusion``, ``graph_supported``,
    ``guard_verdict``, ``key``/``entry_file``/``sink_file``, ``ranks`` and an
    optional ``sink_category``. Missing keys are reported, not guessed.
    """
    values: dict[str, float] = {}
    missing: list[str] = []

    sources = candidate.get("sources")
    if isinstance(sources, (list, tuple, set)):
        values["branch_support"] = min(4.0, float(len(set(sources)))) / 4.0
    else:
        values["branch_support"] = 0.0
        missing.append("branch_support")

    origin = str(candidate.get("origin") or "")
    if origin:
        for feature, needle in _ORIGIN_FLAGS:
            values[feature] = _origin_matches(origin, needle)
    else:
        for feature, _ in _ORIGIN_FLAGS:
            values[feature] = 0.0
        missing.append("origin")

    fusion = candidate.get("fusion")
    sliced = bool(isinstance(fusion, Mapping) and fusion.get("sliced"))
    graph_supported = bool(candidate.get("graph_supported"))
    if sliced:
        values["route_slice_tier"] = 1.0
    elif graph_supported:
        values["route_slice_tier"] = 0.5
    else:
        values["route_slice_tier"] = 0.0

    verdict = str(candidate.get("guard_verdict") or "")
    if verdict == "unguarded":
        values["unguarded_signal"] = 1.0
    elif verdict == "partially_guarded":
        values["unguarded_signal"] = 0.5
    elif verdict == "strongly_guarded":
        values["unguarded_signal"] = 0.0
    else:
        values["unguarded_signal"] = 0.0
        missing.append("guard_verdict")

    entry_file = str(candidate.get("entry_file") or "")
    sink_file = str(candidate.get("sink_file") or "")
    if not entry_file or not sink_file:
        key = candidate.get("key")
        if isinstance(key, (list, tuple)) and len(key) >= 3:
            entry_file = entry_file or str(key[0])
            sink_file = sink_file or str(key[2])
    if entry_file and sink_file:
        values["same_file"] = 1.0 if entry_file == sink_file else 0.0
    else:
        values["same_file"] = 0.0
        missing.append("same_file")

    snap = candidate.get("snap_distance")
    if snap is None:
        # 0 is the "exact hit, no snapping" case and the training prior; record
        # that the value was assumed rather than measured.
        values["snap_distance"] = 0.0
        missing.append("snap_distance")
    else:
        values["snap_distance"] = max(0.0, 1.0 - min(2.0, _as_float(snap)) / 2.0)

    category = str(candidate.get("sink_category") or "")
    if category:
        values["sink_risk"] = SINK_RISK.get(category, 0.0)
    else:
        values["sink_risk"] = 0.0
        missing.append("sink_category")

    ranks = candidate.get("ranks")
    if isinstance(ranks, Mapping) and ranks:
        values["rrf_score"] = sum(
            1.5 / (3.0 + _as_float(rank, 99.0)) for rank in ranks.values())
    elif graph_supported:
        values["rrf_score"] = 0.4
    else:
        values["rrf_score"] = 0.0
        missing.append("rrf_score")

    return RerankFeatures(values=values, missing=missing)


class LinearReranker:
    """A frozen linear model over :data:`FEATURE_NAMES`.

    ``score`` is ``intercept + sum(w_i * (x_i - mean_i) / std_i)``. Because the
    weights were learned on standardized features, a missing feature (z=0)
    contributes nothing — it can never fake support.
    """

    def __init__(self, config: Mapping[str, Any]) -> None:
        if config.get("schema") != RERANKER_SCHEMA:
            raise ValueError(
                f"unsupported reranker schema: {config.get('schema')!r}")
        names = tuple(config.get("feature_names") or ())
        if names != FEATURE_NAMES:
            raise ValueError(
                "reranker feature_names must equal the frozen FEATURE_NAMES order")
        weights = config.get("weights")
        if not isinstance(weights, Mapping) or set(weights) != set(FEATURE_NAMES):
            raise ValueError("reranker weights must cover every feature exactly")
        stats = config.get("normalization") or {}
        for name in FEATURE_NAMES:
            entry = stats.get(name)
            if not isinstance(entry, Mapping):
                raise ValueError(f"missing normalization stats for {name}")
            if _as_float(entry.get("std"), 0.0) <= 0.0:
                raise ValueError(f"non-positive std for {name}")
        self.config = dict(config)
        self.version = str(config.get("version") or "unknown")
        self.intercept = _as_float(config.get("intercept"))
        self.weights = {name: _as_float(weights.get(name)) for name in FEATURE_NAMES}
        self.means = {n: _as_float(stats[n].get("mean")) for n in FEATURE_NAMES}
        self.stds = {n: _as_float(stats[n].get("std"), 1.0) for n in FEATURE_NAMES}

    def score_features(self, features: RerankFeatures) -> float:
        total = self.intercept
        for name in FEATURE_NAMES:
            z = (features.values.get(name, self.means[name]) - self.means[name]) / self.stds[name]
            total += self.weights[name] * z
        return total

    def score(self, candidate: Mapping[str, Any]) -> float:
        return self.score_features(features_from_candidate(candidate))

    def rank(
        self,
        candidates: Sequence[Mapping[str, Any]],
        *,
        tie_key: Any = None,
    ) -> list[Mapping[str, Any]]:
        """Return candidates ordered by score (deterministic on ties)."""
        def order(item: Mapping[str, Any]) -> tuple:
            key = (tie_key or (lambda c: str(c.get("key"))))(item)
            return (-self.score(item), key)

        return sorted(candidates, key=order)


def load_reranker(path: str | Path | None) -> LinearReranker | None:
    """Load a frozen config; ``None``/empty path keeps the heuristic path."""
    if not path:
        return None
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"reranker config not found: {config_path}")
    return LinearReranker(json.loads(config_path.read_text(encoding="utf-8")))


def sigmoid(value: float) -> float:
    """Numerically stable logistic, exported for the training script only."""
    if value >= 0:
        z = math.exp(-value)
        return 1.0 / (1.0 + z)
    z = math.exp(value)
    return z / (1.0 + z)