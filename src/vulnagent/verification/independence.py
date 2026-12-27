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
from dataclasses import dataclass, field
import hashlib
import json
from typing import Any, Mapping, Sequence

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


def _raw_origin_key(evidence: Evidence) -> tuple[str, str]:
    """Derive the canonical underlying raw observation origin of one Evidence.

    Returns ``(origin_key, relation)``.  If three different agents all reference
    the same ``artifact_sha256``, ``raw_log_sha256``, ``artifact_path``, or
    transitive ``derived_from`` parent, they collapse onto ONE origin key so
    shared information cannot masquerade as independent corroboration.
    """
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)

    for key in ("raw_log_sha256", "artifact_sha256", "log_sha256", "source_artifact_sha256"):
        val = data.get(key) or prov.get(key)
        if isinstance(val, str) and val.strip():
            return f"sha256:{val.strip().lower()}", f"shared_{key}"

    derived = data.get("derived_from") or prov.get("derived_from") or data.get("cites_evidence_id")
    if isinstance(derived, str) and derived.strip():
        return f"derived:{derived.strip()}", "derived_from"

    art_path = (evidence.artifact_path or "").strip() or str(
        data.get("raw_log_path") or prov.get("artifact_path") or ""
    ).strip()
    if art_path:
        norm = art_path.replace("\\", "/").lower()
        return f"path:{norm}", "shared_artifact_path"

    # Fall back to (derived_group, normalized payload signature) when no
    # explicit artifact hash/path/parent is present.
    group = independence_group_of(evidence)
    basis = {
        "group": group,
        "type": evidence.evidence_type.value,
        "id": evidence.evidence_id,
    }
    digest = hashlib.sha256(json.dumps(basis, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return f"item:{group}:{digest}", "distinct_item"


def _run_identity_of(evidence: Evidence) -> str:
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)
    for key in ("verification_run_id", "run_id", "execution_run_id"):
        val = data.get(key) or prov.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


@dataclass(frozen=True, slots=True)
class IndependenceAudit:
    """Phase 3D multi-dimensional evidence independence audit."""

    total_evidence_count: int
    source_family_count: int
    raw_observation_origin_count: int
    effective_independent_support: int
    independent_run_count: int
    duplicate_evidence_ratio: float
    source_families: tuple[str, ...]
    raw_origins: tuple[str, ...]
    independent_runs: tuple[str, ...]
    shared_origin_clusters: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    dependency_edges: tuple[dict[str, str], ...] = field(default_factory=tuple)
    provenance_conflicts: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    conflict_retention_rate: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_evidence_count": self.total_evidence_count,
            "source_family_count": self.source_family_count,
            "raw_observation_origin_count": self.raw_observation_origin_count,
            "effective_independent_support": self.effective_independent_support,
            "independent_run_count": self.independent_run_count,
            "duplicate_evidence_ratio": round(self.duplicate_evidence_ratio, 6),
            "source_families": list(self.source_families),
            "raw_origins": list(self.raw_origins),
            "independent_runs": list(self.independent_runs),
            "shared_origin_clusters": [dict(c) for c in self.shared_origin_clusters],
            "dependency_edges": [dict(e) for e in self.dependency_edges],
            "provenance_conflicts": [dict(p) for p in self.provenance_conflicts],
            "conflict_retention_rate": (
                None if self.conflict_retention_rate is None
                else round(self.conflict_retention_rate, 6)
            ),
        }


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

    def audit(
        self,
        items: Sequence[Evidence],
        *,
        total_detected_conflicts: int | None = None,
        retained_conflicts: int | None = None,
    ) -> IndependenceAudit:
        """Phase 3D: collapse shared raw origins and measure true independence."""
        ev_list = list(items)
        families = self.independent_sources(ev_list)
        prov_conflicts = self.conflicts(ev_list)

        # Build lookup for transitive derived_from resolution: if A cites B and
        # B has sha256:X (or artifact_path), resolve A to the root origin of B.
        direct_origin: dict[str, tuple[str, str]] = {}
        by_id: dict[str, Evidence] = {item.evidence_id: item for item in ev_list}
        for item in ev_list:
            direct_origin[item.evidence_id] = _raw_origin_key(item)

        def _resolve_root(ev_id: str) -> tuple[str, str]:
            visited: set[str] = set()
            curr_id = ev_id
            while curr_id not in visited:
                visited.add(curr_id)
                origin, rel = direct_origin.get(curr_id, (f"missing:{curr_id}", "missing"))
                if origin.startswith("derived:"):
                    parent_id = origin.split(":", 1)[1]
                    if parent_id in by_id:
                        curr_id = parent_id
                        continue
                return origin, rel
            return direct_origin.get(ev_id, (f"cycle:{ev_id}", "cycle"))

        origin_members: dict[str, list[Evidence]] = {}
        ordered_origins: list[str] = []
        edges: list[dict[str, str]] = []
        runs: list[str] = []
        seen_runs: set[str] = set()

        for item in ev_list:
            raw_origin, raw_rel = direct_origin[item.evidence_id]
            root_origin, _ = _resolve_root(item.evidence_id)
            if root_origin not in origin_members:
                origin_members[root_origin] = []
                ordered_origins.append(root_origin)
            origin_members[root_origin].append(item)

            if raw_rel != "distinct_item":
                edges.append({
                    "evidence_id": item.evidence_id,
                    "target_origin": root_origin,
                    "relation": raw_rel,
                    "agent": item.created_by or item.source,
                })

            run_id = _run_identity_of(item)
            if run_id:
                edges.append({
                    "evidence_id": item.evidence_id,
                    "target_origin": f"run:{run_id}",
                    "relation": "executed_in_run",
                    "agent": item.created_by or item.source,
                })
                if run_id not in seen_runs:
                    seen_runs.add(run_id)
                    runs.append(run_id)

        clusters: list[dict[str, Any]] = []
        for origin_key in ordered_origins:
            members = origin_members[origin_key]
            if len(members) >= 2:
                agents = sorted({m.created_by or m.source for m in members if (m.created_by or m.source)})
                clusters.append({
                    "origin_key": origin_key,
                    "count": len(members),
                    "evidence_ids": [m.evidence_id for m in members],
                    "agents": agents,
                })

        total = len(ev_list)
        raw_count = len(ordered_origins)
        dup_ratio = 0.0 if total == 0 else max(0.0, 1.0 - (raw_count / total))
        effective = min(len(families), raw_count)

        retention: float | None = None
        if total_detected_conflicts is not None and total_detected_conflicts > 0:
            kept = total_detected_conflicts if retained_conflicts is None else retained_conflicts
            retention = max(0.0, min(1.0, kept / total_detected_conflicts))

        return IndependenceAudit(
            total_evidence_count=total,
            source_family_count=len(families),
            raw_observation_origin_count=raw_count,
            effective_independent_support=effective,
            independent_run_count=len(runs),
            duplicate_evidence_ratio=dup_ratio,
            source_families=tuple(families),
            raw_origins=tuple(ordered_origins),
            independent_runs=tuple(runs),
            shared_origin_clusters=tuple(clusters),
            dependency_edges=tuple(edges),
            provenance_conflicts=tuple(prov_conflicts),
            conflict_retention_rate=retention,
        )


__all__ = [
    "EvidenceIndependenceEvaluator",
    "IndependenceAudit",
    "declared_group_of",
    "independence_group_of",
    "provenance_of",
]