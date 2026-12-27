"""Shared read-only evidence independence and reliability audit kernel (Phase 3.5).

Lives under ``vulnagent.utils`` (importing ONLY stdlib and ``vulnagent.contracts``)
so ``verification/``, ``agents/reviewer_agent.py``, and ``report/generator.py``
consume ONE single canonical truth without violating any architectural boundary
or touching ``VulnerabilityStatus`` ownership (``VerificationAgent`` remains the
sole authority over final vulnerability states).

Phase 3.5 origin-integrity guarantees (B1–B6):
  * Detects reference cycles in ``derived_from`` / ``cites_evidence_id`` (0 trusted origins).
  * Detects dangling/missing parent evidence IDs (0 trusted origins).
  * Enforces strict 64-hex SHA-256 format on all declared ``*_sha256`` fields (0 trusted origins on invalid digest).
  * Preserves ``unknown_origin`` when no verifiable raw origin exists — NEVER synthesizes
    independence from distinct ``evidence_id`` values!
  * Distinguishes real run identities from derived/synthetic identities
    (``identity_origin="derived_synthetic"``, ``synthetic_identity=True``,
    or ``derived:`` / ``synthetic:`` prefixed run IDs).
  * Evaluates digests, normalized artifact paths, AND parent links simultaneously
    via Union-Find so sharing ANY raw artifact collapses into ONE origin cluster.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
)

PROVENANCE_KEY = "provenance"
EVIDENCE_RELIABILITY_AUDIT_SCHEMA = "evidence-reliability-audit/1"

ORIGIN_STATUS_VERIFIED = "verified_raw_origin"
ORIGIN_STATUS_SHARED = "shared_origin"
ORIGIN_STATUS_CYCLE = "cycle_detected"
ORIGIN_STATUS_MISSING_PARENT = "missing_parent"
ORIGIN_STATUS_INVALID_DIGEST = "invalid_digest"
ORIGIN_STATUS_SYNTHETIC = "derived_synthetic_identity"
ORIGIN_STATUS_UNKNOWN = "unknown_origin"

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DIGEST_KEYS = (
    "raw_log_sha256",
    "artifact_sha256",
    "log_sha256",
    "source_artifact_sha256",
    "observation_manifest_sha256",
)
_SYNTHETIC_RUN_PREFIXES = ("derived:", "synthetic:", "script-derived:", "fake:")

#: Ordered prefix/fragment rules mapping a producer name to an analysis family.
_SOURCE_FAMILIES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("review", "critic", "judge", "debate", "refute"), "review"),
    (("fuzz", "afl", "libfuzzer", "sanitizer", "crash", "replay", "runtime",
      "docker", "poc", "dynamic"), "dynamic_execution"),
    (("taint", "index", "static", "program", "ast", "slic", "source", "code"),
     "static_source"),
    (("report",), "report"),
    (("model", "llm", "reasoning"), "model"),
)

_DIRECT_WITNESS_TYPES = frozenset({
    EvidenceType.CRASH_LOG,
    EvidenceType.STACK_TRACE,
    EvidenceType.SANITIZER_OUTPUT,
    EvidenceType.VERIFICATION_RESULT,
})
_STATIC_REACHABILITY_TYPES = frozenset({
    EvidenceType.CALL_PATH,
    EvidenceType.DATA_FLOW,
    EvidenceType.TAINT_PATH,
    EvidenceType.CFG_PATH,
})
_MODEL_TYPES = frozenset({EvidenceType.MODEL_REASONING_SUMMARY})


def is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value.strip()))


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
    """Resolve the independence group from the producer, not its self-report."""
    declared = declared_group_of(evidence)
    if declared:
        return _family_of(evidence.source) or declared
    return evidence.evidence_type.value


def _is_synthetic_identity(evidence: Evidence) -> bool:
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)
    if data.get("synthetic_identity") is True or prov.get("synthetic_identity") is True:
        return True
    for box in (data, prov):
        io = str(box.get("identity_origin") or "").strip().lower()
        if io in ("derived_synthetic", "synthetic", "derived", "script_generated"):
            return True
    return False


def _extract_run_info(evidence: Evidence) -> tuple[str, bool]:
    """Return ``(run_id, is_derived_synthetic)``."""
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)
    run_id = ""
    for key in ("verification_run_id", "run_id", "execution_run_id"):
        val = data.get(key) or prov.get(key)
        if isinstance(val, str) and val.strip():
            run_id = val.strip()
            break
    if not run_id:
        return "", False
    run_origin = str(
        data.get("run_identity_origin") or prov.get("run_identity_origin") or ""
    ).strip().lower()
    is_derived = (
        _is_synthetic_identity(evidence)
        or run_origin in ("derived_synthetic", "synthetic", "derived", "script_generated")
        or run_id.lower().startswith(_SYNTHETIC_RUN_PREFIXES)
    )
    return run_id, is_derived


def _extract_parent_id(evidence: Evidence) -> str:
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)
    for raw in (data.get("derived_from"), prov.get("derived_from"), data.get("cites_evidence_id")):
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ""


def _extract_artifact_path(evidence: Evidence) -> str:
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)
    art_path = (evidence.artifact_path or "").strip() or str(
        data.get("raw_log_path") or prov.get("artifact_path") or ""
    ).strip()
    if not art_path:
        return ""
    return art_path.replace("\\", "/").lower()


def _extract_digests(evidence: Evidence) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Inspect ALL digest fields simultaneously.

    Returns ``(valid_digests, invalid_digests)`` as ``[(key, value), ...]``.
    """
    data = evidence.data if isinstance(evidence.data, Mapping) else {}
    prov = provenance_of(evidence)
    valid: list[tuple[str, str]] = []
    invalid: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for key in _DIGEST_KEYS:
        for box in (data, prov):
            if key not in box or box[key] is None:
                continue
            raw = box[key]
            if isinstance(raw, str) and not raw.strip():
                continue
            val_str = str(raw).strip()
            if (key, val_str) in seen_pairs:
                continue
            seen_pairs.add((key, val_str))
            if is_valid_sha256(val_str):
                valid.append((key, val_str.lower()))
            else:
                invalid.append((key, val_str))
    return valid, invalid


@dataclass(frozen=True, slots=True)
class IndependenceAudit:
    """Phase 3D / 3.5 fail-closed multi-dimensional evidence independence audit."""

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
    # Phase 3.5 strict origin-integrity fields (B1–B6)
    unknown_origin_count: int = 0
    cycle_evidence_ids: tuple[str, ...] = field(default_factory=tuple)
    missing_parent_evidence_ids: tuple[str, ...] = field(default_factory=tuple)
    invalid_digest_evidence_ids: tuple[str, ...] = field(default_factory=tuple)
    synthetic_identity_evidence_ids: tuple[str, ...] = field(default_factory=tuple)
    unknown_origin_evidence_ids: tuple[str, ...] = field(default_factory=tuple)
    derived_run_ids: tuple[str, ...] = field(default_factory=tuple)
    origin_status_by_evidence_id: dict[str, str] = field(default_factory=dict)
    origin_issues: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_evidence_count": self.total_evidence_count,
            "source_family_count": self.source_family_count,
            "raw_observation_origin_count": self.raw_observation_origin_count,
            "effective_independent_support": self.effective_independent_support,
            "independent_run_count": self.independent_run_count,
            "derived_run_count": len(self.derived_run_ids),
            "derived_run_ids": list(self.derived_run_ids),
            "duplicate_evidence_ratio": round(self.duplicate_evidence_ratio, 6),
            "source_families": list(self.source_families),
            "raw_origins": list(self.raw_origins),
            "independent_runs": list(self.independent_runs),
            "shared_origin_clusters": [dict(c) for c in self.shared_origin_clusters],
            "dependency_edges": [dict(e) for e in self.dependency_edges],
            "provenance_conflicts": [dict(p) for p in self.provenance_conflicts],
            "unknown_origin_count": self.unknown_origin_count,
            "cycle_evidence_ids": list(self.cycle_evidence_ids),
            "missing_parent_evidence_ids": list(self.missing_parent_evidence_ids),
            "invalid_digest_evidence_ids": list(self.invalid_digest_evidence_ids),
            "synthetic_identity_evidence_ids": list(self.synthetic_identity_evidence_ids),
            "unknown_origin_evidence_ids": list(self.unknown_origin_evidence_ids),
            "origin_status_by_evidence_id": dict(self.origin_status_by_evidence_id),
            "origin_issues": [dict(i) for i in self.origin_issues],
            "conflict_retention_rate": (
                None if self.conflict_retention_rate is None
                else round(self.conflict_retention_rate, 6)
            ),
        }


class EvidenceIndependenceEvaluator:
    """Evaluates distinct source families (V0.5) and fail-closed raw origins (Phase 3.5)."""

    def independent_sources(self, items: list[Evidence]) -> list[str]:
        """Return the ordered list of distinct independence groups (V0.5 compatible)."""
        seen: dict[str, bool] = {}
        ordered: list[str] = []
        for item in items:
            group = independence_group_of(item)
            if group not in seen:
                seen[group] = True
                ordered.append(group)
        return ordered

    def count(self, items: list[Evidence]) -> int:
        """Number of distinct independent sources (V0.5 compatible)."""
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
        """Phase 3D/3.5: fail-closed simultaneous validation of digests, paths, and links."""
        ev_list = list(items)
        families = self.independent_sources(ev_list)
        prov_conflicts = self.conflicts(ev_list)
        by_id: dict[str, Evidence] = {item.evidence_id: item for item in ev_list}

        valid_digests_by_id: dict[str, list[tuple[str, str]]] = {}
        invalid_digests_by_id: dict[str, list[tuple[str, str]]] = {}
        path_by_id: dict[str, str] = {}
        parent_by_id: dict[str, str] = {}
        synthetic_by_id: dict[str, bool] = {}

        edges: list[dict[str, str]] = []
        real_runs: list[str] = []
        seen_real_runs: set[str] = set()
        derived_runs: list[str] = []
        seen_derived_runs: set[str] = set()

        for item in ev_list:
            eid = item.evidence_id
            v_dig, inv_dig = _extract_digests(item)
            valid_digests_by_id[eid] = v_dig
            invalid_digests_by_id[eid] = inv_dig
            path_by_id[eid] = _extract_artifact_path(item)
            parent_by_id[eid] = _extract_parent_id(item)
            synthetic_by_id[eid] = _is_synthetic_identity(item)

            agent = item.created_by or item.source
            for key, digest in v_dig:
                edges.append({
                    "evidence_id": eid,
                    "target_origin": f"sha256:{digest}",
                    "relation": f"shared_{key}",
                    "agent": agent,
                })
            if path_by_id[eid]:
                edges.append({
                    "evidence_id": eid,
                    "target_origin": f"path:{path_by_id[eid]}",
                    "relation": "shared_artifact_path",
                    "agent": agent,
                })
            if parent_by_id[eid]:
                edges.append({
                    "evidence_id": eid,
                    "target_origin": f"derived:{parent_by_id[eid]}",
                    "relation": "derived_from",
                    "agent": agent,
                })

            run_id, is_derived_run = _extract_run_info(item)
            if run_id:
                edges.append({
                    "evidence_id": eid,
                    "target_origin": f"run:{run_id}",
                    "relation": "derived_run" if is_derived_run else "executed_in_run",
                    "agent": agent,
                })
                if is_derived_run:
                    if run_id not in seen_derived_runs:
                        seen_derived_runs.add(run_id)
                        derived_runs.append(run_id)
                else:
                    if run_id not in seen_real_runs:
                        seen_real_runs.add(run_id)
                        real_runs.append(run_id)

        # Classify every evidence item's origin integrity (B1–B6)
        status_by_id: dict[str, str] = {}
        root_of_id: dict[str, str] = {}
        origin_issues: list[dict[str, Any]] = []
        cycle_ids: list[str] = []
        missing_parent_ids: list[str] = []
        invalid_digest_ids: list[str] = []
        synthetic_ids: list[str] = []
        unknown_ids: list[str] = []

        # Step A: walk derived_from chains to detect cycles and missing parents
        chain_state: dict[str, tuple[str, str]] = {}  # eid -> (ok|cycle|missing, root_eid)
        for item in ev_list:
            eid = item.evidence_id
            visited: set[str] = set()
            curr = eid
            while True:
                if curr in visited:
                    chain_state[eid] = ("cycle", curr)
                    break
                visited.add(curr)
                parent = parent_by_id.get(curr, "")
                if not parent:
                    chain_state[eid] = ("ok", curr)
                    break
                if parent not in by_id:
                    chain_state[eid] = ("missing", parent)
                    break
                curr = parent

        # Step B: check digest / synthetic / path / chain simultaneously
        for item in ev_list:
            eid = item.evidence_id
            c_state, c_target = chain_state[eid]
            if invalid_digests_by_id[eid]:
                status_by_id[eid] = ORIGIN_STATUS_INVALID_DIGEST
                invalid_digest_ids.append(eid)
                origin_issues.append({
                    "code": "invalid_digest_format",
                    "evidence_id": eid,
                    "invalid_digests": [
                        {"field": k, "value": v} for k, v in invalid_digests_by_id[eid]
                    ],
                })
                continue
            if c_state == "cycle":
                status_by_id[eid] = ORIGIN_STATUS_CYCLE
                cycle_ids.append(eid)
                origin_issues.append({
                    "code": "origin_reference_cycle",
                    "evidence_id": eid,
                    "cycle_node": c_target,
                })
                continue
            if c_state == "missing":
                status_by_id[eid] = ORIGIN_STATUS_MISSING_PARENT
                missing_parent_ids.append(eid)
                origin_issues.append({
                    "code": "missing_parent_evidence",
                    "evidence_id": eid,
                    "missing_parent_id": c_target,
                })
                continue
            if synthetic_by_id[eid] or synthetic_by_id.get(c_target, False):
                status_by_id[eid] = ORIGIN_STATUS_SYNTHETIC
                synthetic_ids.append(eid)
                origin_issues.append({
                    "code": "synthetic_identity_not_independent",
                    "evidence_id": eid,
                    "root_id": c_target,
                })
                continue
            if invalid_digests_by_id.get(c_target):
                status_by_id[eid] = ORIGIN_STATUS_INVALID_DIGEST
                invalid_digest_ids.append(eid)
                origin_issues.append({
                    "code": "invalid_digest_format",
                    "evidence_id": eid,
                    "inherited_from": c_target,
                })
                continue

            # Must have at least ONE verifiable raw identity (valid 64-hex digest or artifact path)
            # on either this item or its derived_from root.
            has_raw = bool(
                valid_digests_by_id[eid]
                or path_by_id[eid]
                or valid_digests_by_id.get(c_target)
                or path_by_id.get(c_target)
            )
            if not has_raw:
                status_by_id[eid] = ORIGIN_STATUS_UNKNOWN
                unknown_ids.append(eid)
                continue

            status_by_id[eid] = ORIGIN_STATUS_VERIFIED
            root_of_id[eid] = c_target

        # Step C: B6 simultaneous Union-Find across ALL verified items sharing
        # any valid sha256, normalized artifact_path, OR derived_from chain!
        verified_items = [item for item in ev_list if status_by_id.get(item.evidence_id) == ORIGIN_STATUS_VERIFIED]
        uf_parent: dict[str, str] = {item.evidence_id: item.evidence_id for item in verified_items}

        def _uf_find(x: str) -> str:
            while uf_parent[x] != x:
                uf_parent[x] = uf_parent[uf_parent[x]]
                x = uf_parent[x]
            return x

        def _uf_union(a: str, b: str) -> None:
            ra, rb = _uf_find(a), _uf_find(b)
            if ra != rb:
                uf_parent[rb] = ra

        first_by_digest: dict[str, str] = {}
        first_by_path: dict[str, str] = {}
        digests_by_path: dict[str, set[str]] = {}

        for item in verified_items:
            eid = item.evidence_id
            root_eid = root_of_id[eid]
            if root_eid in uf_parent:
                _uf_union(root_eid, eid)
            for _, digest in valid_digests_by_id[eid]:
                if digest in first_by_digest:
                    _uf_union(first_by_digest[digest], eid)
                else:
                    first_by_digest[digest] = eid
            apath = path_by_id[eid]
            if apath:
                if apath in first_by_path:
                    _uf_union(first_by_path[apath], eid)
                else:
                    first_by_path[apath] = eid
                for _, digest in valid_digests_by_id[eid]:
                    digests_by_path.setdefault(apath, set()).add(digest)

        # B6: same artifact_path with two conflicting 64-hex digests is a conflict
        for apath, dset in sorted(digests_by_path.items()):
            if len(dset) > 1:
                origin_issues.append({
                    "code": "same_artifact_path_conflicting_digests",
                    "artifact_path": apath,
                    "digests": sorted(dset),
                })

        # Group verified items into canonical origin clusters
        clusters_by_rep: dict[str, list[Evidence]] = {}
        ordered_reps: list[str] = []
        for item in verified_items:
            rep = _uf_find(item.evidence_id)
            if rep not in clusters_by_rep:
                clusters_by_rep[rep] = []
                ordered_reps.append(rep)
            clusters_by_rep[rep].append(item)

        def _cluster_key(members: list[Evidence]) -> str:
            for m in members:
                if valid_digests_by_id[m.evidence_id]:
                    return f"sha256:{valid_digests_by_id[m.evidence_id][0][1]}"
            for m in members:
                if path_by_id[m.evidence_id]:
                    return f"path:{path_by_id[m.evidence_id]}"
            return f"root:{members[0].evidence_id}"

        ordered_origins: list[str] = []
        shared_clusters: list[dict[str, Any]] = []
        verified_families: set[str] = set()

        for rep in ordered_reps:
            members = clusters_by_rep[rep]
            ckey = _cluster_key(members)
            ordered_origins.append(ckey)
            for m in members:
                verified_families.add(independence_group_of(m))
            if len(members) >= 2:
                for m in members:
                    status_by_id[m.evidence_id] = ORIGIN_STATUS_SHARED
                agents = sorted({m.created_by or m.source for m in members if (m.created_by or m.source)})
                shared_clusters.append({
                    "origin_key": ckey,
                    "count": len(members),
                    "evidence_ids": [m.evidence_id for m in members],
                    "agents": agents,
                })

        verified_origin_count = len(ordered_origins)
        verified_item_count = len(verified_items)
        dup_ratio = (
            0.0
            if verified_item_count == 0
            else max(0.0, 1.0 - (verified_origin_count / verified_item_count))
        )
        # Effective independent support counts ONLY verified, non-problematic origins
        # bounded by verified distinct source families.
        effective = min(len(verified_families), verified_origin_count)

        retention: float | None = None
        if total_detected_conflicts is not None and total_detected_conflicts > 0:
            kept = total_detected_conflicts if retained_conflicts is None else retained_conflicts
            retention = max(0.0, min(1.0, kept / total_detected_conflicts))

        return IndependenceAudit(
            total_evidence_count=len(ev_list),
            source_family_count=len(families),
            raw_observation_origin_count=verified_origin_count,
            effective_independent_support=effective,
            independent_run_count=len(real_runs),
            duplicate_evidence_ratio=dup_ratio,
            source_families=tuple(families),
            raw_origins=tuple(ordered_origins),
            independent_runs=tuple(real_runs),
            shared_origin_clusters=tuple(shared_clusters),
            dependency_edges=tuple(edges),
            provenance_conflicts=tuple(prov_conflicts),
            conflict_retention_rate=retention,
            unknown_origin_count=len(unknown_ids),
            cycle_evidence_ids=tuple(cycle_ids),
            missing_parent_evidence_ids=tuple(missing_parent_ids),
            invalid_digest_evidence_ids=tuple(invalid_digest_ids),
            synthetic_identity_evidence_ids=tuple(synthetic_ids),
            unknown_origin_evidence_ids=tuple(unknown_ids),
            derived_run_ids=tuple(derived_runs),
            origin_status_by_evidence_id=status_by_id,
            origin_issues=tuple(origin_issues),
        )


def _classify_item_tier(item: Evidence) -> str:
    data = item.data if isinstance(item.data, Mapping) else {}
    if item.evidence_type in _MODEL_TYPES:
        return "model_hypothesis"
    if data.get("simulated") is True or data.get("status") == "unavailable":
        return "insufficient"
    if item.evidence_type in _DIRECT_WITNESS_TYPES:
        if data.get("executed") is False or data.get("timed_out") is True:
            return "insufficient"
        return "direct_witness"
    if item.evidence_type in _STATIC_REACHABILITY_TYPES:
        return "static_reachability"
    return "heuristic_inference"


def audit_task_evidence_reliability(
    *,
    task: Task,
    findings: Sequence[VulnerabilityCandidate],
    evidence: Sequence[Evidence],
    verifications: Sequence[VerificationResult],
) -> dict[str, Any]:
    """Read-only formal main-chain reliability audit for Reviewer & Report.

    Never mutates any finding, verification, or ``VulnerabilityStatus``.
    """
    evaluator = EvidenceIndependenceEvaluator()
    task_id = task.task_id
    ev_by_id = {item.evidence_id: item for item in evidence}
    ver_by_finding: dict[str, VerificationResult] = {}
    for v in verifications:
        ver_by_finding[v.vulnerability_id] = v

    task_audit = evaluator.audit(evidence)
    finding_audits: list[dict[str, Any]] = []
    total_missing_orig: set[str] = set()
    total_conflict_count = 0
    abstain_recommended = 0
    any_calibrated = False

    for finding in findings:
        fid = finding.vulnerability_id
        ver = ver_by_finding.get(fid)
        ref_ids = set(finding.evidence_ids)
        if ver is not None:
            ref_ids.update(ver.evidence_ids)
        missing_ids = sorted(eid for eid in ref_ids if eid not in ev_by_id)
        total_missing_orig.update(missing_ids)
        related = [ev_by_id[eid] for eid in sorted(ref_ids) if eid in ev_by_id]

        f_audit = evaluator.audit(related)
        conflicts: list[dict[str, Any]] = []
        cannot_confirm_reasons: list[str] = []

        # Foreign task / cross-candidate checks
        for item in related:
            if item.task_id != task_id:
                conflicts.append({
                    "code": "identity_mismatch",
                    "severity": "blocking",
                    "evidence_id": item.evidence_id,
                    "detail": f"foreign task '{item.task_id}' != '{task_id}'",
                })
            data = item.data if isinstance(item.data, Mapping) else {}
            ev_cand = str(data.get("candidate_id") or data.get("vulnerability_id") or "").strip()
            if ev_cand and ev_cand != fid:
                conflicts.append({
                    "code": "identity_mismatch",
                    "severity": "blocking",
                    "evidence_id": item.evidence_id,
                    "detail": f"foreign candidate '{ev_cand}' != '{fid}'",
                })

        for issue in f_audit.origin_issues:
            conflicts.append({
                "code": str(issue.get("code") or "origin_issue"),
                "severity": "blocking",
                "details": dict(issue),
            })
        for pconf in f_audit.provenance_conflicts:
            conflicts.append({
                "code": "provenance_group_conflict",
                "severity": "blocking",
                "details": dict(pconf),
            })
        for cluster in f_audit.shared_origin_clusters:
            if len(cluster.get("agents") or ()) >= 2:
                conflicts.append({
                    "code": "shared_origin_inflation",
                    "severity": "advisory",
                    "details": dict(cluster),
                })

        tiers = [_classify_item_tier(item) for item in related]
        has_direct = "direct_witness" in tiers
        if missing_ids:
            cannot_confirm_reasons.append(f"missing_evidence_ids:{len(missing_ids)}")
        if f_audit.cycle_evidence_ids:
            cannot_confirm_reasons.append("origin_reference_cycle")
        if f_audit.missing_parent_evidence_ids:
            cannot_confirm_reasons.append("missing_parent_evidence")
            total_missing_orig.update(f_audit.missing_parent_evidence_ids)
        if f_audit.invalid_digest_evidence_ids:
            cannot_confirm_reasons.append("invalid_digest_format")
        if f_audit.synthetic_identity_evidence_ids:
            cannot_confirm_reasons.append("synthetic_identity_not_independent")
        if f_audit.unknown_origin_count > 0 and f_audit.raw_observation_origin_count == 0:
            cannot_confirm_reasons.append("raw_origin_identity_unknown")
        if not has_direct:
            cannot_confirm_reasons.append("direct_witness_missing")
        if ver is None:
            cannot_confirm_reasons.append("independent_verification_missing")
        if f_audit.raw_observation_origin_count < 1:
            cannot_confirm_reasons.append("no_verified_raw_origin")

        if any(c["severity"] == "blocking" for c in conflicts):
            ev_class = "contradictory"
        elif has_direct and not cannot_confirm_reasons:
            ev_class = "direct_witness"
        elif "static_reachability" in tiers:
            ev_class = "static_reachability"
        elif "heuristic_inference" in tiers:
            ev_class = "heuristic_inference"
        elif "model_hypothesis" in tiers:
            ev_class = "model_hypothesis"
        else:
            ev_class = "insufficient"

        if cannot_confirm_reasons:
            abstain_recommended += 1
        total_conflict_count += len(conflicts)

        f_meta = finding.metadata if isinstance(finding.metadata, Mapping) else {}
        v_meta = ver.metadata if (ver is not None and isinstance(ver.metadata, Mapping)) else {}
        cal_info = v_meta.get("calibration") or f_meta.get("calibration")
        calibrated = bool(isinstance(cal_info, Mapping) and cal_info.get("calibrated") is True)
        if calibrated:
            any_calibrated = True
        conf_val = float(ver.confidence) if ver is not None else float(finding.confidence)
        conf_src = (
            "calibrated_model"
            if calibrated
            else ("verification_result_uncalibrated" if ver is not None else "finding_discovery_uncalibrated")
        )

        finding_audits.append({
            "finding_id": fid,
            "evidence_class": ev_class,
            "independent_raw_evidence_count": f_audit.raw_observation_origin_count,
            "effective_independent_support": f_audit.effective_independent_support,
            "independent_run_count": f_audit.independent_run_count,
            "derived_run_count": len(f_audit.derived_run_ids),
            "unknown_origin_count": f_audit.unknown_origin_count,
            "missing_evidence_ids": missing_ids,
            "conflict_count": len(conflicts),
            "conflicts": conflicts,
            "cannot_confirm_reasons": list(dict.fromkeys(cannot_confirm_reasons)),
            "confidence_raw": round(conf_val, 6),
            "confidence_source": conf_src,
            "calibrated": calibrated,
        })

    return {
        "schema": EVIDENCE_RELIABILITY_AUDIT_SCHEMA,
        "authority": "read_only_reliability_audit",
        "vulnerability_status_effect": "none",
        "summary": {
            "findings_audited": len(finding_audits),
            "total_evidence_count": task_audit.total_evidence_count,
            "independent_raw_evidence_count": task_audit.raw_observation_origin_count,
            "effective_independent_support": task_audit.effective_independent_support,
            "independent_run_count": task_audit.independent_run_count,
            "derived_run_count": len(task_audit.derived_run_ids),
            "unknown_origin_evidence_count": task_audit.unknown_origin_count,
            "missing_original_evidence_count": len(total_missing_orig),
            "conflict_count": total_conflict_count + len(task_audit.origin_issues),
            "abstain_recommended_count": abstain_recommended,
            "calibration_evaluated": any_calibrated,
            "confidence_source": (
                "calibrated" if any_calibrated else "uncalibrated_operational_confidence"
            ),
        },
        "task_independence": task_audit.as_dict(),
        "findings": finding_audits,
    }


__all__ = [
    "EVIDENCE_RELIABILITY_AUDIT_SCHEMA",
    "EvidenceIndependenceEvaluator",
    "IndependenceAudit",
    "ORIGIN_STATUS_CYCLE",
    "ORIGIN_STATUS_INVALID_DIGEST",
    "ORIGIN_STATUS_MISSING_PARENT",
    "ORIGIN_STATUS_SHARED",
    "ORIGIN_STATUS_SYNTHETIC",
    "ORIGIN_STATUS_UNKNOWN",
    "ORIGIN_STATUS_VERIFIED",
    "PROVENANCE_KEY",
    "audit_task_evidence_reliability",
    "declared_group_of",
    "independence_group_of",
    "is_valid_sha256",
    "provenance_of",
]
