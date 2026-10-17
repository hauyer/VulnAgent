"""W7: checkable case packs generated from formal analysis context.

A *case pack* is the auditable, 12-dimension record for one candidate case
(plan §9).  It is generated from the SAME formal ``AnalysisContext`` / evidence
repository that drives the report and the course ledger -- it is NOT a
hand-maintained spreadsheet.  Markdown / JSON / HTML are projections of one
pack; none of them re-judges the case.

The 12 dimensions (plan §9):

1.  target_identity    -- project, commit / source-tree hash, build config
2.  source             -- autonomous / known-disclosure / reference / collab
3.  valid_entry        -- public entry, API preconditions, lifecycle, input path
4.  discovery          -- task/run, decision summary, input & build identity
5.  fault_root_cause   -- raw log, target location, mechanism, harness exclusion
6.  independent_review -- independent run id, clean build, same input
7.  fix_validity       -- real fixed source, same input, normal-function regression
8.  independence       -- root-cause / patch relation to existing cases
9.  severity          -- scenario, control, preconditions, impact, evidence
10. course_status      -- local verification vs. official acceptance (separated)
11. novelty           -- search scope/date, version/root-cause historical match
12. integrity         -- evidence refs, content hashes, readable paths, identity

This module is an INTERNAL layer (not part of ``vulnagent.contracts``).  It
wraps :class:`~vulnagent.cases.case_ledger.CaseEntry` rather than defining a
second ledger.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from vulnagent.cases.case_ledger import CaseEntry

__all__ = [
    "DIMENSIONS",
    "DimensionReport",
    "CasePack",
    "IntegrityReport",
    "verify_evidence_integrity",
    "build_case_pack",
    "build_case_pack_skeleton",
    "render_case_pack_markdown",
]

#: The 12 dimension keys, in audit order.
DIMENSIONS: tuple[str, ...] = (
    "target_identity",
    "source",
    "valid_entry",
    "discovery",
    "fault_root_cause",
    "independent_review",
    "fix_validity",
    "independence",
    "severity",
    "course_status",
    "novelty",
    "integrity",
)

#: Dimension status values.
STATUS_OK = "ok"
STATUS_INCOMPLETE = "incomplete"
STATUS_EXAMPLE = "example"     # explicitly a synthetic / illustrative sample
STATUS_MISSING = "missing"


@dataclass(frozen=True, slots=True)
class DimensionReport:
    """One auditable dimension of a case pack."""

    key: str
    status: str
    value: dict[str, Any] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = field(default_factory=tuple)
    notes: str = ""

    def as_dict(self) -> dict:
        return {
            "key": self.key,
            "status": self.status,
            "value": self.value,
            "evidence_refs": list(self.evidence_refs),
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class CasePack:
    """A 12-dimension case pack for one candidate case."""

    case_id: str
    dimensions: tuple[DimensionReport, ...]
    is_example: bool = False
    integrity: Any = None  # IntegrityReport

    def dimension(self, key: str) -> DimensionReport | None:
        for d in self.dimensions:
            if d.key == key:
                return d
        return None

    @property
    def complete(self) -> bool:
        """A pack is reportable only when all 12 dimensions are ok."""
        if self.is_example:
            return False
        return all(d.status == STATUS_OK for d in self.dimensions)

    def as_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "is_example": self.is_example,
            "complete": self.complete,
            "dimensions": [d.as_dict() for d in self.dimensions],
            "integrity": (
                self.integrity.as_dict() if self.integrity is not None else None
            ),
        }


# --------------------------------------------------------------------------- #
# Evidence integrity (W7 §4)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class IntegrityReport:
    """Result of walking the evidence chain (not just missing_evidence_ids)."""

    total: int
    readable: int
    hash_matches: int
    problems: tuple[str, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return (
            self.total > 0
            and self.readable == self.total
            and self.hash_matches == self.total
            and not self.problems
        )

    def as_dict(self) -> dict:
        return {
            "total": self.total,
            "readable": self.readable,
            "hash_matches": self.hash_matches,
            "ok": self.ok,
            "problems": list(self.problems),
        }


def _sha256_prefix(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_evidence_integrity(evidence: Iterable[Any]) -> IntegrityReport:
    """Walk evidence artifacts: readable on disk AND content hash matches.

    An evidence item whose artifact path does not resolve, or whose sealed
    ``data['artifact_sha256']`` no longer matches the on-disk bytes, is a
    integrity failure -- such a pack must NOT be shown as "complete evidence".
    """
    items = list(evidence)
    problems: list[str] = []
    readable = 0
    hash_matches = 0
    for ev in items:
        eid = getattr(ev, "evidence_id", "?")
        raw = (getattr(ev, "artifact_path", "") or "").strip()
        if not raw:
            continue  # no artifact path -> nothing to walk; not a failure here
        p = Path(raw)
        if not p.is_file():
            problems.append(f"{eid}: artifact path not readable ({raw})")
            continue
        readable += 1
        recorded = (getattr(ev, "data", None) or {}).get("artifact_sha256")
        if not recorded:
            hash_matches += 1  # nothing sealed to compare
            continue
        digest = _sha256_prefix(p)
        rec = str(recorded)
        if digest.startswith(rec) or rec.startswith(digest):
            hash_matches += 1
        else:
            problems.append(
                f"{eid}: content hash mismatch (recorded={rec}, "
                f"on_disk={digest[:16]}...)"
            )
    return IntegrityReport(
        total=len(items),
        readable=readable,
        hash_matches=hash_matches,
        problems=tuple(problems),
    )


# --------------------------------------------------------------------------- #
# Dimension derivation from a CaseEntry (+ optional formal evidence)
# --------------------------------------------------------------------------- #
def _dim(key: str, status: str, value: dict | None = None,
         refs: Iterable[str] = (), notes: str = "") -> DimensionReport:
    return DimensionReport(
        key=key,
        status=status,
        value=value or {},
        evidence_refs=tuple(refs),
        notes=notes,
    )


def build_case_pack(
    entry: CaseEntry,
    *,
    evidence: Iterable[Any] = (),
    verification_record: dict | None = None,
    upstream_audit: dict | None = None,
) -> CasePack:
    """Derive a 12-dimension pack from a :class:`CaseEntry`.

    Args:
        entry: the ledger entry (already validated).
        evidence: formal Evidence objects bound to the case (for integrity).
        verification_record: the ``metadata['verification_record']`` snapshot
            (fault_reproduced / root_cause_supported / fix_validated / ...).
        upstream_audit: the discovery-side ``upstream_audit`` metadata dict.
    """
    vr = verification_record or {}
    ua = upstream_audit or {}
    ev_list = list(evidence)
    integrity = verify_evidence_integrity(ev_list)

    # 1) target identity
    target_status = STATUS_OK if entry.commit else STATUS_INCOMPLETE
    d_target = _dim(
        "target_identity", target_status,
        {"project": entry.project, "commit": entry.commit,
         "cwe": entry.cwe},
        notes="commit/source-tree hash required; a mutable tag is not enough",
    )

    # 2) source
    d_source = _dim(
        "source", STATUS_OK,
        {"source": entry.source,
         "model_contribution": entry.model_contribution,
         "human_contribution": entry.human_contribution},
        notes="source vs. verification progress are separate dimensions",
    )

    # 3) valid entry -- we only know it if discovery ran real harness validity
    entry_ok = bool(vr) or entry.discovery_run_id
    d_entry = _dim(
        "valid_entry", STATUS_OK if entry_ok else STATUS_INCOMPLETE,
        {"discovery_run_id": entry.discovery_run_id},
        notes="public entry / preconditions / lifecycle must be proven, "
              "not assumed",
    )

    # 4) discovery process
    d_disc = _dim(
        "discovery", STATUS_OK if entry.discovery_run_id else STATUS_INCOMPLETE,
        {"discovery_run_id": entry.discovery_run_id,
         "input_sha256": entry.input_sha256},
        notes="task/run + input/build identity required",
    )

    # 5) fault & root cause
    root_ok = bool(entry.root_cause_key) and entry.fault_status in (
        "reproduced", "observed")
    d_fault = _dim(
        "fault_root_cause", STATUS_OK if root_ok else STATUS_INCOMPLETE,
        {"root_cause_key": entry.root_cause_key,
         "fault_status": entry.fault_status, "cwe": entry.cwe},
        notes="raw log + target location + harness exclusion required",
    )

    # 6) independent review
    vr_ok = vr.get("fault_reproduced") is True
    d_review = _dim(
        "independent_review", STATUS_OK if vr_ok else STATUS_INCOMPLETE,
        {"verification_run_id": entry.verification_run_id or
         vr.get("verification_run_id", ""),
         "fault_reproduced": vr.get("fault_reproduced"),
         "root_cause_supported": vr.get("root_cause_supported")},
        refs=[str(x) for x in vr.get("verification_evidence_ids", [])],
        notes="independent run id + clean build + same input required",
    )

    # 7) fix validity
    fix_status = entry.fix_status
    d_fix = _dim(
        "fix_validity", STATUS_OK if fix_status == "fixed_compared"
        else STATUS_INCOMPLETE,
        {"fix_status": fix_status,
         "fix_validated": vr.get("fix_validated")},
        notes="real fixed source + same input + normal-function regression",
    )

    # 8) independence
    ind_ok = entry.counts_as_independent
    d_ind = _dim(
        "independence", STATUS_OK if ind_ok else STATUS_INCOMPLETE,
        {"counts_as_independent": entry.counts_as_independent,
         "root_cause_key": entry.root_cause_key},
        notes="dedup by source identity + root-cause location + mechanism",
    )

    # 9) severity -- CWE is NOT a grade; unknown stays unknown
    sev = entry.severity
    sev_status = STATUS_OK if sev not in ("unknown", "", "n/a") \
        else STATUS_INCOMPLETE
    d_sev = _dim(
        "severity", sev_status,
        {"severity": sev, "cwe": entry.cwe},
        notes="control surface / preconditions / impact with evidence; "
              "CWE=high is invalid",
    )

    # 10) course status -- local vs. official kept separate
    d_course = _dim(
        "course_status",
        STATUS_OK if entry.course_judge_status in ("passed", "rejected")
        else STATUS_INCOMPLETE,
        {"course_judge_status": entry.course_judge_status,
         "local_fault_status": entry.fault_status},
        notes="local verification and official acceptance are NOT the same",
    )

    # 11) novelty
    match_state = ua.get("match_state", "")
    d_novelty = _dim(
        "novelty",
        STATUS_OK if entry.novelty_status in (
            "known_disclosed", "novelty_externally_confirmed")
        else STATUS_INCOMPLETE,
        {"novelty_status": entry.novelty_status,
         "upstream_match_state": match_state},
        notes="search scope/date + historical match; empty OSV != 0day",
    )

    # 12) integrity
    d_integrity = _dim(
        "integrity", STATUS_OK if integrity.ok else STATUS_INCOMPLETE,
        integrity.as_dict(),
        notes="content hash + readable path + identity consistency",
    )

    dims = (
        d_target, d_source, d_entry, d_disc, d_fault, d_review,
        d_fix, d_ind, d_sev, d_course, d_novelty, d_integrity,
    )
    return CasePack(
        case_id=entry.case_id,
        dimensions=dims,
        is_example=False,
        integrity=integrity,
    )


def build_case_pack_skeleton(n_slots: int = 14) -> list[CasePack]:
    """Build a 12-15 candidate-slot skeleton (plan §9 margin for dedup).

    Every slot is an ``example`` / empty pack; real evidence later fills them.
    """
    slots: list[CasePack] = []
    for i in range(n_slots):
        dims = tuple(
            _dim(k, STATUS_EXAMPLE, notes="empty candidate slot; to be filled "
                                          "from formal evidence")
            for k in DIMENSIONS
        )
        slots.append(CasePack(
            case_id=f"slot_{i+1:02d}",
            dimensions=dims,
            is_example=True,
            integrity=IntegrityReport(0, 0, 0, ("no evidence yet",)),
        ))
    return slots


# --------------------------------------------------------------------------- #
# Projections
# --------------------------------------------------------------------------- #
def render_case_pack_markdown(pack: CasePack) -> str:
    """Render one pack as Markdown (a projection, never a re-judgement)."""
    lines = [f"# Case Pack: {pack.case_id}"]
    if pack.is_example:
        lines.append("> **EXAMPLE / empty slot** -- not a real finding.")
    lines.append("")
    for d in pack.dimensions:
        badge = {"ok": "[ok]", "incomplete": "[incomplete]",
                 "example": "[example]", "missing": "[missing]"}.get(
            d.status, f"[{d.status}]")
        lines.append(f"## {d.key} {badge}")
        if d.value:
            lines.append("```json")
            lines.append(json.dumps(d.value, ensure_ascii=False, indent=2,
                                    sort_keys=True))
            lines.append("```")
        if d.evidence_refs:
            lines.append(f"evidence: {', '.join(d.evidence_refs)}")
        if d.notes:
            lines.append(f"_{d.notes}_")
        lines.append("")
    if pack.integrity is not None:
        lines.append("## integrity")
        lines.append("```json")
        lines.append(json.dumps(pack.integrity.as_dict(), ensure_ascii=False,
                                indent=2))
        lines.append("```")
    return "\n".join(lines)
