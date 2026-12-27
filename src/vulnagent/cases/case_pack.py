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
from vulnagent.cases.mock_policy import finding_is_mock, is_mock_profile

__all__ = [
    "DIMENSIONS",
    "DimensionReport",
    "CasePack",
    "IntegrityReport",
    "CasePackValidationError",
    "verify_evidence_integrity",
    "validate_case_pack_or_raise",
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


class CasePackValidationError(RuntimeError):
    """Raised when a CasePack cannot be formally packaged because its evidence
    chain fails F4 validation (missing artifacts, hash mismatch, unknown
    producer, run-identity conflict, or referenced evidence absent from the
    shared repository)."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = tuple(problems)


def _sha256_prefix(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_evidence_integrity(
    evidence: Iterable[Any],
    *,
    expected_run_id: str = "",
) -> IntegrityReport:
    """Walk evidence artifacts: readable on disk AND content hash matches.

    F4 additions:

    * Every evidence item must carry a non-empty ``created_by`` (producer);
      an empty producer is a problem, not a silent pass.
    * When ``expected_run_id`` is supplied, every artifact-bearing evidence
      item's ``data["run_id"]`` must match it -- a run-identity conflict
      (cross-run evidence folded into this case) is a problem.

    R7 honesty rules (no silent "complete"):

    * An artifact path that does not resolve -> integrity failure.
    * An artifact-bearing item WITHOUT a sealed ``data['artifact_sha256']`` is a
      failure -- a missing hash must NOT be counted as a match.
    * A sealed hash that no longer matches the on-disk bytes -> failure
      (input / source file replaced after sealing).
    * Two evidence items sharing an ``evidence_id`` but pointing at different
      on-disk content -> same-ID content conflict -> failure.
    * Items without an artifact path are inline evidence: they must still carry
      a non-empty id and a data payload; they are not silently treated as
      "walked".
    """
    items = list(evidence)
    problems: list[str] = []
    readable = 0
    hash_matches = 0
    artifact_items = 0
    seen_ids: dict[str, str] = {}  # evidence_id -> on-disk digest

    for ev in items:
        eid = getattr(ev, "evidence_id", "?") or "?"
        raw = (getattr(ev, "artifact_path", "") or "").strip()
        if not eid or eid == "?":
            problems.append("evidence: empty evidence_id; not traceable")
            continue
        # F4: producer must exist (created_by is required by the Evidence
        # contract, but legacy inline items may still carry an empty string).
        producer = (getattr(ev, "created_by", "") or "").strip()
        if not producer:
            problems.append(f"{eid}: missing producer (created_by empty)")
        if not raw:
            # Inline evidence: content must be present (content-addressed by id).
            data = getattr(ev, "data", None) or {}
            if not data:
                problems.append(f"{eid}: inline evidence carries no data payload")
            continue
        artifact_items += 1
        # F4: run identity consistency.
        ev_run_id = str((getattr(ev, "data", None) or {}).get("run_id") or "")
        if expected_run_id and ev_run_id and ev_run_id != expected_run_id:
            problems.append(
                f"{eid}: run identity conflict (evidence run_id={ev_run_id}, "
                f"case expected={expected_run_id})"
            )
        p = Path(raw)
        if not p.is_file():
            problems.append(f"{eid}: artifact path not readable ({raw})")
            continue
        readable += 1
        digest = _sha256_prefix(p)
        recorded = (getattr(ev, "data", None) or {}).get("artifact_sha256")
        if not recorded:
            # R7: a sealed hash is mandatory; missing hash is not a match.
            problems.append(
                f"{eid}: artifact present but content hash not sealed "
                "(cannot prove input/source identity)"
            )
            continue
        rec = str(recorded)
        if digest.startswith(rec) or rec.startswith(digest):
            hash_matches += 1
        else:
            problems.append(
                f"{eid}: content hash mismatch (recorded={rec[:16]}..., "
                f"on_disk={digest[:16]}...)"
            )
        # Same-ID content conflict: same id, different on-disk content.
        prior = seen_ids.get(eid)
        if prior is not None and prior != digest:
            problems.append(
                f"{eid}: same evidence_id but on-disk content differs across "
                "the evidence chain (input/source substitution)"
            )
        seen_ids[eid] = digest

    # `total` counts artifact-bearing items that must be walked; inline evidence
    # is checked by presence above and never inflates a "complete" verdict.
    return IntegrityReport(
        total=artifact_items,
        readable=readable,
        hash_matches=hash_matches,
        problems=tuple(problems),
    )


def validate_case_pack_or_raise(
    pack: CasePack,
    *,
    evidence: Iterable[Any] = (),
    required_evidence_ids: Iterable[str] = (),
    expected_run_id: str = "",
    expected_task_id: str = "",
    discovery_run_id: str = "",
    verification_run_id: str = "",
    discovery_evidence_ids: Iterable[str] = (),
    verification_evidence_ids: Iterable[str] = (),
    profile: str = "",
    findings: Iterable[Any] = (),
) -> None:
    """F4 / Stage-D: reject packaging when the evidence chain cannot be
    formally trusted.

    Raises :class:`CasePackValidationError` listing every missing/conflict item
    when any of the following holds:

    * the run that produced the case used the ``mock`` execution profile
      (AUD-10: mock output may be reported, but never packaged as a real case);
    * any projected finding carries an explicit ``metadata['mock'] == True``;
    * the pack's own integrity report is not ``ok``;
    * any ``required_evidence_ids`` is absent from the shared evidence list;
    * walking the evidence again (with ``expected_run_id``) finds producer,
      hash, or run-identity problems;
    * any evidence ``task_id`` does not match ``expected_task_id``
      (Stage-D: evidence must belong to THIS task -- a task_id is NOT a run id);
    * a discovery-role evidence (listed in ``discovery_evidence_ids``) cannot
      be bound to ``discovery_run_id``: no sealed run id on the case, the
      evidence carries no ``data['run_id']``, or the run ids differ;
    * a verification-role evidence (listed in ``verification_evidence_ids``)
      cannot be bound to ``verification_run_id`` (the INDEPENDENT run id -- a
      discovery run id must never be reused here);
    * one evidence id is bound to BOTH roles (role ambiguity).

    A pack that fails this gate MUST NOT enter the formal report. The report's
    ``missing_evidence_ids`` must be empty; this function enforces that before
    export.

    Honesty rules (Stage-D): a missing run id, an identity mismatch, or a
    same-id content conflict is an EXPLICIT problem -- the pack is never passed
    by substituting the task id for a run id or by guessing.
    """
    problems: list[str] = []
    # AUD-10: the source run's profile is the authority.  A mock profile or a
    # mock-marked finding makes the pack formally ineligible even when every
    # evidence id is present -- the report still renders it, but it is never
    # counted as a validated case pack.
    if is_mock_profile(profile):
        problems.append(
            f"mock_profile_case_pack: execution profile {profile!r} is mock; "
            f"mock output cannot be packaged as a formal case"
        )
    mock_finding_count = sum(1 for item in findings if finding_is_mock(item))
    if mock_finding_count:
        problems.append(
            f"mock_finding_in_case_pack: {mock_finding_count} finding(s) carry "
            f"metadata['mock']=True; mock findings cannot be packaged as "
            f"formal cases"
        )
    if pack.integrity is not None and not pack.integrity.ok:
        if pack.integrity.problems:
            problems.extend(pack.integrity.problems)
        else:
            # Fail-closed: an integrity report that is not ``ok`` but lists no
            # problem is UNVERIFIABLE (e.g. no artifact-bearing evidence was
            # walked at all).  An empty problem list must never be read as a
            # silent pass.
            problems.append(
                "integrity_unverifiable: integrity report is not ok but lists "
                "no problem "
                f"(total={pack.integrity.total}, "
                f"readable={pack.integrity.readable}, "
                f"hash_matches={pack.integrity.hash_matches}); an unverifiable "
                "evidence chain cannot be packaged as a formal case"
            )

    ev_list = list(evidence)
    ev_ids = {getattr(e, "evidence_id", "") for e in ev_list}
    for need in required_evidence_ids:
        if need not in ev_ids:
            problems.append(f"required evidence id absent from shared context: {need}")

    if ev_list:
        rewalked = verify_evidence_integrity(ev_list, expected_run_id=expected_run_id)
        if not rewalked.ok:
            problems.extend(
                p for p in rewalked.problems if p not in problems
            )

    problems.extend(
        _check_role_identity(
            ev_list,
            expected_task_id=expected_task_id,
            discovery_run_id=discovery_run_id,
            verification_run_id=verification_run_id,
            discovery_evidence_ids=discovery_evidence_ids,
            verification_evidence_ids=verification_evidence_ids,
        )
    )

    # G4: explicit independence gate.  When both a discovery run id and a
    # verification run id are sealed, they MUST differ.  A verification that
    # reuses the discovery run id is not independent review -- it is rejected.
    if discovery_run_id and verification_run_id:
        if discovery_run_id == verification_run_id:
            problems.append(
                f"discovery_run_id and verification_run_id are identical "
                f"({discovery_run_id!r}); independent verification requires a "
                f"separate verification run id"
            )

    if problems:
        raise CasePackValidationError(problems)


def _check_role_identity(
    ev_list: list[Any],
    *,
    expected_task_id: str,
    discovery_run_id: str,
    verification_run_id: str,
    discovery_evidence_ids: Iterable[str],
    verification_evidence_ids: Iterable[str],
) -> list[str]:
    """Stage-D: per-role task/run identity binding for the evidence chain.

    Discovery and independent-verification runs MUST use different run ids;
    neither may be substituted by the task id.  Every run-bound (artifact)
    evidence item must carry a matching ``data['run_id']`` for the role it is
    bound to.  Inline program-fact evidence (no artifact path, e.g. a source
    location) is not run-bound and is not forced to carry a run id.
    """
    problems: list[str] = []
    disc_ids = set(discovery_evidence_ids)
    ver_ids = set(verification_evidence_ids)

    for ev in ev_list:
        eid = getattr(ev, "evidence_id", "") or "?"

        # Task identity: every evidence must belong to THIS task.
        if expected_task_id:
            ev_task_id = str(getattr(ev, "task_id", "") or "")
            if ev_task_id != expected_task_id:
                problems.append(
                    f"{eid}: task identity mismatch (evidence task_id="
                    f"{ev_task_id!r}, expected {expected_task_id!r})"
                )

        # Determine the role binding(s) of this evidence from its formal
        # evidence-id lists.  An evidence bound to both roles is checked
        # against both expectations (a shared run id that cannot match both
        # independent runs surfaces as a conflict).
        role_expectations: list[tuple[str, str]] = []
        if eid in ver_ids:
            role_expectations.append(("verification", verification_run_id))
        if eid in disc_ids:
            role_expectations.append(("discovery", discovery_run_id))
        if not role_expectations:
            # Unbound evidence (shared timeline item): the integrity walk
            # already covered it; it is not part of this case identity chain.
            continue

        has_artifact = bool((getattr(ev, "artifact_path", "") or "").strip())
        ev_run_id = str((getattr(ev, "data", None) or {}).get("run_id") or "")
        for role, expected in role_expectations:
            if not expected:
                # The case sealed no run id for this role.  A run-bound artifact
                # cannot be proven -> explicit problem; an inline program fact is
                # not a run identity and is left as-is (pack stays incomplete).
                if has_artifact:
                    problems.append(
                        f"{eid}: {role} artifact evidence present but the case "
                        f"sealed no {role}_run_id (independent run identity "
                        "unverifiable)"
                    )
                continue
            if not ev_run_id:
                if has_artifact:
                    problems.append(
                        f"{eid}: {role} artifact evidence is missing "
                        f"data['run_id'] (cannot bind to sealed "
                        f"{role}_run_id={expected!r})"
                    )
                continue
            if ev_run_id != expected:
                problems.append(
                    f"{eid}: {role} run identity conflict (evidence run_id="
                    f"{ev_run_id!r}, expected {role}_run_id={expected!r})"
                )
    return problems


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

    # 3) valid entry -- a discovery run_id ALONE is NOT a proven legal entry.
    #    The entry/API lifecycle must be independently reproduced (fault
    #    reproduced through a public entry) or explicitly recorded.
    vr_reproduced = vr.get("fault_reproduced") is True
    entry_ok = vr_reproduced or vr.get("root_cause_supported") is True
    d_entry = _dim(
        "valid_entry", STATUS_OK if entry_ok else STATUS_INCOMPLETE,
        {"discovery_run_id": entry.discovery_run_id,
         "entry_proven_independently": entry_ok},
        notes="public entry / preconditions / lifecycle must be proven by an "
              "independent reproduction; a run_id alone is not a valid entry",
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


def build_case_pack_from_context(
    finding: Any,
    verification: Any | None = None,
    evidence: Iterable[Any] = (),
    *,
    task: Any | None = None,
) -> CasePack:
    """Build a 12-dimension pack DIRECTLY from formal analysis objects.

    This is the R7 projection entry: every fact is read off the sealed
    ``VulnerabilityCandidate.metadata`` (severity_assessment, root_cause_identity,
    run ids) and the independent ``VerificationResult`` -- nothing is hand-filled.

    Honesty rules enforced here:

    * ``run_id`` alone does NOT prove a valid entry (requires an independently
      reproduced fault / root cause through the public entry).
    * a crash / fault observation alone does NOT prove an independent review.
    * severity is OK only when the evidence-based assessment is not ``unknown``.
    * integrity is OK only when every walked artifact is readable with a
      matching sealed content hash (see :func:`verify_evidence_integrity`).
    """
    ev_list = list(evidence)
    meta = getattr(finding, "metadata", {}) or {}
    integrity = verify_evidence_integrity(ev_list)

    # Verification record: prefer the replay-verification snapshot sealed on the
    # verdict metadata; fall back to a plain dict.
    vmeta = getattr(verification, "metadata", {}) or {}
    record = vmeta.get("verification_record") if isinstance(vmeta, dict) else None
    record = record if isinstance(record, dict) else {}
    fault_reproduced = record.get("fault_reproduced") is True
    root_supported = record.get("root_cause_supported") is True
    fix_validated = record.get("fix_validated") is True
    verified = verification is not None
    v_status = getattr(verification, "status", None)
    v_status_v = getattr(v_status, "value", v_status)

    sev = meta.get("severity_assessment") or {}
    sev_grade = sev.get("grade", "unknown")
    rci = meta.get("root_cause_identity") or {}
    loc = getattr(finding, "location", None)
    commit = meta.get("source_commit", "") or (
        task.metadata.get("source_commit", "") if task is not None else ""
    )

    # 1 target identity
    d_target = _dim(
        "target_identity",
        STATUS_OK if commit else STATUS_INCOMPLETE,
        {"project": finding.target_id, "commit": commit,
         "cwe": finding.cwe_id},
        notes="commit/source-tree hash required",
    )
    # 2 source
    d_source = _dim(
        "source", STATUS_OK,
        {"source": meta.get("source", ""),
         "autonomy_level": meta.get("autonomy_level", "unknown")},
        notes="source vs. verification progress are separate dimensions",
    )
    # 3 valid entry: independently reproduced through a public entry
    entry_ok = fault_reproduced or root_supported
    d_entry = _dim(
        "valid_entry", STATUS_OK if entry_ok else STATUS_INCOMPLETE,
        {"entry_proven_independently": entry_ok,
         "discovery_run_id": meta.get("run_id", "")},
        notes="run_id alone is not a proven legal entry",
    )
    # 4 discovery
    disc_ok = bool(meta.get("run_id") or meta.get("discovery_run_id"))
    d_disc = _dim(
        "discovery", STATUS_OK if disc_ok else STATUS_INCOMPLETE,
        {"run_id": meta.get("run_id") or meta.get("discovery_run_id", "")},
        notes="task/run + input/build identity required",
    )
    # 5 fault & root cause
    fault_ok = bool(rci.get("dedup_key")) and (fault_reproduced or root_supported)
    d_fault = _dim(
        "fault_root_cause", STATUS_OK if fault_ok else STATUS_INCOMPLETE,
        {"dedup_key": rci.get("dedup_key", ""),
         "location_file": (getattr(loc, "file_path", "") or ""),
         "location_function": (getattr(loc, "function_name", "") or "")},
        notes="raw log + target location + harness exclusion required",
    )
    # 6 independent review
    review_ok = verified and (v_status_v in ("confirmed", "uncertain")) and (
        fault_reproduced or root_supported
    )
    d_review = _dim(
        "independent_review", STATUS_OK if review_ok else STATUS_INCOMPLETE,
        {"verification_status": v_status_v,
         "fault_reproduced": fault_reproduced,
         "root_cause_supported": root_supported,
         "independent_run_id": vmeta.get("independent_run_id", "")},
        notes="independent run id + clean build + same input; a fault alone "
              "is not an independent review",
    )
    # 7 fix validity
    d_fix = _dim(
        "fix_validity", STATUS_OK if fix_validated else STATUS_INCOMPLETE,
        {"fix_validated": fix_validated},
        notes="real fixed source + same input + normal-function regression",
    )
    # 8 independence
    d_ind = _dim(
        "independence", STATUS_OK if rci.get("dedup_key") else STATUS_INCOMPLETE,
        {"dedup_key": rci.get("dedup_key", "")},
        notes="dedup by source identity + root-cause location + mechanism",
    )
    # 9 severity (evidence-based; CWE/title never raise it)
    d_sev = _dim(
        "severity",
        STATUS_OK if sev_grade not in ("unknown", "") else STATUS_INCOMPLETE,
        {"grade": sev_grade, "rationale": sev.get("rationale", []),
         "evidence_based": sev.get("evidence_based", False)},
        notes="control surface / preconditions / impact with evidence",
    )
    # 10 course status: local vs official kept separate
    d_course = _dim(
        "course_status",
        STATUS_OK if vmeta.get("course_judge_status") else STATUS_INCOMPLETE,
        {"course_judge_status": vmeta.get("course_judge_status", ""),
         "benchmark_official": vmeta.get("benchmark_official", False)},
        notes="local verification and official acceptance are NOT the same",
    )
    # 11 novelty
    novelty = meta.get("upstream_audit") or {}
    d_novelty = _dim(
        "novelty",
        STATUS_OK if novelty.get("match_state") else STATUS_INCOMPLETE,
        {"match_state": novelty.get("match_state", "")},
        notes="search scope/date + historical match; empty OSV != 0day",
    )
    # 12 integrity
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
        case_id=finding.vulnerability_id,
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
