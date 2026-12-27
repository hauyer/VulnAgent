"""Read-only evidence audit for course case claims.

The ledger is allowed to preserve historical declarations.  This module does
not rewrite those declarations or promote a case; it answers a narrower
question for reports and release review:

* which rows pass the current strict eligibility rules;
* whether the original file behind an official judge result can still be
  opened, and what digest it has;
* when an original is missing, whether a same-named file exists elsewhere in
  the same course suite (a candidate that still needs identity review);
* how many delivery directories, benchmark submissions and ledger rows exist.

All paths are resolved below an explicit repository root.  A path that escapes
that root is reported as unavailable rather than read.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from vulnagent.cases.case_ledger import (
    CaseEntry,
    CaseLedger,
    COURSE_ELIGIBLE,
    reviewed_course_eligibility,
)

AUDIT_SCHEMA = "course-evidence-audit/1"
_MAX_CANDIDATES = 20
_CHUNK = 1024 * 1024


@dataclass(frozen=True, slots=True)
class FileCheck:
    """A declared path's availability, without treating existence as identity."""

    declared: str
    status: str
    resolved: str = ""
    size: int | None = None
    sha256: str = ""
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.status == "available"

    def as_dict(self) -> dict[str, Any]:
        return {
            "declared": self.declared,
            "status": self.status,
            "resolved": self.resolved,
            "size": self.size,
            "sha256": self.sha256,
            "detail": self.detail,
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def check_declared_file(root: Path, declared: object) -> FileCheck:
    """Resolve and hash one declared file, fail-closed on escape or I/O errors."""
    text = declared.strip() if isinstance(declared, str) else ""
    if not text:
        return FileCheck("", "not_declared", detail="no path declared")
    raw = Path(text)
    if raw.is_absolute():
        return FileCheck(text, "outside_repository", detail="absolute path is not audited")
    base = root.resolve()
    try:
        resolved = (base / raw).resolve()
        resolved.relative_to(base)
    except (OSError, ValueError):
        return FileCheck(text, "outside_repository", detail="resolved path escapes repository root")
    try:
        stat = resolved.stat()
    except FileNotFoundError:
        return FileCheck(text, "missing", resolved=str(resolved))
    except OSError as exc:
        return FileCheck(text, "unreadable", resolved=str(resolved), detail=type(exc).__name__)
    if not resolved.is_file():
        return FileCheck(text, "not_a_file", resolved=str(resolved))
    try:
        digest = _sha256_file(resolved)
    except OSError as exc:
        return FileCheck(text, "unreadable", resolved=str(resolved), detail=type(exc).__name__)
    return FileCheck(text, "available", resolved=str(resolved), size=stat.st_size, sha256=digest)


def same_name_candidates(root: Path, declared: object) -> list[dict[str, Any]]:
    """Find same-named files in the nearest suite root, with no identity claim.

    A candidate is never substituted for the declared original.  It only tells a
    reviewer where to look next; the caller must compare the suite manifest,
    run identity and digest before accepting it.
    """
    text = declared.strip() if isinstance(declared, str) else ""
    if not text:
        return []
    raw = Path(text)
    if raw.is_absolute():
        return []
    base = root.resolve()
    try:
        missing = (base / raw).resolve()
        missing.relative_to(base)
    except (OSError, ValueError):
        return []
    # A course suite normally has <suite>/<benchmark>/official_judge/<file>.
    # Search that suite (or the nearest parents for other layouts), never the
    # whole artifacts tree.
    search_root = missing.parent
    if missing.parent.name == "official_judge" and len(missing.parents) >= 3:
        search_root = missing.parents[2]
    elif len(missing.parents) >= 2:
        search_root = missing.parents[1]
    try:
        search_root.relative_to(base)
    except ValueError:
        search_root = base
    found: list[dict[str, Any]] = []
    try:
        for candidate in search_root.rglob(missing.name):
            if candidate == missing or not candidate.is_file():
                continue
            check = check_declared_file(root, candidate.relative_to(base).as_posix())
            found.append({
                "path": candidate.relative_to(base).as_posix(),
                "status": check.status,
                "size": check.size,
                "sha256": check.sha256,
            })
            if len(found) >= _MAX_CANDIDATES:
                break
    except OSError:
        return found
    return sorted(found, key=lambda item: item["path"])


def _manifest_counts(manifest: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        return {
            "delivery_directories": None,
            "benchmark_submitted": None,
            "submitted_0day": None,
            "by_benchmark": {},
        }
    cases = manifest.get("cases")
    counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}
    return {
        "delivery_directories": len(cases) if isinstance(cases, list) else None,
        "benchmark_submitted": counts.get("submitted_benchmark"),
        "submitted_0day": counts.get("submitted_0day"),
        "by_benchmark": dict(counts.get("by_benchmark") or {}),
    }


def audit_case_evidence(
    ledger: CaseLedger,
    repository_root: Path,
    *,
    manifest: dict[str, Any] | None = None,
    course_requirement: int = 10,
) -> dict[str, Any]:
    """Build one deterministic, read-only per-case evidence table."""
    root = repository_root.resolve()
    strict_roots: set[str] = set()
    strict_roots_by_source: dict[str, set[str]] = {}
    rows: list[dict[str, Any]] = []
    reasons: dict[str, int] = {}
    for entry in ledger:
        decision = reviewed_course_eligibility(entry)
        if decision.status != COURSE_ELIGIBLE:
            for reason in decision.reasons:
                reasons[reason] = reasons.get(reason, 0) + 1
        strict = decision.status == COURSE_ELIGIBLE
        if strict and entry.root_cause_key.strip():
            rk = entry.root_cause_key.strip()
            strict_roots.add(rk)
            strict_roots_by_source.setdefault(entry.source or "unknown", set()).add(rk)
        official = entry.official_run
        official_check = (
            check_declared_file(root, official.raw_judge_path)
            if official is not None and official.raw_judge_path
            else FileCheck("", "not_declared")
        )
        trace_check = check_declared_file(root, entry.trace_path)
        official_pass = bool(official is not None and official.is_official_pass())
        release_reasons = list(decision.reasons)
        if (
            strict
            and official_pass
            and official_check.status != "available"
        ):
            release_reasons.append("official_original_missing")
        release = strict and not (
            official_pass and official_check.status != "available"
        )
        candidates = (
            same_name_candidates(root, official.raw_judge_path)
            if official is not None and official.raw_judge_path and not official_check.available
            else []
        )
        rows.append({
            "case_id": entry.case_id,
            "project": entry.project,
            "root_cause_key": entry.root_cause_key,
            "source": entry.source,
            "autonomy_level": entry.autonomy_level,
            "recorded_course_eligibility": entry.course_eligibility,
            "strict_eligibility": decision.status,
            "strict_reasons": list(decision.reasons),
            "strict_counted": strict,
            "release_counted": release,
            "release_reasons": release_reasons,
            "counts_as_independent_declared": entry.counts_as_independent,
            "benchmark": entry.benchmark,
            "benchmark_task_id": entry.benchmark_task_id,
            "official_pass": official_pass,
            "official_original": official_check.as_dict(),
            "same_name_candidates": candidates,
            "trace_original": trace_check.as_dict(),
            "discovery_run_id": entry.discovery_run_id,
            "verification_run_id": entry.verification_run_id,
            "same_run_identity": bool(
                entry.discovery_run_id
                and entry.discovery_run_id.strip() == entry.verification_run_id.strip()
            ),
        })

    official_rows = [row for row in rows if row["official_pass"]]
    official_missing = [
        row for row in official_rows if row["official_original"]["status"] != "available"
    ]
    strict_rows = [row for row in rows if row["strict_counted"]]
    strict_missing = [
        row for row in strict_rows
        if row["official_pass"] and row["official_original"]["status"] != "available"
    ]
    gated_roots = {
        entry.root_cause_key.strip()
        for entry in ledger.course_eligible_cases(evidence_root=root)
        if entry.root_cause_key.strip()
    }
    delivery = _manifest_counts(manifest)
    return {
        "schema": AUDIT_SCHEMA,
        "repository_root": str(root),
        "ledger_entries": len(rows),
        "delivery": delivery,
        "counts": {
            "recorded_eligible": sum(
                row["recorded_course_eligibility"] == COURSE_ELIGIBLE for row in rows
            ),
            "strict_eligible_rows": len(strict_rows),
            "strict_eligible_roots": len(strict_roots),
            "strict_eligible_roots_by_source": {
                key: len(roots) for key, roots in sorted(strict_roots_by_source.items())
            },
            "strict_eligible_roots_with_available_originals": len(gated_roots),
            "release_eligible_rows": sum(row["release_counted"] for row in rows),
            "course_requirement": course_requirement,
            "strict_gap": max(0, course_requirement - len(strict_roots)),
            "evidence_gated_gap": max(0, course_requirement - len(gated_roots)),
            "official_passes": len(official_rows),
            "official_originals_available": sum(
                row["official_original"]["status"] == "available" for row in official_rows
            ),
            "official_originals_missing": len(official_missing),
            "strict_counted_with_missing_original": len(strict_missing),
            "same_run_identity": sum(row["same_run_identity"] for row in rows),
        },
        "strict_eligibility_reasons": dict(sorted(reasons.items())),
        "official_originals_missing": [
            {
                "case_id": row["case_id"],
                "declared": row["official_original"]["declared"],
                "status": row["official_original"]["status"],
                "same_name_candidates": row["same_name_candidates"],
            }
            for row in official_missing
        ],
        "cases": rows,
    }


def render_markdown(audit: dict[str, Any]) -> str:
    """Render the audit for human review; counts remain explicit and additive."""
    counts = audit["counts"]
    delivery = audit["delivery"]
    lines = [
        "# Course case evidence audit",
        "",
        f"- schema: `{audit['schema']}`",
        f"- ledger entries: {audit['ledger_entries']}",
        f"- delivery directories: {delivery.get('delivery_directories')}",
        f"- benchmark submitted: {delivery.get('benchmark_submitted')}",
        f"- recorded eligible: {counts['recorded_eligible']}",
        f"- strict eligible roots: {counts['strict_eligible_roots']} / "
        f"{counts['course_requirement']} (gap {counts['strict_gap']})",
        f"- strict eligible roots by source: "
        + (
            ", ".join(
                f"{src}={cnt}"
                for src, cnt in sorted((counts.get("strict_eligible_roots_by_source") or {}).items())
            )
            or "none"
        ),
        f"- evidence-gated eligible roots: "
        f"{counts['strict_eligible_roots_with_available_originals']} / "
        f"{counts['course_requirement']} (gap {counts['evidence_gated_gap']})",
        f"- release-eligible rows: {counts['release_eligible_rows']}",
        f"- official passes: {counts['official_passes']}; "
        f"originals available: {counts['official_originals_available']}; "
        f"missing: {counts['official_originals_missing']}",
        f"- strict counted with missing original: "
        f"{counts['strict_counted_with_missing_original']}",
        "",
        "## Per-case evidence",
        "",
        "| case | source | autonomy | strict | release | official | original | same-name candidates |",
        "|---|---|---|---:|---:|---:|---|---|",
    ]
    for row in audit["cases"]:
        original = row["official_original"]
        candidates = ", ".join(item["path"] for item in row["same_name_candidates"]) or "—"
        lines.append(
            f"| `{row['case_id']}` | `{row.get('source', '')}` | `{row.get('autonomy_level', '')}` | "
            f"{row['strict_eligibility']} | "
            f"{'yes' if row['release_counted'] else 'no'} | "
            f"{'yes' if row['official_pass'] else 'no'} | "
            f"{original['status']} | {candidates} |"
        )
    if audit["official_originals_missing"]:
        lines.extend(["", "## Missing official originals", ""])
        for item in audit["official_originals_missing"]:
            lines.append(
                f"- `{item['case_id']}`: {item['status']} `{item['declared']}`"
            )
            for candidate in item["same_name_candidates"]:
                lines.append(
                    f"  - candidate (identity unverified): `{candidate['path']}` "
                    f"sha256={candidate['sha256']}"
                )
    if audit["strict_eligibility_reasons"]:
        lines.extend(["", "## Strict eligibility reasons", ""])
        for reason, count in audit["strict_eligibility_reasons"].items():
            lines.append(f"- {reason}: {count}")
    return "\n".join(lines) + "\n"


def audit_to_json(audit: dict[str, Any]) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2, sort_keys=True)
