"""W1: frozen findings export with course-contract validation.

Converts frozen discovery candidates (and their evidence) into the course
``findings.jsonl`` format and refuses records that cannot be verified:

- repo_url / commit must match the public task identity,
- ``entry_point`` and ``critical_operation`` are strict-direction fields:
  each must be a repo-root-relative path (``nltk/...``), resolve inside the
  checked-out source tree, exist on disk and carry a valid line number
  within the file,
- the two roles are never interchangeable and must not collapse to the same
  location,
- every trace step must point at a real location.

Rejected records are preserved with their reasons in the export manifest so
the selection policy is auditable instead of silently dropping rows.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from vulnagent.contracts import VulnerabilityCandidate

from .course_vulngym import normalize_course_path, normalize_commit, normalize_repo

EXPORTER_VERSION = "1.0.0"


# ---------------------------------------------------------------------------
# course output contract
# ---------------------------------------------------------------------------


class CourseLocation(BaseModel):
    file: str
    line: int
    symbol: str | None = None

    @field_validator("line")
    @classmethod
    def _positive_line(cls, value: int) -> int:
        if value < 1:
            raise ValueError("line must be >= 1")
        return value


class CourseFinding(BaseModel):
    repo_url: str
    commit: str
    entry_point: CourseLocation
    critical_operation: CourseLocation
    trace: list[CourseLocation] = Field(default_factory=list)
    reasoning: str = ""


class ExportRejection(BaseModel):
    finding_id: str
    reasons: list[str] = Field(default_factory=list)


class ExportManifest(BaseModel):
    exporter_version: str = EXPORTER_VERSION
    run_id: str
    repo_url: str
    commit: str
    source_root: str
    repo_prefix: str
    selection_policy: str
    line_tolerance: int = 5
    accepted: int = 0
    rejected: int = 0
    rejected_rows: list[ExportRejection] = Field(default_factory=list)


@dataclass(slots=True)
class ExportResult:
    findings_path: Path
    manifest: ExportManifest
    exported: list[CourseFinding]
    rejected: list[ExportRejection]


class CourseFindingExporter:
    """Validate and freeze course-format findings from frozen candidates.

    Args:
        repo_url: public task repo URL (must match exactly after
            normalization).
        commit: public task commit.
        source_root: checked-out source tree root (e.g.
            ``.../tasks/01-vulngym/src/nltk``).
        repo_prefix: required relative prefix for every reported file
            (e.g. ``nltk/``); paths without it cannot match the evaluator.
    """

    def __init__(
        self,
        *,
        repo_url: str,
        commit: str,
        source_root: str | Path,
        repo_prefix: str = "nltk/",
    ) -> None:
        self.repo_url = repo_url
        self.commit = commit
        self.source_root = Path(source_root).resolve()
        self.repo_prefix = repo_prefix.rstrip("/") + "/"

    # -- location validation -------------------------------------------

    def validate_location(
        self,
        location: CourseLocation,
        *,
        role: str,
    ) -> list[str]:
        """Return a list of reasons why a location is invalid (empty = ok)."""
        reasons: list[str] = []
        if not location.file or not location.file.strip():
            return [f"{role}: missing file"]
        norm = normalize_course_path(location.file)
        if not norm.startswith(self.repo_prefix):
            reasons.append(
                f"{role}: path '{location.file}' must be repo-root relative "
                f"with '{self.repo_prefix}' prefix"
            )
            return reasons
        # containment: resolved path must stay inside the source tree
        relative = Path(norm)
        candidate = self.source_root / relative
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        if not resolved.is_relative_to(self.source_root):
            reasons.append(f"{role}: path '{norm}' escapes the source tree")
            return reasons
        if not resolved.is_file():
            reasons.append(f"{role}: file '{norm}' does not exist in the tree")
            return reasons
        # line validity
        try:
            line_count = sum(1 for _ in resolved.open(encoding="utf-8", errors="replace"))
        except OSError as error:
            reasons.append(f"{role}: cannot read '{norm}': {type(error).__name__}")
            return reasons
        if location.line < 1 or location.line > line_count:
            reasons.append(
                f"{role}: line {location.line} out of range for '{norm}' "
                f"({line_count} lines)"
            )
        return reasons

    # -- candidate -> course finding -----------------------------------

    def to_course_finding(self, candidate: VulnerabilityCandidate) -> CourseFinding:
        """Map one frozen candidate to the course format.

        The critical operation is the candidate's core location; the entry
        point, trace and a course-style reasoning come from the candidate's
        course metadata when present (the authorization analyzer writes
        them), otherwise from the best available location facts.
        """
        metadata = candidate.metadata or {}
        entry_raw = metadata.get("course_entry_point")
        trace_raw = metadata.get("course_trace", [])
        reasoning = str(metadata.get("course_reasoning") or candidate.description or "")

        entry = (
            CourseLocation(**entry_raw)
            if isinstance(entry_raw, dict) and entry_raw.get("file") and entry_raw.get("line")
            else None
        )
        critical = self._critical_from_candidate(candidate)
        trace = [self._trace_step(item) for item in trace_raw if isinstance(item, dict)]
        return CourseFinding(
            repo_url=candidate.metadata.get("course_repo_url") or self.repo_url,
            commit=candidate.metadata.get("course_commit") or self.commit,
            # an empty-but-valid placeholder lets validate_location report the
            # real reason ("missing file") instead of crashing the exporter
            entry_point=entry or CourseLocation(file="", line=1),
            critical_operation=critical or CourseLocation(file="", line=1),
            trace=[step for step in trace if step is not None],
            reasoning=reasoning,
        )

    @staticmethod
    def _critical_from_candidate(
        candidate: VulnerabilityCandidate,
    ) -> CourseLocation | None:
        location = candidate.location
        if location is None:
            return None
        file_path = location.file_path
        line = location.line_start
        if not file_path or not line:
            return None
        return CourseLocation(
            file=file_path,
            line=line,
            symbol=location.function_name,
        )

    @staticmethod
    def _trace_step(item: dict[str, Any]) -> CourseLocation | None:
        file_path = item.get("file")
        line = item.get("line")
        if not file_path or not isinstance(line, int) or line < 1:
            return None
        return CourseLocation(file=str(file_path), line=line)

    # -- export --------------------------------------------------------

    def export(
        self,
        candidates: list[VulnerabilityCandidate],
        *,
        out_dir: str | Path,
        run_id: str,
        selection_policy: str = "all_validated",
    ) -> ExportResult:
        """Validate every candidate and write findings.jsonl + manifest.

        ``selection_policy`` records how rows were chosen (all candidates,
        verified-only, ...).  Rows that fail validation are kept in the
        manifest with their reasons and are never silently dropped.
        """
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        exported: list[CourseFinding] = []
        rejected: list[ExportRejection] = []
        seen_keys: set[tuple[str, int, str, int]] = set()

        for candidate in candidates:
            finding = self.to_course_finding(candidate)
            reasons = self._validate_finding(finding)
            if reasons:
                rejected.append(
                    ExportRejection(finding_id=candidate.vulnerability_id, reasons=reasons)
                )
                continue
            key = (
                normalize_course_path(finding.entry_point.file),
                finding.entry_point.line,
                normalize_course_path(finding.critical_operation.file),
                finding.critical_operation.line,
            )
            if key in seen_keys:
                rejected.append(
                    ExportRejection(
                        finding_id=candidate.vulnerability_id,
                        reasons=["duplicate entry/critical location pair after normalization"],
                    )
                )
                continue
            seen_keys.add(key)
            exported.append(finding)

        findings_path = out_dir / "findings.jsonl"
        with findings_path.open("w", encoding="utf-8") as handle:
            for finding in exported:
                handle.write(json.dumps(finding.model_dump(), ensure_ascii=False) + "\n")

        manifest = ExportManifest(
            run_id=run_id,
            repo_url=self.repo_url,
            commit=self.commit,
            source_root=str(self.source_root),
            repo_prefix=self.repo_prefix,
            selection_policy=selection_policy,
            accepted=len(exported),
            rejected=len(rejected),
            rejected_rows=rejected,
        )
        manifest_path = out_dir / "export_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest.model_dump(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return ExportResult(
            findings_path=findings_path,
            manifest=manifest,
            exported=exported,
            rejected=rejected,
        )

    # -- whole-finding validation ---------------------------------------

    def _validate_finding(self, finding: CourseFinding) -> list[str]:
        reasons: list[str] = []
        if normalize_repo(finding.repo_url) != normalize_repo(self.repo_url):
            reasons.append(
                f"repo_url '{finding.repo_url}' != '{self.repo_url}'"
            )
        if normalize_commit(finding.commit) != normalize_commit(self.commit):
            reasons.append(f"commit '{finding.commit}' != '{self.commit}'")
        reasons.extend(
            self.validate_location(finding.entry_point, role="entry_point")
        )
        reasons.extend(
            self.validate_location(finding.critical_operation, role="critical_operation")
        )
        if (
            finding.entry_point.file
            and finding.critical_operation.file
            and normalize_course_path(finding.entry_point.file)
            == normalize_course_path(finding.critical_operation.file)
            and finding.entry_point.line == finding.critical_operation.line
        ):
            reasons.append(
                "entry_point and critical_operation collapse to the same location"
            )
        for index, step in enumerate(finding.trace):
            reasons.extend(
                self.validate_location(step, role=f"trace[{index}]")
            )
        return reasons


__all__ = [
    "CourseFinding",
    "CourseFindingExporter",
    "CourseLocation",
    "ExportManifest",
    "ExportRejection",
    "ExportResult",
]
