"""Serialisable result models for the target-family audit pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AuditCandidate:
    """One static candidate point.

    ``pattern`` is one of the four public recogniser names.  ``subtype``
    narrows the finding without inventing a fifth public pattern name.
    """

    pattern: str
    subtype: str
    path: str
    line: int
    function: str
    language: str
    evidence: str
    missing: str
    reason: str
    confidence: str = "medium"
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def slug(self) -> str:
        return f"{self.pattern}@{self.path}:{self.line}"


@dataclass
class RepoScanResult:
    root: str
    candidates: list[AuditCandidate] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    errors: list[str] = field(default_factory=list)
    duration_s: float = 0.0

    @property
    def pattern_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for candidate in self.candidates:
            counts[candidate.pattern] = counts.get(candidate.pattern, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["pattern_counts"] = self.pattern_counts
        payload["candidate_count"] = len(self.candidates)
        return payload


@dataclass
class TargetDescriptor:
    name: str
    repo_root: str
    family: str
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    language_counts: dict[str, int] = field(default_factory=dict)
    newest_mtime: float | None = None
    members: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeCase:
    case_id: str
    kind: str
    candidate_lines: list[int]
    pattern: str
    cwd: str = ""
    build_command: list[str] | None = None
    run_command: list[str] | None = None
    control_command: list[str] | None = None
    signal: str = "asan"
    files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeBundle:
    target: str
    status: str
    cases: list[ProbeCase] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    build_plan: list[str] = field(default_factory=list)
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["case_count"] = len(self.cases)
        return payload


@dataclass
class VerifyCaseResult:
    case_id: str
    pattern: str
    status: str
    signal: str
    run_count: int
    signal_hits: int
    control_clean: bool | None
    reason: str
    candidate_lines: list[int] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    stdout_tail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerifyResult:
    target: str
    status: str
    cases: list[VerifyCaseResult] = field(default_factory=list)
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["reproduced"] = sum(1 for case in self.cases if case.status == "reproduced")
        payload["unverified"] = sum(1 for case in self.cases if case.status == "unverified")
        payload["static_confirmed"] = sum(
            1 for case in self.cases if case.status == "static_confirmed"
        )
        return payload


@dataclass
class DedupQuery:
    source: str
    query: str
    url: str
    status: str
    records: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    queried_at: str = ""
    from_cache: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DedupResult:
    target: str
    status: str
    queries: list[DedupQuery] = field(default_factory=list)
    conclusion: str = "unknown"
    cnvd_status: str = "unknown"
    cnvd_checked_at: str = ""
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PipelineSummary:
    workspace: str
    output_root: str
    date_tag: str
    started_at: str
    finished_at: str = ""
    targets: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
