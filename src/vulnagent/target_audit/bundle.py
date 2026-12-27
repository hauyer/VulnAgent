"""Submission-material skeleton generation.  Nothing is ever sent."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from .models import (
    AuditCandidate,
    DedupResult,
    ProbeBundle,
    RepoScanResult,
    TargetDescriptor,
    VerifyResult,
)

_UNKNOWN = "unknown"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_head(repo_root: Path) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return _UNKNOWN
    return completed.stdout.strip() if completed.returncode == 0 else _UNKNOWN


def _status_for(candidate: AuditCandidate, verify: VerifyResult) -> tuple[str, str]:
    for case in verify.cases:
        if case.pattern == candidate.pattern and candidate.line in case.candidate_lines:
            return case.status, case.reason
    return "unverified", "no verification record for this candidate"


def candidate_status_counts(scan: RepoScanResult, verify: VerifyResult) -> dict[str, int]:
    """Per-candidate status counts (a case may cover several candidates)."""

    counts: dict[str, int] = {}
    for candidate in scan.candidates:
        status, _ = _status_for(candidate, verify)
        counts[status] = counts.get(status, 0) + 1
    return counts


def _candidate_notes(
    candidate: AuditCandidate,
    verify: VerifyResult,
    dedup: DedupResult,
) -> str:
    status, reason = _status_for(candidate, verify)
    lines = [
        f"# {candidate.pattern} candidate",
        "",
        f"- file: `{candidate.path}`",
        f"- line: {candidate.line}",
        f"- function: `{candidate.function}`",
        f"- subtype: `{candidate.subtype}`",
        f"- confidence: `{candidate.confidence}`",
        f"- verification status: `{status}`",
        f"- verification reason: {reason}",
        f"- dedup status: `{dedup.conclusion}` (NVD/GitHub only)",
        "",
        "## Evidence",
        "",
        "```text",
        candidate.evidence,
        "```",
        "",
        "## Missing guard / condition",
        "",
        candidate.missing,
        "",
        "## Why it was flagged",
        "",
        candidate.reason,
        "",
        "## Boundary",
        "",
        "This is a static candidate or a local reproduction, not a submitted vulnerability.",
        "CNVD/CNNVD status is unknown and no external submission was performed.",
        "",
    ]
    return "\n".join(lines)


def build_bundle(
    target: TargetDescriptor,
    scan: RepoScanResult,
    probe: ProbeBundle,
    verify: VerifyResult,
    dedup: DedupResult,
    output_dir: str | Path,
    evidence_files: list[Path] | None = None,
) -> dict[str, Any]:
    """Create a submission skeleton; return a machine-readable index."""

    root = Path(output_dir).resolve()
    bundle_dir = root / "bundle"
    candidates_dir = bundle_dir / "candidates"
    candidates_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(target.repo_root)

    reproduced = [case for case in verify.cases if case.status == "reproduced"]
    static_confirmed = [case for case in verify.cases if case.status == "static_confirmed"]
    unverified = [case for case in verify.cases if case.status == "unverified"]

    form_lines = [
        "# Submission skeleton (NOT SENT)",
        "",
        "> This file is a local draft.  No platform, vendor, or mailing list was contacted.",
        "",
        "## Target",
        "",
        f"- name: `{target.name}`",
        f"- family: `{target.family}`",
        f"- local repository: `{repo_root}`",
        f"- git HEAD: `{_git_head(repo_root)}`",
        f"- version: `{_UNKNOWN}` (not inferred from repository contents)",
        "",
        "## Pipeline result",
        "",
        f"- static candidates: {len(scan.candidates)}",
        f"- probe cases: {len(probe.cases)}",
        f"- dynamically reproduced: {len(reproduced)}",
        f"- statically confirmed: {len(static_confirmed)}",
        f"- unverified: {len(unverified)}",
        f"- dedup conclusion: `{dedup.conclusion}`",
        f"- CNVD/CNNVD: `{dedup.cnvd_status}` checked at {dedup.cnvd_checked_at}",
        "",
        "## Candidate index",
        "",
    ]
    for candidate in scan.candidates:
        status, _ = _status_for(candidate, verify)
        form_lines.append(
            f"- `{candidate.pattern}` `{candidate.path}:{candidate.line}` "
            f"({candidate.subtype}) -> `{status}`"
        )
    form_lines.extend(
        [
            "",
            "## Fields intentionally left unknown",
            "",
            "- affected version range: unknown (no release/version metadata was inferred)",
            "- CVSS score: not scored; only local evidence is available",
            "- CNVD/CNNVD identifiers: unknown; those systems were not queried",
            "- vendor contact: unknown; no external action is permitted",
            "",
            "## Banner",
            "",
            "SUBMISSION_STATUS=NOT_SENT",
            "",
        ]
    )
    (bundle_dir / "FORM.md").write_text("\n".join(form_lines), encoding="utf-8")

    attachment_lines = [
        "# Attachments",
        "",
        "All files below are local evidence.  Nothing was uploaded.",
        "",
    ]
    for case in probe.cases:
        attachment_lines.append(f"- probe case `{case.case_id}` ({case.kind})")
        for file_name in case.files:
            attachment_lines.append(f"  - `{file_name}`")
    if evidence_files:
        attachment_lines.append("")
        attachment_lines.append("## Stage JSON")
        for path in evidence_files:
            attachment_lines.append(f"- `{path}`")
    (bundle_dir / "ATTACHMENTS.md").write_text("\n".join(attachment_lines), encoding="utf-8")

    (bundle_dir / "README.md").write_text(
        "# Local submission bundle\n\n"
        "This directory is a skeleton only.  No submission was made.\n"
        "See `FORM.md`, `ATTACHMENTS.md`, and `evidence_index.json`.\n",
        encoding="utf-8",
    )

    for candidate in scan.candidates:
        safe = candidate.slug.replace("/", "_").replace("\\", "_").replace(":", "_").replace("@", "_")
        (candidates_dir / f"{safe}.md").write_text(
            _candidate_notes(candidate, verify, dedup), encoding="utf-8"
        )

    index_files: list[dict[str, Any]] = []
    for path in sorted(bundle_dir.rglob("*")):
        if path.is_file():
            index_files.append(
                {
                    "path": str(path),
                    "relative": path.relative_to(bundle_dir).as_posix(),
                    "sha256": _sha256(path),
                    "bytes": path.stat().st_size,
                }
            )
    index = {
        "target": target.name,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "submission_status": "NOT_SENT",
        "external_actions": [],
        "files": index_files,
    }
    (bundle_dir / "evidence_index.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return index
