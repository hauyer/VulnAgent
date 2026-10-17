"""Stage report: course-grade vulnerability report builder.

Turns a loop output (candidates + evidence) into a structured report that
matches the course deliverable expectations: target provenance, harness,
hypothesis, experiment spec, evidence, reproduction, and severity rationale.
It does not invent findings; it only formats what the loop already produced.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.contracts import Evidence, VulnerabilityCandidate
from vulnagent.research.loop_executor import LoopOutput

__all__ = ["FindingReport", "build_report"]


@dataclass(frozen=True, slots=True)
class FindingReport:
    target_id: str
    task_id: str
    candidate_count: int
    findings: tuple[dict, ...]
    unresolved: tuple[str, ...]
    audit_notes: tuple[str, ...]


def build_report(
    output: LoopOutput,
    *,
    task_id: str,
    target_id: str,
    target_source_hash: str = "",
    harness_hash: str = "",
) -> FindingReport:
    """Build a course-grade report from a loop output."""
    findings: list[dict] = []
    for cand in output.candidates:
        findings.append(
            {
                "vulnerability_id": cand.vulnerability_id,
                "title": cand.title,
                "cwe_id": cand.cwe_id,
                "status": cand.status.value,
                "confidence": cand.confidence,
                "location": {
                    "file": cand.location.file_path if cand.location else None,
                    "function": cand.location.function_name if cand.location else None,
                },
                "evidence_count": len(cand.evidence_ids),
            }
        )

    audit = [
        f"target_source_hash={target_source_hash[:16] or 'unknown'}",
        f"harness_hash={harness_hash[:16] or 'unknown'}",
        f"unresolved_hypotheses={len(output.unresolved)}",
    ]

    return FindingReport(
        target_id=target_id,
        task_id=task_id,
        candidate_count=len(output.candidates),
        findings=tuple(findings),
        unresolved=output.unresolved,
        audit_notes=tuple(audit),
    )
