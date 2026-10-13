"""WP6: standard case report packing for the course benchmark track.

Turns one internal finding (trajectory JSON + gate outcome) into the
course-report structure: case id, CWE, title, input/build identity,
bounded verdict, trajectory, artifacts/logs, and honest boundary notes.

Honesty contract (dev doc section 11 / 13.2): the report never claims
novelty ("0day") without external verification, never claims a formal
fix from a finite input sample, and keeps each case's boundary notes
visible.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def build_case_report(
    *,
    case_id: str,
    cwe_id: str,
    title: str,
    input_sha256: str = "",
    build_vuln_sha: str = "",
    build_fixed_sha: str = "",
    bounded_verdict: str = "",
    trajectory: list[str] | None = None,
    artifacts: list[str] | None = None,
    logs: list[str] | None = None,
    honest_notes: list[str] | None = None,
    gate_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the standard per-case report dict (course-facing)."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {
        "case_id": case_id,
        "cwe_id": cwe_id,
        "title": title,
        "input_sha256": input_sha256,
        "build": {
            "vuln": build_vuln_sha,
            "fixed": build_fixed_sha,
            "comparable": bool(build_vuln_sha and build_fixed_sha
                               and build_vuln_sha != build_fixed_sha),
        },
        "bounded_verdict": bounded_verdict,
        "trajectory": trajectory or [],
        "artifacts": artifacts or [],
        "logs": logs or [],
        "boundary": honest_notes or [],
        "internal_gate": gate_summary or {},
        "created_at": now,
    }


__all__ = ["build_case_report"]
