"""Read-only projection of the latest stage report.

The stage report is a narrative artifact, not a source of benchmark truth.  It
is exposed separately from the case ledger so the UI can show framework-level
progress without changing eligibility or case counts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter(prefix="/stage-report", tags=["stage-report"])

_REPORT_ID = "2026-11-30"


def _repository_root(request: Request) -> Path:
    configured = getattr(request.app.state, "repository_root", None)
    if configured is not None:
        return Path(configured)
    return Path(__file__).resolve().parents[4]


@router.get("/latest")
async def get_latest_stage_report(request: Request) -> dict[str, Any]:
    path = (
        _repository_root(request)
        / "artifacts"
        / f"stage_report_{_REPORT_ID}.json"
    )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {
            "available": False,
            "report_id": _REPORT_ID,
            "artifact_path": f"artifacts/stage_report_{_REPORT_ID}.json",
        }
    if not isinstance(payload, dict):
        return {
            "available": False,
            "report_id": _REPORT_ID,
            "artifact_path": f"artifacts/stage_report_{_REPORT_ID}.json",
        }
    return {"available": True, **payload}


__all__ = ["router"]
