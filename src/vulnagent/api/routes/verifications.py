"""Verification resource endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from vulnagent.contracts import VerificationResult
from vulnagent.report.patch_certificates import read_patch_block

router = APIRouter(prefix="/tasks", tags=["verifications"])

_EMPTY_CERTIFICATES: dict[str, Any] = {
    "status": "unavailable",
    "reason": "no report projection for this task",
    "counts": {"complete": 0, "partial": 0, "unavailable": 0},
    "certificates": [],
}
_EMPTY_PATCHES: dict[str, Any] = {
    "status": "unavailable",
    "reason": "no patch certificate for this task",
    "count": 0,
    "verified_count": 0,
    "fix_validated_count": 0,
    "certificates": [],
}


@router.get("/{task_id}/verifications", response_model=list[VerificationResult])
async def get_verifications(task_id: str, request: Request) -> list[VerificationResult]:
    """Return independent verification and review results for the task."""
    if request.app.state.task_manager.get_task(task_id) is None:
        raise HTTPException(status_code=404, detail="Task not found")
    context = request.app.state.orchestrator.get_context(task_id)
    return [] if context is None else context.verifications


@router.get("/{task_id}/certificates")
async def get_certificates(task_id: str, request: Request) -> dict[str, Any]:
    """Read-only projection of the task's execution and patch certificates.

    Both blocks come from the structured report that the verification boundary
    already sealed; this endpoint only re-serves them and never recomputes,
    upgrades or invents a certificate.
    """
    if request.app.state.task_manager.get_task(task_id) is None:
        raise HTTPException(status_code=404, detail="Task not found")
    context = request.app.state.orchestrator.get_context(task_id)
    if context is None or not context.reports:
        return {
            "task_id": task_id,
            "execution_certificates": dict(_EMPTY_CERTIFICATES),
            "patch_certificates": dict(_EMPTY_PATCHES),
        }
    content = context.reports[-1].content or {}
    execution = content.get("execution_certificates")
    patches = content.get("patch_certificates")
    return {
        "task_id": task_id,
        "execution_certificates": (
            execution if isinstance(execution, dict) else dict(_EMPTY_CERTIFICATES)
        ),
        "patch_certificates": (
            read_patch_block(patches) if isinstance(patches, dict) else dict(_EMPTY_PATCHES)
        ),
        "stage_lineage": content.get("stage_lineage"),
        "skeptic_reviews": content.get("skeptic_reviews"),
    }
