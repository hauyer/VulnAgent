"""Report resource endpoints."""

from __future__ import annotations

import re
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from vulnagent.contracts import ReportResult
from vulnagent.acceptance.batches import project_batch
from vulnagent.report import render_report_html, write_report_pdf
from vulnagent.report.patch_certificates import read_patch_block

router = APIRouter(prefix="/tasks", tags=["reports"])


def _safe_filename_part(value: str) -> str:
    """Return a response-header-safe filename component."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)[:96] or "report"


def _task_and_context(task_id: str, request: Request):
    """Read the Task and its Context from ONE consistent snapshot.

    Reading them separately can pair a Task observed mid-run with a Report
    committed after it finished.  Repositories that can serve a single read
    snapshot are preferred; others fall back to two reads on the same instance.
    """
    store = request.app.state.task_manager
    snapshot_reader = getattr(store, "read_task_snapshot", None)
    if callable(snapshot_reader):
        try:
            snapshot = snapshot_reader(task_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=409,
                detail=f"Task/report snapshot is inconsistent: {exc}",
            ) from exc
        if snapshot is None:
            raise HTTPException(status_code=404, detail="Task not found")
        return snapshot
    task = store.get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    return task, request.app.state.orchestrator.get_context(task_id)


def _enriched_report(task_id: str, request: Request) -> ReportResult:
    """Return the latest report with read-only review and acceptance projections."""
    current_task, context = _task_and_context(task_id, request)
    if context is None or not context.reports:
        raise HTTPException(status_code=404, detail="Report not generated")
    report = context.reports[-1].model_copy(deep=True)
    patches = report.content.get("patch_certificates")
    if isinstance(patches, dict):
        report.content["patch_certificates"] = read_patch_block(patches)
    report.content["task"] = current_task.model_dump(mode="json")

    annotations = request.app.state.review_annotations.list_for_task(task_id)
    report.content["human_review"] = {
        "annotation_count": len(annotations),
        "annotations": [item.model_dump(mode="json") for item in annotations],
        "note": (
            "人工标注是审阅意见，不会越权覆盖 VerificationResult 的正式状态。"
        ),
    }
    # WP7: a per-task report must only read THIS task's formal context and
    # Evidence. The global course-acceptance overview (passed/total groups,
    # computed from on-disk manifests/artifacts) is NOT this task's result and
    # must not be re-injected here as an achievement rate. It remains available
    # read-only at ``GET /api/acceptance/overview``, stamped with its own
    # generated_at/code_version. Old A/B/C group numbers are dated there, not
    # defaulted to "achieved" for any task.
    report.content["acceptance_batches"] = [
        project_batch(record, request).model_dump(mode="json")
        for record in request.app.state.acceptance_batches.find_for_task(task_id)
    ]
    report.content["controlled_poc_bundles"] = [
        item.model_dump(mode="json", exclude={"code"})
        for item in request.app.state.controlled_poc.list_for_task(task_id)
    ]
    return report


@router.get("/{task_id}/report", response_model=ReportResult)
async def get_report(task_id: str, request: Request) -> ReportResult:
    """Return the latest structured report."""
    return _enriched_report(task_id, request)


@router.get("/{task_id}/report.html", response_class=HTMLResponse)
async def get_report_html(task_id: str, request: Request) -> HTMLResponse:
    """Render the latest structured report as self-contained offline HTML."""
    report = _enriched_report(task_id, request)
    safe_task_id = _safe_filename_part(task_id)
    return HTMLResponse(
        content=render_report_html(
            report.content,
            title=f"VulnAgent V0.4 · {safe_task_id} 安全审计报告",
        ),
        headers={
            "Content-Disposition": (
                f'inline; filename="VulnAgent-Audit-{safe_task_id}.html"'
            )
        },
    )


@router.get("/{task_id}/report.pdf")
async def get_report_pdf(task_id: str, request: Request) -> Response:
    """Render the latest structured report as a downloadable printable PDF."""
    report = _enriched_report(task_id, request)
    safe_task_id = _safe_filename_part(task_id)
    try:
        with TemporaryDirectory(prefix="vulnagent-report-") as temporary:
            destination = Path(temporary) / "report.pdf"
            write_report_pdf(
                report.content,
                destination,
                title=f"VulnAgent V0.4 · {safe_task_id} 安全审计报告",
            )
            content = destination.read_bytes()
    except (OSError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="VulnAgent-Audit-{safe_task_id}.pdf"'
            )
        },
    )
