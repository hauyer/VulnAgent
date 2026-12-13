"""Read-only model usage center (COST-03/18/19).

The endpoint exposes what the ledger and run manifests actually recorded. It
never estimates a platform charge and never turns unknown usage into ``0``.

The one write path is the manual reconciliation of a request whose token usage
could not be observed (timeout after send, provider without ``usage``). It only
records what a human read from the platform bill; it never invents a number, and
it never re-creates a missing ledger.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from vulnagent.llm.spend_ledger import SpendLedger
from vulnagent.llm.usage_report import build_usage_center

router = APIRouter()


@router.get("/usage")
async def usage_center(request: Request, manifest_limit: int = 20) -> dict:
    services = getattr(request.app.state, "services", None)
    if services is None:  # pragma: no cover - native preflight path
        return {
            "schema": "model-usage-center/1",
            "available": False,
            "reason": "services_unavailable",
        }
    settings = getattr(services, "settings", None)
    if settings is None:  # pragma: no cover - defensive
        settings = getattr(request.app.state, "settings", None)
    if settings is None:  # pragma: no cover - defensive
        return {
            "schema": "model-usage-center/1",
            "available": False,
            "reason": "settings_unavailable",
        }
    root = request.app.state.repository_root
    return build_usage_center(
        settings,
        root,
        manifest_limit=max(0, min(200, int(manifest_limit))),
    )


class ReconcileRequest(BaseModel):
    """A human-supplied token count for one unresolved attempt."""

    attempt_id: str = Field(min_length=1)
    tokens: int = Field(ge=0)
    source: str = Field(default="manual", max_length=200)


@router.post("/usage/reconcile")
async def reconcile_attempt(request: Request, payload: ReconcileRequest) -> dict:
    services = getattr(request.app.state, "services", None)
    settings = getattr(services, "settings", None) if services else None
    if settings is None:  # pragma: no cover - defensive
        settings = getattr(request.app.state, "settings", None)
    if settings is None:  # pragma: no cover - defensive
        raise HTTPException(status_code=503, detail="settings_unavailable")

    path = getattr(settings, "model_spend_ledger_path",
                   "_external/model_spend.sqlite3")
    ledger = SpendLedger.open_existing(path)
    if ledger is None:
        raise HTTPException(status_code=404, detail="ledger_not_found")
    try:
        row = ledger.get_attempt(payload.attempt_id)
        if row is None:
            raise HTTPException(status_code=404, detail="attempt_not_found")
        if row["state"] not in {"pending_reconciliation", "settled_unmetered"}:
            raise HTTPException(
                status_code=409,
                detail=f"attempt_state_not_reconcilable:{row['state']}",
            )
        reconciled = ledger.reconcile(payload.attempt_id, tokens=payload.tokens)
        updated = ledger.get_attempt(payload.attempt_id)
    finally:
        ledger.close()
    if not reconciled:
        raise HTTPException(status_code=409, detail="attempt_already_reconciled")
    return {
        "schema": "model-usage-reconcile/1",
        "attempt_id": payload.attempt_id,
        "tokens": payload.tokens,
        "source": payload.source,
        "state": (updated or {}).get("state"),
    }
