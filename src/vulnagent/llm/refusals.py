"""Separate a refused paid call from an ordinary analysis failure.

``SpendBlocked`` and ``RemoteCallDenied`` are policy/budget refusals: nothing was
sent, and retrying the same route cannot help. A provider timeout or a parser
error is a normal failure. Collapsing both into one "agent execution failed"
string hides whether money could have moved, so the runtime records a distinct
category and keeps the refusal visible to the Supervisor and the report.
"""

from __future__ import annotations

from typing import Any

from vulnagent.llm.budget import BudgetExhaustedError
from vulnagent.llm.remote_policy import RemoteCallDenied
from vulnagent.llm.spend_ledger import SpendBlocked

REMOTE_DENIED = "remote_denied"
BUDGET_EXHAUSTED = "budget_exhausted"
USAGE_UNRESOLVED = "usage_unresolved"
TASK_BUDGET_EXHAUSTED = "task_budget_exhausted"

REFUSAL_CODES = frozenset({
    REMOTE_DENIED,
    BUDGET_EXHAUSTED,
    USAGE_UNRESOLVED,
    TASK_BUDGET_EXHAUSTED,
})


def classify_refusal(exc: BaseException) -> dict[str, Any] | None:
    """Return a structured refusal record, or ``None`` for a normal failure."""

    if isinstance(exc, RemoteCallDenied):
        return {
            "code": REMOTE_DENIED,
            "reason": getattr(exc, "code", None) or str(exc),
            "sent": False,
        }
    if isinstance(exc, SpendBlocked):
        reason = getattr(exc, "reason", None) or str(exc)
        code = USAGE_UNRESOLVED if reason == "usage_unresolved" else BUDGET_EXHAUSTED
        return {
            "code": code,
            "reason": reason,
            "scope": getattr(exc, "scope", None),
            "sent": False,
        }
    if isinstance(exc, BudgetExhaustedError):
        return {
            "code": TASK_BUDGET_EXHAUSTED,
            "reason": str(exc)[:200] or "task budget exhausted",
            "sent": False,
        }
    return None


def is_refusal(exc: BaseException) -> bool:
    return classify_refusal(exc) is not None


__all__ = [
    "BUDGET_EXHAUSTED",
    "REFUSAL_CODES",
    "REMOTE_DENIED",
    "TASK_BUDGET_EXHAUSTED",
    "USAGE_UNRESOLVED",
    "classify_refusal",
    "is_refusal",
]
