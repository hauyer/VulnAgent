"""Kernel session lifecycle (section 7.2 session.py)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..contracts.research import Budget
from .audit import AuditLedger


class KernelSession:
    """One open research session: backend + workspace + budget + audit."""

    def __init__(
        self,
        session_id: str,
        task_id: str,
        workspace: Any,
        budget: Budget,
        backend: Any,
        audit: AuditLedger,
    ) -> None:
        self.session_id = session_id
        self.task_id = task_id
        self.workspace = workspace
        self.budget = budget
        self.backend = backend
        self.audit = audit
        self.opened_at = datetime.now(timezone.utc)
        self.closed_at: datetime | None = None
        self._kernel_actions = 0

    def bump_kernel_actions(self) -> None:
        """Count one kernel action toward the budget ceiling."""
        self._kernel_actions += 1

    def kernel_actions(self) -> int:
        return self._kernel_actions

    def budget_exhausted(self) -> bool:
        """True when any hard ceiling is reached."""
        return self._kernel_actions >= self.budget.kernel_actions

    def close(self, reason: str) -> None:
        self.closed_at = datetime.now(timezone.utc)
        self.audit.record(
            session_id=self.session_id,
            op="session.close",
            detail={"reason": reason, "kernel_actions": self._kernel_actions},
        )
