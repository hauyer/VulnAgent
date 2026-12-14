"""Task-scoped model deadlines propagated through async execution contexts."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
import time
from collections.abc import Iterator

from vulnagent.utils.task_budget import remaining_task_deadline_ms


_ACTIVE_DEADLINE_MONOTONIC: ContextVar[float | None] = ContextVar(
    "vulnagent_active_model_deadline_monotonic",
    default=None,
)
_REQUEST_DEADLINE_MONOTONIC: ContextVar[float | None] = ContextVar(
    "vulnagent_request_deadline_monotonic",
    default=None,
)


@contextmanager
def request_deadline_scope(seconds: float | None) -> Iterator[None]:
    """Bound one model call inside an outer branch timeout.

    The interactive explorer reserves a fixed buffer before the outer
    ``asyncio.wait_for`` fires. Provider adapters read this deadline and cap
    both the HTTP timeout and retry budget, so a branch cannot cancel an
    already-sent HTTP request merely because its wall-clock slice ended.
    """
    if seconds is None:
        token = _REQUEST_DEADLINE_MONOTONIC.set(None)
    else:
        deadline = time.monotonic() + max(0.0, float(seconds))
        token = _REQUEST_DEADLINE_MONOTONIC.set(deadline)
    try:
        yield
    finally:
        _REQUEST_DEADLINE_MONOTONIC.reset(token)


@contextmanager
def task_deadline_scope(execution_identity: object) -> Iterator[None]:
    """Set the current Task deadline for provider adapters within one Agent.

    The absolute wall-clock identity is converted once to a monotonic deadline
    so system-clock adjustments cannot extend or shorten an active request.
    ``asyncio.to_thread`` propagates this context for existing adapters.
    """
    remaining_ms, error = remaining_task_deadline_ms(execution_identity)
    deadline = None
    if error is not None:
        deadline = time.monotonic()
    elif remaining_ms is not None:
        deadline = time.monotonic() + remaining_ms / 1000.0
    token: Token[float | None] = _ACTIVE_DEADLINE_MONOTONIC.set(deadline)
    try:
        yield
    finally:
        _ACTIVE_DEADLINE_MONOTONIC.reset(token)


def remaining_model_budget_seconds() -> float | None:
    """Return remaining seconds for the active Task, or ``None`` if unbounded."""
    deadline = _ACTIVE_DEADLINE_MONOTONIC.get()
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


def remaining_request_budget_seconds() -> float | None:
    """Return remaining seconds for the current single model call, if bounded."""
    deadline = _REQUEST_DEADLINE_MONOTONIC.get()
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


__all__ = [
    "remaining_model_budget_seconds",
    "remaining_request_budget_seconds",
    "request_deadline_scope",
    "task_deadline_scope",
]
