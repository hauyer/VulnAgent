"""Per-call attribution for remote model spend.

The provider adapter is shared by every Agent, so the adapter cannot know which
Agent issued a request. Rather than threading a parameter through dozens of call
sites, the runtime announces the active Agent for the duration of its ``run`` and
the adapter records that name in the ledger metadata. Attribution is therefore
observed work, not a guess reconstructed from timings.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_CURRENT_AGENT: ContextVar[str | None] = ContextVar(
    "vulnagent_current_agent", default=None)
_TASK_SPEND_SCOPES: ContextVar[tuple[str, ...]] = ContextVar(
    "vulnagent_task_spend_scopes", default=())
_CURRENT_RUN_ID: ContextVar[str | None] = ContextVar(
    "vulnagent_current_run_id", default=None)


def current_agent() -> str | None:
    """Return the Agent currently executing in this context, if any."""

    value = _CURRENT_AGENT.get()
    return value if isinstance(value, str) and value else None


def current_task_spend_scopes() -> tuple[str, ...]:
    """Extra ledger scopes every paid call in this context must also charge."""

    return tuple(scope for scope in _TASK_SPEND_SCOPES.get() if scope)


@contextmanager
def task_spend_scopes(scopes: tuple[str, ...] | list[str] | None) -> Iterator[None]:
    """Charge the given task/batch scopes for the duration of the block."""

    normalized = tuple(str(scope) for scope in (scopes or ()) if scope)
    token = _TASK_SPEND_SCOPES.set(normalized)
    try:
        yield
    finally:
        _TASK_SPEND_SCOPES.reset(token)


@contextmanager
def agent_scope(name: str | None) -> Iterator[None]:
    """Announce ``name`` as the active Agent for this block."""

    normalized = (name or "").strip() or None
    token = _CURRENT_AGENT.set(normalized)
    try:
        yield
    finally:
        _CURRENT_AGENT.reset(token)


def current_run_id() -> str | None:
    """Return the run identity announced for this context, if any."""

    value = _CURRENT_RUN_ID.get()
    return value if isinstance(value, str) and value else None


@contextmanager
def run_scope(run_id: str | None) -> Iterator[None]:
    """Attribute paid calls in this block to ``run_id`` (never inferred)."""

    normalized = (run_id or "").strip() or None
    token = _CURRENT_RUN_ID.set(normalized)
    try:
        yield
    finally:
        _CURRENT_RUN_ID.reset(token)


__all__ = [
    "agent_scope",
    "current_agent",
    "current_run_id",
    "current_task_spend_scopes",
    "run_scope",
    "task_spend_scopes",
]

