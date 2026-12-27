"""Coroutine-local hook for persisting intermediate Task evidence."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token

from vulnagent.contracts import Evidence

_RECORDER: ContextVar[Callable[[Evidence], None] | None] = ContextVar(
    "vulnagent_task_progress_recorder", default=None,
)


@contextmanager
def bind_task_progress_recorder(
    recorder: Callable[[Evidence], None],
) -> Iterator[None]:
    """Bind an Orchestrator-owned recorder to the current Task execution."""
    token: Token[Callable[[Evidence], None] | None] = _RECORDER.set(recorder)
    try:
        yield
    finally:
        _RECORDER.reset(token)


def persist_task_progress(evidence: Evidence) -> None:
    """Persist evidence now when running inside the formal Task mainline."""
    recorder = _RECORDER.get()
    if recorder is not None:
        recorder(evidence)


def task_progress_recorder_bound() -> bool:
    """Return whether this coroutine is inside an Orchestrator-owned Task."""
    return _RECORDER.get() is not None


@contextmanager
def observe_stage_progress(
    observe: Callable[[Evidence, Callable[[Evidence], None]], None],
) -> Iterator[None]:
    """Let an isolated stage mirror progress accepted by the existing recorder."""
    recorder = _RECORDER.get()
    if recorder is None:
        yield
        return
    with bind_task_progress_recorder(lambda item: observe(item, recorder)):
        yield
