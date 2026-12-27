"""Small, strict helpers for consuming a Task's absolute deadline."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone


def remaining_task_deadline_ms(
    execution_identity: object,
    *,
    now: datetime | None = None,
) -> tuple[int | None, str | None]:
    """Return remaining deadline milliseconds and an optional validation error.

    A missing deadline means the caller is using a legacy/unbounded Task. A
    present but malformed or timezone-naive deadline fails closed at zero.
    """
    if not isinstance(execution_identity, Mapping):
        return None, None
    raw_deadline = execution_identity.get("deadline_at")
    if raw_deadline is None:
        return None, None
    if not isinstance(raw_deadline, str):
        return 0, "invalid_task_deadline"
    try:
        deadline = datetime.fromisoformat(raw_deadline.replace("Z", "+00:00"))
        if deadline.utcoffset() is None:
            return 0, "invalid_task_deadline"
        current = now or datetime.now(timezone.utc)
        if not isinstance(current, datetime) or current.utcoffset() is None:
            return 0, "invalid_current_time"
        milliseconds = int((deadline - current).total_seconds() * 1000)
        return max(0, milliseconds), None
    except (OverflowError, TypeError, ValueError):
        return 0, "invalid_task_deadline"
