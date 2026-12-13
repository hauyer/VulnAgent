"""PUBLIC CONTRACT: an immutable credential for one task execution.

A task lease is the durable proof that a given execution owns the right to
write a Task and its Context.  ``generation`` is a fencing token: every
successful takeover increments it, so a credential issued before another
execution took over can never authorise a later write -- even when the owner
string happens to look the same.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["TaskLease"]


@dataclass(frozen=True, slots=True)
class TaskLease:
    """Write ownership of one Task at one generation."""

    task_id: str
    owner_id: str
    generation: int
    # Wall-clock expiry of this credential (0.0 when the adapter cannot report
    # it).  It only guides how often the holder renews; every write still
    # re-checks the stored lease inside its own transaction.
    expires_at: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.task_id, str) or not self.task_id.strip():
            raise ValueError("task lease requires a task_id")
        if not isinstance(self.owner_id, str) or not self.owner_id.strip():
            raise ValueError("task lease requires an owner_id")
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("task lease requires a positive generation")
        if not isinstance(self.expires_at, (int, float)) or isinstance(self.expires_at, bool):
            raise ValueError("task lease expiry must be numeric")
        if self.expires_at < 0:
            raise ValueError("task lease expiry must not be negative")
