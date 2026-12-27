"""Bounded fan-out for long-running sub-tasks (P1-3).

The evolution guide asks that fuzz runs and large batch audits be isolated
into sub-agent units with declared concurrency and nesting-depth ceilings.
This module provides the bounded execution primitive: a policy carrying the
ceilings and a manager that rejects anything beyond them instead of letting
resource use grow unboundedly.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import TypeVar

T = TypeVar("T")
R = TypeVar("R")


class FanoutBoundError(RuntimeError):
    """Raised when a fan-out request exceeds the declared bounds."""

    code = "FANOUT_BOUND"


@dataclass(frozen=True, slots=True)
class FanoutPolicy:
    """Declared ceilings for parallel fan-out."""

    max_concurrency: int = 4
    max_depth: int = 3
    max_items: int = 128

    def __post_init__(self) -> None:
        if self.max_concurrency < 1:
            raise ValueError("max_concurrency must be positive")
        if self.max_depth < 1:
            raise ValueError("max_depth must be positive")
        if self.max_items < 1:
            raise ValueError("max_items must be positive")


class FanoutManager:
    """Run a batch of async work items under the declared ceilings."""

    def __init__(self, policy: FanoutPolicy | None = None) -> None:
        self.policy = policy or FanoutPolicy()

    async def run_bounded(
        self,
        items: Iterable[T],
        worker: Callable[[T], Awaitable[R]],
        *,
        depth: int = 0,
    ) -> list[R]:
        """Execute ``worker`` for each item with bounded concurrency/depth.

        ``max_concurrency`` is a live limit: at most that many items run
        simultaneously.  ``max_items`` bounds the batch size and
        ``max_depth`` bounds nesting; both violations raise
        ``FanoutBoundError`` before any item executes, so resource use is
        *bounded by policy*, not by luck.
        """
        if depth >= self.policy.max_depth:
            raise FanoutBoundError(
                f"fan-out depth {depth} exceeds max_depth={self.policy.max_depth}"
            )
        tasks = list(items)
        if len(tasks) > self.policy.max_items:
            raise FanoutBoundError(
                f"fan-out batch size {len(tasks)} exceeds max_items={self.policy.max_items}"
            )
        semaphore = asyncio.Semaphore(self.policy.max_concurrency)

        async def guarded(item: T) -> R:
            async with semaphore:
                return await worker(item)

        return await asyncio.gather(*(guarded(item) for item in tasks))


__all__ = ["FanoutBoundError", "FanoutManager", "FanoutPolicy"]
