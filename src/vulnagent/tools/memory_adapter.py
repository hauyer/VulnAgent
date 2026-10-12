"""memory adapter (knowledge domain, primary; M2 target).

Registers the knowledge slot with an honest ``available=False`` until the
Librarian pattern-card / episodic memory lands in M2 — the AI sees the
capability with a clear availability reason, not a phantom tool.
"""

from __future__ import annotations

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class MemoryAdapter:
    """Pattern-card and episodic-memory recall (recall / record_pattern)."""

    name = "memory"
    domain = "knowledge"
    version = "sqlite+embeddings"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(
            name=self.name,
            available=False,
            reason="memory adapter lands in M2 (Librarian)",
            version=self.version,
        )

    async def run(self, request: ToolRequest) -> ToolResult:
        return ToolResult(
            status="unavailable",
            summary="memory adapter is registered but not implemented (M2)",
            recovery_hint="record patterns into knowledge/patterns manually until M2",
        )
