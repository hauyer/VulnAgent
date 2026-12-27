"""angr adapter (symbolic domain, primary; M3 target).

M1 mounts the inventory slot with an honest ``available=False`` so the
symbolic domain is registered but clearly not runnable yet — the AI sees
the tool with a "M3" availability reason instead of a phantom capability.
"""

from __future__ import annotations

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class AngrAdapter:
    """Directed symbolic execution (reach_input / cfg)."""

    name = "angr"
    domain = "symbolic"
    version = "angr-9.x"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(
            name=self.name,
            available=False,
            reason="angr adapter lands in M3 (directed reach_input)",
            version=self.version,
        )

    async def run(self, request: ToolRequest) -> ToolResult:
        return ToolResult(
            status="unavailable",
            summary="angr adapter is registered but not implemented (M3)",
            recovery_hint="fall back to fuzz.run or static.query until M3",
        )
