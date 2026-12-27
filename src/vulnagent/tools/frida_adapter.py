"""frida adapter (dynamic domain, primary; M2/M3 target).

Registers the dynamic-trace slot with an honest ``available=False`` until
the Frida hook/trace pipeline lands. The AI sees the capability with a
clear availability reason instead of a phantom tool.
"""

from __future__ import annotations

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class FridaAdapter:
    """Dynamic tracing via Frida (hook / trace)."""

    name = "frida"
    domain = "dynamic"
    version = "frida-16.x"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(
            name=self.name,
            available=False,
            reason="frida adapter lands in M2/M3 (dyn.trace)",
            version=self.version,
        )

    async def run(self, request: ToolRequest) -> ToolResult:
        return ToolResult(
            status="unavailable",
            summary="frida adapter is registered but not implemented (M2/M3)",
            recovery_hint="fall back to fuzz.run with sanitizers until then",
        )
