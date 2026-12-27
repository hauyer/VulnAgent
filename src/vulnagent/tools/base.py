"""Tool-adapter boundary for the research track (V0.7).

Every third-party tool (CodeQL, Ghidra, libFuzzer, angr, ...) is reached
only through a ``ToolAdapter`` implementation. Business modules depend on
this protocol alone; concrete providers are injected at the adapter
boundary (AGENTS.md §21.10).

Tools produce EVIDENCE, never conclusions: ``as_evidence`` registers
artifacts with the EvidenceCollector and returns evidence ids. No adapter
may write a VulnerabilityCandidate (Verification owns that state).
"""

from __future__ import annotations

from typing import Any, Protocol

from pydantic import Field

from ..contracts.common import ContractModel


class ToolAvailability(ContractModel):
    """Whether an adapter is usable in the current environment."""

    name: str
    available: bool
    reason: str = Field(default="")
    version: str | None = Field(default=None)


class ToolRequest(ContractModel):
    """Normalized input to one adapter invocation."""

    action: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)
    timeout_s: int = Field(default=300, ge=1)
    budget_cpu_minutes: int | None = Field(default=None)


class ToolResult(ContractModel):
    """ACI-normalized output of one adapter invocation.

    Long payloads are spilled to disk by the caller; this object carries
    only a summary, key fields and artifact pointers (section 5.2.5).
    """

    status: str = Field(default="ok")  # ok | error | unavailable | timeout
    summary: str = Field(default="")
    fields: dict[str, Any] = Field(default_factory=dict)
    artifacts: list[dict[str, str]] = Field(default_factory=list)
    next_actions: list[str] = Field(default_factory=list)
    recovery_hint: str = Field(default="")
    exit_code: int | None = Field(default=None)


class ToolAdapter(Protocol):
    """Single interface all tool adapters implement (section 5.3)."""

    name: str
    domain: str

    async def available(self) -> ToolAvailability: ...

    async def run(self, request: ToolRequest) -> ToolResult: ...

    def parse(self, raw: bytes) -> ToolResult: ...

    async def as_evidence(
        self,
        result: ToolResult,
        collector: Any,
    ) -> list[str]: ...
