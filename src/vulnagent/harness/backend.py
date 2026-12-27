"""Kernel backend protocol and observation DTO (section 7.2)."""

from __future__ import annotations

from typing import Any, Protocol
from pydantic import Field

from ..contracts.common import ContractModel


class KernelObservation(ContractModel):
    """Unified structure returned by every kernel execution.

    Long stdout/stderr are truncated and spilled by the caller; this DTO
    carries pointers and structured signals (section 7.2).
    """

    status: str = Field(default="running")  # running | ok | error | timeout | killed
    stdout: str = Field(default="")
    stderr: str = Field(default="")
    returncode: int | None = Field(default=None)
    artifacts: list[str] = Field(default_factory=list)
    coverage_delta: int | None = Field(default=None)
    killed_by_policy: bool = Field(default=False)
    next_actions: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class KernelBackend(Protocol):
    """Transport-agnostic harness backend (docker / remote / subprocess)."""

    async def start(self, task_id: str, workspace_root: str, image: str) -> str:
        """Provision the kernel environment; return a session handle."""

    async def exec_python(self, code: str, timeout: float) -> KernelObservation:
        """Execute Python inside the persistent kernel (state survives)."""

    async def exec_shell(self, command: str, timeout: float, cwd: str) -> KernelObservation:
        """Execute a shell command under guardrails."""

    async def close(self, reason: str) -> KernelObservation:
        """Tear down processes/containers and return a final observation."""
