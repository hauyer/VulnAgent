"""Fallback kernel backend: local subprocess (M0, teaching-safe).

This backend exists so the research-loop logic is testable without
Docker. It is NOT a fuzzing backend: per the research plan (section 7.2)
it only permits deterministic teaching actions and refuses unknown-target
fuzzing. ``exec_python`` uses a fresh interpreter per call (no persistent
state); the real persistent IPython kernel lives in the container
supervisor.
"""

from __future__ import annotations

import sys
from pathlib import Path

from ...contracts.common import ContractModel
from ..aci import AciGuard
from ..backend import KernelObservation
from ..process import ProcessOutcome, run_guarded


class LocalBackendConfig(ContractModel):
    """Tunables for the local fallback backend."""

    python: str = ""
    shell: str = "sh"
    deny_network: bool = True
    max_stdout_chars: int = 8000


class LocalSubprocessBackend:
    """Teaching-safe local execution backend."""

    def __init__(self, config: LocalBackendConfig | None = None) -> None:
        self.config = config or LocalBackendConfig()
        self.python = self.config.python or sys.executable
        self.guard = AciGuard(network_allowed=not self.config.deny_network)
        self._session_id: str | None = None

    async def start(self, task_id: str, workspace_root: str, image: str = "") -> str:
        self._session_id = f"local-{task_id}"
        return self._session_id

    async def exec_python(self, code: str, timeout: float) -> KernelObservation:
        outcome = await run_guarded(
            [self.python, "-c", code],
            timeout_s=timeout,
            cwd=None,
        )
        return self._observe(outcome)

    async def exec_shell(self, command: str, timeout: float, cwd: str = "") -> KernelObservation:
        decision = self.guard.vet(command)
        if not decision.allowed:
            return KernelObservation(
                status="error",
                stderr=decision.reason,
                killed_by_policy=True,
                metadata={"guardrail": decision.recovery_hint},
            )
        outcome = await run_guarded(
            [self.config.shell, "-c", command],
            timeout_s=timeout,
            cwd=Path(cwd) if cwd else None,
        )
        return self._observe(outcome)

    async def close(self, reason: str) -> KernelObservation:
        self._session_id = None
        return KernelObservation(status="ok", stdout=f"closed: {reason}")

    def _observe(self, outcome: ProcessOutcome) -> KernelObservation:
        return KernelObservation(
            status=(
                "timeout"
                if outcome.timed_out
                else ("ok" if outcome.returncode == 0 else "error")
            ),
            stdout=outcome.stdout[: self.config.max_stdout_chars],
            stderr=outcome.stderr[: self.config.max_stdout_chars],
            returncode=outcome.returncode,
            killed_by_policy=outcome.killed_by_policy,
        )
