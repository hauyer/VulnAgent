"""Task-scoped deadline enforcement for discovery container actions.

The adapter is deliberately thin: it wraps the existing ContainerRunner port,
reserves from the current Task's RunBudget before each external action, passes
the granted timeout through the port, and settles measured wall time even when
the action fails. It owns no Task lifecycle or research decisions.
"""

from __future__ import annotations

import inspect
import math
import threading
import time
from pathlib import Path
from typing import Protocol

from vulnagent.automation.episode_runner import (
    ContainerRunner,
    EpisodeExecutionError,
    ExecResult,
    RunVerdict,
)


class TaskBudget(Protocol):
    @property
    def available(self) -> float | None: ...

    def reserve(self, stage: str, seconds: float) -> float: ...

    def settle(
        self, stage: str, *, wall_seconds: float = 0.0,
        calls: int = 0, tokens: int = 0,
    ) -> None: ...


def _supports_timeout(method) -> bool:
    """Return whether an injected runner method explicitly accepts timeout_s."""
    try:
        parameters = inspect.signature(method).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        parameter.name == "timeout_s"
        or parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters
    )


class TaskBudgetedContainerRunner:
    """Enforce per-action timeouts against one task's shared wall budget."""

    def __init__(
        self, runner: ContainerRunner, budget: TaskBudget,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self._runner = runner
        self._budget = budget
        self._cancel_event = cancel_event or threading.Event()
        self._reservation_lock = threading.RLock()
        self._protected_reserves: dict[str, float] = {}

    @property
    def runner_name(self) -> str:
        """Preserve the injected runner's identity in episode records."""
        return type(self._runner).__name__

    @property
    def supports_workspace_exports(self) -> bool:
        """Whether the concrete adapter can return bounded host-readable copies."""
        return callable(getattr(self._runner, "run_shell_with_exports", None))

    @property
    def supports_cancel_workspace_exports(self) -> bool:
        """Whether cancellation can preserve a separate bounded artifact set."""
        return callable(
            getattr(self._runner, "run_shell_with_cancel_exports", None),
        )

    @property
    def host_workspace(self) -> Path | None:
        """Expose the concrete Runner's workspace for receipt-checked reads."""
        value = getattr(self._runner, "host_workspace", None)
        return value if isinstance(value, Path) else None

    @property
    def available(self) -> float | None:
        """Expose the shared Task balance so episode planners can fit work.

        The property is observational only; reservations and settlements still
        happen at this adapter's external-process boundary. Named reserves keep
        a later stage's required budget from being consumed by earlier work.
        """
        available = self._budget.available
        if available is None:
            return None
        with self._reservation_lock:
            return max(0.0, available - sum(self._protected_reserves.values()))

    @property
    def protected_reserves(self) -> dict[str, float]:
        """Return a copy of the currently protected Task budget amounts."""
        with self._reservation_lock:
            return dict(self._protected_reserves)

    def protect_reserve(self, name: str, seconds: float) -> float:
        """Protect a complete future-stage budget from runner actions.

        A finite Task balance is protected only when the full amount is
        available. Returning ``0`` means the caller must record that the
        guarantee could not be established; partial reservations would give a
        false impression that the downstream stage can still run.
        """
        if not isinstance(name, str) or not name.strip():
            raise ValueError("reserve name must be a non-empty string")
        if (isinstance(seconds, bool) or not isinstance(seconds, (int, float))
                or not math.isfinite(float(seconds)) or seconds <= 0):
            raise ValueError("protected reserve must be positive finite seconds")
        available = self._budget.available
        if available is None:
            return 0.0
        amount = float(seconds)
        with self._reservation_lock:
            other_reserves = sum(
                value for key, value in self._protected_reserves.items()
                if key != name
            )
            if available - other_reserves + 1e-9 < amount:
                return 0.0
            self._protected_reserves[name] = amount
        return amount

    def release_reserve(self, name: str) -> float:
        """Release a named future-stage reserve and return its prior amount."""
        with self._reservation_lock:
            return self._protected_reserves.pop(name, 0.0)

    def checkpoint_identity(self) -> dict[str, object]:
        """Expose the underlying adapter's stable settings to Longhaul."""
        identity = getattr(self._runner, "checkpoint_identity", None)
        if not callable(identity):
            raise RuntimeError(
                "underlying container runner has no checkpoint_identity adapter")
        return {
            "adapter": "task-budgeted-container/1",
            "runner": identity(),
        }

    @staticmethod
    def _stage(command: str) -> str:
        lowered = command.lower()
        if "-minimize_crash=1" in lowered:
            return "minimize"
        if any(token in lowered for token in (
            "build.sh", "build_cov.sh", "cmake --build",
        )):
            return "build"
        if any(flag in lowered for flag in (
            "-max_total_time=", "-runs=", "-jobs=", "-workers=",
        )):
            return "run"
        return "probe"

    def _call(self, stage: str, timeout_s: float, method, *args):
        if self._cancel_event.is_set():
            raise EpisodeExecutionError(
                RunVerdict.CANCELLED,
                f"task cancelled before {stage} action; no process launched",
            )
        if (isinstance(timeout_s, bool) or not math.isfinite(float(timeout_s))
                or timeout_s <= 0):
            raise ValueError("runner timeout must be positive seconds")
        bounded = self._budget.available is not None
        if bounded and not _supports_timeout(method):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                f"finite task budget requires timeout-aware {method.__name__} adapter",
            )

        with self._reservation_lock:
            spendable = self.available
            if bounded and (spendable is None or spendable <= 0):
                raise EpisodeExecutionError(
                    RunVerdict.BUDGET_EXHAUSTED,
                    f"task budget is protected for later stages before {stage}; "
                    "no process launched",
                )
            requested = min(float(timeout_s), spendable) if spendable is not None else float(timeout_s)
            granted = self._budget.reserve(stage, requested)
        if granted <= 0:
            raise EpisodeExecutionError(
                RunVerdict.BUDGET_EXHAUSTED,
                f"task deadline exhausted before {stage} action; no process launched",
            )
        if self._cancel_event.is_set():
            self._budget.settle(stage, wall_seconds=0.0, calls=0)
            raise EpisodeExecutionError(
                RunVerdict.CANCELLED,
                f"task cancelled before {stage} action; no process launched",
            )

        started = time.monotonic()
        try:
            if bounded or _supports_timeout(method):
                return method(*args, timeout_s=float(granted))
            return method(*args)
        finally:
            self._budget.settle(
                stage,
                wall_seconds=max(0.0, time.monotonic() - started),
                calls=1,
            )

    def run_shell(self, inner_cmd: str, timeout_s: float = 3600) -> ExecResult:
        return self._call(
            self._stage(inner_cmd), timeout_s,
            self._runner.run_shell, inner_cmd,
        )

    def run_shell_with_exports(
        self,
        inner_cmd: str,
        export_paths: dict[str, str],
        timeout_s: float = 3600,
    ) -> ExecResult:
        """Budget a Runner invocation that also copies bounded artifacts out."""
        method = getattr(self._runner, "run_shell_with_exports", None)
        if not callable(method):
            # Test and alternate adapters may expose only the original port.
            # Their host-side workspace remains authoritative as before.
            return self.run_shell(inner_cmd, timeout_s=timeout_s)
        return self._call(
            self._stage(inner_cmd), timeout_s, method, inner_cmd, export_paths,
        )

    def run_shell_with_cancel_exports(
        self,
        inner_cmd: str,
        export_paths: dict[str, str],
        cancel_export_paths: dict[str, str],
        timeout_s: float = 3600,
    ) -> ExecResult:
        """Budget normal readback plus artifacts copied only on cancellation."""
        method = getattr(self._runner, "run_shell_with_cancel_exports", None)
        if not callable(method):
            return self.run_shell_with_exports(
                inner_cmd, export_paths, timeout_s=timeout_s,
            )
        return self._call(
            self._stage(inner_cmd), timeout_s, method,
            inner_cmd, export_paths, cancel_export_paths,
        )

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return self._call(
            "probe", timeout_s, self._runner.list_crash_files,
        )

    def read_file(self, container_path: str, timeout_s: float = 60) -> str:
        return self._call(
            "probe", timeout_s, self._runner.read_file, container_path,
        )

    def cancel(self) -> None:
        """Cancel this task's active runner action and block later actions."""
        self._cancel_event.set()
        cancel = getattr(self._runner, "cancel", None)
        if callable(cancel):
            cancel()
