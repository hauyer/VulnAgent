"""Deterministic PoC execution engine.

Executes PoC inputs in a sandbox and records crash behavior as evidence.
When running in mock mode, results are explicitly tagged ``simulated=True``
and cannot be mistaken for a real confirmation.

Real execution goes through the controlled execution layer
(``ControlledExecutor`` -> ``SandboxManager``); the verification layer never
launches a process directly. The outcome taxonomy is deliberate:

    * crash       - target fault observed (sanitizer report on stderr, or a
                    signal-level crash reported by the sandbox).
    * error       - ordinary process error (nonzero exit without sanitizer
                    markers); NOT treated as a confirmed fault.
    * timeout     - the run exceeded its budget; not a fault verdict.
    * rejected    - input rejected by the target (exit 77/78 heuristic).
    * unavailable - environment failure (binary missing, launch error).
    * simulated   - mock declaration, no process spawned.
    * no_crash    - exited cleanly with code 0.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from vulnagent.execution.controlled_executor import ControlledExecutor

__all__ = ["PoCExecutionResult", "PoCExecutor"]

#: Sanitizer markers that turn a nonzero exit into a confirmed target fault.
_SANITIZER_MARKERS = (
    "ERROR: AddressSanitizer",
    "SUMMARY: AddressSanitizer",
    "AddressSanitizer:",
    "UndefinedBehaviorSanitizer",
    "runtime error:",
    "==ERROR:",
    "LeakSanitizer",
    "ThreadSanitizer",
    "MemorySanitizer",
)

#: Exit codes used by common harnesses to signal input rejection.
_REJECTION_EXIT_CODES = (77, 78)


@dataclass(frozen=True, slots=True)
class PoCExecutionResult:
    crashed: bool
    sanitizer_report: str
    evidence_ids: tuple[str, ...]
    exit_code: int
    simulated: bool
    outcome: str = "no_crash"  # see module docstring for the taxonomy
    note: str = ""


class PoCExecutor:
    """Execute PoC inputs deterministically in a sandbox.

    In mock mode (default), no process is spawned. The caller must not pass
    ``crashes=True`` as a shortcut to fake a confirmation; the result carries
    ``simulated=True`` and an explanatory note. Real execution requires the
    controlled execution layer and returns ``unavailable`` when the target or
    the environment cannot be used.
    """

    def __init__(self, mock: bool = True, timeout_seconds: float = 10.0,
                 max_output_bytes: int = 64 * 1024):
        self.mock = mock
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes

    def execute(self, binary_path: str, poc_input: bytes,
                crashes: bool = False, sanitizer_output: str = "") -> PoCExecutionResult:
        """Run a PoC input against a binary.

        In mock mode, ``crashes`` is accepted only as a *declared* expected
        outcome and the result is tagged ``simulated=True``. Real execution
        invokes the binary through the sandbox and classifies the outcome;
        a nonzero exit code alone is never treated as a confirmed fault.
        """
        if self.mock:
            evidence: list[str] = []
            if crashes:
                evidence.append(f"ev-crash-sim-{hash(poc_input) % 10000}")
            if sanitizer_output:
                evidence.append(f"ev-sanitizer-sim-{hash(sanitizer_output) % 10000}")
            return PoCExecutionResult(
                crashed=crashes,
                sanitizer_report=sanitizer_output,
                evidence_ids=tuple(evidence),
                exit_code=1 if crashes else 0,
                simulated=True,
                outcome="simulated",
                note="SIMULATED: no process was spawned; this is a mock declaration, not a real crash confirmation.",
            )

        # Real execution path through the controlled execution layer.
        binary = Path(binary_path)
        if not binary.is_file():
            return PoCExecutionResult(
                crashed=False, sanitizer_report="", evidence_ids=(),
                exit_code=-1, simulated=False, outcome="unavailable",
                note=f"unavailable: binary not found at {binary_path}",
            )
        work_dir = binary.parent
        executor = ControlledExecutor(
            timeout_seconds=self.timeout_seconds,
            max_output_bytes=self.max_output_bytes,
        )
        execution = executor.execute(binary, poc_input, work_dir)
        return self._classify(execution)

    def _classify(self, execution) -> PoCExecutionResult:
        """Map a controlled execution to the honest outcome taxonomy."""
        if execution.error or not execution.executed:
            return PoCExecutionResult(
                crashed=False, sanitizer_report="", evidence_ids=(),
                exit_code=-1, simulated=False, outcome="unavailable",
                note=f"unavailable: environment/launch failure: {execution.error or 'not executed'}",
            )
        stderr_text = execution.stderr.decode(errors="replace")[:4096]
        if execution.timed_out:
            return PoCExecutionResult(
                crashed=False, sanitizer_report="", evidence_ids=(),
                exit_code=-1, simulated=False, outcome="timeout",
                note="timeout: run exceeded budget; not a fault verdict",
            )
        if execution.returncode != 0:
            if any(marker in stderr_text for marker in _SANITIZER_MARKERS):
                return PoCExecutionResult(
                    crashed=True, sanitizer_report=stderr_text, evidence_ids=(),
                    exit_code=execution.returncode, simulated=False,
                    outcome="crash",
                    note="target fault: sanitizer report captured on stderr",
                )
            if execution.returncode in _REJECTION_EXIT_CODES:
                return PoCExecutionResult(
                    crashed=False, sanitizer_report="", evidence_ids=(),
                    exit_code=execution.returncode, simulated=False,
                    outcome="rejected",
                    note=f"input rejected by target (exit {execution.returncode}); not a crash",
                )
            return PoCExecutionResult(
                crashed=False, sanitizer_report=stderr_text, evidence_ids=(),
                exit_code=execution.returncode, simulated=False,
                outcome="error",
                note=(
                    f"ordinary process error (exit {execution.returncode}) without "
                    "sanitizer markers; not treated as a confirmed fault"
                ),
            )
        return PoCExecutionResult(
            crashed=False, sanitizer_report="", evidence_ids=(),
            exit_code=0, simulated=False, outcome="no_crash",
            note="clean exit; no fault observed",
        )

    def execute_batch(self, binary_path: str, inputs: list[bytes]) -> list[PoCExecutionResult]:
        """Execute multiple PoC inputs."""
        return [self.execute(binary_path, inp) for inp in inputs]
