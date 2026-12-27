"""Minimize a large libFuzzer crash input down to its smallest triggering
PoC, using libFuzzer's own ``-minimize_crash=1`` mode.

The large crashing input discovered during episodes is copied into the
workspace, re-fed to the fuzz binary with ``-minimize_crash=1`` so libFuzzer
iteratively strips bytes that are not needed to reproduce the crash, and the
result is written to ``/workspace/pocs/minimized.bin``. Container interaction
goes through a small duck-typed :class:`ContainerRunner` Protocol so this module
stays unit-testable with a fake runner -- it never touches docker itself.

Honest degradation: a nonzero minimization exit OR a missing/empty
``minimized.bin`` returns ``(False, <stderr tail>)``; the function never raises
and never claims a minimized PoC that does not exist on disk.
"""

from __future__ import annotations

import logging
import re
import shlex
from typing import Protocol

from vulnagent.automation.episode_runner import ExecResult, _ENV_EXPORT

__all__ = ["ContainerRunner", "minimize_crash_command", "minimize_crash"]

logger = logging.getLogger(__name__)

#: Hard allow-list for every path we interpolate into the container command.
#: binary_name and the crash filename are attacker-influenced only indirectly
#: (they come from build.sh / libFuzzer artifact naming), but refusing anything
#: outside this set makes shell injection via `;`, `$()`, spaces newlines etc.
#: structurally impossible instead of relying on quoting alone.
_SAFE_PATH = re.compile(r"^[A-Za-z0-9_./-]+$")

_MINIMIZED_PATH = "/workspace/pocs/minimized.bin"


class ContainerRunner(Protocol):
    """Minimal duck-typed boundary around container execution.

    Only ``run_shell`` is needed here; it mirrors the method on the real
    ``episode_runner.ContainerRunner`` so a :class:`SubprocessDockerRunner`
    instance satisfies this Protocol directly.
    """

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult: ...


def _check_safe_path(value: str, what: str) -> str:
    if not value or not _SAFE_PATH.fullmatch(value):
        raise ValueError(f"{what} {value!r} contains characters outside [A-Za-z0-9_./-]")
    return value


def minimize_crash_command(
    *,
    binary_name: str,
    crash_input_path: str,
    runs: int = 2000,
    output_path: str = _MINIMIZED_PATH,
) -> str:
    """Build the inner-shell command that minimizes one crash input.

    Args:
        binary_name: fuzz binary filename under ``/workspace/build/``.
        crash_input_path: absolute in-container path of the large crash input,
            e.g. ``/workspace/crashes/crash-abc123``.
        runs: libFuzzer ``-runs`` budget for the minimization pass.
        output_path: unique path for this crash's minimized artifact. The
            default preserves the historical path for standalone callers.

    Returns:
        The shell command string to hand to ``runner.run_shell``. The binary
        and crash path are shlex-quoted; any character outside
        ``[A-Za-z0-9_./-]`` raises ``ValueError`` before a command is built.
    """
    if runs <= 0:
        raise ValueError("runs must be positive")
    _check_safe_path(binary_name, "binary_name")
    _check_safe_path(crash_input_path, "crash_input_path")
    _check_safe_path(output_path, "output_path")

    binary = shlex.quote(f"/workspace/build/{binary_name}")
    crash = shlex.quote(crash_input_path)
    output = shlex.quote(output_path)
    return (
        f"{_ENV_EXPORT}"
        f"mkdir -p /workspace/pocs && "
        f"cp {crash} /workspace/pocs/minimize_work.bin && "
        f"{binary} /workspace/pocs/minimize_work.bin "
        f"-minimize_crash=1 -runs={int(runs)} -max_total_time=120 "
        f"-exact_artifact_path={output} 2>&1 | tail -30"
    )


def minimize_crash(
    *,
    runner: ContainerRunner,
    binary_name: str,
    crash_input_name: str,
    runs: int = 2000,
    timeout_s: int = 240,
    output_path: str = _MINIMIZED_PATH,
) -> tuple[bool, str]:
    """Run the minimization pass and verify the minimized artifact exists.

    Args:
        runner: injected container runner (never docker directly).
        binary_name: fuzz binary filename under ``/workspace/build/``.
        crash_input_name: bare crash filename under ``/workspace/crashes/``,
            e.g. ``crash-abc123``.
        runs: libFuzzer ``-runs`` budget for the minimization pass.
        timeout_s: wall-time budget handed to ``runner.run_shell``.
        output_path: unique artifact path for this crash. The default keeps
            compatibility with older standalone callers.

    Returns:
        ``(True, "minimized")`` only when the minimization command exits 0 AND a
        follow-up ``test -s`` confirms ``/workspace/pocs/minimized.bin`` exists
        and is non-empty. Otherwise ``(False, <reason>)`` where reason is the
        tail of stderr / stdout. This function never raises: runner errors,
        nonzero exits and missing files all degrade to ``(False, ...)``.
    """
    try:
        crash_path = _check_safe_path(
            f"/workspace/crashes/{crash_input_name}", "crash_input_name"
        )
        cmd = minimize_crash_command(
            binary_name=binary_name, crash_input_path=crash_path, runs=runs,
            output_path=output_path,
        )
        res = runner.run_shell(cmd, timeout_s=timeout_s)
    except ValueError:
        # Input validation failure is a caller bug; surface it honestly as a
        # non-minimization rather than silently passing.
        raise
    except Exception as exc:  # runner/transport failure: never fabricate success
        logger.warning("minimize_crash runner failed: %s", exc)
        return False, f"runner_error: {exc}"

    tail = (res.stderr or res.stdout or "")[-500:]
    if res.returncode != 0:
        return False, f"minimize_failed rc={res.returncode}: {tail}"

    # A zero exit from the piped command only tells us libFuzzer finished; the
    # artifact itself must exist and be non-empty. `test -s` is the evidence.
    try:
        check = runner.run_shell(f"test -s {shlex.quote(output_path)}", timeout_s=30)
    except Exception as exc:
        logger.warning("minimized.bin existence check failed: %s", exc)
        return False, f"check_error: {exc}"
    if check.returncode != 0:
        return False, f"minimized_missing: {tail}"

    return True, "minimized"
