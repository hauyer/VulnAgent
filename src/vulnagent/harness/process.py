"""Process-group spawning with hard wall-clock kill (section 7.2).

The harness never trusts a child to exit on its own: every command runs
in a dedicated process group so that a timeout can kill the whole tree
(Windows: CREATE_NEW_PROCESS_GROUP + ``taskkill /T /F``; POSIX:
``setsid`` + ``killpg``). This is the "wall-clock kill-switch" layer.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Sequence

logger = logging.getLogger(__name__)

_TIMEOUT_GRACE_S = 3.0


@dataclass(frozen=True, slots=True)
class ProcessOutcome:
    """Result of one guarded command execution."""

    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    killed_by_policy: bool = False
    duration_s: float = 0.0


def _kill_tree(pid: int) -> None:
    """Kill the entire process group rooted at ``pid``."""
    if sys.platform == "win32":
        # taskkill /T /F kills the tree even when the parent already died.
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            capture_output=True,
            timeout=10,
            check=False,
        )
    else:
        try:
            os.killpg(pid, 15)  # SIGTERM
        except ProcessLookupError:
            return
        except PermissionError:
            logger.warning("killpg SIGTERM denied for pid=%s", pid)
            return
        # The grace window lets children flush; then SIGKILL.
        try:
            os.killpg(pid, 9)  # SIGKILL
        except ProcessLookupError:
            return
        except PermissionError:
            logger.warning("killpg SIGKILL denied for pid=%s", pid)


def _spawn_kwargs() -> dict[str, object]:
    if sys.platform == "win32":
        return {
            "creationflags": subprocess.CREATE_NEW_PROCESS_GROUP,
        }
    return {
        "start_new_session": True,
    }


async def run_guarded(
    argv: Sequence[str],
    *,
    timeout_s: float,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> ProcessOutcome:
    """Run ``argv`` in its own process group with a hard wall-clock cap.

    On timeout the whole tree is killed; ``timed_out`` is set. Output is
    captured (bounded by the caller when spilling large payloads).
    """

    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **_spawn_kwargs(),
    )

    started = asyncio.get_event_loop().time()
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(), timeout=timeout_s
        )
        timed_out = False
    except TimeoutError:
        _kill_tree(proc.pid)
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=_TIMEOUT_GRACE_S
            )
        except TimeoutError:
            stdout_b, stderr_b = b"", b""
        timed_out = True

    return ProcessOutcome(
        returncode=proc.returncode,
        stdout=stdout_b.decode("utf-8", errors="replace"),
        stderr=stderr_b.decode("utf-8", errors="replace"),
        timed_out=timed_out,
        duration_s=asyncio.get_event_loop().time() - started,
    )


def which_or_none(name: str) -> str | None:
    """Resolve a binary by name; used for backend availability checks."""
    return shutil.which(name)
