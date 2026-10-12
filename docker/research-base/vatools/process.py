"""vatools.process: guarded subprocess helper for kernel-side scripts."""

from __future__ import annotations

import subprocess


def run(argv: list[str], timeout: float = 120.0) -> dict:
    """Run a command and return a compact result dict (bounded output)."""
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return {
        "status": "ok" if proc.returncode == 0 else "error",
        "returncode": proc.returncode,
        "stdout": proc.stdout[-8000:],
        "stderr": proc.stderr[-8000:],
    }
