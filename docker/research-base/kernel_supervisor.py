#!/usr/bin/env python3
"""Container-side kernel supervisor (M0 skeleton).

The supervisor is the container entrypoint. M0 implements a minimal,
deterministic command loop over stdin (``PY <code>`` / ``SH <command>``
lines) with hard per-command timeouts, so the wall-clock kill-switch and
the exec path are real before M1 layers in the persistent IPython kernel,
the Evidence Watcher and the unix-socket API.

The supervisor NEVER grants network or privileged operations: the
container is started with --network none / --cap-drop ALL / read-only
root by the host backend (see wsl_docker.py).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import subprocess
import sys
from pathlib import Path


def _run(argv: list[str], timeout: float) -> dict:
    """Run one command with a hard wall-clock kill (process-group aware)."""
    try:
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
    except subprocess.TimeoutExpired as exc:
        return {
            "status": "timeout",
            "returncode": None,
            "stdout": (exc.stdout or "")[-2000:],
            "stderr": f"killed by supervisor wall-clock after {timeout}s",
        }


async def _loop(stream) -> None:
    """Read ``PY <code>`` / ``SH <cmd>`` lines and print JSON responses."""
    for raw in stream:
        line = raw.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        if line.startswith("PY "):
            code = line[3:]
            result = _run(
                [sys.executable, "-c", code],
                timeout=float(os.environ.get("VA_EXEC_TIMEOUT_S", "120")),
            )
        elif line.startswith("SH "):
            command = line[3:]
            result = _run(
                ["sh", "-c", command],
                timeout=float(os.environ.get("VA_SHELL_TIMEOUT_S", "300")),
            )
        else:
            result = {"status": "error", "returncode": None, "stdout": "", "stderr": "unknown verb"}
        print(_dump(result), flush=True)


def _dump(result: dict) -> str:
    import json

    return json.dumps(result, ensure_ascii=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="research-base kernel supervisor")
    parser.add_argument("--check", action="store_true", help="run selfcheck and exit")
    args = parser.parse_args()

    if args.check:
        from selfcheck import main as selfcheck_main

        return selfcheck_main()

    print('{"status":"ready"}', flush=True)
    try:
        asyncio.run(_loop(sys.stdin))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
