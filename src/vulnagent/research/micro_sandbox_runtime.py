"""Real, bounded micro-PoC runtime for the Wave L3 code browser.

The runtime executes one harmless, read-only guard probe in a fresh Python or
Node process.  It never touches the target under test, never writes a file, and
never opens a socket: the child snippets only import JSON/path/URL parsing
helpers.  A five-second wall-clock cap and a temporary working directory bound
the process; a missing interpreter or non-zero exit is ``unavailable`` rather
than a guessed guard verdict.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from typing import Any

__all__ = ["MicroSandboxRuntime"]

_PYTHON_KINDS = {
    "path_traversal",
    "command_injection",
    "ssrf",
    "insecure_deserialization",
}
_NODE_KINDS = {"template_injection"}

_PYTHON_PROBE = r"""
import json
import os
import posixpath
import sys
from urllib.parse import urlsplit

probe = json.load(sys.stdin)
kind = str(probe.get("kind") or "")
payload = str(probe.get("payload") or "")
blocked = None
detail = ""
if kind == "path_traversal":
    root = "/srv/app"
    target = posixpath.normpath(posixpath.join(root, payload))
    blocked = not (target == root or target.startswith(root + "/"))
    detail = target
elif kind == "command_injection":
    blocked = any(ch in payload for ch in [";", "|", "&", "`", "$", "(", ")", chr(10), chr(13)])
    detail = "shell_metachar" if blocked else "plain"
elif kind == "ssrf":
    host = (urlsplit(payload).hostname or "").lower()
    blocked = host in {"127.0.0.1", "localhost", "::1", "169.254.169.254", "0.0.0.0"}
    detail = host
elif kind == "insecure_deserialization":
    markers = ("!!python", "os.system", "__reduce__", "subprocess", "pickle.loads")
    blocked = any(marker in payload for marker in markers)
    detail = "dangerous_tag" if blocked else "plain"
else:
    blocked = None
print(json.dumps({
    "guard_blocked": blocked,
    "kind": kind,
    "payload": payload,
    "runtime": "python-isolated",
    "detail": detail,
}))
"""

_NODE_PROBE = r"""
const fs = require('fs');
const probe = JSON.parse(fs.readFileSync(0, 'utf8'));
const payload = String(probe.payload || '');
const kind = String(probe.kind || '');
let blocked = null;
let detail = '';
if (kind === 'template_injection') {
  blocked = payload.includes('${') || payload.includes('{{') || payload.includes('<%');
  detail = blocked ? 'template_delimiter' : 'plain';
} else {
  blocked = null;
}
process.stdout.write(JSON.stringify({
  guard_blocked: blocked,
  kind,
  payload,
  runtime: 'node-isolated',
  detail,
}));
"""


class MicroSandboxRuntime:
    """Execute one real guard probe with a hard timeout and no target access."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 5.0,
        python_executable: str | None = None,
        node_executable: str | None = None,
    ) -> None:
        self.timeout_seconds = max(0.5, min(float(timeout_seconds), 5.0))
        self.python_executable = python_executable or sys.executable
        self.node_executable = node_executable or "node"

    def __call__(self, probe: Any) -> dict[str, Any]:
        kind = str(getattr(probe, "kind", "") or "")
        payload = str(getattr(probe, "payload", "") or "")
        if kind in _PYTHON_KINDS:
            return self._run_python(kind, payload)
        if kind in _NODE_KINDS:
            return self._run_node(kind, payload)
        raise ValueError(f"unsupported probe kind: {kind}")

    def _run_python(self, kind: str, payload: str) -> dict[str, Any]:
        return self._run(
            [self.python_executable, "-I", "-S", "-c", _PYTHON_PROBE],
            kind,
            payload,
            runtime="python-isolated",
        )

    def _run_node(self, kind: str, payload: str) -> dict[str, Any]:
        return self._run(
            [self.node_executable, "-e", _NODE_PROBE],
            kind,
            payload,
            runtime="node-isolated",
        )

    def _run(
        self,
        command: list[str],
        kind: str,
        payload: str,
        *,
        runtime: str,
    ) -> dict[str, Any]:
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="va-micro-poc-") as work:
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "TEMP": work,
                "TMP": work,
                "PYTHONIOENCODING": "utf-8",
                "NO_PROXY": "localhost,127.0.0.1",
            }
            try:
                completed = subprocess.run(
                    command,
                    input=json.dumps(
                        {"kind": kind, "payload": payload},
                        ensure_ascii=False,
                    ),
                    text=True,
                    capture_output=True,
                    timeout=self.timeout_seconds,
                    cwd=work,
                    env={key: value for key, value in env.items() if value},
                    check=False,
                )
            except FileNotFoundError as exc:
                raise RuntimeError(f"{runtime}_not_found") from exc
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(
                    f"{runtime}_timeout:{self.timeout_seconds:.1f}s") from exc
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
        if completed.returncode != 0:
            tail = (completed.stderr or completed.stdout or "").strip()[-300:]
            raise RuntimeError(f"{runtime}_rc_{completed.returncode}:{tail}")
        try:
            parsed = json.loads(completed.stdout)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"{runtime}_non_json_output") from exc
        if not isinstance(parsed, dict) or "guard_blocked" not in parsed:
            raise RuntimeError(f"{runtime}_missing_guard_blocked")
        parsed["elapsed_ms"] = elapsed_ms
        parsed["timeout_seconds"] = self.timeout_seconds
        parsed["writes_files"] = False
        parsed["network_client_imported"] = False
        return parsed
