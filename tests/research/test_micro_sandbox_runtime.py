"""Real subprocess tests for the L3 micro-PoC sandbox.

The runtime is deliberately small: one JSON probe, one five-second child
process, one JSON answer.  These tests exercise the five guard families and
prove that a harmless payload is reported as allowed rather than guessed.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.research.micro_sandbox_runtime import MicroSandboxRuntime


NODE = shutil.which("node")


def _probe(kind: str, payload: str) -> SimpleNamespace:
    return SimpleNamespace(kind=kind, payload=payload)


@pytest.mark.parametrize(
    ("kind", "payload"),
    [
        ("path_traversal", "../../etc/passwd"),
        ("command_injection", "safe; id"),
        ("ssrf", "http://127.0.0.1/admin"),
        ("insecure_deserialization", "!!python/object/apply:os.system"),
    ],
)
def test_python_guards_block_dangerous_payloads(kind: str, payload: str) -> None:
    runtime = MicroSandboxRuntime()
    result = runtime(_probe(kind, payload))
    assert result["runtime"] == "python-isolated"
    assert result["guard_blocked"] is True
    assert result["writes_files"] is False
    assert result["network_client_imported"] is False
    assert result["timeout_seconds"] <= 5.0


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_node_template_guard_blocks_template_delimiters() -> None:
    runtime = MicroSandboxRuntime(node_executable=NODE)
    result = runtime(_probe("template_injection", "{{7*7}}"))
    assert result["runtime"] == "node-isolated"
    assert result["guard_blocked"] is True


def test_path_traversal_allows_normalized_in_root_path() -> None:
    runtime = MicroSandboxRuntime()
    result = runtime(_probe("path_traversal", "static/app.js"))
    assert result["guard_blocked"] is False


def test_unknown_kind_is_rejected_without_starting_a_process() -> None:
    runtime = MicroSandboxRuntime()
    with pytest.raises(ValueError, match="unsupported probe kind"):
        runtime(_probe("unknown", "x"))


def test_missing_interpreter_is_unavailable_not_guessed() -> None:
    runtime = MicroSandboxRuntime(python_executable=str(Path("missing-python")))
    with pytest.raises(RuntimeError, match="python-isolated_not_found"):
        runtime(_probe("command_injection", "safe"))
