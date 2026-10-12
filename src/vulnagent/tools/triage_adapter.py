"""Triage adapter (triage domain): crash classification (deterministic).

Actions: ``classify`` / ``root_cause``. Parses ASan/UBSan text, computes
a stable stack hash, separates facts from inference, and marks
exploitability as "initial only". No LLM involvement: this is the
deterministic fact layer. Evidence: sanitizer_output/stack_trace @ 0.95
for the raw material; the analysis itself is tool_result @ 0.6.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner

_FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-f]+\s+(?:in\s+(\S+)|\(([^)]+)\))")
_ASAN_RE = re.compile(r"==ERROR: AddressSanitizer:\s*([a-z\-]+)", re.IGNORECASE)
_UBSAN_RE = re.compile(r"runtime error:\s*(.+)")
_LIBFUZZER_RE = re.compile(r"ERROR: libFuzzer:\s*(\S+)")


class TriageAdapter:
    """Deterministic sanitizer-output triage."""

    name = "triage"
    domain = "triage"
    version = "builtin"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        # triage is pure parsing; the runner slot exists for interface parity.
        self.runner = runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action
        params = request.params
        if action == "classify":
            text = _read_text(params["report"])
            return self.parse(text.encode())
        if action == "root_cause":
            return ToolResult(
                status="ok",
                summary="root-cause requires source/dynamic cross-evidence; see Candidate flow",
                next_actions=["symbol.fetch", "evidence.package"],
            )
        return ToolResult(status="error", summary=f"unknown action {action!r}", recovery_hint="use classify|root_cause")

    def parse(self, raw: bytes) -> ToolResult:
        text = raw.decode("utf-8", errors="replace")
        asan = _ASAN_RE.search(text)
        ubsan = _UBSAN_RE.search(text)
        libfuzzer = _LIBFUZZER_RE.search(text)

        kind = asan.group(1) if asan else ("ubsan:" + ubsan.group(1) if ubsan else (libfuzzer.group(1) if libfuzzer else "unknown"))
        frames = [m.group(1) or m.group(2) for m in _FRAME_RE.finditer(text)][:12]
        stack_hash = hashlib.sha256("\n".join(frames).encode()).hexdigest()[:16] if frames else ""

        return ToolResult(
            status="ok",
            summary=f"crash kind={kind} frames={len(frames)}",
            fields={
                "sanitizer_kind": kind,
                "stack_hash": stack_hash,
                "top_frame": frames[0] if frames else "",
                "frames": frames[:6],
                "exploitability": "initial_only_unknown" if asan else "n/a",
            },
            next_actions=["fuzz.replay", "fuzz.fixed_compare", "symbol.fetch top frame"],
        )


def _read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")
