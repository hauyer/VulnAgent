"""Fuzz Introspector adapter (coverage domain, secondary; reachability).

Actions: ``analyze`` / ``gaps``. Consumes fuzz-introspector JSON output
(function reachability vs runtime coverage) and returns the delta list —
the "reachable but 0-covered" functions that fuzz should target.
Evidence: tool_result @ 0.6 / coverage @ 0.9.
"""

from __future__ import annotations

import json
from pathlib import Path

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class IntrospectorAdapter:
    """Reachability-minus-coverage gap finder."""

    name = "introspector"
    domain = "coverage"
    version = "fuzz-introspector-1.x"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action
        params = request.params
        if action == "analyze":
            argv = [
                "fuzz-introspector",
                "--binary",
                params["binary"],
                "--output",
                params.get("output_json", "/workspace/artifacts/coverage/introspector.json"),
            ]
            outcome = await self.runner(argv, request.timeout_s)
            if getattr(outcome, "returncode", None) != 0:
                return ToolResult(
                    status="error",
                    summary=(getattr(outcome, "stderr", "") or "fuzz-introspector failed")[:400],
                    recovery_hint="ensure a sanitizer-instrumented build with coverage data",
                    exit_code=getattr(outcome, "returncode", None),
                )
            path = params.get("output_json", "/workspace/artifacts/coverage/introspector.json")
            if Path(path).is_file():
                return self.parse(Path(path).read_bytes())
            return ToolResult(status="ok", summary="introspector analysis done", artifacts=[{"evidence_hint": "coverage", "path": path}])
        if action == "gaps":
            return ToolResult(
                status="ok",
                summary="pair introspector.json with llvm-cov export.json for gaps",
                next_actions=["cov.summary", "fuzz.run toward gap"],
            )
        return ToolResult(status="error", summary=f"unknown action {action!r}", recovery_hint="use analyze|gaps")

    def parse(self, raw: bytes) -> ToolResult:
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return ToolResult(status="error", summary="invalid introspector JSON", recovery_hint="re-run analyze")

        # fuzz-introspector lists functions with reachability metadata; we
        # surface the ones without observed coverage.
        gaps: list[str] = []
        for fuzzer in doc.get("Fuzzers", []):
            for func in fuzzer.get("functions", []):
                if func.get("reachable") and not func.get("runtime_coverage"):
                    gaps.append(func.get("functionName", "?"))
        return ToolResult(
            status="ok",
            summary=f"{len(gaps)} reachable-but-uncovered functions",
            fields={"gap_functions": gaps[:20], "gap_count": len(gaps)},
            next_actions=["fuzz.run toward top gap"],
        )
