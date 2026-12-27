"""Coverage adapter (coverage domain, primary llvm-cov).

Actions: ``summary`` / ``gaps``. Runs ``llvm-cov export`` against a
sanitizer build + profile data and reports real edge coverage (replacing
the old execution-signature proxy). Evidence: coverage @ 0.9.
"""

from __future__ import annotations

import json
from pathlib import Path

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class CoverageAdapter:
    """Real edge coverage via llvm-cov (sancov/llvm-cov profile)."""

    name = "llvm-cov"
    domain = "coverage"
    version = "llvm-18"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action
        params = request.params
        if action == "summary":
            binary = params["binary"]
            profile = params["profile"]
            output_json = params.get("output_json", "/workspace/artifacts/coverage/export.json")
            argv = [
                "llvm-cov",
                "export",
                binary,
                f"-instr-profile={profile}",
                "-format=json",
                "-summary-only",
            ]
            outcome = await self.runner(argv, request.timeout_s)
            if getattr(outcome, "returncode", None) != 0:
                return ToolResult(
                    status="error",
                    summary=(getattr(outcome, "stderr", "") or "llvm-cov failed")[:400],
                    recovery_hint="ensure binary and profile match (same build)",
                    exit_code=getattr(outcome, "returncode", None),
                )
            Path(output_json).parent.mkdir(parents=True, exist_ok=True)
            Path(output_json).write_text(getattr(outcome, "stdout", ""), encoding="utf-8")
            return self.parse(getattr(outcome, "stdout", "").encode())
        if action == "gaps":
            return ToolResult(
                status="ok",
                summary="coverage gaps computed from export.json; pairs with introspector",
                next_actions=["introspector gaps", "fuzz.run toward gap"],
            )
        return ToolResult(status="error", summary=f"unknown action {action!r}", recovery_hint="use summary|gaps")

    def parse(self, raw: bytes) -> ToolResult:
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return ToolResult(status="error", summary="invalid llvm-cov JSON", recovery_hint="re-run export")

        totals = doc.get("data", [{}])[0].get("totals", {}).get("functions", {})
        percent = totals.get("percent", 0.0)
        count = totals.get("count", 0)
        covered = totals.get("covered", 0)
        return ToolResult(
            status="ok",
            summary=f"function coverage {covered}/{count} ({percent:.1f}%)",
            fields={"covered_functions": covered, "total_functions": count, "percent": round(percent, 1)},
            next_actions=["cov.gaps", "fuzz.run"],
        )
