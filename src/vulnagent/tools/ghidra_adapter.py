"""Ghidra adapter (binary_static domain, primary tool).

Actions: ``decompile`` / ``functions`` / ``xref``. Drives analyzeHeadless
with a JSON export post-script; parses the exported JSON into compact
fields. Evidence mapping: disassembly/call_path @ 0.6 (section 5.4).
"""

from __future__ import annotations

import json
from pathlib import Path

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class GhidraAdapter:
    """Ghidra headless wrapper (analyzeHeadless + export post-script)."""

    name = "ghidra"
    domain = "binary_static"
    version = "ghidra-11.x"

    def __init__(
        self,
        runner: CommandRunner | None = None,
        script_dir: str = "/opt/vatools/scripts",
        export_script: str = "export_calls.py",
    ) -> None:
        self.runner = runner or default_runner
        self.script_dir = script_dir
        self.export_script = export_script

    async def available(self) -> ToolAvailability:
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        params = request.params
        binary = params["binary"]
        project_dir = params.get("project_dir", "/tmp/ghidra-proj")
        project_name = params.get("project_name", "va-proj")
        output_json = params.get("output_json", "/workspace/artifacts/traces/ghidra.json")

        argv = [
            "analyzeHeadless",
            project_dir,
            project_name,
            "-import",
            binary,
            "-postScript",
            self.export_script,
            "-scriptPath",
            self.script_dir,
            "-outputPath",
            str(Path(output_json).parent),
        ]
        outcome = await self.runner(argv, request.timeout_s)
        if getattr(outcome, "returncode", None) != 0:
            return ToolResult(
                status="error",
                summary=(getattr(outcome, "stderr", "") or "analyzeHeadless failed")[:500],
                recovery_hint="check binary format and project dir permissions",
                exit_code=getattr(outcome, "returncode", None),
            )
        return self.parse(b"") if not Path(output_json).is_file() else self.parse(Path(output_json).read_bytes())

    def parse(self, raw: bytes) -> ToolResult:
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return ToolResult(status="error", summary="invalid Ghidra export JSON", recovery_hint="re-run export post-script")

        functions = doc.get("functions", [])
        calls = doc.get("calls", [])
        strings = doc.get("strings", [])
        return ToolResult(
            status="ok",
            summary=f"{len(functions)} functions, {len(calls)} call edges, {len(strings)} strings",
            fields={
                "functions": len(functions),
                "calls": len(calls),
                "strings": len(strings),
                "sample_functions": [f.get("name") for f in functions[:10]],
            },
            next_actions=["xref on dangerous API", "symexec.reach_input on candidate"],
        )
