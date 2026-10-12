"""CodeQL adapter (source_static domain, primary tool).

Actions: ``create_database`` / ``query`` / ``summary``. Produces SARIF;
results are normalized to ToolResult fields and artifact pointers.
Evidence mapping: taint_path/data_flow @ 0.7 (section 5.4).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class CodeQLAdapter:
    """Thin, deterministic CodeQL CLI wrapper (container-side binary)."""

    name = "codeql"
    domain = "source_static"
    version = "codeql-bundle-v2.20.x"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        # availability is checked by the image selfcheck; host check is a no-op
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action
        params = request.params
        if action == "create_database":
            argv = [
                "codeql",
                "database",
                "create",
                params["database"],
                "--language=" + params["language"],
                "-s",
                params["source"],
            ]
            if params.get("build_command"):
                argv += ["--command", params["build_command"]]
            outcome = await self.runner(argv, request.timeout_s)
            return self._outcome(outcome, summary=f"database created at {params['database']}")
        if action == "query":
            argv = [
                "codeql",
                "database",
                "analyze",
                params["database"],
                params["suite"],
                "--format=sarif-latest",
                "--output=" + params["output_sarif"],
            ]
            outcome = await self.runner(argv, request.timeout_s)
            sarif_path = Path(params["output_sarif"])
            if sarif_path.is_file():
                return self.parse(sarif_path.read_bytes())
            return self._outcome(
                outcome,
                summary="analyze finished but no SARIF output was produced",
                artifacts=[{"evidence_hint": "tool_result", "path": params["output_sarif"]}],
            )
        if action == "summary":
            return ToolResult(
                status="ok",
                summary="CodeQL ready; use create_database then query",
                next_actions=["create_database", "query"],
            )
        return ToolResult(status="error", summary=f"unknown action {action!r}", recovery_hint="use create_database|query|summary")

    def parse(self, raw: bytes) -> ToolResult:
        """Parse a SARIF document into structured findings + pointers."""
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return ToolResult(status="error", summary="invalid SARIF", recovery_hint="re-run query")

        rules: dict[str, str] = {}
        results: list[dict[str, object]] = []
        for run in doc.get("runs", []):
            for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
                rules[rule.get("id", "")] = rule.get("shortDescription", {}).get("text", "")
            for result in run.get("results", []):
                rule_id = result.get("ruleId", "")
                location = None
                for loc in result.get("locations", []):
                    region = loc.get("physicalLocation", {}).get("region", {})
                    location = {
                        "file": loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "?"),
                        "line": region.get("startLine", 0),
                    }
                    break
                results.append(
                    {
                        "rule": rule_id,
                        "rule_name": rules.get(rule_id, rule_id),
                        "location": location or {},
                        "message": result.get("message", {}).get("text", "")[:400],
                    }
                )

        return ToolResult(
            status="ok",
            summary=f"{len(results)} CodeQL findings",
            fields={"findings": len(results), "top_rules": [r["rule"] for r in results[:8]]},
            next_actions=["symbol.fetch on top finding", "fuzz.build_harness on reachable sink"],
        )

    def _outcome(self, outcome: object, *, summary: str, artifacts: list[dict[str, str]] | None = None) -> ToolResult:
        status = "ok" if getattr(outcome, "returncode", None) == 0 else "error"
        return ToolResult(
            status=status,
            summary=summary if status == "ok" else (getattr(outcome, "stderr", "") or summary)[:500],
            artifacts=artifacts or [],
            recovery_hint="check build command and language support" if status == "error" else "",
            exit_code=getattr(outcome, "returncode", None),
        )
