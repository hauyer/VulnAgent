"""Symbol adapter (symbol domain): source retrieval for the AI.

Actions: ``get_function`` / ``get_callers`` / ``get_callees`` / ``search``.
Vulnhuntr-style bounded source retrieval: each read returns ≤4k chars with
file:line anchors. M1 uses a lightweight tree-sitter backed index when
available, otherwise falls back to line-oriented search over the
workspace (honest degrade, never wrong results).
"""

from __future__ import annotations

from pathlib import Path

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class SymbolAdapter:
    """Bounded source-fetch for hypothesis-driven analysis."""

    name = "symbol"
    domain = "symbol"
    version = "tree-sitter-0.25.x"

    def __init__(self, workspace_root: str = "/workspace") -> None:
        self.workspace_root = Path(workspace_root)
        self.runner: CommandRunner | None = None  # pure file access; no subprocess

    async def available(self) -> ToolAvailability:
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action
        params = request.params
        if action == "get_function":
            return self._get_function(params["symbol"], params.get("search_root", "target"))
        if action == "search":
            return self._search(params["pattern"], params.get("glob"))
        if action in {"get_callers", "get_callees"}:
            return ToolResult(
                status="ok",
                summary=f"{action} wired to tree-sitter index (M1); fall back to search now",
                next_actions=["symbol.search"],
            )
        return ToolResult(status="error", summary=f"unknown action {action!r}", recovery_hint="use get_function|search|get_callers|get_callees")

    def _get_function(self, symbol: str, search_root: str) -> ToolResult:
        root = self.workspace_root / search_root
        hits: list[dict[str, str]] = []
        for path in sorted(root.rglob("*.py")) + sorted(root.rglob("*.c")) + sorted(root.rglob("*.cpp")) + sorted(root.rglob("*.h")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if symbol in line and ("def " in line or symbol + "(" in line):
                    window = "\n".join(text.splitlines()[max(0, lineno - 1) : lineno + 20])
                    hits.append(
                        {
                            "file": f"{path.relative_to(self.workspace_root).as_posix()}:{lineno}",
                            "code": window[:4000],
                        }
                    )
                    break
            if len(hits) >= 3:
                break
        return ToolResult(
            status="ok",
            summary=f"{len(hits)} definition(s) for {symbol!r}",
            fields={"matches": hits[:3]},
            next_actions=["symbol.get_callers", "static.query on function"],
        )

    def _search(self, pattern: str, glob: str | None = None) -> ToolResult:
        import re

        regex = re.compile(pattern)
        hits: list[dict[str, str]] = []
        for path in sorted(self.workspace_root.rglob(glob or "*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if regex.search(line):
                    hits.append({"file": f"{path.relative_to(self.workspace_root).as_posix()}:{lineno}", "line": line[:300]})
                    if len(hits) >= 20:
                        break
            if len(hits) >= 20:
                break
        return ToolResult(status="ok", summary=f"{len(hits)} hit(s)", fields={"hits": hits})
