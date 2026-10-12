"""Workspace layout, safe file access and event ledger (section 7.4).

One task owns one workspace directory with a fixed layout:

    <root>/<task_id>/
      target/ build/ harness/ corpus/ seeds/ dict/
      artifacts/{crashes,sanitizer,coverage,traces,notes}/
      profile.yaml  meta.jsonl

All host-side file access is confined to the workspace root; path
traversal outside it is rejected.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from datetime import datetime, timezone

from .process import run_guarded

_SUBDIRS: tuple[str, ...] = (
    "target",
    "build",
    "harness",
    "corpus",
    "seeds",
    "dict",
    "artifacts/crashes",
    "artifacts/sanitizer",
    "artifacts/coverage",
    "artifacts/traces",
    "artifacts/notes",
)


class WorkspaceError(ValueError):
    """Raised on path confinement or layout violations."""


class Workspace:
    """Filesystem contract for one research task."""

    def __init__(self, root: Path, task_id: str) -> None:
        self.root = Path(root).resolve()
        self.task_id = task_id
        self.base = self.root / task_id
        self.meta_path = self.base / "meta.jsonl"

    def ensure(self) -> "Workspace":
        """Create the full layout (idempotent)."""
        for sub in _SUBDIRS:
            (self.base / sub).mkdir(parents=True, exist_ok=True)
        if not self.meta_path.is_file():
            self.meta_path.write_text("", encoding="utf-8")
        return self

    def resolve(self, relative: str) -> Path:
        """Resolve a workspace-relative path and enforce confinement."""
        candidate = (self.base / relative).resolve()
        if not candidate.is_relative_to(self.base):
            raise WorkspaceError(
                f"path escapes workspace: {relative!r}"
            )
        return candidate

    def read(self, relative: str, offset: int = 0, limit: int = 4000) -> str:
        """Read a workspace file (byte-offset window for large payloads)."""
        path = self.resolve(relative)
        if not path.is_file():
            raise WorkspaceError(f"not a file: {relative}")
        data = path.read_bytes()
        window = data[offset : offset + limit]
        return window.decode("utf-8", errors="replace")

    def write(self, relative: str, content: str) -> Path:
        """Write a workspace file and record the event."""
        path = self.resolve(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self._record({"op": "write", "path": relative, "bytes": len(content.encode("utf-8"))})
        return path

    def list_dir(self, relative: str) -> list[str]:
        path = self.resolve(relative)
        if not path.is_dir():
            raise WorkspaceError(f"not a directory: {relative}")
        return sorted(p.name for p in path.iterdir())

    def grep(self, pattern: str, glob: str | None = None) -> list[dict[str, Any]]:
        """Line-oriented regex search under the workspace."""
        regex = re.compile(pattern)
        hits: list[dict[str, Any]] = []
        targets = (
            list(self.base.glob(glob)) if glob else sorted(self.base.rglob("*"))
        )
        for path in targets:
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                if regex.search(line):
                    hits.append(
                        {
                            "path": path.relative_to(self.base).as_posix(),
                            "line": lineno,
                            "text": line[:400],
                        }
                    )
        return hits

    def _record(self, event: dict[str, Any]) -> None:
        stamp = datetime.now(timezone.utc).isoformat()
        self.meta_path.open("a", encoding="utf-8").write(
            json.dumps({"ts": stamp, **event}, ensure_ascii=False) + "\n"
        )

    async def shell(self, command: str, *, timeout_s: float) -> Any:
        """Run a guarded shell command with cwd = workspace base."""
        return await run_guarded(
            ["sh", "-c", command],
            timeout_s=timeout_s,
            cwd=self.base,
        )
