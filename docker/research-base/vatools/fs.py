"""vatools.fs: workspace-confined file helpers."""

from __future__ import annotations

from pathlib import Path

WORKSPACE_ROOT = Path("/workspace")


def _confine(relative: str) -> Path:
    target = (WORKSPACE_ROOT / relative).resolve()
    if not target.is_relative_to(WORKSPACE_ROOT):
        raise ValueError(f"path escapes workspace: {relative!r}")
    return target


def read(relative: str, offset: int = 0, limit: int = 4000) -> str:
    path = _confine(relative)
    data = path.read_bytes()[offset : offset + limit]
    return data.decode("utf-8", errors="replace")


def write(relative: str, content: str) -> str:
    path = _confine(relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return str(path)
