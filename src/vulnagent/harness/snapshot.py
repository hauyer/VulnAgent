"""Workspace snapshots and restore (section 7.4.2).

Lightweight strategy: workspace files are snapshotted by copying to
``snapshots/<id>/`` before each experiment BUILD; container/checkpoint
levels are layered in later milestones. The local backend uses this class
directly; the WSL/Docker backend replaces the copy with rsync/volume
operations behind the same interface.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
import re
import uuid


class SnapshotError(RuntimeError):
    """Raised when a snapshot or restore cannot be completed."""


_SNAPSHOT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")


class SnapshotStore:
    """Copy-on-demand workspace snapshots under a snapshots root."""

    def __init__(self, snapshots_root: Path) -> None:
        self.root = Path(snapshots_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def create(self, workspace: Path, label: str) -> str:
        """Snapshot ``workspace`` and return a stable snapshot id."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        snapshot_id = f"{stamp}-{label}-{uuid.uuid4().hex[:8]}"
        if not _SNAPSHOT_ID_RE.fullmatch(snapshot_id):
            raise SnapshotError(f"invalid snapshot id: {snapshot_id!r}")
        dest = self.root / snapshot_id
        shutil.copytree(workspace, dest, dirs_exist_ok=False)
        return snapshot_id

    def restore(self, snapshot_id: str, destination: Path) -> None:
        """Restore snapshot contents into ``destination`` (replaces files)."""
        src = self.root / snapshot_id
        if not src.is_dir():
            raise SnapshotError(f"unknown snapshot: {snapshot_id}")
        destination = Path(destination).resolve()
        destination.mkdir(parents=True, exist_ok=True)
        for item in src.iterdir():
            target = destination / item.name
            if target.is_dir():
                shutil.rmtree(target)
            elif target.exists():
                target.unlink()
            shutil.copytree(item, target) if item.is_dir() else shutil.copy2(item, target)
        return None

    def exists(self, snapshot_id: str) -> bool:
        return (self.root / snapshot_id).is_dir()
