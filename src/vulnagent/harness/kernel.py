"""ResearchKernel: the host-side facade of the research harness.

This is the ONLY class the research agents touch (section 7.2). It owns
session lifecycle, workspace confinement, snapshots, evidence watching,
audit and budget accounting, and delegates execution to a transport
backend (WSL/Docker in development, remote runner in evaluation, local
subprocess as the teaching-safe fallback).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..contracts.research import Budget
from ..tools.inventory import TargetProfile
from .aci import AciGuard
from .audit import AuditLedger
from .backend import KernelBackend, KernelObservation
from .images import RESEARCH_BASE, ImageSpec
from .session import KernelSession
from .snapshot import SnapshotStore
from .watcher import EvidenceWatcher
from .workspace import Workspace


class KernelError(RuntimeError):
    """Raised when a kernel operation is invalid or unclosed."""


class ResearchKernel:
    """Host-side facade (section 7.2)."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        snapshots_root: Path,
        backend: KernelBackend | None = None,
        image: ImageSpec = RESEARCH_BASE,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.snapshots_root = Path(snapshots_root).resolve()
        self.backend = backend
        self.image = image
        self.guard = AciGuard(network_allowed=False)
        self._sessions: dict[str, KernelSession] = {}
        self._open_count = 0

    async def open(
        self,
        task_id: str,
        profile: TargetProfile,
        budget: Budget | None = None,
    ) -> KernelSession:
        """Provision a workspace and (when a backend exists) a kernel."""
        workspace = Workspace(self.workspace_root, task_id).ensure()
        snapshots = SnapshotStore(self.snapshots_root)
        audit = AuditLedger(workspace.base / "audit.jsonl")
        session_id = f"{task_id}-{self._open_count:03d}"
        self._open_count += 1

        handle = ""
        if self.backend is not None:
            handle = await self.backend.start(task_id, str(self.workspace_root), self.image.name)
        else:
            # No backend configured: the kernel is headless (planning only).
            pass

        session = KernelSession(
            session_id=session_id,
            task_id=task_id,
            workspace=workspace,
            budget=budget or Budget(),
            backend=self.backend,
            audit=audit,
        )
        audit.record(
            session_id=session_id,
            op="session.open",
            detail={
                "task_id": task_id,
                "profile": profile.model_dump(),
                "backend_handle": handle or None,
                "image": f"{self.image.name}:{self.image.tag}",
            },
        )
        self._sessions[session_id] = session
        return session

    def session(self, session_id: str) -> KernelSession:
        try:
            return self._sessions[session_id]
        except KeyError as exc:
            raise KernelError(f"unknown session: {session_id}") from exc

    def _require_backend(self, session: KernelSession) -> KernelBackend:
        if session.backend is None:
            raise KernelError("no backend configured for this kernel")
        return session.backend

    async def exec_python(
        self,
        session: KernelSession,
        code: str,
        timeout: float = 120.0,
    ) -> KernelObservation:
        session.bump_kernel_actions()
        obs = await self._require_backend(session).exec_python(code, timeout)
        session.audit.record(
            session_id=session.session_id,
            op="exec.python",
            detail={"status": obs.status, "code_chars": len(code)},
        )
        return obs

    async def exec_shell(
        self,
        session: KernelSession,
        command: str,
        timeout: float = 300.0,
        cwd: str = ".",
        network: bool = False,
    ) -> KernelObservation:
        session.bump_kernel_actions()
        decision = self.guard.vet(command)
        if not decision.allowed:
            return KernelObservation(
                status="error",
                stderr=decision.reason,
                killed_by_policy=True,
                metadata={"guardrail": decision.recovery_hint},
            )
        obs = await self._require_backend(session).exec_shell(
            command, timeout, str(session.workspace.resolve(cwd))
        )
        session.audit.record(
            session_id=session.session_id,
            op="exec.shell",
            detail={"status": obs.status, "command_chars": len(command)},
        )
        return obs

    async def fs_read(
        self,
        session: KernelSession,
        relative: str,
        offset: int = 0,
        limit: int = 4000,
    ) -> str:
        return session.workspace.read(relative, offset=offset, limit=limit)

    async def fs_write(self, session: KernelSession, relative: str, content: str) -> Path:
        return session.workspace.write(relative, content)

    async def fs_list(self, session: KernelSession, relative: str) -> list[str]:
        return session.workspace.list_dir(relative)

    async def fs_grep(
        self, session: KernelSession, pattern: str, glob: str | None = None
    ) -> list[dict[str, Any]]:
        return session.workspace.grep(pattern, glob=glob)

    async def snapshot(self, session: KernelSession, label: str) -> str:
        store = SnapshotStore(self.snapshots_root)
        snap_id = store.create(session.workspace.base, label)
        session.audit.record(
            session_id=session.session_id,
            op="snapshot.create",
            detail={"snapshot_id": snap_id, "label": label},
        )
        return snap_id

    async def restore(self, session: KernelSession, snapshot_id: str) -> None:
        store = SnapshotStore(self.snapshots_root)
        store.restore(snapshot_id, session.workspace.base)
        session.audit.record(
            session_id=session.session_id,
            op="snapshot.restore",
            detail={"snapshot_id": snapshot_id},
        )

    async def scan_evidence(self, session: KernelSession) -> list[dict[str, str]]:
        """Run the Evidence Watcher over this task's artifacts directory."""
        watcher = EvidenceWatcher(session.workspace.base / "artifacts")
        return watcher.scan()

    async def checkpoint(self, session: KernelSession) -> dict[str, Any]:
        """Persist journal + audit + workspace snapshot for long-run resume."""
        snap_id = await self.snapshot(session, "checkpoint")
        return {
            "session_id": session.session_id,
            "task_id": session.task_id,
            "workspace_snapshot": snap_id,
            "kernel_actions": session.kernel_actions(),
            "audit_path": str(session.workspace.base / "audit.jsonl"),
        }

    async def close(self, session: KernelSession, reason: str = "done") -> None:
        if session.backend is not None:
            try:
                await session.backend.close(reason)
            except NotImplementedError:
                pass
        session.close(reason)
