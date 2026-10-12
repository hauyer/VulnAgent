"""Research harness: agent-computer interface for the 0day-capability track.

The harness gives the AI a persistent, guarded execution environment
(container + nsjail + kill-switch in development; remote runner in
evaluation; local subprocess as teaching-safe fallback) instead of a
fixed set of function calls. See the V0.7 development plan, section 7.
"""

from __future__ import annotations

from .aci import AciGuard
from .audit import AuditLedger
from .backend import KernelBackend, KernelObservation
from .images import ImageSpec, RESEARCH_BASE
from .kernel import KernelError, ResearchKernel
from .session import KernelSession
from .snapshot import SnapshotError, SnapshotStore
from .watcher import EvidenceWatcher
from .workspace import Workspace, WorkspaceError

__all__ = [
    "AciGuard",
    "AuditLedger",
    "EvidenceWatcher",
    "ImageSpec",
    "KernelBackend",
    "KernelError",
    "KernelObservation",
    "KernelSession",
    "RESEARCH_BASE",
    "ResearchKernel",
    "SnapshotError",
    "SnapshotStore",
    "Workspace",
    "WorkspaceError",
]
