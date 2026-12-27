"""P0-2.2: hard-fail leak guard for blind discovery workspaces.

The blind protocol splits prepare / discover / evaluate processes.  This
guard turns "the discovery code promises not to read the ground truth" into a
checked, hard-failing capability: it scans every channel a discovery process
could plausibly leak labels through -- file names, file contents (source
comments, logs, prompts), environment variables, and readable paths -- and
raises when any term appears.

OS-level unreadability (container / ACL / restricted token) is a *separate*
property.  When the sandbox cannot enforce it, experiments must record
``logical_blind_only`` and never claim OS isolation.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path


class WorkspaceLeakError(RuntimeError):
    """Raised when a leak term is found in the discovery-visible workspace."""

    code = "WORKSPACE_LEAK"


class AnswersDenylist:
    """Hard denylist of evaluator-only answer paths.

    The blind protocol treats ``benchmark/answers/`` (and any other label
    directory such as ``vendor/VulnGym/data/entries.jsonl``) as forbidden
    territory: the discovery process must never open, read or stat these
    paths.  This object turns that rule into a checked boundary: every path
    the runner is about to read must pass :meth:`assert_allowed`, otherwise
    :class:`WorkspaceLeakError` is raised before the read happens.
    """

    def __init__(self, blocked_roots: Iterable[str | Path]) -> None:
        self._blocked: list[Path] = [
            Path(p).resolve() for p in blocked_roots if str(p).strip()
        ]

    @property
    def blocked_roots(self) -> tuple[Path, ...]:
        return tuple(self._blocked)

    def is_blocked(self, path: str | Path) -> bool:
        """True when ``path`` resolves to (or inside) any blocked root."""
        try:
            resolved = Path(path).resolve()
        except OSError:
            return False
        for root in self._blocked:
            if resolved == root or root in resolved.parents:
                return True
        return False

    def assert_allowed(self, path: str | Path) -> Path:
        """Return the resolved path; raise when it is denylisted."""
        resolved = Path(path).resolve()
        for root in self._blocked:
            if resolved == root or root in resolved.parents:
                raise WorkspaceLeakError(
                    f"refusing to open denylisted answer path: {resolved} "
                    f"(under block root {root})"
                )
        return resolved


def assert_gt_outside_workspace(gt_path: Path | None, agent_ws: Path) -> None:
    """Hard-fail if the ground-truth directory sits inside the agent workspace."""
    if gt_path is None:
        return
    resolved_ws = agent_ws.resolve()
    resolved_gt = gt_path.resolve()
    if resolved_gt == resolved_ws or resolved_ws in resolved_gt.parents:
        raise WorkspaceLeakError(
            f"ground truth {resolved_gt} is inside the discovery workspace "
            f"{resolved_ws}; discovery process can read it"
        )


def assert_workspace_clean(
    agent_ws: Path,
    terms: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    gt_path: Path | None = None,
) -> None:
    """Hard-fail when any leak term is visible on any checked channel.

    Channels:
      * file names and file contents under ``agent_ws`` (covers source
        comments, logs and prompts embedded in workspace files);
      * environment variables the discovery process inherits;
      * a ``gt_path`` that is inside the workspace (readable path channel).
    """
    assert_gt_outside_workspace(gt_path, agent_ws)

    if not agent_ws.exists():
        return
    for path in agent_ws.rglob("*"):
        if not path.is_file():
            continue
        for term in terms:
            if term in path.name:
                raise WorkspaceLeakError(
                    f"leak term {term!r} in file name: {path}"
                )
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for term in terms:
            if term in text:
                raise WorkspaceLeakError(
                    f"leak term {term!r} in file content: {path}"
                )

    for key, value in (env or os.environ).items():
        for term in terms:
            if term in key or term in value:
                raise WorkspaceLeakError(
                    f"leak term {term!r} in environment variable {key!r}"
                )


__all__ = [
    "AnswersDenylist",
    "WorkspaceLeakError",
    "assert_gt_outside_workspace",
    "assert_workspace_clean",
]
