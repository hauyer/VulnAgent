"""memory adapter (knowledge domain, primary; WP5).

Real recall / record over EpisodicMemory:

  * ``recall``  — search scoped by target snapshot / CWE / function /
    tool keys; returns active leads only, clearly marked as suggestions.
  * ``record``  — write a confirmed/falsified entry (the caller must state
    the evidence basis); requires evidence refs for falsified hypotheses
    (plan: only write after replay/source evidence supports it).
  * ``withdraw``— mark a wrong entry withdrawn and optionally file its
    replacement; original is preserved for audit.

The adapter is honest: it reports ``available=True`` only when a real
EpisodicMemory database is reachable.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vulnagent.knowledge.episodic import EpisodicMemory, KINDS

from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner

RECALL_ACTIONS = {"recall", "search", "query"}
RECORD_ACTIONS = {"record", "add", "store"}
WITHDRAW_ACTIONS = {"withdraw", "revoke", "retract"}
KNOWN_ACTIONS = RECALL_ACTIONS | RECORD_ACTIONS | WITHDRAW_ACTIONS


class MemoryAdapter:
    """Episodic-memory recall / record / withdraw (Librarian-backed)."""

    name = "memory"
    domain = "knowledge"
    version = "sqlite+fts5"

    def __init__(
        self,
        db_path: Path | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.runner = runner or default_runner
        self._db_path = db_path or Path("episodic.db")
        self._memory: EpisodicMemory | None = None

    def _ensure(self) -> EpisodicMemory:
        if self._memory is None:
            self._memory = EpisodicMemory(self._db_path)
        return self._memory

    async def available(self) -> ToolAvailability:
        try:
            memory = self._ensure()
            memory.count()
            return ToolAvailability(
                name=self.name,
                available=True,
                reason="episodic memory reachable (scope-aware recall)",
                version=self.version,
            )
        except Exception as exc:  # noqa: BLE001 - honest availability
            return ToolAvailability(
                name=self.name,
                available=False,
                reason=f"episodic memory unavailable: {exc}",
                version=self.version,
            )

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action.lower()
        if action not in KNOWN_ACTIONS:
            return ToolResult(
                status="error",
                summary=f"unknown memory action {request.action!r}",
                recovery_hint=f"use one of {sorted(KNOWN_ACTIONS)}",
            )
        params = request.params or {}
        try:
            memory = self._ensure()
            if action in RECALL_ACTIONS:
                return self._recall(memory, params)
            if action in RECORD_ACTIONS:
                return self._record(memory, params)
            return self._withdraw(memory, params)
        except Exception as exc:  # noqa: BLE001 - normalized at the boundary
            return ToolResult(
                status="error",
                summary=f"memory adapter failed: {exc}",
                recovery_hint="check db path and payload fields",
            )

    # ------------------------------------------------------------------ #
    def _recall(self, memory: EpisodicMemory, params: dict[str, Any]) -> ToolResult:
        query = str(params.get("query") or params.get("q") or "")
        if not query.strip():
            return ToolResult(
                status="error",
                summary="recall requires a non-empty query",
                recovery_hint="pass query=<terms>",
            )
        scope = params.get("scope") or {}
        episodes = memory.search(
            query,
            kind=params.get("kind"),
            top_k=int(params.get("top_k", 5)),
            scope=scope,
        )
        hits = [
            {
                "id": e.id,
                "kind": e.kind,
                "summary": e.summary,
                "evidence_refs": e.evidence_refs,
                "scope": e.scope,
                "status": e.status,
            }
            for e in episodes
        ]
        return ToolResult(
            status="ok",
            summary=(
                f"{len(hits)} memory lead(s) for {query!r} "
                "(suggestions to re-verify, never conclusions)"
            ),
            fields={"hits": hits},
            next_actions=["verify any lead against current source before use"],
        )

    def _record(self, memory: EpisodicMemory, params: dict[str, Any]) -> ToolResult:
        kind = str(params.get("kind") or "")
        if kind not in KINDS:
            return ToolResult(
                status="error",
                summary=f"kind must be one of {KINDS}",
                recovery_hint="pass kind=<one of KINDS>",
            )
        summary = str(params.get("summary") or "")
        if not summary.strip():
            return ToolResult(
                status="error",
                summary="record requires a non-empty summary",
                recovery_hint="pass summary=<what was learned>",
            )
        # WP5 honesty: falsified hypotheses must cite their evidence.
        if kind == "falsified_hypothesis" and not params.get("evidence_refs"):
            return ToolResult(
                status="error",
                summary="falsified_hypothesis requires evidence_refs",
                recovery_hint=(
                    "attach the replay/build/contrast evidence refs that "
                    "support the falsification"
                ),
            )
        episode_id = memory.add(
            kind=kind,
            summary=summary,
            detail=str(params.get("detail") or ""),
            task_id=str(params.get("task_id") or ""),
            evidence_refs=list(params.get("evidence_refs") or []),
            scope=dict(params.get("scope") or {}),
            source_id=str(params.get("source_id") or ""),
        )
        return ToolResult(
            status="ok",
            summary=f"memory entry #{episode_id} recorded ({kind})",
            fields={"episode_id": episode_id},
        )

    def _withdraw(self, memory: EpisodicMemory, params: dict[str, Any]) -> ToolResult:
        episode_id = int(params.get("episode_id") or -1)
        episode = memory.get(episode_id)
        if episode is None:
            return ToolResult(
                status="error",
                summary=f"no episode #{episode_id}",
                recovery_hint="pass a real episode_id from recall/history",
            )
        replacement = memory.withdraw(
            episode_id,
            reason=str(params.get("reason") or ""),
            replacement_kind=str(params.get("replacement_kind") or ""),
            replacement_summary=params.get("replacement_summary"),
            replacement_detail=str(params.get("replacement_detail") or ""),
        )
        return ToolResult(
            status="ok",
            summary=(
                f"episode #{episode_id} withdrawn"
                + (f"; replacement #{replacement} filed" if replacement else "")
            ),
            fields={"withdrawn_id": episode_id, "replacement_id": replacement},
        )


__all__ = ["MemoryAdapter"]
