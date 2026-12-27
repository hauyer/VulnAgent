"""Context engineering for the agent loop (P1-1).

Three techniques from the evolution guide's second mechanism layer:

1. **pointer-style messages** — message bodies carry evidence IDs / paths,
   long content lives in evidence storage;
2. **sub-agent summarization** — verbose tool output is digested into a
   short summary by the producing agent;
3. **compaction fallback** — once the trace exceeds a threshold, old messages
   are collapsed into one high-signal summary (routes, finding counts,
   unresolved verification requests), dropping redundant tool output.

``compact_history`` is the runtime-facing primitive; it returns a bounded
message list whose oldest entries were replaced by a single pointer-style
summary message.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vulnagent.contracts import AgentMessage, AgentMessageType
from vulnagent.utils.ids import new_message_id


@dataclass(frozen=True, slots=True)
class CompactionPolicy:
    """Declared limits for graph-trace compaction."""

    threshold_messages: int = 24
    keep_recent: int = 8
    max_summary_chars: int = 600

    def __post_init__(self) -> None:
        if self.threshold_messages < 1:
            raise ValueError("threshold_messages must be positive")
        if self.keep_recent < 1:
            raise ValueError("keep_recent must be positive")
        if self.max_summary_chars < 1:
            raise ValueError("max_summary_chars must be positive")


def compact_history(
    messages: list[AgentMessage],
    *,
    task_id: str,
    policy: CompactionPolicy | None = None,
) -> list[AgentMessage]:
    """Collapse old trace messages into one summary when over budget.

    The summary keeps only high-signal facts (producers, selected routes,
    candidate counts, verification retry requests); verbose tool output is
    dropped and remains reachable through evidence storage.
    """
    policy = policy or CompactionPolicy()
    if len(messages) <= policy.threshold_messages:
        return messages
    old, kept = messages[:-policy.keep_recent], messages[-policy.keep_recent :]
    summary = _summary_message(old, task_id=task_id, policy=policy)
    return [summary, *kept]


def pointer_message(
    *,
    task_id: str,
    sender: str,
    receiver: str,
    message_type: AgentMessageType,
    payload: dict[str, Any],
    evidence_ids: list[str],
    artifact_paths: list[str] | None = None,
) -> AgentMessage:
    """Build a pointer-style message: bodies carry IDs, content lives outside.

    Long payload values are never embedded; callers persist them to evidence
    storage and pass only the pointers (``evidence_ids`` / ``artifact_paths``).
    """
    merged: dict[str, Any] = dict(payload)
    if artifact_paths:
        merged["artifact_paths"] = list(artifact_paths)
    return AgentMessage(
        message_id=new_message_id(),
        task_id=task_id,
        sender=sender,
        receiver=receiver,
        message_type=message_type,
        payload=merged,
        evidence_ids=list(evidence_ids),
    )


def _summary_message(
    history: list[AgentMessage],
    *,
    task_id: str,
    policy: CompactionPolicy,
) -> AgentMessage:
    producers: set[str] = set()
    routes: list[str] = []
    candidate_messages = 0
    verification_retry_requested = False
    for message in history:
        producers.add(message.sender)
        if message.message_type is AgentMessageType.PLAN:
            routes.extend(message.payload.get("selected_agents", []))
        if message.message_type is AgentMessageType.VULNERABILITY_CANDIDATE:
            candidate_messages += 1
        if message.message_type is AgentMessageType.VERIFICATION_RESULT:
            verification_retry_requested = verification_retry_requested or bool(
                message.payload.get("request_additional_analysis", False)
            )
    summary: dict[str, Any] = {
        "kind": "context_compaction",
        "compacted_message_count": len(history),
        "producers": sorted(producers),
        "selected_agents": routes[:16],
        "candidate_messages": candidate_messages,
        "verification_retry_requested": verification_retry_requested,
        "note": (
            "verbose tool output was dropped; findings and evidence "
            "remain in context and evidence storage"
        ),
    }
    return AgentMessage(
        message_id=new_message_id(),
        task_id=task_id,
        sender="runtime",
        receiver="context",
        message_type=AgentMessageType.EVIDENCE_UPDATE,
        payload=summary,
    )


__all__ = ["CompactionPolicy", "compact_history", "pointer_message"]
