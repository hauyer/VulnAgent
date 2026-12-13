"""Public, checkpointable collaboration facts. No routing or verdict authority."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from vulnagent.contracts import AgentMessage, AgentMessageType, AnalysisContext


def review_identity(context: AnalysisContext) -> str:
    """Bind the review to the current business inputs, excluding mutable Task status."""
    execution = context.metadata.get("task_execution") or {}
    digest = hashlib.sha256()
    scope = [context.task.task_id, context.task.target.target_id, execution.get("run_id")]
    digest.update(json.dumps(scope).encode())
    for kind in ("findings", "verifications", "evidence"):
        digest.update(kind.encode())
        for item in getattr(context, kind):
            digest.update(json.dumps(item.model_dump(mode="json"), sort_keys=True).encode())
            digest.update(b"\n")
    return digest.hexdigest()


def _strings(value: Any) -> list[str]:
    return [s[:500] for s in value if isinstance(s, str)] if isinstance(value, list) else []


ADVISORY_ACCEPTED = "accepted"
ADVISORY_REJECTED = "rejected"
ADVISORY_UNKNOWN = "unknown"
_ADVISORY_DECISIONS = frozenset({ADVISORY_ACCEPTED, ADVISORY_REJECTED, ADVISORY_UNKNOWN})
_COMPLETED = frozenset({"completed", "done", "passed"})
_KNOWN_OUTCOMES = frozenset({"completed", "failed"})

QUALITY_ADVICE_SCHEMA = "quality-advice/1"
QUALITY_EVENT_PROPOSAL = "proposal"
QUALITY_EVENT_DECISION = "decision"
QUALITY_EVENT_OUTCOME = "outcome"
_QUALITY_EVENTS = frozenset({
    QUALITY_EVENT_PROPOSAL, QUALITY_EVENT_DECISION, QUALITY_EVENT_OUTCOME,
})
QUALITY_ACTION_DOCUMENT_LIMITATION = "document_review_limitation"
QUALITY_ACTION_REQUIRE_OUTPUT_EVIDENCE = "require_existing_output_evidence"
QUALITY_ACTION_REFRESH_EVIDENCE = "refresh_review_evidence"
QUALITY_ACTION_MANUAL_REVIEW = "submit_manual_review"
_QUALITY_ACTIONS = frozenset({
    QUALITY_ACTION_DOCUMENT_LIMITATION,
    QUALITY_ACTION_REQUIRE_OUTPUT_EVIDENCE,
    QUALITY_ACTION_REFRESH_EVIDENCE,
    QUALITY_ACTION_MANUAL_REVIEW,
})
_QUALITY_OUTCOMES = frozenset({"pending", "completed", "failed", "unknown"})



def summarize_advisory_records(records: Any) -> dict[str, Any] | None:
    """Quantify model advice that a human/agent then accepted or rejected.

    ``None`` when there is nothing recorded: an empty advisory log is NOT
    ``0% adoption``, it is "adoption was not measured".  Records with the same
    stable advice id count once.  Two different decisions for one id are kept
    as an explicit conflict, never resolved by arrival order.  A record whose
    decision is missing or unrecognised counts as ``unknown`` (never accepted),
    and ``adoption_rate`` only covers records with a recorded decision.
    """
    if not isinstance(records, (list, tuple)):
        return None
    rows = [row for row in records if isinstance(row, dict)]
    if not rows:
        return None

    anonymous: list[tuple[str, bool, bool]] = []
    unique: dict[str, tuple[str, bool, bool]] = {}
    conflicts: set[str] = set()
    malformed = len(records) - len(rows)
    duplicate_count = 0
    for row in rows:
        decision = row.get("decision")
        if decision not in _ADVISORY_DECISIONS:
            decision = ADVISORY_UNKNOWN
        outcome = row.get("outcome")
        item = (
            str(decision),
            outcome in _COMPLETED,
            outcome in _KNOWN_OUTCOMES,
        )
        key = row.get("id")
        if type(key) is not str or not key.strip() or key != key.strip():
            anonymous.append(item)
            continue
        if key in unique:
            duplicate_count += 1
            if unique[key] != item:
                conflicts.add(key)
            continue
        unique[key] = item

    accepted = rejected = unknown = 0
    accepted_completed = 0
    accepted_outcome_known = 0
    for decision, completed, outcome_known in [*anonymous, *(
            value for key, value in unique.items() if key not in conflicts)]:
        if decision == ADVISORY_ACCEPTED:
            accepted += 1
            if completed:
                accepted_completed += 1
            if outcome_known:
                accepted_outcome_known += 1
        elif decision == ADVISORY_REJECTED:
            rejected += 1
        else:
            unknown += 1
    unknown += len(conflicts) + malformed
    decided = accepted + rejected
    total = len(anonymous) + len(unique) + malformed
    return {
        "suggestion_count": total,
        "accepted_count": accepted,
        "rejected_count": rejected,
        "unknown_count": unknown,
        "decision_coverage": decided / total if total else None,
        "adoption_rate": accepted / decided if decided else None,
        "accepted_completion_rate": (
            accepted_completed / accepted_outcome_known
            if accepted_outcome_known else None
        ),
        "accepted_outcome_unknown_count": accepted - accepted_outcome_known,
        "completed_count": accepted_completed,
        "duplicate_count": duplicate_count,
        "conflict_count": len(conflicts),
        "conflict_ids": sorted(conflicts),
    }


def quality_advice_id(
    task_id: str,
    action: str,
    subject_id: str,
    evidence_ids: tuple[str, ...] | list[str] = (),
) -> str:
    """Stable id for one bounded quality action.

    A retry of the same proposal reuses this id; a different action, subject or
    evidence set is a different proposal.
    """
    payload = [
        str(task_id),
        str(action),
        str(subject_id),
        sorted({str(item) for item in evidence_ids if str(item).strip()}),
    ]
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return "adv-" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _quality_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"invalid_quality_{field}")
    return value


def _quality_text_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"invalid_quality_{field}")
    result: list[str] = []
    for item in value:
        text = _quality_text(item, field)
        if text not in result:
            result.append(text)
    return result


def _normalise_quality_event(raw: Any, task_id: str) -> dict[str, Any]:
    """Validate one event without trusting a producer-supplied schema version."""
    if not isinstance(raw, dict):
        raise ValueError("quality_event_not_object")
    if raw.get("schema") != QUALITY_ADVICE_SCHEMA:
        raise ValueError("quality_event_schema_mismatch")
    event = _quality_text(raw.get("event"), "event")
    if event not in _QUALITY_EVENTS:
        raise ValueError("unknown_quality_event")
    event_task = _quality_text(raw.get("task_id"), "task")
    if event_task != task_id:
        raise ValueError("quality_event_task_mismatch")
    advice_id = _quality_text(raw.get("id"), "id")
    action = _quality_text(raw.get("action"), "action")
    if action not in _QUALITY_ACTIONS:
        raise ValueError("unknown_quality_action")
    subject_id = _quality_text(raw.get("subject_id"), "subject")
    evidence_ids = _quality_text_list(raw.get("evidence_ids"), "evidence")
    normalised: dict[str, Any] = {
        "schema": QUALITY_ADVICE_SCHEMA,
        "event_id": _quality_text(raw.get("event_id"), "event_id"),
        "event": event,
        "id": advice_id,
        "task_id": event_task,
        "run_id": str(raw.get("run_id") or "")[:200],
        "source_message_id": str(raw.get("source_message_id") or "")[:200],
        "action": action,
        "subject_id": subject_id,
        "evidence_ids": evidence_ids,
    }
    if event == QUALITY_EVENT_DECISION:
        decision = raw.get("decision")
        if decision not in _ADVISORY_DECISIONS:
            raise ValueError("invalid_quality_decision")
        normalised.update(
            decision=str(decision),
            decided_by=_quality_text(raw.get("decided_by"), "decided_by"),
            decision_reason=str(raw.get("decision_reason") or "")[:1000],
        )
    elif event == QUALITY_EVENT_OUTCOME:
        outcome = raw.get("outcome")
        if outcome not in _QUALITY_OUTCOMES:
            raise ValueError("invalid_quality_outcome")
        normalised.update(
            outcome=str(outcome),
            outcome_evidence_ids=_quality_text_list(
                raw.get("outcome_evidence_ids"), "outcome_evidence"),
            outcome_ref=str(raw.get("outcome_ref") or "")[:200],
            outcome_reason=str(raw.get("outcome_reason") or "")[:1000],
        )
    return normalised


def record_quality_advice_events(
    context: AnalysisContext,
    events: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> list[dict[str, Any]]:
    """Append validated advice events, deduplicating by event id.

    A duplicate event id with different content is a conflict, not a
    last-writer-wins update.  The first event is preserved and the conflict is
    recorded separately.
    """
    state = context.metadata.get("quality_advice_events")
    if state is None:
        state = []
        context.metadata["quality_advice_events"] = state
    if not isinstance(state, list):
        context.metadata.setdefault("quality_advice_ingest_errors", []).append(
            "quality_advice_events_not_a_list"
        )
        state = []
        context.metadata["quality_advice_events"] = state
    seen: dict[str, str] = {}
    for item in state:
        if isinstance(item, dict) and isinstance(item.get("event_id"), str):
            seen[item["event_id"]] = json.dumps(item, sort_keys=True, separators=(",", ":"))
    conflicts = context.metadata.setdefault("quality_advice_conflicts", [])
    errors = context.metadata.setdefault("quality_advice_ingest_errors", [])
    appended: list[dict[str, Any]] = []
    for raw in events:
        try:
            event = _normalise_quality_event(raw, context.task.task_id)
        except ValueError as exc:
            if len(errors) < 50:
                errors.append(str(exc))
            continue
        event_id = event["event_id"]
        encoded = json.dumps(event, sort_keys=True, separators=(",", ":"))
        if event_id in seen:
            if seen[event_id] != encoded and len(conflicts) < 50:
                conflicts.append({
                    "id": event["id"],
                    "event_id": event_id,
                    "reason": "same_event_id_different_payload",
                })
            continue
        seen[event_id] = encoded
        state.append(event)
        if len(state) > 2000:
            # Keep the newest events but preserve the old state as a compact
            # pointer record; truncating silently would hide evidence.
            dropped = state[:-2000]
            del state[:-2000]
            context.metadata["quality_advice_truncated_event_count"] = (
                int(context.metadata.get("quality_advice_truncated_event_count", 0))
                + len(dropped)
            )
        appended.append(event)
    return appended


def quality_advice_state(
    events: Any,
    *,
    task_id: str | None = None,
) -> tuple[list[dict[str, Any]], set[str], int]:
    """Reduce append-only advice events to one effective record per advice id.

    Returns ``(records, conflict_ids, invalid_event_count)``.  A decision or
    outcome is never invented from arrival order; two different values for the
    same advice id make that record ``unknown`` and list it as a conflict.
    ``task_id`` lets a summary reject events that leaked in from another task
    instead of merging them into the same advice id.
    """
    if not isinstance(events, (list, tuple)):
        return [], set(), 0
    groups: dict[str, dict[str, list[dict[str, Any]]]] = {}
    invalid = 0
    for raw in events:
        if not isinstance(raw, dict):
            invalid += 1
            continue
        try:
            event = _normalise_quality_event(
                raw, task_id or str(raw.get("task_id") or ""),
            )
        except ValueError:
            invalid += 1
            continue
        groups.setdefault(event["id"], {
            "proposal": [], "decision": [], "outcome": [],
        })[event["event"]].append(event)

    records: list[dict[str, Any]] = []
    conflicts: set[str] = set()
    for advice_id, group in groups.items():
        proposals = group["proposal"]
        if not proposals:
            invalid += len(group["decision"]) + len(group["outcome"])
            continue
        actions = {item["action"] for item in proposals}
        subjects = {item["subject_id"] for item in proposals}
        decisions = {item.get("decision") for item in group["decision"]}
        outcomes = {item.get("outcome") for item in group["outcome"]}
        if len(actions) > 1 or len(subjects) > 1:
            conflicts.add(advice_id)
        if len(decisions) > 1:
            conflicts.add(advice_id)
        if len(outcomes) > 1:
            conflicts.add(advice_id)
        decision = (
            next(iter(decisions))
            if len(decisions) == 1 and advice_id not in conflicts
            else ADVISORY_UNKNOWN
        )
        if len(outcomes) == 1 and advice_id not in conflicts:
            outcome = next(iter(outcomes))
        elif decision == ADVISORY_ACCEPTED:
            outcome = "pending"
        else:
            outcome = ADVISORY_UNKNOWN
        evidence_ids: list[str] = []
        for item in proposals:
            for evidence_id in item["evidence_ids"]:
                if evidence_id not in evidence_ids:
                    evidence_ids.append(evidence_id)
        decision_event = next(
            (item for item in group["decision"] if item.get("decision") == decision),
            {},
        )
        outcome_event = next(
            (item for item in group["outcome"] if item.get("outcome") == outcome),
            {},
        )
        records.append({
            "id": advice_id,
            "action": proposals[0]["action"],
            "subject_id": proposals[0]["subject_id"],
            "evidence_ids": evidence_ids,
            "decision": decision,
            "decided_by": decision_event.get("decided_by", ""),
            "decision_reason": decision_event.get("decision_reason", ""),
            "outcome": outcome,
            "outcome_evidence_ids": list(outcome_event.get("outcome_evidence_ids") or []),
            "outcome_ref": outcome_event.get("outcome_ref", ""),
            "outcome_reason": outcome_event.get("outcome_reason", ""),
            "conflict": advice_id in conflicts,
        })
    return records, conflicts, invalid


def quality_advice_summary(
    events: Any,
    *,
    task_id: str | None = None,
) -> dict[str, Any] | None:
    """Measure advice only when at least one proposal exists."""
    if not isinstance(events, (list, tuple)) or not events:
        return None
    records, conflicts, invalid = quality_advice_state(events, task_id=task_id)
    if not records:
        return None
    advisories = summarize_advisory_records(records)
    return {
        "schema": QUALITY_ADVICE_SCHEMA,
        "event_count": len(events) - invalid,
        "invalid_event_count": invalid,
        "record_count": len(records),
        "records": records,
        "conflict_count": len(conflicts),
        "conflict_ids": sorted(conflicts),
        "pending_count": sum(
            1 for item in records
            if item["decision"] == ADVISORY_ACCEPTED and item["outcome"] == "pending"
        ),
        "advisories": advisories,
    }


def record_quality_advice_messages(
    context: AnalysisContext,
    messages: list[AgentMessage] | tuple[AgentMessage, ...],
) -> list[dict[str, Any]]:
    """Ingest advice payloads from real AgentResult messages, then decide.

    Agents return ``AgentResult`` only; this Pipeline boundary is the single
    writer of the durable event log.  Proposal events become supervisor
    decisions here, while outcome events come from the report consumer.
    """
    events: list[dict[str, Any]] = []
    for message in messages:
        payload = message.payload if isinstance(message.payload, dict) else {}
        for key in (
            "quality_advice_events",
            "quality_advice_proposals",
            "quality_advice_outcomes",
        ):
            value = payload.get(key)
            if isinstance(value, dict):
                events.append(value)
            elif isinstance(value, (list, tuple)):
                events.extend(item for item in value if isinstance(item, dict))
    appended = record_quality_advice_events(context, events)
    appended.extend(apply_supervisor_decisions(context))
    return appended


def apply_supervisor_decisions(context: AnalysisContext) -> list[dict[str, Any]]:
    """Record the bounded supervisor decision for every undecided proposal.

    The supervisor only accepts the fixed quality-action vocabulary.  It does
    not execute external requests, change findings, or mark an accepted advice
    as completed; completion requires a separate consumer outcome.
    """
    state = context.metadata.get("quality_advice_events")
    if not isinstance(state, list):
        return []
    decided = {
        item.get("id") for item in state
        if isinstance(item, dict) and item.get("event") == QUALITY_EVENT_DECISION
    }
    events: list[dict[str, Any]] = []
    for item in state:
        if not isinstance(item, dict):
            continue
        if item.get("event") != QUALITY_EVENT_PROPOSAL:
            continue
        advice_id = item.get("id")
        if not isinstance(advice_id, str) or advice_id in decided:
            continue
        events.append({
            "schema": QUALITY_ADVICE_SCHEMA,
            "event_id": f"{advice_id}:decision:runtime_supervisor",
            "event": QUALITY_EVENT_DECISION,
            "id": advice_id,
            "task_id": context.task.task_id,
            "run_id": str(item.get("run_id") or ""),
            "source_message_id": str(item.get("source_message_id") or ""),
            "action": item.get("action"),
            "subject_id": item.get("subject_id"),
            "evidence_ids": list(item.get("evidence_ids") or []),
            "decision": ADVISORY_ACCEPTED,
            "decided_by": "runtime_supervisor",
            "decision_reason": "bounded_quality_action",
        })
    return record_quality_advice_events(context, events)


def retain_collaboration(context: AnalysisContext, dropped: list[AgentMessage]) -> None:
    """Keep one plan and the last review boundary outside the compacted UI trace."""
    cached = context.metadata.setdefault("collaboration_messages", {})
    for message in dropped:
        if message.task_id != context.task.task_id:
            continue
        if message.message_type is AgentMessageType.PLAN and message.sender == "planner":
            cached["plan"] = message.model_dump(mode="json")
        if (message.message_type is AgentMessageType.REVIEW_RESULT and message.sender == "reviewer"
                or message.message_type is AgentMessageType.REVIEW_REQUEST and message.sender == "supervisor"):
            cached["review"] = message.model_dump(mode="json")


def _review_payload_consistent(
    payload: dict[str, Any],
    *,
    reviewed: int,
) -> bool:
    """Cross-check every review field; contradictory payloads are invalid.

    ``review_passed`` is defined as "no blocking issues", so it cannot be
    accepted on its own: a producer that reports ``review_passed=true`` while
    also shipping a blocking issue is internally inconsistent. Structured
    reviews must agree with their own counts and notes; legacy payloads without
    the structured fields remain readable only when passed/notes agree.
    """

    if type(payload.get("reviewed")) is not int or payload["reviewed"] != reviewed:
        return False
    passed = payload.get("review_passed")
    if type(passed) is not bool:
        return False
    notes = payload.get("review_notes")
    advisories = payload.get("advisory_notes", [])
    if not isinstance(notes, list) or not all(
        isinstance(note, str) for note in notes
    ):
        return False
    if not isinstance(advisories, list) or not all(
        isinstance(note, str) for note in advisories
    ):
        return False

    structured = any(
        key in payload for key in ("issues", "blocking_count", "advisory_count"))
    if not structured:
        # Legacy review without structured issues: passed must still agree with
        # the blocking notes it shipped.
        return passed == (not notes)

    issues = payload.get("issues")
    blocking_count = payload.get("blocking_count")
    advisory_count = payload.get("advisory_count")
    if not isinstance(issues, list):
        return False
    if type(blocking_count) is not int or type(advisory_count) is not int:
        return False
    blocking_messages: list[str] = []
    advisory_messages: list[str] = []
    for item in issues:
        if not isinstance(item, dict):
            return False
        severity = item.get("severity")
        message = item.get("message")
        if severity not in ("blocking", "advisory") or not isinstance(message, str):
            return False
        if severity == "blocking":
            blocking_messages.append(message)
        else:
            advisory_messages.append(message)
    return (
        blocking_messages == notes
        and advisory_messages == advisories
        and blocking_count == len(blocking_messages)
        and advisory_count == len(advisory_messages)
        and passed == (blocking_count == 0)
    )


def collaboration_summary(context: AnalysisContext) -> dict[str, Any]:
    """Project the latest plan and review, even after trace compaction."""
    task_id = context.task.task_id
    routes = context.metadata.get("dispatch_log", [])
    actions = [dict(r) for r in routes if isinstance(r, dict) and r.get("task_id") == task_id]
    actual = [row["route"] for row in actions]
    plan: dict[str, Any] = {}
    review: dict[str, Any] = {"status": "not_run" if actions else "unrecorded"}
    if "reviewer" in actual:
        review["status"] = "unavailable"
    cached = context.metadata.get("collaboration_messages", {})
    earlier = [AgentMessage.model_validate(cached[k]) for k in ("plan", "review") if k in cached]
    for message in [*earlier, *context.messages]:
        if message.task_id != task_id:
            continue
        payload = message.payload
        if message.message_type is AgentMessageType.PLAN and message.sender == "planner":
            meta = payload.get("metadata")
            advice = meta.get("llm_advisory") if isinstance(meta, dict) else None
            advice = advice if isinstance(advice, dict) else {}
            requested = _strings(payload.get("selected_agents"))
            plan = {
                "message_id": message.message_id,
                "requested": requested,
                "capabilities": _strings(payload.get("requested_capabilities")),
                "rationale": str(payload.get("rationale_summary") or "")[:500],
                "advisory_status": str(advice.get("status") or "not_recorded")[:80],
                "advisory_use": "explanation_only" if advice.get("used") is True else "not_used",
                "risk_focus": _strings(advice.get("risk_focus")),
                "model_adoption_rate": None,
            }
        if message.message_type is AgentMessageType.REVIEW_REQUEST and message.sender == "supervisor":
            review = {"status": "unavailable"}
        if (message.message_type is AgentMessageType.REVIEW_RESULT
                and message.sender == "reviewer" and message.receiver == "report"):
            notes = _strings(payload.get("review_notes"))
            current = payload.get("review_identity") == review_identity(context)
            valid = _review_payload_consistent(
                payload, reviewed=len(context.findings))
            status = (
                "stale" if not current
                else "invalid" if not valid
                else "passed" if payload.get("review_passed") is True
                else "needs_review"
            )
            issues = payload.get("issues")
            review = {
                "status": status,
                "message_id": message.message_id, "reviewed": payload.get("reviewed"),
                "notes": notes, "advisories": _strings(payload.get("advisory_notes")),
                "evidence_ids": list(message.evidence_ids),
                "review_identity": payload.get("review_identity"),
                "issue_count": len(issues) if isinstance(issues, list) else None,
                "blocking_count": payload.get("blocking_count"),
                "advisory_count": payload.get("advisory_count"),
            }
    if plan and actions:
        requested = plan["requested"]
        # Planner uses agent instance names. Dispatch records carry the route and the instance.
        visited = set(actual) | {row.get("agent") for row in actions}
        plan["not_dispatched"] = [name for name in requested if name not in visited]
        plan["additional_routes"] = list(dict.fromkeys(
            row["route"] for row in actions if row["route"] != "planner"
            and row.get("agent") not in requested and row["route"] not in requested
        ))
    plan_advisories = summarize_advisory_records(
        context.metadata.get("advisory_decisions")
    )
    quality_advice = quality_advice_summary(
        context.metadata.get("quality_advice_events"),
        task_id=context.task.task_id,
    )
    advisories = plan_advisories
    if quality_advice is not None:
        advisories = quality_advice["advisories"]
    if plan and plan_advisories is not None:
        # Planner adoption belongs to planner advisory records only; reviewer
        # quality-advice decisions must not turn an unused plan model into 1.0.
        plan["model_adoption_rate"] = plan_advisories["adoption_rate"]
    return {
        "schema": "collaboration/1",
        "plan": plan,
        "dispatches": actions,
        "review": review,
        "advisories": advisories,
        "quality_advice": quality_advice,
    }
