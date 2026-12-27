"""Collaboration contribution statistics: measured, never assumed."""
from __future__ import annotations

from vulnagent.contracts import AnalysisContext, Task, Target, TargetType
from vulnagent.utils.collaboration import (
    collaboration_summary,
    summarize_advisory_records,
)


def test_empty_or_malformed_input_measures_nothing():
    assert summarize_advisory_records(None) is None
    assert summarize_advisory_records([]) is None
    assert summarize_advisory_records("accepted") is None
    assert summarize_advisory_records([None, 3]) is None


def test_accepted_rejected_and_unknown_are_counted_separately():
    summary = summarize_advisory_records([
        {"decision": "accepted", "outcome": "completed"},
        {"decision": "accepted", "outcome": "failed"},
        {"decision": "rejected"},
        {"decision": "unknown"},
        {"decision": "maybe"},
        {},
    ])
    assert summary["suggestion_count"] == 6
    assert summary["accepted_count"] == 2
    assert summary["rejected_count"] == 1
    assert summary["unknown_count"] == 3
    assert summary["decision_coverage"] == 0.5
    assert summary["adoption_rate"] == 2 / 3
    assert summary["accepted_completion_rate"] == 0.5


def test_undecided_records_do_not_become_zero_adoption():
    summary = summarize_advisory_records([{"decision": "unknown"}, {}])
    assert summary["decision_coverage"] == 0.0
    assert summary["adoption_rate"] is None
    assert summary["accepted_completion_rate"] is None


def test_non_dict_records_count_as_unknown_rather_than_disappearing():
    summary = summarize_advisory_records([{"decision": "accepted"}, "oops"])
    assert summary["suggestion_count"] == 2
    assert summary["unknown_count"] == 1
    assert summary["decision_coverage"] == 0.5


def test_decision_json_roundtrip_keeps_the_same_counts():
    import json

    from vulnagent.utils.collaboration import ADVISORY_ACCEPTED, ADVISORY_UNKNOWN

    rows = [
        {"id": "adv-1", "decision": ADVISORY_ACCEPTED, "outcome": "completed"},
        {"id": "adv-2", "decision": ADVISORY_UNKNOWN},
    ]
    assert summarize_advisory_records(rows) == summarize_advisory_records(
        json.loads(json.dumps(rows)))


def test_duplicate_advice_id_counts_once_and_conflict_is_explicit():
    same = summarize_advisory_records([
        {"id": "adv-1", "decision": "accepted", "outcome": "completed"},
        {"id": "adv-1", "decision": "accepted", "outcome": "completed"},
    ])
    assert same["suggestion_count"] == 1
    assert same["accepted_count"] == 1
    assert same["duplicate_count"] == 1
    assert same["conflict_count"] == 0

    conflict = summarize_advisory_records([
        {"id": "adv-1", "decision": "accepted", "outcome": "completed"},
        {"id": "adv-1", "decision": "rejected"},
    ])
    assert conflict["suggestion_count"] == 1
    assert conflict["accepted_count"] == 0
    assert conflict["rejected_count"] == 0
    assert conflict["unknown_count"] == 1
    assert conflict["conflict_ids"] == ["adv-1"]
    assert conflict["adoption_rate"] is None


def test_explanation_only_advice_has_no_adoption_metric():
    summary = summarize_advisory_records([
        {"id": "adv-1", "action": "explain", "decision": "unknown"},
    ])
    assert summary["adoption_rate"] is None
    assert summary["accepted_completion_rate"] is None



def test_inconsistent_review_payload_is_invalid_not_passed():
    from types import SimpleNamespace

    from vulnagent.contracts import AgentMessage, AgentMessageType
    from vulnagent.utils.collaboration import review_identity

    task = SimpleNamespace(task_id="t1", target=SimpleNamespace(target_id="demo"))
    context = SimpleNamespace(
        task=task, findings=[], verifications=[], evidence=[], metadata={},
        messages=[],
    )
    context.messages.append(AgentMessage(
        message_id="m1", task_id="t1", sender="reviewer", receiver="report",
        message_type=AgentMessageType.REVIEW_RESULT,
        payload={
            "review_schema": "review/2",
            "review_identity": review_identity(context),
            "reviewed": 0,
            "review_passed": True,
            "review_notes": [],
            "advisory_notes": [],
            "blocking_count": 1,
            "advisory_count": 0,
            "issues": [{
                "code": "EVIDENCE_MISSING", "severity": "blocking",
                "subject_type": "report", "subject_id": "a", "message": "missing",
                "evidence_ids": [],
            }],
        },
    ))
    assert collaboration_summary(context)["review"]["status"] == "invalid"


def test_consistent_review_payload_still_passes():
    from types import SimpleNamespace

    from vulnagent.contracts import AgentMessage, AgentMessageType
    from vulnagent.utils.collaboration import review_identity

    task = SimpleNamespace(task_id="t1", target=SimpleNamespace(target_id="demo"))
    context = SimpleNamespace(
        task=task, findings=[], verifications=[], evidence=[], metadata={},
        messages=[],
    )
    context.messages.append(AgentMessage(
        message_id="m1", task_id="t1", sender="reviewer", receiver="report",
        message_type=AgentMessageType.REVIEW_RESULT,
        payload={
            "review_schema": "review/2",
            "review_identity": review_identity(context),
            "reviewed": 0,
            "review_passed": True,
            "review_notes": [],
            "advisory_notes": [],
            "blocking_count": 0,
            "advisory_count": 0,
            "issues": [],
        },
    ))
    assert collaboration_summary(context)["review"]["status"] == "passed"


def test_consistent_blocking_review_needs_review_not_invalid():
    from types import SimpleNamespace

    from vulnagent.contracts import AgentMessage, AgentMessageType
    from vulnagent.utils.collaboration import review_identity

    task = SimpleNamespace(task_id="t1", target=SimpleNamespace(target_id="demo"))
    context = SimpleNamespace(
        task=task, findings=[], verifications=[], evidence=[], metadata={},
        messages=[],
    )
    message = "missing evidence: a"
    context.messages.append(AgentMessage(
        message_id="m1", task_id="t1", sender="reviewer", receiver="report",
        message_type=AgentMessageType.REVIEW_RESULT,
        payload={
            "review_schema": "review/2",
            "review_identity": review_identity(context),
            "reviewed": 0,
            "review_passed": False,
            "review_notes": [message],
            "advisory_notes": [],
            "blocking_count": 1,
            "advisory_count": 0,
            "issues": [{
                "code": "EVIDENCE_MISSING", "severity": "blocking",
                "subject_type": "report", "subject_id": "a", "message": message,
                "evidence_ids": [],
            }],
        },
    ))
    assert collaboration_summary(context)["review"]["status"] == "needs_review"


def test_collaboration_summary_only_reports_measured_adoption():
    from vulnagent.contracts import AgentMessage, AgentMessageType

    def make_context(records):
        task = Task(task_id="t1", target=Target(
            target_id="x", path="proj", target_type=TargetType.SOURCE))
        plan = AgentMessage(
            message_id="m1", task_id="t1", sender="planner", receiver="supervisor",
            message_type=AgentMessageType.PLAN,
            payload={"selected_agents": ["plan"], "requested_capabilities": [],
                     "rationale_summary": "plan"},
        )
        context = AnalysisContext(task=task, messages=[plan])
        context.metadata["dispatch_log"] = [
            {"task_id": "t1", "route": "planner", "agent": "plan"},
        ]
        if records is not None:
            context.metadata["advisory_decisions"] = records
        return context

    measured = collaboration_summary(make_context([
        {"decision": "accepted", "outcome": "completed"},
        {"decision": "rejected"},
    ]))
    assert measured["advisories"]["adoption_rate"] == 0.5
    assert measured["plan"]["model_adoption_rate"] == 0.5
    assert measured["review"]["status"] == "not_run"

    unmeasured = collaboration_summary(make_context(None))
    assert unmeasured["advisories"] is None
    assert unmeasured["plan"]["model_adoption_rate"] is None
