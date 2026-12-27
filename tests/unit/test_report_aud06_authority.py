"""AUD-06: report truth for verification history, model disclosure, severity.

Part A -- the report must not lose verdicts or promote discovery status:

* ``verifications_by_finding`` keeps the NEWEST ``VerificationResult`` per
  finding and records the earlier verdicts in ``superseded_by``;
* ``verification_count`` counts distinct findings, while
  ``verification_entry_count`` keeps the raw append-only history;
* a finding without a ``VerificationResult`` is reported as ``unverified`` with
  ``status_authority="discovery"`` -- never the discovery-side status.

Part B -- the course requires model version / parameters / call mode.  Values
are projected from durable facts (model-call Evidence, Task metadata, a
read-only Settings projection); missing values stay ``null`` and are listed in
``limitations.model_info_incomplete``.  Credential-shaped strings must never
reach any report surface.

Part C -- summary severity comes from the verification-bound
``severity_assessment``; unverified findings land in their own bucket.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import generate_report


def _task(tmp_path: Path, metadata: dict | None = None) -> Task:
    return Task(
        task_id="t-aud06",
        target=Target(
            target_id="libx", path=str(tmp_path), target_type=TargetType.SOURCE,
            language="c",
        ),
        metadata=metadata or {},
    )


def _finding(vid: str = "f1", *, severity: str = "MEDIUM") -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=vid, task_id="t-aud06", title=f"finding {vid}",
        vulnerability_type="CWE-787", cwe_id="CWE-787", description="h",
        target_id="libx", source_agent="audit", confidence=0.5,
        severity=severity, metadata={},
    )


def _verification(
    vid: str, status: VulnerabilityStatus, *, rationale: str,
    evidence_ids: list[str] | None = None,
) -> VerificationResult:
    return VerificationResult(
        vulnerability_id=vid, task_id="t-aud06", status=status, confidence=0.8,
        rationale=rationale, evidence_ids=evidence_ids or [], metadata={},
    )


def _model_call_evidence(
    call_id: str, *, fields: dict | None = None,
    stage: str = "model_call", purpose: str = "planner_prompt",
) -> Evidence:
    data = {
        "stage": stage,
        "call_id": call_id,
        "provider": "deepseek",
        "model": "deepseek-chat",
        "purpose": purpose,
    }
    data.update(fields or {})
    return Evidence(
        evidence_id=f"ev-{call_id}-{stage}",
        task_id="t-aud06",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="llm.agent_observability",
        description="model call record",
        data=data,
        reliability=0.8,
        created_by="llm.agent_observability",
    )


# ---------------------------------------------------------------------------
# Part A
# ---------------------------------------------------------------------------


def test_latest_verification_wins_and_superseded_is_preserved() -> None:
    finding = _finding()
    # Append-only history: CONFIRMED happened first, UNCERTAIN is the newest.
    history = [
        _verification("f1", VulnerabilityStatus.CONFIRMED, rationale="replay ok"),
        _verification("f1", VulnerabilityStatus.UNCERTAIN, rationale="replay flaky"),
    ]
    ctx = AnalysisContext(task=Task(
        task_id="t-aud06", target=Target(
            target_id="libx", path="/x", target_type=TargetType.SOURCE),
    ), findings=[finding], verifications=history)
    content = generate_report(ctx)

    row = content["findings"][0]
    assert row["reasoning"]["status"] == "uncertain"
    assert row["status_authority"] == "verification"
    assert [item["status"] for item in row["superseded_by"]] == ["confirmed"]
    assert row["superseded_by"][0]["rationale"] == "replay ok"

    summary = content["summary"]
    assert summary["verification_count"] == 1
    assert summary["verification_entry_count"] == 2
    assert summary["superseded_verification_count"] == 1


def test_three_verdicts_keep_every_earlier_judgement() -> None:
    finding = _finding()
    history = [
        _verification("f1", VulnerabilityStatus.CONFIRMED, rationale="first"),
        _verification("f1", VulnerabilityStatus.UNCERTAIN, rationale="second"),
        _verification("f1", VulnerabilityStatus.REJECTED, rationale="third"),
    ]
    content = generate_report(AnalysisContext(
        task=Task(task_id="t-aud06", target=Target(
            target_id="libx", path="/x", target_type=TargetType.SOURCE)),
        findings=[finding], verifications=history,
    ))

    row = content["findings"][0]
    assert row["reasoning"]["status"] == "rejected"
    assert [item["status"] for item in row["superseded_by"]] == [
        "confirmed", "uncertain",
    ]
    assert content["summary"]["superseded_verification_count"] == 2


def test_verification_count_is_deduplicated_per_finding() -> None:
    findings = [_finding("f1"), _finding("f2")]
    history = [
        _verification("f1", VulnerabilityStatus.CONFIRMED, rationale="a"),
        _verification("f1", VulnerabilityStatus.CONFIRMED, rationale="b"),
        _verification("f2", VulnerabilityStatus.CONFIRMED, rationale="c"),
    ]
    content = generate_report(AnalysisContext(
        task=Task(task_id="t-aud06", target=Target(
            target_id="libx", path="/x", target_type=TargetType.SOURCE)),
        findings=findings, verifications=history,
    ))

    summary = content["summary"]
    assert summary["verification_count"] == 2      # distinct findings
    assert summary["verification_entry_count"] == 3


def test_discovery_status_is_never_promoted_without_verification() -> None:
    # The discovery side stamped CONFIRMED; nothing independently verified it.
    finding = _finding().model_copy(update={"status": VulnerabilityStatus.CONFIRMED})
    content = generate_report(AnalysisContext(
        task=Task(task_id="t-aud06", target=Target(
            target_id="libx", path="/x", target_type=TargetType.SOURCE)),
        findings=[finding],
    ))

    row = content["findings"][0]
    assert row["reasoning"]["status"] == "unverified"
    assert row["status_authority"] == "discovery"
    assert content["summary"]["findings_by_status"]["unverified"] == 1
    assert content["summary"]["findings_by_status"]["confirmed"] == 0
    assert content["risk_summary"]["counts"]["confirmed"] == 0


# ---------------------------------------------------------------------------
# Part B
# ---------------------------------------------------------------------------


def test_model_info_projects_callsite_parameters_and_tokens(tmp_path: Path) -> None:
    evidence = [
        _model_call_evidence("call-1", stage="model_call_started"),
        _model_call_evidence("call-1", fields={
            "max_output_tokens": 4096,
            "temperature": 0.2,
            "reasoning_effort": "medium",
            "usage": {
                "prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150,
            },
            "run_id": "run-aud06",
            "status": "ok",
        }),
    ]
    content = generate_report(AnalysisContext(
        task=_task(tmp_path), findings=[], evidence=evidence,
    ))

    info = content["model_info"]
    assert info["status"] == "recorded"
    assert info["provider"] == "deepseek"
    assert info["model"] == "deepseek-chat"
    assert info["call_mode"] == "async"      # observability producer = async path
    assert info["sample_count"] == 1         # started + completed = one call
    assert info["max_tokens"] == [
        {"purpose": "planner_prompt", "value": 4096, "calls": 1},
    ]
    assert info["reasoning_effort"] == [
        {"purpose": "planner_prompt", "value": "medium", "calls": 1},
    ]
    assert info["temperature"] == [
        {"purpose": "planner_prompt", "value": 0.2, "calls": 1},
    ]
    assert info["run_id"] == "run-aud06"
    assert info["total_tokens"] == {
        "prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150,
    }
    assert info["base_url"] is not None
    assert info["base_url_source"] == "settings_projection"
    assert content["limitations"]["model_info_incomplete"] == []


def test_model_info_reports_nulls_instead_of_inventing(tmp_path: Path) -> None:
    content = generate_report(AnalysisContext(
        task=_task(tmp_path), findings=[], evidence=[],
    ))

    info = content["model_info"]
    assert info["status"] == "no_model_calls"
    assert info["provider"] is None
    assert info["model"] is None
    assert info["base_url"] is None
    assert info["max_tokens"] == []
    assert info["call_mode"] is None
    assert info["total_tokens"] is None
    assert info["sample_count"] == 0
    assert content["limitations"]["model_info_incomplete"] == [
        "provider", "model", "base_url", "max_tokens", "reasoning_effort",
        "temperature", "call_mode", "run_id", "total_tokens",
    ]


def test_model_info_never_leaks_credential_shaped_values(tmp_path: Path) -> None:
    secret = "sk-aud06SECRET0123456789"
    evidence = [
        _model_call_evidence("call-1", fields={
            "max_output_tokens": 2048, "temperature": 0.0, "run_id": secret,
        }),
        Evidence(
            evidence_id="ev-leak", task_id="t-aud06",
            evidence_type=EvidenceType.TOOL_RESULT, source="test",
            description=f"模型调用使用了 {secret}", data={"api_key": secret},
            reliability=0.5, created_by="test",
        ),
    ]
    task = _task(
        tmp_path, metadata={"api_key": secret, "model_name": "gpt-x"},
    ).model_copy(update={"task_id": "task-430b13e0-c19f-4c54-86e4-d440dd32a051"})
    content = generate_report(AnalysisContext(
        task=task, findings=[], evidence=evidence,
    ))

    serialized = json.dumps(content, ensure_ascii=False)
    assert secret not in serialized
    assert "sk-<redacted>" in serialized
    assert secret not in json.dumps(content["model_info"], ensure_ascii=False)
    assert content["task"]["metadata"]["api_key"] == "sk-<redacted>"
    # The negative lookbehind must not mangle ordinary identifiers: "task-<uuid>"
    # contains the substring "sk-" and used to be redacted as a whole.
    assert content["task"]["task_id"] == "task-430b13e0-c19f-4c54-86e4-d440dd32a051"
    assert content["model_info"]["sources"] == ["ev-call-1-model_call"]
