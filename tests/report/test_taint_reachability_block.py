"""AUD-15 T8: independent taint projection in the structured report.

Hard points:
  * the block exists even when the taint stage is absent (``unavailable``),
    never silently omitted;
  * ``status`` / ``reason`` are copied verbatim, so ``budget_exhausted`` keeps
    its counter reason and stays distinguishable from ``no_path``;
  * the block never touches verdicts, findings or gate projections, and the
    pre-existing ``sink_reachability`` output is byte-for-byte unchanged.
"""

from __future__ import annotations

import json

import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import (
    StructuredReportGenerator,
    _build_sink_reachability_block,
    _build_taint_reachability_block,
)


def _task(task_id: str = "task-t8") -> Task:
    return Task(
        task_id=task_id,
        target=Target(
            target_id="t", path="src/", target_type=TargetType.SOURCE,
        ),
    )


def _stage_ev(stage: str, status: str, **data) -> Evidence:
    return Evidence(
        evidence_id=f"ev-{stage}",
        task_id="task-t8",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description=f"Research {stage}: {status}",
        data={"stage": stage, "status": status, **data},
        reliability=0.8,
        created_by="research.discovery",
    )


def _reachability_ev(
    *, reachable: tuple[str, ...] = ("strcpy", "memcpy"),
    unknown: tuple[str, ...] = ("system",),
) -> Evidence:
    return _stage_ev(
        "reachability", "completed",
        reachable_sinks=list(reachable),
        unknown_sinks=list(unknown),
        truncated=False,
        unattributed_callsites=0,
        scope="bounded_static",
        index_digest="idx-reach",
    )


def _taint_ev(
    status: str,
    *,
    reason: str = "",
    tier_counts: dict[str, int] | None = None,
    path_count: int = 0,
    truncated: bool = False,
) -> Evidence:
    return _stage_ev(
        "taint", status,
        reason=reason,
        tier_counts=dict(tier_counts or {}),
        path_count=path_count,
        truncated=truncated,
        index_digest="idx-1",
        taint_digest="td-1",
        scope="bounded_static_cross_procedure",
        counters={},
        caps={},
        paths_by_callsite={},
    )


def _finding(task: Task, vid: str = "finding-t8") -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=vid,
        task_id=task.task_id,
        title="fixture finding",
        vulnerability_type="out_of_bounds_write",
        description="fixture",
        target_id=task.target.target_id,
        source_agent="source_audit",
        confidence=0.7,
        severity="HIGH",
        evidence_ids=[],
    )


def _verification(task: Task, vid: str) -> VerificationResult:
    return VerificationResult(
        vulnerability_id=vid,
        task_id=task.task_id,
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.8,
        rationale="independent replay",
        evidence_ids=[],
    )


async def _content(evidence: list[Evidence], *, findings=None) -> dict:
    task = _task()
    report = await StructuredReportGenerator().generate(ReportRequest(
        task=task,
        findings=list(findings or []),
        evidence=evidence,
    ))
    return report.content


@pytest.mark.asyncio
async def test_missing_stage_is_explicit_unavailable() -> None:
    content = await _content([_reachability_ev()])

    assert "taint_reachability" in content
    assert content["taint_reachability"] == {
        "status": "unavailable",
        "reason": "no taint evidence in shared context",
    }


@pytest.mark.asyncio
async def test_stage_projection_reads_only_the_frozen_fields() -> None:
    evidence = [
        _reachability_ev(),
        _taint_ev(
            "path_found", reason="", tier_counts={"read": 1, "write": 2},
            path_count=3,
        ),
    ]
    content = await _content(evidence)

    assert content["taint_reachability"] == {
        "status": "path_found",
        "reason": "",
        "truncated": False,
        "path_count": 3,
        "tier_counts": {"read": 1, "write": 2},
        "index_digest": "idx-1",
        "taint_digest": "td-1",
    }


@pytest.mark.asyncio
async def test_budget_exhausted_and_no_path_are_not_folded() -> None:
    no_path_content = await _content([_reachability_ev(), _taint_ev("no_path")])
    budget_content = await _content([
        _reachability_ev(),
        _taint_ev(
            "budget_exhausted",
            reason="taint_budget_exhausted:max_functions",
            truncated=True,
        ),
    ])

    no_path_block = no_path_content["taint_reachability"]
    budget_block = budget_content["taint_reachability"]
    assert no_path_block["status"] == "no_path"
    assert no_path_block["reason"] == ""
    assert budget_block["status"] == "budget_exhausted"
    assert budget_block["reason"] == "taint_budget_exhausted:max_functions"
    assert budget_block["truncated"] is True
    # The report text carries both strings and they never collapse.
    budget_text = json.dumps(budget_content, ensure_ascii=False)
    no_path_text = json.dumps(no_path_content, ensure_ascii=False)
    assert '"budget_exhausted"' in budget_text
    assert "taint_budget_exhausted:max_functions" in budget_text
    assert '"no_path"' in no_path_text
    assert "taint_budget_exhausted" not in no_path_text
    assert budget_block["status"] != no_path_block["status"]
    assert budget_block["reason"] != no_path_block["reason"]


@pytest.mark.asyncio
async def test_taint_stage_does_not_change_verdict_or_findings() -> None:
    task = _task()
    finding = _finding(task)
    verification = _verification(task, finding.vulnerability_id)
    findings = [finding]

    baseline = await StructuredReportGenerator().generate(ReportRequest(
        task=task, findings=findings,
        verifications=[verification], evidence=[_reachability_ev()],
    ))
    with_taint = await StructuredReportGenerator().generate(ReportRequest(
        task=task, findings=findings,
        verifications=[verification],
        evidence=[_reachability_ev(), _taint_ev("path_found", path_count=1,
                                                 tier_counts={"write": 1})],
    ))

    assert len(with_taint.content["findings"]) == len(
        baseline.content["findings"]
    ) == 1
    assert with_taint.content["findings"] == baseline.content["findings"]
    assert (
        with_taint.content["summary"]["findings_by_status"]
        == baseline.content["summary"]["findings_by_status"]
    )
    assert with_taint.content["summary"]["findings_by_status"]["confirmed"] == 1
    assert (
        with_taint.content["findings"][0]["verification"]
        == baseline.content["findings"][0]["verification"]
    )


def test_sink_reachability_block_output_is_unchanged() -> None:
    evidence = [_reachability_ev()]
    expected = {
        "status": "completed",
        "reachable_count": 2,
        "unknown_count": 1,
        "truncated": False,
        "unattributed_callsites": 0,
        "scope": "bounded_static",
        "index_digest": "idx-reach",
        "reachable_unobserved_count": None,
    }
    assert _build_sink_reachability_block(evidence) == expected
    # Adding a taint stage must not perturb the reachability projection.
    assert _build_sink_reachability_block(
        [_reachability_ev(), _taint_ev("path_found", path_count=1)]
    ) == expected
    assert _build_taint_reachability_block([_reachability_ev()]) == {
        "status": "unavailable",
        "reason": "no taint evidence in shared context",
    }
