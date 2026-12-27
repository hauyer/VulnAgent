"""AUD-02: the report's scanner projection and its case-pack counting gate.

This file covers the report-side contracts introduced by the LLM vulnerability
scan path (T6) plus the single-implementation invariant for
``evidence_fingerprint`` (T2).  The existing ``test_report_enrichment.py`` stays
untouched as a regression; every assertion here is additive.

Key rules under test:

* scan-level Evidence is the only producer of ``content["llm_vulnerability_scan"]``;
* a scanner finding is a model-behaviour probe: even a rule-layer ``CONFIRMED``
  with a ``validated`` + ``complete`` case pack is NOT counted unless the
  independent replay sealed BOTH ``fault_reproduced`` and ``fix_validated``;
* a normal (non-scanner) producer with a genuinely complete pack still counts;
* a report without scan Evidence keeps the previous content shape.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import pytest

import vulnagent.report.generator as generator_module
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Target,
    TargetType,
    Task,
    TaskStatus,
    TASK_ORIGIN_LLM_VULNERABILITY,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import MockReportGenerator

SOURCE_ROOT = Path(__file__).parents[2] / "src" / "vulnagent"


def _task(*, execution_profile: str = "v03-source") -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1",
            path="fixture.py",
            target_type=TargetType.SOURCE,
        ),
        status=TaskStatus.COMPLETED,
        metadata={
            "execution_profile": execution_profile,
            "source_commit": "deadbeefcafe",
        },
    )


def _scan_evidence(probe_results: list[dict]) -> Evidence:
    return Evidence(
        evidence_id="scan-evidence",
        task_id="task-1",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="llm_vulnerability_scanner",
        description="durable llm vulnerability scan record",
        data={
            "llm_scan_id": "scan-1",
            "llm_vulnerability_scan": {
                "scan_id": "scan-1",
                "status": "completed",
                "probe_results": probe_results,
            },
        },
        reliability=1.0,
        created_by="llm_vulnerability",
    )


def _scanner_finding(
    *,
    status: VulnerabilityStatus = VulnerabilityStatus.UNCERTAIN,
    evidence_ids: list[str] | None = None,
) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="scan-candidate-1",
        task_id="task-1",
        title="scanner probe candidate",
        vulnerability_type="prompt_probe",
        description="model-behaviour probe, not a course case",
        target_id="target-1",
        source_agent="llm_vulnerability",
        producer=TASK_ORIGIN_LLM_VULNERABILITY,
        confidence=0.4,
        status=status,
        evidence_ids=evidence_ids or [],
        metadata={},
    )


def _artifact_evidence(tmp_path: Path) -> Evidence:
    """A referenced evidence item that passes the case-pack integrity walk."""

    artifact = tmp_path / "independent-run.log"
    artifact.write_text("synthetic independent replay observation\n", encoding="utf-8")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    return Evidence(
        evidence_id="evidence-discovery-1",
        task_id="task-1",
        evidence_type=EvidenceType.CRASH_LOG,
        source="audit",
        description="discovery-side crash log",
        artifact_path=str(artifact),
        data={"run_id": "discovery-run", "artifact_sha256": digest},
        reliability=1.0,
        created_by="audit",
    )


def _complete_case_finding(
    *,
    producer: str | None = None,
) -> VulnerabilityCandidate:
    """A finding whose case pack genuinely reaches every ``ok`` dimension."""

    return VulnerabilityCandidate(
        vulnerability_id="case-1",
        task_id="task-1",
        title="independently reproduced case",
        vulnerability_type="injection",
        description="fixture case",
        target_id="target-1",
        source_agent="audit",
        producer=producer,
        confidence=0.9,
        severity="HIGH",
        status=VulnerabilityStatus.CONFIRMED,
        evidence_ids=["evidence-discovery-1"],
        metadata={
            "severity_assessment": {
                "grade": "high",
                "evidence_based": True,
                "rationale": ["fixture evidence-based assessment"],
                "facts": {},
            },
            "run_id": "discovery-run",
            "root_cause_identity": {"dedup_key": "dedup-1"},
            "upstream_audit": {"match_state": "novelty_externally_confirmed"},
        },
    )


def _complete_verification(
    *,
    vulnerability_id: str = "case-1",
    fault_reproduced: bool | None = True,
    fix_validated: bool | None = True,
) -> VerificationResult:
    record: dict = {}
    if fault_reproduced is not None:
        record["fault_reproduced"] = fault_reproduced
    if fix_validated is not None:
        record["fix_validated"] = fix_validated
    return VerificationResult(
        vulnerability_id=vulnerability_id,
        task_id="task-1",
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.9,
        rationale="independent replay",
        evidence_ids=[],
        metadata={
            "verification_record": {
                **record,
                "root_cause_supported": True,
            },
            "independent_run_id": "verification-run",
            "course_judge_status": "passed",
        },
    )


async def test_scan_evidence_projects_probe_results_and_never_counts_candidates() -> None:
    probe_results = [{"probe_id": "p1"}, {"probe_id": "p2"}, {"probe_id": "p3"}]
    report = await MockReportGenerator().generate(
        ReportRequest(
            task=_task(),
            findings=[_scanner_finding()],
            evidence=[_scan_evidence(probe_results)],
        )
    )

    content = report.content
    assert len(content["llm_vulnerability_scan"]["probe_results"]) == 3
    assert content["llm_vulnerability_scan"]["probe_results"] == probe_results
    assert content["summary"]["case_pack_complete_count"] == 0
    # The scanner candidate keeps its honest discovery status; the report never
    # fabricates a CONFIRMED verdict for a probe.
    assert content["findings"][0]["finding"]["status"] == "uncertain"
    assert content["findings"][0]["authority"] == "llm_probe"


async def test_scanner_confirmed_without_dual_evidence_stays_out_of_case_pack_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Forge a pack that claims it cleared the integrity gate: the point is that
    # the COUNTER itself must still refuse a rule-layer CONFIRMED without the
    # two independent-replay facts.
    monkeypatch.setattr(
        generator_module,
        "_case_pack_block",
        lambda *args, **kwargs: {
            "case_id": "case-1",
            "complete": True,
            "validated": True,
            "validation_problems": [],
            "integrity": None,
            "dimensions": {},
        },
    )
    report = await MockReportGenerator().generate(
        ReportRequest(
            task=_task(),
            findings=[_scanner_finding(status=VulnerabilityStatus.CONFIRMED)],
            verifications=[_complete_verification(
                vulnerability_id="scan-candidate-1",
                fault_reproduced=None, fix_validated=None,
            )],
        )
    )

    row = report.content["findings"][0]
    assert row["case_pack"]["validated"] is True
    assert row["case_pack"]["complete"] is True
    assert row["verification_assessment"]["fault_reproduced"] is None
    assert row["verification_assessment"]["fix_validated"] is None
    assert report.content["summary"]["case_pack_complete_count"] == 0
    assert row["authority"] == "llm_probe"


async def test_scanner_confirmed_with_dual_evidence_is_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        generator_module,
        "_case_pack_block",
        lambda *args, **kwargs: {
            "case_id": "case-1",
            "complete": True,
            "validated": True,
            "validation_problems": [],
            "integrity": None,
            "dimensions": {},
        },
    )
    report = await MockReportGenerator().generate(
        ReportRequest(
            task=_task(),
            findings=[_scanner_finding(status=VulnerabilityStatus.CONFIRMED)],
            verifications=[_complete_verification(vulnerability_id="scan-candidate-1")],
        )
    )

    row = report.content["findings"][0]
    assert row["verification_assessment"]["fault_reproduced"] is True
    assert row["verification_assessment"]["fix_validated"] is True
    assert report.content["summary"]["case_pack_complete_count"] == 1
    assert row["authority"] == "llm_probe"


async def test_normal_producer_complete_case_pack_still_counts(tmp_path: Path) -> None:
    evidence = _artifact_evidence(tmp_path)
    report = await MockReportGenerator().generate(
        ReportRequest(
            task=_task(),
            findings=[_complete_case_finding()],
            evidence=[evidence],
            verifications=[_complete_verification()],
        )
    )

    row = report.content["findings"][0]
    # A genuinely complete pack (not forged): all 12 dimensions must be ok.
    assert row["case_pack"]["validated"] is True
    assert row["case_pack"]["complete"] is True
    assert report.content["summary"]["case_pack_complete_count"] == 1
    assert "authority" not in row


async def test_v03_source_report_has_no_scan_projection_key() -> None:
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(execution_profile="v03-source"), findings=[])
    )
    content = report.content
    assert "llm_vulnerability_scan" not in content
    # Existing mock/limitations semantics are unchanged for a source run.
    assert content["mock"] is False
    assert content["limitations"]["execution_profile"] == "v03-source"

    mock_report = await MockReportGenerator().generate(
        ReportRequest(task=_task(execution_profile="mock"), findings=[])
    )
    assert "llm_vulnerability_scan" not in mock_report.content
    assert mock_report.content["mock"] is True
    assert mock_report.content["limitations"]["execution_profile"] == "mock"


def _function_defs(module: ast.AST, name: str) -> list[ast.AST]:
    return [
        node
        for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == name
    ]


def test_evidence_fingerprint_has_single_implementation_and_is_consumed() -> None:
    """E: exactly one ``def evidence_fingerprint`` exists, and the store calls it."""

    definitions: list[Path] = []
    for path in SOURCE_ROOT.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if _function_defs(tree, "evidence_fingerprint"):
            definitions.append(path)

    assert definitions == [SOURCE_ROOT / "evidence" / "store.py"]

    store = SOURCE_ROOT / "evidence" / "store.py"
    tree = ast.parse(store.read_text(encoding="utf-8"), filename=str(store))
    fingerprint_defs = _function_defs(tree, "_fingerprint")
    assert fingerprint_defs, "_fingerprint wrapper missing from the Evidence store"
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "evidence_fingerprint"
        for node in ast.walk(fingerprint_defs[0])
    ), "the store's _fingerprint must delegate to the one public implementation"
