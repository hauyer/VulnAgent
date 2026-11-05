"""Stage F3 / F4: report reads shared facts + CasePack validation.

* F3: a task that ends ``failed`` / ``cancelled`` / ``deferred_by_budget``
  produces a matching conclusion (never "analysis completed with N findings");
  the report projects a coverage block from shared evidence, never ft edge
  counts.
* F4: ``validate_case_pack_or_raise`` rejects packaging when evidence is missing,
  hash mismatched, producer absent, or run identity conflicts; the raised
  error lists every problem.
"""
from __future__ import annotations

import hashlib

import pytest

from vulnagent.cases.case_pack import (
    CasePack,
    CasePackValidationError,
    DimensionReport,
    IntegrityReport,
    validate_case_pack_or_raise,
    verify_evidence_integrity,
)
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Task,
    TaskStatus,
    Target,
    TargetType,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.report.generator import generate_report


def _task(status: TaskStatus = TaskStatus.COMPLETED, error: str = "",
          cancelled: bool = False) -> Task:
    t = Task(task_id="t1", target=Target(
        target_id="libx", path="/x", target_type=TargetType.SOURCE,
        language="c"))
    t.status = status
    t.error = error or None
    if cancelled:
        t.metadata = {"cancelled": True}
    return t


def _turn_decision_evidence(stopped_reason: str) -> Evidence:
    return Evidence(
        evidence_id="ev-run1-turn_decision",
        task_id="t1",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="turn loop",
        data={"stopped_reason": stopped_reason, "budget_exhausted":
              stopped_reason == "budget_exhausted"},
        reliability=0.5,
        created_by="research.discovery",
    )


def _coverage_layers_evidence() -> Evidence:
    return Evidence(
        evidence_id="ev-run1-coverage_layers",
        task_id="t1",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="coverage layers",
        data={
            "layers": {
                "status": "ok",
                "target_coverage_rate": 0.5,
                "target_effectively_tested": True,
                "identity": {
                    "source_hash": "src-abc",
                    "binary_hash": "bin-abc",
                    "profile_hash": "prof-abc",
                },
                "counts": {
                    "instrumented_universe": 100,
                    "static_reachable": 40,
                    "dynamic_observed": 25,
                    "target_observed": 20,
                    "harness_observed": 4,
                    "dep_observed": 1,
                },
            }
        },
        reliability=0.7,
        created_by="research.discovery",
    )


def _finding() -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="cand-1", task_id="t1", title="Possible overflow",
        vulnerability_type="CWE-787", cwe_id="CWE-787",
        description="h", target_id="libx",
        location=VulnerabilityLocation(file_path="x.c", function_name="parse"),
        source_agent="discovery", confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
    )


class TestReportFailureStates:
    def test_failed_task_conclusion(self) -> None:
        req = ReportRequest(
            task=_task(TaskStatus.FAILED, error="build failed"),
            findings=[_finding()], evidence=[], verifications=[],
        )
        content = generate_report(req)
        rs = content["risk_summary"]
        assert rs["conclusion"] == "task_failed"
        # A failed task must still preserve a candidate produced before the
        # failure so the report does not silently discard useful work. AUD-06:
        # without an independent VerificationResult its report status is
        # ``unverified`` (never the discovery-side ``candidate``) and the
        # headline marks it pending.
        assert len(rs["top_risks"]) == 1
        assert rs["top_risks"][0]["vulnerability_id"] == "cand-1"
        assert rs["top_risks"][0]["status"] == "unverified"
        assert content["findings"][0]["status_authority"] == "discovery"
        assert rs["top_risks"][0]["severity"] == "UNKNOWN"
        assert "失败" in rs["headline"]
        assert "尚待独立复核" in rs["headline"]

    def test_cancelled_task_conclusion(self) -> None:
        req = ReportRequest(
            task=_task(TaskStatus.FAILED, error="task cancelled by user"),
            findings=[_finding()], evidence=[], verifications=[],
        )
        content = generate_report(req)
        rs = content["risk_summary"]
        assert rs["conclusion"] == "task_cancelled"

    def test_deferred_by_budget_conclusion(self) -> None:
        req = ReportRequest(
            task=_task(),
            findings=[_finding()],
            evidence=[_turn_decision_evidence("budget_exhausted")],
            verifications=[],
        )
        content = generate_report(req)
        rs = content["risk_summary"]
        assert rs["conclusion"] == "deferred_by_budget"
        assert "预算" in rs["headline"]

    def test_coverage_block_projects_layers(self) -> None:
        ev = _coverage_layers_evidence()
        req = ReportRequest(
            task=_task(), findings=[], evidence=[ev], verifications=[],
        )
        content = generate_report(req)
        cov = content["coverage"]
        assert cov["status"] == "ok"
        assert cov["counts"]["target_observed"] == 20
        assert cov["counts"]["dep_observed"] == 1
        assert cov["identity"]["binary_hash"] == "bin-abc"
        assert cov["target_coverage_rate"] == 0.5

    def test_coverage_block_unavailable_when_no_evidence(self) -> None:
        req = ReportRequest(
            task=_task(), findings=[], evidence=[], verifications=[],
        )
        content = generate_report(req)
        cov = content["coverage"]
        assert cov["status"] == "unavailable"
        # Unknown identity fields must be the literal "unknown", not 0%.
        assert cov["identity"]["binary_hash"] == "unknown"
        assert cov["target_coverage_rate"] is None
        assert cov["target_effectively_tested"] is None
        assert cov["counts"]["dynamic_observed"] is None

    def test_unavailable_coverage_does_not_project_measured_false(self) -> None:
        ev = _coverage_layers_evidence()
        ev.data["layers"]["status"] = "unavailable"
        ev.data["layers"]["target_effectively_tested"] = False
        ev.data["layers"]["target_coverage_rate"] = None
        content = generate_report(ReportRequest(
            task=_task(), findings=[], evidence=[ev], verifications=[],
        ))
        assert content["coverage"]["status"] == "unavailable"
        assert content["coverage"]["target_effectively_tested"] is None
        assert content["coverage"]["counts"]["dynamic_observed"] is None


class TestCasePackValidation:
    def _pack(self, integrity: IntegrityReport) -> CasePack:
        return CasePack(
            case_id="cand-1",
            dimensions=(DimensionReport(key="target_identity", status="ok"),),
            integrity=integrity,
        )

    def test_rejects_when_integrity_not_ok(self) -> None:
        pack = self._pack(IntegrityReport(
            total=1, readable=0, hash_matches=0,
            problems=("ev-x: artifact path not readable (missing.log)",),
        ))
        with pytest.raises(CasePackValidationError) as exc:
            validate_case_pack_or_raise(pack)
        assert "missing.log" in str(exc.value)
        # AUD-13: 有 problems 时必须原样保留，不能被固定 reason 覆盖。
        assert "integrity_unverifiable" not in str(exc.value)

    def test_claimed_ok_integrity_with_no_evidence_still_passes(self) -> None:
        """AUD-13 记录项：空 evidence + 手工声明 ok=True 的完整性报告仍通过。

        这是本轮修复范围之外的既有行为（生产路径由 build_case_pack 计算
        integrity，不会产生该组合）；此处如实断言现状，不臆造期望、不改变实现。
        """
        pack = self._pack(IntegrityReport(
            total=1, readable=1, hash_matches=1, problems=(),
        ))
        validate_case_pack_or_raise(pack, evidence=(), profile="v03-source")

    def test_rejects_ok_false_with_empty_problems(self) -> None:
        """AUD-13: ok=False 且 problems 为空 ⇒ 不可判定即不可信，必须拒绝。"""
        pack = self._pack(IntegrityReport(
            total=0, readable=0, hash_matches=0, problems=(),
        ))
        with pytest.raises(CasePackValidationError) as exc:
            validate_case_pack_or_raise(pack, profile="v03-source")
        msg = str(exc.value)
        assert "integrity_unverifiable" in msg
        assert "total=0" in msg
        assert "readable=0" in msg
        assert "hash_matches=0" in msg

    def test_integrity_none_is_not_rejected_by_this_rule(self) -> None:
        """AUD-13 已知未修分支：pack.integrity=None 时本条完整性规则不生效。

        只作可见性断言，避免把未修分支写成已修；不改变既有行为。
        """
        pack = CasePack(
            case_id="cand-1",
            dimensions=(DimensionReport(key="target_identity", status="ok"),),
            integrity=None,
        )
        validate_case_pack_or_raise(pack, profile="v03-source")

    def test_rejects_missing_required_evidence(self, tmp_path) -> None:
        pack = self._pack(IntegrityReport(
            total=0, readable=0, hash_matches=0, problems=(),
        ))
        with pytest.raises(CasePackValidationError) as exc:
            validate_case_pack_or_raise(
                pack, evidence=[], required_evidence_ids=["ev-missing"],
            )
        assert "ev-missing" in str(exc.value)

    def test_rejects_hash_mismatch(self, tmp_path) -> None:
        p = tmp_path / "crash.log"
        p.write_text("REAL", encoding="utf-8")
        ev = Evidence(
            evidence_id="ev-1", task_id="t1",
            evidence_type=EvidenceType.CRASH_LOG, source="discovery",
            description="", artifact_path=str(p),
            data={"artifact_sha256": "0" * 64, "run_id": "run1"},
            reliability=0.9, created_by="discovery",
        )
        report = verify_evidence_integrity([ev])
        assert not report.ok
        assert any("hash mismatch" in x for x in report.problems)

    def test_rejects_missing_producer(self, tmp_path) -> None:
        p = tmp_path / "crash.log"
        p.write_text("x", encoding="utf-8")
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        ev = Evidence(
            evidence_id="ev-2", task_id="t1",
            evidence_type=EvidenceType.CRASH_LOG, source="discovery",
            description="", artifact_path=str(p),
            data={"artifact_sha256": digest, "run_id": "run1"},
            reliability=0.9, created_by="",  # missing producer
        )
        report = verify_evidence_integrity([ev])
        assert not report.ok
        assert any("producer" in x for x in report.problems)

    def test_rejects_run_identity_conflict(self, tmp_path) -> None:
        p = tmp_path / "crash.log"
        p.write_text("x", encoding="utf-8")
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        ev = Evidence(
            evidence_id="ev-3", task_id="t1",
            evidence_type=EvidenceType.CRASH_LOG, source="discovery",
            description="", artifact_path=str(p),
            data={"artifact_sha256": digest, "run_id": "run-OTHER"},
            reliability=0.9, created_by="discovery",
        )
        report = verify_evidence_integrity([ev], expected_run_id="run1")
        assert not report.ok
        assert any("run identity conflict" in x for x in report.problems)

    def test_rejects_mock_profile_source_run(self) -> None:
        """AUD-10: mock 来源运行产出的包不能当作正式案例。"""
        pack = self._pack(IntegrityReport(
            total=0, readable=0, hash_matches=0, problems=(),
        ))
        with pytest.raises(CasePackValidationError) as exc:
            validate_case_pack_or_raise(pack, profile="mock")
        assert "mock" in str(exc.value).lower()

    def test_rejects_mock_finding_even_without_profile_key(self) -> None:
        """AUD-10: finding 自带 metadata['mock']=True 时，缺 profile 也必须拒绝。"""
        finding = VulnerabilityCandidate(
            vulnerability_id="cand-mock", task_id="t1", title="mock finding",
            vulnerability_type="injection", description="fixture",
            target_id="target-1", source_agent="audit", confidence=0.5,
            status=VulnerabilityStatus.CANDIDATE,
            metadata={"mock": True},
        )
        pack = self._pack(IntegrityReport(
            total=0, readable=0, hash_matches=0, problems=(),
        ))
        with pytest.raises(CasePackValidationError) as exc:
            validate_case_pack_or_raise(pack, profile="v03-source", findings=[finding])
        assert "mock" in str(exc.value).lower()

    def test_real_profile_still_passes(self) -> None:
        """回归：非 mock 来源运行且无 mock finding 时不因新门槛而拒绝。

        AUD-13: 夹具收紧为真正 ok 的完整性报告；旧的 total=0/problems 空 夹具
        正是 fail-open 状态，已由 test_rejects_ok_false_with_empty_problems 覆盖。
        """
        pack = self._pack(IntegrityReport(
            total=1, readable=1, hash_matches=1, problems=(),
        ))
        validate_case_pack_or_raise(pack, profile="v03-source", findings=[])

    def test_passes_when_evidence_clean(self, tmp_path) -> None:
        p = tmp_path / "crash.log"
        p.write_text("x", encoding="utf-8")
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        ev = Evidence(
            evidence_id="ev-4", task_id="t1",
            evidence_type=EvidenceType.CRASH_LOG, source="discovery",
            description="", artifact_path=str(p),
            data={"artifact_sha256": digest, "run_id": "run1"},
            reliability=0.9, created_by="discovery",
        )
        report = verify_evidence_integrity([ev], expected_run_id="run1")
        assert report.ok
        pack = self._pack(report)
        # Should not raise.
        validate_case_pack_or_raise(
            pack, evidence=[ev], required_evidence_ids=["ev-4"],
            expected_run_id="run1",
        )
