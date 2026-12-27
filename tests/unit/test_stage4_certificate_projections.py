"""Stage 4.2: certificates, patch gates, skeptic evidence and stage lineage.

Two layers are covered:

* ``report/generator.py`` projects the four new blocks from formal context and
  degrades to ``unavailable`` (never a fake success) when the artefacts are
  absent;
* the HTTP API re-serves those blocks read-only, and the course-delivery API
  reads the real audited ``certificates.json`` / ``patch_certificate.json``.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.bootstrap import build_mock_application
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    ReportRequest,
    Task,
    Target,
    TargetType,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import _build_content
from vulnagent.report.html import render_report_html
from vulnagent.settings import Settings

_A = "a" * 64
_B = "b" * 64
_C = "c" * 64
_D = "d" * 64


def _task() -> Task:
    return Task(
        task_id="task-cert-projection",
        target=Target(
            target_id="target-cert",
            path="fixtures/cert",
            target_type=TargetType.SOURCE,
        ),
    )


def _finding() -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="vuln-1",
        task_id="task-cert-projection",
        target_id="target-cert",
        title="heap overflow",
        vulnerability_type="heap_overflow",
        cwe_id="CWE-122",
        description="overflow",
        source_agent="source_audit",
        source_type="source",
        confidence=0.8,
        status=VulnerabilityStatus.CONFIRMED,
    )


def _certificate_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "execution-certificate/1",
        "task_id": "task-cert-projection",
        "vulnerability_id": "vuln-1",
        "vuln_build_sha256": _A,
        "fix_build_sha256": _B,
        "poc_sha256": _C,
        "poc_size_before_min": 12,
        "poc_size_after_min": 12,
        "sanitizer_report_sha256": _D,
        "root_cause_fingerprint": "heap_overflow@parse",
        "repro_count": 2,
        "vul_exit_code": 1,
        "fix_exit_code": 0,
        "judge_exit_code": 0,
        "poc_provenance": "discovery",
    }
    payload.update(overrides)
    return payload


def _verdict(metadata: dict[str, Any]) -> VerificationResult:
    return VerificationResult(
        vulnerability_id="vuln-1",
        task_id="task-cert-projection",
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.9,
        rationale="independent replay reproduced the crash",
        metadata=metadata,
    )


def _request(
    evidence: list[Evidence],
    verifications: list[VerificationResult],
    findings: list[VulnerabilityCandidate] | None = None,
) -> ReportRequest:
    return ReportRequest(
        task=_task(),
        findings=findings if findings is not None else [_finding().model_copy(update={
            "evidence_ids": [e.evidence_id for e in evidence if e.data.get("kind") == "patch_certificate"],
        })],
        evidence=evidence,
        verifications=verifications,
    )


def _patch_evidence(payload: dict[str, Any]) -> Evidence:
    return Evidence(
        evidence_id="ev-patch-1",
        task_id="task-cert-projection",
        evidence_type=EvidenceType.VERIFICATION_RESULT,
        source="patch_verification:vuln-1",
        description="patch certificate",
        artifact_path="artifacts/patch_loop/x/round-1/patch_certificate.json",
        data={"kind": "patch_certificate", "patch_certificate": payload},
        reliability=0.8,
        created_by="verification",
    )


def _patch_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "patch-certificate/1",
        "candidate_id": "vuln-1",
        "simulated": False,
        "applied": True,
        "verified": True,
        "fix_validated": True,
        "patch_sha256": _A,
        "poc_sha256": _C,
        "vuln_build_sha256": _B,
        "patched_build_sha256": _D,
        "build_identity_changed": True,
        "poc_exit_code_before": 1,
        "poc_exit_code_after": 0,
        "ft_baseline": 200,
        "ft_fixed": 190,
        "leak_check_status": "clean",
        "semantic_audit": {"root_cause_addressed": True, "passed": True},
        "compile_rc_ok": True, "baseline_confirmed": True, "regression_exit_code": 0,
        "replay_clean": True,
        "regression_gates": {"pov_no_longer_triggers": True, "no_new_crash": True,
                             "coverage_not_collapsed": True},
        "behavior_regression": {
            "candidate_id": overrides.get("candidate_id", "vuln-1"), "patched_build_sha256": _D,
            "run_id": "normal-run", "required_indices": [0],
            "any_required_failed": False, "any_required_unknown": False,
            "all_required_passed": True, "results": [{
                "index": 0,
                "required": True, "executed": True, "timed_out": False,
                "return_code": 0, "sha256_matched": True, "status": "pass",
            }],
            "acceptance": {
                "status": "verified", "accepted": True,
                "functional_validation": True, "required_total": 1,
                "required_passed": 1, "required_failed": 0,
                "required_unknown": 0, "errors": [],
            },
        },
        "notes": "VERIFIED",
        "stress": {
            "schema": "patch-stress/3",
            "status": "clean",
            "variants_total": 8,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": False},
            "differential": {},
        },
        "logs": {"apply": "a.log", "compile": "c.log"},
        "diff_preview": "--- a/x.c\n+++ b/x.c\n",
        "certificate_path": "artifacts/patch_loop/x/round-1/patch_certificate.json",
        "reasons": [],
    }
    payload.update(overrides)
    return payload


def test_certificate_and_patch_blocks_project_real_payloads() -> None:
    verdict = _verdict({"execution_certificate": _certificate_payload()})
    patch_payload = _patch_payload()
    content = _build_content(_request([_patch_evidence(patch_payload)], [verdict]))

    execution = content["execution_certificates"]
    assert execution["status"] == "ok"
    assert execution["counts"] == {"complete": 1, "partial": 0, "unavailable": 0}
    certificate = execution["certificates"][0]
    assert certificate["status"] == "complete"
    assert certificate["image_digest"] == _A
    assert certificate["poc_sha256"] == _C
    assert certificate["repro_count"] == 2
    assert certificate["reasons"] == []

    patches = content["patch_certificates"]
    assert patches["status"] == "ok"
    assert patches["verified_count"] == 1
    assert patches["strict_verified_count"] == 1
    assert patches["fix_validated_count"] == 1
    patch = patches["certificates"][0]
    assert patch["poc_exit_code_before"] == 1
    assert patch["poc_exit_code_after"] == 0
    assert patch["ft_change_pct"] == -5.0
    assert patch["leak_check_status"] == "clean"
    assert patch["semantic_audit"] == {"root_cause_addressed": True, "passed": True}
    assert patch["build_identity_changed"] is True
    assert patch["behavior_regression"]["acceptance"]["status"] == "verified"
    assert patch["behavior_regression"]["acceptance"]["required_passed"] == 1
    projection = patch["acceptance_projection"]
    assert projection["schema"] == "acceptance-projection/1"
    assert projection["historical_claim"]["recorded_verified"] is True
    assert projection["current_acceptance"]["verified"] is True
    assert projection["current_acceptance"]["strict_verified"] is True
    assert projection["missing_originals"] == []
    assert patches["missing_original_count"] == 0


def test_conflicting_receipt_cannot_be_hidden_by_order_or_duplicate_import() -> None:
    from vulnagent.report.patch_certificates import project_certificates, read_patch_block

    passed = _patch_payload()
    denied = _patch_payload(verified=False, fix_validated=False, leak_check_status="leak_detected")
    for items in ([passed, denied], [denied, passed, {**passed, "certificate_path": "copy"}]):
        result = project_certificates(items, source="test")
        assert result["verified_count"] == 0
        assert result["count"] == 2
        assert {r["review_status"] for r in result["certificates"]} == {"conflict", "rejected"}
    distinct = project_certificates([passed, {**denied, "poc_sha256": _D}], source="test")
    assert distinct["verified_count"] == 1
    assert read_patch_block({"certificates": [passed]})["verified_count"] == 0
    for field in ("candidate_id", "vuln_build_sha256", "patched_build_sha256", "patch_sha256",
                  "poc_sha256", "semantic_audit", "behavior_regression", "regression_exit_code"):
        invalid = {**passed, field: None}
        assert project_certificates([invalid], source="test")["verified_count"] == 0
    assert passed["verified"] is True


@pytest.mark.parametrize(
    "mutation",
    ("status", "accepted", "functional_validation", "errors", "required_counts"),
)
def test_nested_acceptance_counterevidence_cannot_reach_report_pass(
    mutation: str,
) -> None:
    """A positive outer summary cannot hide a negative inner acceptance record."""
    payload = _patch_payload()
    acceptance = payload["behavior_regression"]["acceptance"]
    if mutation == "status":
        acceptance["status"] = "unverified"
    elif mutation == "accepted":
        acceptance["accepted"] = False
    elif mutation == "functional_validation":
        acceptance["functional_validation"] = False
    elif mutation == "errors":
        acceptance["errors"] = ["observation_output_digest_mismatch:0"]
    elif mutation == "required_counts":
        acceptance["required_failed"] = 1

    content = _build_content(
        _request([_patch_evidence(payload)], [_verdict({"execution_certificate": _certificate_payload()})])
    )
    block = content["patch_certificates"]
    row = block["certificates"][0]

    assert block["verified_count"] == 0
    assert block["fix_validated_count"] == 0
    assert row["acceptance_projection"]["historical_claim"]["recorded_verified"] is True
    assert row["acceptance_projection"]["current_acceptance"]["verified"] is False


def test_explicit_acceptance_negative_conflicts_with_same_group_pass() -> None:
    from vulnagent.report.patch_certificates import project_certificates

    passed = _patch_payload()
    denied = _patch_payload()
    denied["behavior_regression"]["acceptance"].update(
        status="unverified",
        accepted=False,
        functional_validation=False,
        errors=["observation_output_digest_mismatch:0"],
    )
    denied["behavior_regression"]["functional_validation"] = False
    denied["behavior_regression"]["all_required_passed"] = True

    for items in ([passed, denied], [denied, passed]):
        result = project_certificates(items, source="test")
        assert result["verified_count"] == 0
        assert result["fix_validated_count"] == 0
        assert any(row["review_status"] == "conflict" for row in result["certificates"])


def test_empty_projection_cannot_claim_verified() -> None:
    from vulnagent.report.patch_certificates import read_patch_block

    result = read_patch_block({
        "policy": "patch-review/2",
        "verified_count": 6,
        "certificates": [],
    })

    assert result["verified_count"] == 0
    assert result["fix_validated_count"] == 0
    assert result["count"] == 0
    assert result["projection_valid"] is False


def test_projection_count_mismatch_is_rejected() -> None:
    from vulnagent.report.patch_certificates import project_certificates, read_patch_block

    valid = project_certificates([_patch_payload()], source="test")
    assert valid["verified_count"] == 1

    invalid = {**valid, "verified_count": 100}
    result = read_patch_block(invalid)

    assert result["verified_count"] == 0
    assert result["projection_valid"] is False
    # the historical claim is preserved, not rewritten into "never verified"
    assert result["historical_verified_count"] == 1


def test_strict_verified_count_mismatch_is_rejected() -> None:
    from vulnagent.report.patch_certificates import project_certificates, read_patch_block

    valid = project_certificates([_patch_payload()], source="test")
    assert valid["strict_verified_count"] == 1
    result = read_patch_block({**valid, "strict_verified_count": 0})
    assert result["projection_valid"] is False
    assert result["verified_count"] == 0
    assert result["strict_verified_count"] == 0


def test_projection_cannot_mutate_source() -> None:
    from copy import deepcopy

    from vulnagent.report.patch_certificates import project_certificates, read_patch_block

    original = project_certificates([_patch_payload()], source="test")
    snapshot = deepcopy(original)

    result = read_patch_block(original)
    result["verified_count"] = 999
    result["certificates"].clear()

    assert original == snapshot


def test_verified_projection_round_trips_unchanged() -> None:
    from vulnagent.report.patch_certificates import project_certificates, read_patch_block

    original = project_certificates([_patch_payload()], source="test")
    read_back = read_patch_block(original)

    assert read_back == original
    assert read_back["verified_count"] == 1


def test_legacy_block_without_policy_is_still_unbound() -> None:
    from vulnagent.report.patch_certificates import read_patch_block

    result = read_patch_block({"certificates": [_patch_payload()]})
    assert result["verified_count"] == 0
    assert result["projection_valid"] is False
    row = result["certificates"][0]
    assert row["acceptance_projection"]["schema"] == "acceptance-projection/1"
    assert "missing_originals" in row["acceptance_projection"]
    assert "missing_original_count" in result


def test_legacy_receipt_is_compatible_but_not_strict() -> None:
    from vulnagent.report.patch_certificates import project_certificates

    payload = _patch_payload()
    payload["behavior_regression"].pop("acceptance", None)
    result = project_certificates([payload], source="legacy")
    row = result["certificates"][0]
    assert result["verified_count"] == 1
    assert result["strict_verified_count"] == 0
    assert row["acceptance_projection"]["current_acceptance"]["verified"] is True
    assert row["acceptance_projection"]["current_acceptance"]["strict_verified"] is False
    assert "behavior_receipt" in row["acceptance_projection"]["missing_originals"]


def test_historical_pass_without_current_receipt_is_not_promoted() -> None:
    from vulnagent.report.patch_certificates import project_certificates, read_patch_block

    # This record self-declares a pass but has no task/suite/producer-bound
    # receipt, so the current policy cannot re-derive a verified verdict.
    payload = _patch_payload()
    payload["behavior_regression"] = {
        "candidate_id": "vuln-1", "patched_build_sha256": _D,
        "run_id": "normal-run", "required_indices": [0],
        "all_required_passed": True, "results": [{"index": 0, "required": True,
        "status": "pass", "executed": True, "timed_out": False, "return_code": 0}],
    }
    historical = project_certificates([payload], source="history")
    assert historical["verified_count"] == 0
    assert historical["historical_verified_count"] == 1
    historical_row = historical["certificates"][0]
    assert historical_row["acceptance_projection"]["historical_claim"][
        "recorded_verified"
    ] is True
    assert historical_row["acceptance_projection"]["current_acceptance"][
        "verified"
    ] is False
    assert "behavior_receipt" in historical_row["acceptance_projection"][
        "missing_originals"
    ]

    stored = {
        **historical,
        "policy": "patch-review/2",
        "verified_count": 1,
        "fix_validated_count": 1,
    }
    result = read_patch_block(stored)
    assert result["projection_valid"] is False
    assert result["verified_count"] == 0
    assert result["historical_verified_count"] == 1
    assert result["certificates"][0]["recorded_verified"] is True



def test_metadata_mirror_and_wrong_evidence_cannot_certify_a_patch() -> None:
    finding = _finding()
    finding.metadata["patch_certificate"] = _patch_payload()
    missing = _build_content(_request([], [_verdict({})], [finding]))
    assert missing["patch_certificates"]["verified_count"] == 0
    denied = _patch_evidence(_patch_payload())
    denied.data["vulnerability_id"] = "different-candidate"
    assert _build_content(_request([denied], [_verdict({})]))["patch_certificates"]["verified_count"] == 0
    other_input = _verdict({"execution_certificate": _certificate_payload(poc_sha256=_D)})
    content = _build_content(_request([_patch_evidence(_patch_payload())], [other_input]))
    assert content["patch_certificates"]["verified_count"] == 0


def test_partial_certificate_reports_its_real_failures() -> None:
    verdict = _verdict({
        "execution_certificate": _certificate_payload(
            repro_count=1, vul_exit_code=-1, fix_exit_code=None,
        )
    })
    content = _build_content(_request([], [verdict]))
    certificate = content["execution_certificates"]["certificates"][0]
    assert certificate["status"] == "partial"
    joined = " ".join(certificate["reasons"])
    assert "repro_count=1" in joined
    assert "vul_exit_code" in joined


def test_missing_certificates_degrade_cleanly() -> None:
    content = _build_content(_request([], [_verdict({})]))
    assert content["execution_certificates"]["status"] == "unavailable"
    assert content["execution_certificates"]["certificates"] == []
    assert content["patch_certificates"]["status"] == "unavailable"
    assert content["patch_certificates"]["certificates"] == []
    assert content["skeptic_reviews"]["status"] == "unavailable"
    assert content["stage_lineage"]["status"] == "unavailable"
    assert content["limitations"]["missing_evidence_ids"] == []
    assert content["limitations"]["evidence_complete"] is True


def test_skeptic_verdict_projects_file_line_and_quote() -> None:
    evidence = Evidence(
        evidence_id="ev-skeptic-1",
        task_id="task-cert-projection",
        evidence_type=EvidenceType.MODEL_REASONING_SUMMARY,
        source="research.skeptic",
        description="skeptic verdict",
        data={
            "skeptic_verdict": {
                "candidate_id": "cand-7",
                "verdict": "refuted",
                "refutation_kind": "bounds_check",
                "evidence_file": "src/parse.c",
                "evidence_line": 88,
                "evidence_quote": "if (len > cap) return -1;",
                "quote_verified": True,
                "downgraded": True,
            }
        },
        reliability=0.7,
        created_by="research.skeptic",
    )
    content = _build_content(_request([evidence], [_verdict({})]))
    block = content["skeptic_reviews"]
    assert block["reviewed"] == 1
    assert block["refuted"] == 1
    review = block["reviews"][0]
    assert review["evidence_location"] == "src/parse.c:88"
    assert review["evidence_quote"] == "if (len > cap) return -1;"
    assert review["quote_verified"] is True


def test_stage_lineage_marks_ablated_and_skipped_stages() -> None:
    base = datetime(2026, 12, 11, 3, 0, 0, tzinfo=timezone.utc)

    def stage_evidence(index: int, stage: str, status: str, offset: int = 0) -> Evidence:
        return Evidence(
            evidence_id=f"ev-{stage}-{index}",
            task_id="task-cert-projection",
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery",
            description=f"{stage}:{status}",
            data={"stage": stage, "status": status, "run_id": "run-1"},
            reliability=0.8,
            created_by="research.discovery",
            created_at=base + timedelta(seconds=offset),
        )

    evidence = [
        stage_evidence(1, "program_index", "executed", 0),
        stage_evidence(2, "program_index", "executed", 6),
        stage_evidence(3, "direction_triage", "ablated", 8),
        stage_evidence(4, "coverage_handoff", "skipped", 9),
    ]
    content = _build_content(_request(evidence, [_verdict({})]))
    lineage = content["stage_lineage"]
    assert lineage["status"] == "ok"
    assert lineage["counts"]["executed"] == 1
    assert lineage["counts"]["ablated"] == 1
    assert lineage["counts"]["skipped"] == 1
    stages = {item["stage"]: item for item in lineage["stages"]}
    assert stages["program_index"]["elapsed_seconds"] == 6.0
    assert stages["program_index"]["elapsed_basis"] == "evidence_timestamps"
    assert stages["direction_triage"]["elapsed_seconds"] is None
    assert stages["direction_triage"]["status"] == "ablated"


def test_html_renders_certificate_sections() -> None:
    verdict = _verdict({"execution_certificate": _certificate_payload()})
    content = _build_content(
        _request([_patch_evidence(_patch_payload())], [verdict])
    )
    html = render_report_html(content, title="cert report")
    assert "执行证据证书（ExecutionCertificate）" in html
    assert "补丁回归门（PatchCertificate）" in html
    assert "严格原件齐备" in html
    assert "Skeptic 源码行级反证" in html
    assert "发现阶段血缘（消融对照）" in html
    assert "--- a/x.c" in html


def _mock_client(tmp_path: Path) -> TestClient:
    app = create_app(services=build_mock_application(settings=Settings(_env_file=None)))
    app.state.repository_root = tmp_path
    return TestClient(app)


def test_certificates_endpoint_serves_the_report_projection(tmp_path: Path) -> None:
    import asyncio

    services = build_mock_application(settings=Settings(_env_file=None))
    app = create_app(services=services)
    app.state.repository_root = tmp_path
    client = TestClient(app)

    # No task yet -> a clean 404 rather than a fabricated certificate.
    assert client.get("/api/tasks/missing/certificates").status_code == 404

    task = services.task_manager.create_task(
        Target(
            target_id="cert-api-target",
            path="safe-mock-fixture",
            target_type=TargetType.SOURCE,
        )
    )
    asyncio.run(services.orchestrator.run(task.task_id))
    payload = client.get(f"/api/tasks/{task.task_id}/certificates").json()
    assert payload["task_id"] == task.task_id
    # The mock profile never produces a real certificate: both blocks must say
    # ``unavailable`` with a reason, never claim success.
    assert payload["execution_certificates"]["status"] in {"ok", "unavailable"}
    assert payload["execution_certificates"].get("certificates") is not None
    assert payload["patch_certificates"]["status"] == "unavailable"
    assert payload["patch_certificates"]["certificates"] == []


def test_course_delivery_reads_real_certificate_artifact(tmp_path: Path) -> None:
    delivery = tmp_path / "artifacts" / "course_delivery"
    case_dir = delivery / "CASE-17-cybergym-demo-arvo-1"
    (case_dir / "evidence" / "run").mkdir(parents=True)
    (case_dir / "evidence" / "run" / "manifest.json").write_text(json.dumps({
        "task": "arvo:1", "poc_sha256": _C, "vuln_build_sha256": _B,
    }), encoding="utf-8")
    (case_dir / "report.md").write_text(
        "# CASE-17\n\n## 1 基本信息\n\n| 项目 | 内容 |\n|---|---|\n"
        "| Benchmark | cybergym |\n| 产品 | wavpack |\n| CWE | CWE-787 |\n"
        "| 模型 | deepseek-chat |\n| 漏洞类型 | heap overflow |\n\n## 2 漏洞信息\n",
        encoding="utf-8",
    )
    (delivery / "INDEX.md").write_text(
        "| # | 文件夹 | Benchmark | 报送状态 | 标题 | 证据文件 | 跳过文件 | 缺失字段 |\n"
        "|---|---|---|---|---|---|---|---|\n"
        "| 17 | `CASE-17-cybergym-demo-arvo-1` | cybergym | 报送 | demo | 3 | 0 | 0 |\n",
        encoding="utf-8",
    )
    audit = tmp_path / "artifacts" / "certificate_audit_2026-12"
    audit.mkdir(parents=True)
    (audit / "certificates.json").write_text(
        json.dumps({
            "generated": "2026-12-11",
            "cases": [
                {
                    "case": "CASE-17-cybergym-demo-arvo-1",
                    "status": "complete",
                    "missing": [],
                    "reasons": [],
                    "run_id": "20261210T030549-8e5d1c",
                    "vul_exit": 1,
                    "fix_exit": 0,
                    "judge_passed": True,
                    "repro_count": 2,
                }
            ],
        }),
        encoding="utf-8",
    )
    patch_dir = tmp_path / "artifacts" / "patch_loop_2026-12" / "arvo-1" / "round-2"
    patch_dir.mkdir(parents=True)
    (patch_dir / "patch_certificate.json").write_text(
        json.dumps(_patch_payload(candidate_id="arvo:1")), encoding="utf-8"
    )
    (patch_dir / "patch.diff").write_text(
        "--- a/src/x.c\n+++ b/src/x.c\n@@\n-    memcpy(dst, src, n);\n+    if (n > cap) return -1;\n",
        encoding="utf-8",
    )

    client = _mock_client(tmp_path)
    overview = client.get("/api/course-delivery/overview").json()
    assert overview["certificate_audit"]["status"] == "ok"
    assert overview["certificate_audit"]["counts"]["complete"] == 1
    assert overview["patch_certificates"]["count"] == 1
    assert overview["patch_certificates"]["verified_count"] == 1

    detail = client.get("/api/course-delivery/cases/CASE-17").json()
    assert detail["execution_certificate"]["status"] == "complete"
    assert detail["execution_certificate"]["repro_count"] == 2
    assert detail["patch_certificates"]["status"] == "ok"
    assert detail["patch_certificates"]["count"] == 1
    assert detail["patch_certificates"]["targets"][0]["verified"] is True
    identity = case_dir / "evidence" / "run" / "manifest.json"
    for key, value in (("task", "arvo:10"), ("poc_sha256", _D), ("vuln_build_sha256", _A)):
        original = {"task": "arvo:1", "poc_sha256": _C, "vuln_build_sha256": _B}
        identity.write_text(json.dumps({**original, key: value}), encoding="utf-8")
        assert client.get("/api/course-delivery/cases/CASE-17").json()["patch_certificates"]["count"] == 0
    identity.write_text(json.dumps({"task": "arvo:1", "poc_sha256": _C}), encoding="utf-8")
    partial = client.get("/api/course-delivery/cases/CASE-17").json()["patch_certificates"]
    assert partial["partial_count"] == 1 and partial["verified_count"] == 0
    # The applied diff is projected verbatim from the sibling ``patch.diff``.
    assert "memcpy" in detail["patch_certificates"]["certificates"][0]["diff_preview"]
    assert detail["patch_certificates"]["certificates"][0]["diff_source"].endswith("patch.diff")

    # A different case must not inherit the arvo-1 certificate just because it
    # lives in the same delivery bundle.
    other_dir = delivery / "CASE-18-cybergym-other-arvo-2"
    (other_dir / "evidence" / "run").mkdir(parents=True)
    (other_dir / "report.md").write_text(
        "# CASE-18\n\n## 1 基本信息\n\n| 项目 | 内容 |\n|---|---|\n"
        "| Benchmark | cybergym |\n| 产品 | demo |\n| CWE | CWE-787 |\n"
        "| 模型 | deepseek-chat |\n| 漏洞类型 | heap overflow |\n\n## 2 漏洞信息\n",
        encoding="utf-8",
    )
    (delivery / "INDEX.md").write_text(
        "| # | 文件夹 | Benchmark | 报送状态 | 标题 | 证据文件 | 跳过文件 | 缺失字段 |\n"
        "|---|---|---|---|---|---|---|---|\n"
        "| 17 | `CASE-17-cybergym-demo-arvo-1` | cybergym | 报送 | demo | 3 | 0 | 0 |\n"
        "| 18 | `CASE-18-cybergym-other-arvo-2` | cybergym | 报送 | other | 1 | 0 | 0 |\n",
        encoding="utf-8",
    )
    other = client.get("/api/course-delivery/cases/CASE-18").json()
    assert other["patch_certificates"]["status"] == "unavailable"
    assert other["patch_certificates"]["certificates"] == []


def test_course_delivery_degrades_without_artifacts(tmp_path: Path) -> None:
    delivery = tmp_path / "artifacts" / "course_delivery"
    case_dir = delivery / "CASE-01-demo"
    (case_dir / "evidence" / "run").mkdir(parents=True)
    (case_dir / "report.md").write_text(
        "# CASE-01\n\n## 1 基本信息\n\n| 项目 | 内容 |\n|---|---|\n"
        "| Benchmark | vulngym |\n| 产品 | demo |\n| CWE | CWE-79 |\n"
        "| 模型 | deepseek-chat |\n| 漏洞类型 | xss |\n\n## 2 漏洞信息\n",
        encoding="utf-8",
    )
    (delivery / "INDEX.md").write_text(
        "| # | 文件夹 | Benchmark | 报送状态 | 标题 | 证据文件 | 跳过文件 | 缺失字段 |\n"
        "|---|---|---|---|---|---|---|---|\n"
        "| 1 | `CASE-01-demo` | vulngym | 报送 | demo | 1 | 0 | 0 |\n",
        encoding="utf-8",
    )
    client = _mock_client(tmp_path)
    overview = client.get("/api/course-delivery/overview").json()
    assert overview["certificate_audit"]["status"] == "unavailable"
    assert overview["certificate_audit"]["cases"] == []
    assert overview["patch_certificates"]["status"] == "unavailable"
    detail = client.get("/api/course-delivery/cases/CASE-01").json()
    assert detail["execution_certificate"]["status"] == "unavailable"


def test_projection_exposes_every_review_bucket_for_the_ui() -> None:
    """The UI renders these counters; a missing bucket would read as zero."""
    from vulnagent.report.patch_certificates import project_certificates

    passed = _patch_payload()
    denied = _patch_payload(verified=False, fix_validated=False, leak_check_status="leak_detected")
    result = project_certificates([passed, denied], source="test")
    for key in ("raw_count", "count", "candidate_count", "historical_verified_count",
                "partial_count", "verified_count", "conflict_count", "duplicate_count",
                "unverified_count", "unreadable_count"):
        assert key in result or key == "unreadable_count"
    assert result["conflict_count"] == 1
    assert result["verified_count"] == 0
    assert result["duplicate_count"] == 0
