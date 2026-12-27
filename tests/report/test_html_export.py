"""Self-contained report HTML is escaped, useful and deterministic."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.export_report_html import _report_content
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
from vulnagent.report.generator import StructuredReportGenerator
from vulnagent.report.html import (
    _coverage_panel,
    render_report_html,
    write_report_html,
)
from vulnagent.report.pdf import write_report_pdf


async def _content(
    *,
    fault_reproduced: bool | None = True,
    root_cause_supported: bool | None = True,
    fix_validated: bool | None = True,
    failure_classification: str | None = None,
    fixed_compared: bool = False,
    fixed_terminal_state: str | None = None,
    verification_rationale: str = "Independent structured evidence corroborates the sink.",
) -> dict[str, object]:
    task = Task(
        task_id="task-html",
        target=Target(
            target_id="target-html",
            path="<script>alert('target')</script>.py",
            target_type=TargetType.SOURCE,
        ),
    )
    evidence = Evidence(
        evidence_id="evidence-html",
        task_id=task.task_id,
        evidence_type=EvidenceType.CODE_SNIPPET,
        source="source-audit",
        description="escaped <img src=x onerror=alert(1)>",
        reliability=0.9,
        created_by="source_audit",
    )
    finding = VulnerabilityCandidate(
        vulnerability_id="finding-html",
        task_id=task.task_id,
        title="Unsafe <script>alert(1)</script>",
        vulnerability_type="command_injection",
        cwe_id="CWE-78",
        description="User input reaches a command sink.",
        target_id=task.target.target_id,
        source_agent="source_audit",
        confidence=0.88,
        severity="HIGH",
        evidence_ids=[evidence.evidence_id],
        metadata={"novelty_status": "novelty_unverified"},
    )
    if fault_reproduced is True and root_cause_supported is True and fix_validated is True:
        status = VulnerabilityStatus.CONFIRMED
        verdict_label = "reproduced_and_fixed"
    elif fault_reproduced is False:
        status = VulnerabilityStatus.REJECTED
        verdict_label = "not_reproduced"
    else:
        status = VulnerabilityStatus.UNCERTAIN
        # Simulate a historical, conflated record when no observation exists.
        verdict_label = "not_reproduced" if fault_reproduced is None else "fault_reproduced_fix_unvalidated"
    verification_metadata = {
        "verification_record": {
            "fault_reproduced": fault_reproduced,
            "root_cause_supported": root_cause_supported,
            "fix_validated": fix_validated,
            "course_judge_status": "not_judged",
            "verdict_label": verdict_label,
        },
        "crash_lifecycle": {
            "schema": "crash-lifecycle/1",
            "completion_status": "incomplete",
            "missing_stages": ["independent_minimized_replay"],
            "stages": {
                "independent_replay": {
                    "status": (
                        "reproduced" if fault_reproduced is True
                        else "not_reproduced" if fault_reproduced is False
                        else "unavailable"
                    ),
                    "input_role": "raw_sample",
                },
                "build_reproducibility": {
                    "status": "different",
                    "comparison_basis": "full_sha256",
                    "discovery_binary_sha256": "a" * 64,
                    "independent_binary_sha256": "b" * 64,
                    "changes_verdict": False,
                },
            },
        },
    }
    if failure_classification:
        verification_metadata["failure_classification"] = failure_classification
    if fixed_compared:
        verification_metadata["replay_metadata"] = {
            "independent_replay": True,
            "replay": {
                "fixed_compared": True,
                "fixed_terminal_state": fixed_terminal_state,
            },
        }
    verification = VerificationResult(
        vulnerability_id=finding.vulnerability_id,
        task_id=task.task_id,
        status=status,
        confidence=0.91,
        rationale=verification_rationale,
        evidence_ids=[evidence.evidence_id],
        metadata=verification_metadata,
    )
    report = await StructuredReportGenerator().generate(
        ReportRequest(
            task=task,
            findings=[finding],
            evidence=[evidence],
            verifications=[verification],
        )
    )
    return report.content


@pytest.mark.asyncio
async def test_html_contains_report_chain_and_escapes_untrusted_text() -> None:
    output = render_report_html(await _content(), title="Report <unsafe>")

    assert "Content-Security-Policy" in output
    assert "finding-html" not in output  # IDs are represented through linked evidence, not raw metadata.
    assert "evidence-html" in output
    assert "已确认" in output
    assert "修复建议" in output
    assert "崩溃生命周期未闭合" in output
    assert "当前独立重放使用原始样例" in output
    assert "仅记录差异，不改变漏洞裁决" in output
    assert "CWE CWE-78" not in output
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in output
    assert "<script>alert(1)</script>" not in output
    assert "<img src=x onerror=alert(1)>" not in output


def test_html_projects_research_operation_state_and_runner_hashes() -> None:
    output = render_report_html({
        "task": {},
        "summary": {},
        "research_activity": {
            "unresolved_operation_count": 1,
            "task_identity_mismatch_count": 0,
            "operations": [{
                "operation_id": "op-<unsafe>",
                "round_no": 2,
                "requested_action": "fuzz",
                "adapter_action": "fuzz_for_hypothesis",
                "state": "observed",
                "actual_action": {
                    "call_count": 1,
                    "calls": [{
                        "runner": "SubprocessDockerRunner",
                        "image": "research-base:test",
                        "inner_command_sha256": "a" * 64,
                    }],
                },
            }],
        },
    })

    assert "研究动作记录" in output
    assert "fuzz / fuzz_for_hypothesis" in output
    assert "命令 SHA-256 aaaaaaaaaaaaaaaa" in output
    assert "op-&lt;unsafe&gt;" in output
    assert "op-<unsafe>" not in output


def test_html_coverage_panel_displays_unavailable_counts_as_unknown() -> None:
    panel = _coverage_panel({
        "status": "unavailable",
        "counts": {
            "instrumented_universe": None,
            "static_reachable": None,
            "dynamic_observed": None,
            "target_observed": None,
            "harness_observed": None,
            "dep_observed": None,
        },
        "identity": {},
        "target_coverage_rate": None,
    })
    assert "未知" in panel
    assert "<td>0</td>" not in panel


@pytest.mark.asyncio
async def test_html_explains_unfixed_reproduction_and_environment_uncertainty() -> None:
    unfixed = render_report_html(await _content(fix_validated=None))
    assert "故障复现：是" in unfixed
    assert "根因支持：是" in unfixed
    assert "修复验证：未验证/未提供修复版" in unfixed
    assert "新颖性：待外部核查" in unfixed
    assert "课程评定：未裁定" in unfixed
    assert "故障已复现，修复尚未验证" in unfixed

    unavailable = render_report_html(await _content(
        fault_reproduced=None,
        root_cause_supported=None,
        fix_validated=None,
        failure_classification="input_identity_mismatch",
    ))
    assert "故障复现：未知" in unavailable
    assert "复核未得出结论" in unavailable
    assert "执行/环境分类：input_identity_mismatch" in unavailable

    root_unknown = render_report_html(await _content(
        fault_reproduced=True,
        root_cause_supported=None,
        fix_validated=True,
    ))
    assert "故障复现：是" in root_unknown
    assert "根因支持：未知" in root_unknown
    assert "修复验证：已验证" in root_unknown
    assert "候选根因尚无法判定" in root_unknown


@pytest.mark.asyncio
async def test_html_uses_structured_fixed_result_over_stale_verification_rationale() -> None:
    output = render_report_html(await _content(
        fault_reproduced=True,
        root_cause_supported=True,
        fix_validated=None,
        fixed_compared=True,
        fixed_terminal_state="normal_exit",
        verification_rationale=(
            "Independent replay reproduced the fault but the fixed build failed "
            "or still crashes; fix NOT validated."
        ),
    ))

    assert "修复版对同一故障输入正常退出" in output
    assert "合法功能回归未验证" in output
    assert "fixed build failed or still crashes" not in output


@pytest.mark.asyncio
async def test_html_writer_is_atomic_and_has_no_external_dependencies(
    tmp_path: Path,
) -> None:
    destination = write_report_html(await _content(), tmp_path / "report.html")

    text = destination.read_text(encoding="utf-8")
    assert destination.is_file()
    assert not destination.with_suffix(".html.tmp").exists()
    assert "<link " not in text
    assert "<script" not in text
    assert "http://" not in text and "https://" not in text


def test_cli_report_content_accepts_bundle_and_report_result_shapes() -> None:
    content = {"task": {}, "summary": {}}

    assert _report_content({"report": content}) == content
    assert _report_content({"content": content}) == content
    assert _report_content(content) == content
    with pytest.raises(ValueError, match="structured VulnAgent report"):
        _report_content({"summary": {}})


@pytest.mark.asyncio
async def test_pdf_writer_creates_atomic_printable_artifact(tmp_path: Path, monkeypatch) -> None:
    reportlab_platypus = pytest.importorskip("reportlab.platypus")

    paragraph_text: list[str] = []
    original_paragraph = reportlab_platypus.Paragraph

    def capture_paragraph(text, style):
        paragraph_text.append(str(text))
        return original_paragraph(text, style)

    monkeypatch.setattr(reportlab_platypus, "Paragraph", capture_paragraph)
    report = await _content(fix_validated=None)
    report["research_activity"] = {
        "unresolved_operation_count": 1,
        "task_identity_mismatch_count": 0,
        "operations": [{
            "operation_id": "op-pdf",
            "round_no": 1,
            "requested_action": "fuzz",
            "adapter_action": "fuzz",
            "state": "observed",
            "actual_action": {
                "call_count": 1,
                "calls": [{
                    "runner": "SubprocessDockerRunner",
                    "image": "research-base:test",
                    "inner_command_sha256": "c" * 64,
                }],
            },
        }],
    }
    destination = write_report_pdf(report, tmp_path / "report.pdf")

    assert destination.read_bytes().startswith(b"%PDF-")
    assert destination.stat().st_size > 5_000
    assert not destination.with_suffix(".pdf.tmp").exists()
    assert any("故障复现：是" in text for text in paragraph_text)
    assert any("修复验证：未验证/未提供修复版" in text for text in paragraph_text)
    assert any("崩溃生命周期未闭合" in text for text in paragraph_text)
    assert any("仅记录差异，不改变漏洞裁决" in text for text in paragraph_text)
    assert any("当前独立重放使用原始样例" in text for text in paragraph_text)
    assert any("研究动作记录" in text for text in paragraph_text)
    assert any("SHA-256 cccccccccccccccc" in text for text in paragraph_text)

    unknown_root_destination = write_report_pdf(
        await _content(
            fault_reproduced=True,
            root_cause_supported=None,
            fix_validated=True,
        ),
        tmp_path / "root-cause-unknown.pdf",
    )
    assert unknown_root_destination.read_bytes().startswith(b"%PDF-")
    assert any("根因支持：未知" in text for text in paragraph_text)
    assert any("候选根因尚无法判定" in text for text in paragraph_text)
