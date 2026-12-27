"""AUD-16 T5.9: the structured termination code and its one-sentence
explanation must be visible in the HTML and PDF exports without changing any
existing risk projection or course-eligibility decision.

PDF text is captured by monkeypatching ``reportlab.platypus.Paragraph`` (the
same technique as ``test_html_export.py``): ``STSong-Light`` is a CID font and
reportlab writes no ``ToUnicode`` CMap, so a byte search over the produced PDF
cannot work.  When reportlab is absent the PDF cases skip instead of pretending
to pass.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from vulnagent.agent_runtime.observation_loop import TERMINATION_DETAILS
from vulnagent.cases.case_ledger import (
    ROOTCAUSE_INDEPENDENT,
    REVIEW_CONFIRMED,
    CaseEntry,
    evaluate_course_eligibility,
)
from vulnagent.contracts import (
    ReportRequest,
    Target,
    TargetType,
    Task,
    TaskStatus,
)
from vulnagent.report.generator import StructuredReportGenerator
from vulnagent.report.html import render_report_html
from vulnagent.report.pdf import termination_text_rows, write_report_pdf

#: The four codes introduced for P2-P5 in this batch.
NEW_CODES = (
    "observation_harness_blocked",
    "observation_input_reach_unproven",
    "observation_evidence_gap",
    "observation_coverage_unmeasured",
)

#: Every key both ``return`` blocks of ``_build_risk_summary`` already had.
PRE_EXISTING_FIELDS = (
    "overall_level",
    "overall_level_rank",
    "overall_level_cn",
    "headline",
    "conclusion",
    "termination_reason",
    "termination_reasons",
    "execution_state",
    "execution_reasons",
    "counts",
    "top_risks",
)


def _task(
    *,
    status: TaskStatus = TaskStatus.CREATED,
    code: str | None = None,
    detail: str | None = None,
    error: str | None = None,
) -> Task:
    metadata: dict = {}
    if code is not None or detail is not None:
        metadata["termination"] = {
            "termination_code": code,
            "termination_detail": detail,
        }
    return Task(
        task_id="task-term",
        target=Target(
            target_id="target-term", path="src/", target_type=TargetType.SOURCE,
        ),
        status=status,
        error=error,
        metadata=metadata,
    )


async def _content(**task_options) -> dict:
    report = await StructuredReportGenerator().generate(
        ReportRequest(task=_task(**task_options), findings=[], evidence=[])
    )
    return report.content


@pytest.mark.parametrize("code", NEW_CODES)
async def test_each_new_code_is_visible_in_html_with_an_explanation(code: str) -> None:
    detail = TERMINATION_DETAILS[code]
    assert detail.strip()
    # The displayed text must be a sentence, not a bare enum name.
    assert "observation_" not in detail

    content = await _content(code=code, detail=detail)
    risk = content["risk_summary"]

    assert risk["termination_code"] == code
    assert risk["termination_detail"] == detail

    output = render_report_html(content)
    assert f"<code>{code}</code>" in output
    assert detail in output
    assert "终止说明" in output


@pytest.mark.parametrize(
    ("status", "error", "expected_conclusion"),
    [
        (TaskStatus.CREATED, None, "no_candidate_unknown_state"),
        (TaskStatus.FAILED, "harness smoke failed", "task_failed"),
    ],
)
async def test_termination_code_does_not_change_the_existing_risk_projection(
    status: TaskStatus,
    error: str | None,
    expected_conclusion: str,
) -> None:
    baseline = (await _content(status=status, error=error))["risk_summary"]
    coded = (await _content(
        status=status,
        error=error,
        code="observation_coverage_unmeasured",
        detail=TERMINATION_DETAILS["observation_coverage_unmeasured"],
    ))["risk_summary"]

    # Both branches of ``_build_risk_summary`` are exercised.
    assert baseline["conclusion"] == expected_conclusion
    assert coded["conclusion"] == expected_conclusion

    for field in PRE_EXISTING_FIELDS:
        assert coded[field] == baseline[field]
    for field in ("conclusion", "overall_level", "counts", "top_risks"):
        assert coded[field] == baseline[field]

    assert coded["termination_code"] == "observation_coverage_unmeasured"
    assert coded["termination_detail"] == TERMINATION_DETAILS[
        "observation_coverage_unmeasured"
    ]


async def test_failed_task_branch_renders_code_and_detail_in_html() -> None:
    code = "observation_harness_blocked"
    detail = TERMINATION_DETAILS[code]
    content = await _content(
        status=TaskStatus.FAILED,
        error="harness smoke failed",
        code=code,
        detail=detail,
    )
    risk = content["risk_summary"]

    assert risk["conclusion"] == "task_failed"
    assert risk["termination_code"] == code
    assert risk["termination_detail"] == detail

    output = render_report_html(content)
    assert f"<code>{code}</code>" in output
    assert detail in output


def test_course_eligibility_is_unchanged_by_termination_metadata() -> None:
    entry = CaseEntry(
        case_id="c1",
        project="libarchive",
        commit="6f1f0e5",
        root_cause_key="libarchive:rar5:out_of_bounds",
        cwe="CWE-125",
        severity="high",
        source="known_disclosure",
        input_sha256="a" * 64,
        verification_run_id="verify-1",
        review_status=REVIEW_CONFIRMED,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        severity_basis="attacker-controlled archive reaches parser bounds",
        harm_statement="out-of-bounds read in RAR5 parser",
        raw_artifacts_verified=True,
    )
    baseline = evaluate_course_eligibility(entry)

    task = _task(
        code="observation_evidence_gap",
        detail=TERMINATION_DETAILS["observation_evidence_gap"],
    )
    assert task.metadata["termination"]["termination_code"] == "observation_evidence_gap"

    assert evaluate_course_eligibility(entry) == baseline
    assert "termination_code" not in CaseEntry.__dataclass_fields__
    assert list(inspect.signature(evaluate_course_eligibility).parameters) == ["entry"]


async def test_report_without_termination_code_stays_valid_and_renders() -> None:
    content = await _content()
    risk = content["risk_summary"]

    assert risk.get("termination_code") is None
    assert risk.get("termination_detail") is None

    output = render_report_html(content)
    assert "终止码：" not in output
    assert "终止说明" not in output


async def test_pdf_renders_code_and_detail(tmp_path: Path, monkeypatch) -> None:
    platypus = pytest.importorskip("reportlab.platypus")
    captured: list[str] = []
    original_paragraph = platypus.Paragraph

    def capture_paragraph(text, style):
        captured.append(str(text))
        return original_paragraph(text, style)

    monkeypatch.setattr(platypus, "Paragraph", capture_paragraph)

    code = "observation_coverage_unmeasured"
    detail = TERMINATION_DETAILS[code]
    content = await _content(code=code, detail=detail)
    destination = write_report_pdf(content, tmp_path / "report.pdf")

    assert destination.is_file()
    assert any(f"终止码：{code}" in text for text in captured)
    assert any(f"终止说明：{detail}" in text for text in captured)


async def test_pdf_without_termination_code_renders(tmp_path: Path) -> None:
    pytest.importorskip("reportlab.platypus")
    content = await _content()
    destination = write_report_pdf(content, tmp_path / "report.pdf")

    assert destination.is_file()
    assert termination_text_rows(content["risk_summary"]) == []
