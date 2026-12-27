"""Printable PDF projection of the existing structured report."""

from __future__ import annotations

import html
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from vulnagent.report.patch_certificates import read_patch_block


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


_STATUS_CN = {
    "confirmed": "已确认",
    "rejected": "已排除",
    "uncertain": "待人工复核",
    "candidate": "候选",
    "verifying": "复核中",
    "unverified": "未独立验证",
}
_CALL_MODE_CN = {
    "async": "异步（async）",
    "sync": "同步（sync）",
    "mixed": "混合（同步 + 异步）",
}
#: AUD-06b: no verified finding means no "highest risk level" may be claimed.
_OVERALL_LEVEL_DISPLAY = {
    "no_verified_finding": "未验证（不计风险等级）",
    "NONE": "无",
}


def _recorded(value: Any) -> str:
    """Model-info cells: a missing value reads 未记录, never ``null`` or ``—``."""

    if value is None or value == "":
        return "未记录"
    return _text(value)


def _recorded_distribution(value: Any) -> str:
    parts = []
    for raw in _list(value):
        item = _mapping(raw)
        parts.append(
            f"{_text(item.get('value'))} ×{_text(item.get('calls', item.get('count')))}"
        )
    return "、".join(parts) or "未记录"


def _recorded_tokens(value: Any) -> str:
    item = _mapping(value)
    parts = [
        f"{key} {_text(item[key])}"
        for key in ("prompt_tokens", "completion_tokens", "total_tokens")
        if item.get(key) is not None
    ]
    return " / ".join(parts) or "未记录"


def model_info_text_rows(model_info: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Plain-text rows of the 模型调用信息 table, in render order.

    This is the exact projection ``write_report_pdf`` turns into paragraphs.
    It exists because the PDF text cannot be read back in this environment:
    ``STSong-Light`` is a CID font and reportlab writes no ``ToUnicode`` CMap,
    so a byte search for either Chinese or ASCII content always fails.  Tests
    therefore verify the rows the renderer consumes instead of parsing bytes.
    Missing values read ``未记录`` -- never ``null`` or ``—``.
    """

    call_mode = model_info.get("call_mode")
    return [
        ("提供方 (provider)", _recorded(model_info.get("provider"))),
        ("模型 (model)", _recorded(model_info.get("model"))),
        ("接口地址 (base_url)", _recorded(model_info.get("base_url"))),
        ("max_tokens", _recorded_distribution(model_info.get("max_tokens"))),
        ("reasoning_effort", _recorded_distribution(model_info.get("reasoning_effort"))),
        ("temperature", _recorded_distribution(model_info.get("temperature"))),
        (
            "调用方式 (call_mode)",
            _CALL_MODE_CN.get(str(call_mode), _recorded(call_mode))
            if call_mode
            else "未记录",
        ),
        ("Run ID (run_id)", _recorded(model_info.get("run_id"))),
        ("采样条数 (sample_count)", _recorded(model_info.get("sample_count"))),
        ("总 tokens (total_tokens)", _recorded_tokens(model_info.get("total_tokens"))),
    ]


def finding_authority_text(
    row: Mapping[str, Any], verification: Mapping[str, Any],
) -> dict[str, str]:
    """Printed status / authority badge / superseded line for one finding.

    ``write_report_pdf`` consumes these strings directly, so a test on this
    function checks the same text the reader sees.
    """

    authority = str(
        row.get("status_authority")
        or ("verification" if verification else "discovery")
    )
    authority_mark = (
        "【已独立验证】" if authority == "verification"
        else "【未验证 · 仅发现侧】"
    )
    status_code = str(
        _mapping(row.get("reasoning")).get("status")
        or _mapping(row.get("finding")).get("status")
        or "candidate"
    )
    status_cn = _STATUS_CN.get(status_code, status_code)
    superseded_items = []
    for raw_superseded in _list(row.get("superseded_by")):
        previous = _mapping(raw_superseded)
        previous_status = str(previous.get("status") or "unknown")
        superseded_items.append(
            "{}（已被 {} 取代）".format(
                _STATUS_CN.get(previous_status, previous_status), status_cn,
            )
        )
    return {
        "status": status_cn,
        "authority_mark": authority_mark,
        "superseded_line": "历史判定：" + "；".join(superseded_items) if superseded_items else "",
    }


def termination_text_rows(risk: Mapping[str, Any]) -> list[tuple[str, str]]:
    """AUD-16: printed termination rows consumed by ``write_report_pdf``.

    A completed run carries neither field, so no row is emitted (the PDF must
    not print an empty ``—`` placeholder as if a termination existed).
    """

    rows: list[tuple[str, str]] = []
    code = risk.get("termination_code")
    detail = risk.get("termination_detail")
    if code:
        rows.append(("终止码", str(code)))
    if detail:
        rows.append(("终止说明", str(detail)))
    return rows


def write_report_pdf(
    report: Mapping[str, Any],
    output_path: Path,
    *,
    title: str = "VulnAgent 漏洞分析报告",
) -> Path:
    """Atomically write a self-contained PDF from structured report fields.

    ReportLab is imported lazily so the core service remains usable when the
    optional ``report-export`` dependency is not installed.
    """

    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.platypus import (
            KeepTogether,
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:  # pragma: no cover - exercised in minimal installs
        raise RuntimeError(
            'PDF export requires: python -m pip install -e ".[report-export]"'
        ) from exc

    try:
        pdfmetrics.getFont("STSong-Light")
    except KeyError:
        pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))

    destination = output_path.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    styles = getSampleStyleSheet()
    body = ParagraphStyle(
        "VulnAgentBody",
        parent=styles["BodyText"],
        fontName="STSong-Light",
        fontSize=9,
        leading=14,
        textColor=colors.HexColor("#243047"),
        spaceAfter=4,
    )
    muted = ParagraphStyle(
        "VulnAgentMuted",
        parent=body,
        fontSize=7.5,
        leading=11,
        textColor=colors.HexColor("#667085"),
    )
    heading = ParagraphStyle(
        "VulnAgentHeading",
        parent=body,
        fontSize=15,
        leading=20,
        textColor=colors.HexColor("#1f3a8a"),
        spaceBefore=10,
        spaceAfter=8,
    )
    finding_heading = ParagraphStyle(
        "VulnAgentFindingHeading",
        parent=body,
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#172554"),
        spaceAfter=5,
    )
    title_style = ParagraphStyle(
        "VulnAgentTitle",
        parent=body,
        fontSize=22,
        leading=29,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#17348a"),
        spaceAfter=14,
    )

    def para(value: Any, style: Any = body) -> Any:
        safe = html.escape(_text(value), quote=True).replace("\n", "<br/>")
        return Paragraph(safe, style)

    def table(data: list[list[Any]], widths: list[float] | None = None) -> Any:
        item = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
        item.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9efff")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#17348a")),
                    ("FONTNAME", (0, 0), (-1, -1), "STSong-Light"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("LEADING", (0, 0), (-1, -1), 10),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d8e0ef")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8faff")]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        return item

    task = _mapping(report.get("task"))
    target = _mapping(task.get("target"))
    summary = _mapping(report.get("summary"))
    risk = _mapping(report.get("risk_summary"))
    counts = _mapping(risk.get("counts"))
    compliance_notice = report.get("compliance_notice") or "仅用于安全审计与防御研究，仅限教学实验使用"
    story: list[Any] = [
        para(title, title_style),
        para(compliance_notice, muted),
        table(
            [
                [para("Task", muted), para("Target", muted), para("类型", muted), para("状态", muted)],
                [
                    para(task.get("task_id")),
                    para(target.get("target_id")),
                    para(target.get("target_type")),
                    para(task.get("status")),
                ],
            ],
            [42 * mm, 56 * mm, 28 * mm, 34 * mm],
        ),
        Spacer(1, 4 * mm),
        table(
            [
                [para("Findings", muted), para("Evidence", muted), para("Confirmed", muted), para("Rejected", muted), para("最高风险", muted)],
                [
                    para(summary.get("finding_count", 0)),
                    para(summary.get("evidence_count", 0)),
                    para(counts.get("confirmed", 0)),
                    para(counts.get("rejected", 0)),
                    para(_OVERALL_LEVEL_DISPLAY.get(
                        str(risk.get("overall_level") or "NONE"),
                        risk.get("overall_level") or "NONE",
                    )),
                ],
            ],
            [32 * mm] * 5,
        ),
        para("任务与风险摘要", heading),
        para(risk.get("headline")),
        para(f"目标路径：{_text(target.get('path'))}", muted),
        para(f"创建时间：{_text(task.get('created_at'))}", muted),
    ]

    # AUD-16: structured termination code + one-sentence explanation.
    for label, value in termination_text_rows(risk):
        story.append(para(f"{label}：{value}", muted))

    collaboration = _mapping(report.get("collaboration"))
    plan = _mapping(collaboration.get("plan"))
    review = _mapping(collaboration.get("review"))
    story.append(para("计划、派发与结构复核", heading))
    story.append(para("计划　" + " / ".join(map(str, _list(plan.get("requested")) or ["未记录"]))))
    for row in _list(collaboration.get("dispatches")):
        if isinstance(row, dict):
            story.append(para(f"{row.get('route')} · {row.get('reason') or '未记录'}", muted))
    story.append(para("复核　" + str(review.get("status", "未记录"))))
    for note in [*_list(review.get("notes")), *_list(review.get("advisories"))]:
        story.append(para(note, muted))
    patches = _mapping(report.get("patch_certificates"))
    patches = read_patch_block(dict(patches)) if patches else {}
    if patches.get("policy") == "patch-review/2":
        story.append(para(
            f"完整补丁验收通过 {patches.get('verified_count', 0)} 项"
            f"（其中严格原件齐备 {patches.get('strict_verified_count', 0)} 项），"
            f"部分检查通过 {patches.get('partial_count', 0)} 项"))
        for row in _list(patches.get("certificates")):
            projection = _mapping(row.get("acceptance_projection"))
            historical = _mapping(projection.get("historical_claim"))
            current = _mapping(projection.get("current_acceptance"))
            missing = _list(projection.get("missing_originals"))
            story.append(para(f"{row['candidate_id']} · {row['review_status']} · "
                              + ", ".join(row["review_reasons"]), muted))
            quality = _mapping(row.get("repair_quality"))
            story.append(para("修复质量参考　" + str(quality.get("summary_zh", "未评分")), muted))
            story.append(para(
                "历史声明：" + ("曾标记通过" if historical.get("recorded_verified") is True
                                else "未声明通过")
                + "；当前验收：" + str(current.get("review_status") or "未记录")
                + "；缺失原件：" + ("、".join(map(str, missing)) if missing else "无"),
                muted,
            ))

    # AUD-06b: the course requires the report to disclose model version,
    # parameters and call mode.  Missing values are printed as 未记录 (never
    # ``null``) and the incomplete-field list explains why.
    model_info = _mapping(report.get("model_info"))
    if model_info:
        limitations = _mapping(report.get("limitations"))
        incomplete = _list(limitations.get("model_info_incomplete"))
        info_rows = [
            [para("字段", muted), para("值", muted)],
            *[
                [para(label, muted), para(value)]
                for label, value in model_info_text_rows(model_info)
            ],
        ]
        story.extend([
            para("模型调用信息", heading),
            table(info_rows, [55 * mm, 105 * mm]),
            Spacer(1, 3 * mm),
        ])
        if model_info.get("status") == "no_model_calls":
            story.append(para("本次任务没有记录模型调用，以上参数无法回查。", muted))
        if incomplete:
            story.append(para(
                "未记录字段：" + "、".join(_text(item) for item in incomplete)
                + "（历史运行可能没有记录模型参数或用量）。",
                muted,
            ))

    activity = _mapping(report.get("research_activity"))
    operations = _list(activity.get("operations"))
    if operations:
        activity_rows = [[
            para("回合 / Operation", muted),
            para("请求动作 / Adapter", muted),
            para("状态", muted),
            para("Runner 调用摘要", muted),
        ]]
        state_labels = {
            "decision_only": "决策已记录，动作未开始",
            "observed": "动作结果已观察",
            "failed_unknown": "动作失败，结果可能未知",
            "interrupted_unknown": "动作开始后无观察结果",
            "conflict": "事件身份或引用冲突",
        }
        for raw_operation in operations:
            operation = _mapping(raw_operation)
            actual = _mapping(operation.get("actual_action"))
            calls = _list(actual.get("calls"))
            if calls:
                first_call = _mapping(calls[0])
                actual_text = (
                    f"{_text(actual.get('call_count', len(calls)))} 次；"
                    f"{_text(first_call.get('runner'))} / "
                    f"{_text(first_call.get('image'))}；命令 SHA-256 "
                    f"{str(first_call.get('inner_command_sha256') or '')[:16]}…"
                )
            else:
                actual_text = _text(
                    operation.get("actual_action")
                    or operation.get("actual_action_status", "unknown")
                )
            action_text = " / ".join(
                str(value) for value in (
                    operation.get("requested_action"),
                    operation.get("adapter_action"),
                ) if value
            )
            operation_text = (
                f"{_text(operation.get('round_no'))} / "
                f"{str(operation.get('operation_id') or '')[:16]}"
            )
            activity_rows.append([
                para(operation_text, muted),
                para(action_text, muted),
                para(state_labels.get(
                    str(operation.get("state") or ""),
                    operation.get("state") or "unknown",
                ), muted),
                para(actual_text, muted),
            ])
        story.extend([
            para("研究动作记录", heading),
            para(
                f"未决动作：{_text(activity.get('unresolved_operation_count', 0))}；"
                f"身份冲突：{_text(activity.get('task_identity_mismatch_count', 0))}",
                muted,
            ),
            table(activity_rows, [31 * mm, 35 * mm, 31 * mm, 81 * mm]),
            Spacer(1, 3 * mm),
        ])
    elif activity.get("legacy_event_count_without_operation_id"):
        story.extend([
            para("研究动作记录", heading),
            para(
                "存在无法关联到 operation ID 的旧事件："
                + _text(activity.get("legacy_event_count_without_operation_id")),
                muted,
            ),
        ])

    binary_protection = _mapping(report.get("binary_protection_analysis"))
    if binary_protection:
        protection = _mapping(binary_protection.get("protection"))
        restoration = _mapping(binary_protection.get("restoration"))
        validation = _mapping(restoration.get("validation"))
        metrics = _mapping(restoration.get("metrics"))
        deobfuscation = _mapping(binary_protection.get("deobfuscation"))
        readability = _mapping(deobfuscation.get("readability"))
        story.extend(
            [
                para(binary_protection.get("title") or "二进制程序保护分析专项", heading),
                table(
                    [
                        [para("保护类型", muted), para("强度", muted), para("还原状态", muted), para("可解析", muted), para("耗时", muted)],
                        [
                            para(protection.get("family") or "未归因"),
                            para(f"L{_text(protection.get('level') or 0)}"),
                            para(restoration.get("status") or "not_run"),
                            para(bool(validation.get("parseable"))),
                            para(f"{_text(metrics.get('elapsed_ms') or 0)} ms"),
                        ],
                    ],
                    [34 * mm, 24 * mm, 38 * mm, 28 * mm, 36 * mm],
                ),
                para(
                    "混淆类型：{types}　可读性：{before} → {after}".format(
                        types="、".join(map(_text, _list(deobfuscation.get("detected_types")))) or "未检出",
                        before=_text(readability.get("before") or 0),
                        after=_text(readability.get("after") or 0),
                    )
                ),
            ]
        )
        chain_data = [[para("阶段", muted), para("Evidence ID", muted), para("来源", muted)]]
        for raw_item in _list(binary_protection.get("evidence_chain")):
            item = _mapping(raw_item)
            chain_data.append([
                para(item.get("stage"), muted),
                para(item.get("evidence_id"), muted),
                para(item.get("source"), muted),
            ])
        if len(chain_data) > 1:
            story.append(table(chain_data, [66 * mm, 55 * mm, 39 * mm]))

    software_code = _mapping(report.get("software_code_security"))
    if software_code:
        distribution = _mapping(software_code.get("risk_level_distribution"))
        story.extend(
            [
                para(software_code.get("title") or "大模型服务代码安全审计", heading),
                para(software_code.get("compliance_notice"), muted),
                table(
                    [
                        [para("代码风险", muted), para("高风险", muted), para("中风险", muted), para("低风险", muted)],
                        [
                            para(software_code.get("finding_count", 0)),
                            para(distribution.get("HIGH", 0)),
                            para(distribution.get("MEDIUM", 0)),
                            para(distribution.get("LOW", 0)),
                        ],
                    ],
                    [40 * mm] * 4,
                ),
            ]
        )
        for raw_dossier in _list(software_code.get("dossiers")):
            dossier = _mapping(raw_dossier)
            location = _mapping(dossier.get("source_location"))
            assessment = _mapping(dossier.get("agent_assessment"))
            dynamic = _mapping(dossier.get("dynamic_validation"))
            remediation = _mapping(dossier.get("remediation"))
            block = [
                para(dossier.get("title"), finding_heading),
                para(
                    "类型：{kind}　等级：{severity}　状态：{status}　CWE：{cwe}".format(
                        kind=_text(dossier.get("vulnerability_type")),
                        severity=_text(dossier.get("risk_level")),
                        status=_text(dossier.get("status")),
                        cwe=_text(dossier.get("cwe_id")),
                    ),
                    muted,
                ),
                para(
                    "源码定位：{file} · {function} · line {line}".format(
                        file=_text(location.get("file_path")),
                        function=_text(location.get("function_name")),
                        line=_text(location.get("line_start")),
                    )
                ),
                para("智能体研判：" + _text(assessment.get("summary") or "尚无")),
                para(
                    "受控验证："
                    + (
                        "用例 {cases}，异常 {anomalies}，环境已重置：{reset}".format(
                            cases=_text(dynamic.get("case_count", 0)),
                            anomalies=_text(dynamic.get("anomaly_count", 0)),
                            reset=_text(dynamic.get("reset_completed", False)),
                        )
                        if dynamic
                        else "未执行"
                    )
                ),
                para(
                    "修复方向："
                    + _text(
                        assessment.get("remediation_summary")
                        or remediation.get("agent_summary")
                        or remediation.get("priority_label")
                    )
                ),
            ]
            chain_data = [[para("阶段", muted), para("Evidence ID", muted), para("来源", muted)]]
            for raw_item in _list(dossier.get("evidence_chain")):
                item = _mapping(raw_item)
                chain_data.append(
                    [
                        para(item.get("stage"), muted),
                        para(item.get("evidence_id"), muted),
                        para(item.get("source"), muted),
                    ]
                )
            if len(chain_data) > 1:
                block.append(table(chain_data, [55 * mm, 65 * mm, 40 * mm]))
            story.extend([KeepTogether(block), Spacer(1, 4 * mm)])

    story.append(para("漏洞发现与独立复核", heading))

    finding_rows = _list(report.get("findings"))
    if not finding_rows:
        story.append(para("本次报告没有漏洞发现。"))
    for index, raw_row in enumerate(finding_rows, 1):
        row = _mapping(raw_row)
        finding = _mapping(row.get("finding"))
        # G4: use the verification-bound severity_assessment as the authoritative
        # grade; the discovery-side "severity" block is only a secondary suggestion.
        severity = _mapping(
            row.get("severity_assessment") or row.get("severity"))
        reasoning = _mapping(row.get("reasoning"))
        assessment = _mapping(row.get("verification_assessment"))
        verification = _mapping(row.get("verification"))
        remediation = _mapping(row.get("remediation"))
        location = _mapping(finding.get("location"))
        # AUD-06b: the status origin must be readable in print.  A
        # discovery-side status carries a dashed badge, never a green
        # "verified" one.
        authority_text = finding_authority_text(row, verification)
        status_cn = authority_text["status"]
        authority_mark = authority_text["authority_mark"]
        overview = [
            para(f"#{index}  {_text(finding.get('title'))}", finding_heading),
            para(
                "Severity: {severity}　Status: {status} {authority}　CWE: {cwe}　Confidence: {confidence}".format(
                    severity=_text(severity.get("label") or finding.get("severity")),
                    status=_text(status_cn),
                    authority=_text(authority_mark),
                    cwe=_text(finding.get("cwe_id")),
                    confidence=_text(finding.get("confidence")),
                ),
                muted,
            ),
            para(
                "位置：{file} · {function} · line {line} · {address}".format(
                    file=_text(location.get("file_path")),
                    function=_text(location.get("function_name")),
                    line=_text(location.get("line_start")),
                    address=_text(location.get("binary_address")),
                ),
                muted,
            ),
            para(finding.get("description")),
            table(
                [
                    [para("独立复核", muted), para("修复建议", muted)],
                    [
                        para(
                            "{note}\n依据：{rationale}\n复核置信度：{confidence}\n分项状态：{assessment}\nCrash 生命周期：{lifecycle}".format(
                                note=_text(reasoning.get("note")),
                                rationale=_text(
                                    assessment.get("display_rationale")
                                    or verification.get("rationale")
                                    or reasoning.get("rationale")
                                ),
                                confidence=_text(
                                    verification.get("confidence")
                                    or reasoning.get("confidence")
                                ),
                                assessment=_text(assessment.get("summary")),
                                lifecycle=_text(
                                    _mapping(assessment.get("crash_lifecycle")).get(
                                        "summary"
                                    ) or "未提供生命周期记录"
                                ),
                            )
                        ),
                        para(
                            "{priority}\n{guidance}\n{disclaimer}".format(
                                priority=_text(remediation.get("priority_label")),
                                guidance="；".join(
                                    _text(item)
                                    for item in _list(remediation.get("guidance"))
                                )
                                or _text(remediation.get("guidance")),
                                disclaimer=_text(remediation.get("disclaimer")),
                            )
                        ),
                    ],
                ],
                [80 * mm, 80 * mm],
            ),
        ]
        if authority_text["superseded_line"]:
            # AUD-06b: which earlier verdict this finding replaced must stay
            # visible in the printed report, not only in the JSON payload.
            overview.insert(
                2, para(authority_text["superseded_line"], muted),
            )
        evidence_data = [
            [para("Evidence ID", muted), para("类型", muted), para("来源", muted), para("可靠度", muted), para("说明", muted)]
        ]
        for raw_evidence in _list(row.get("evidence")):
            evidence = _mapping(raw_evidence)
            evidence_data.append(
                [
                    para(evidence.get("evidence_id"), muted),
                    para(evidence.get("evidence_type"), muted),
                    para(evidence.get("source"), muted),
                    para(evidence.get("reliability"), muted),
                    para(evidence.get("description"), muted),
                ]
            )
        if len(evidence_data) > 1:
            overview.extend(
                [
                    Spacer(1, 2 * mm),
                    table(evidence_data, [39 * mm, 25 * mm, 28 * mm, 16 * mm, 52 * mm]),
                ]
            )
        story.extend([KeepTogether(overview), Spacer(1, 5 * mm)])

    story.extend([PageBreak(), para("Evidence 时间线", heading)])
    timeline_data = [
        [para("时间", muted), para("Evidence ID", muted), para("类型", muted), para("来源", muted), para("说明", muted)]
    ]
    for raw_item in _list(report.get("evidence_timeline")):
        item = _mapping(raw_item)
        timeline_data.append(
            [
                para(item.get("timestamp"), muted),
                para(item.get("evidence_id"), muted),
                para(item.get("evidence_type"), muted),
                para(item.get("source"), muted),
                para(item.get("description"), muted),
            ]
        )
    if len(timeline_data) == 1:
        story.append(para("无 Evidence 时间线。"))
    else:
        story.append(table(timeline_data, [28 * mm, 39 * mm, 24 * mm, 27 * mm, 42 * mm]))

    limitations = _mapping(report.get("limitations"))
    missing = _list(limitations.get("missing_evidence_ids"))
    unverified = _list(limitations.get("unverified_finding_ids"))
    story.extend(
        [
            para("限制与完整性检查", heading),
            para("缺失 Evidence ID：" + (", ".join(map(_text, missing)) if missing else "无")),
            para("尚未独立复核 Finding：" + (", ".join(map(_text, unverified)) if unverified else "无")),
            para("本报告是结构化事实的展示层，不等同于漏洞可利用性证明。", muted),
        ]
    )

    doc = SimpleDocTemplate(
        str(temporary),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=17 * mm,
        title=title,
        author="VulnAgent",
    )

    def footer(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setTitle(title)
        canvas.setAuthor("VulnAgent")
        canvas.setFont("STSong-Light", 7)
        canvas.setFillColor(colors.HexColor("#697386"))
        canvas.drawString(18 * mm, 9 * mm, "仅用于安全审计与防御研究 · 教学实验")
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"第 {document.page} 页")
        canvas.restoreState()

    try:
        doc.build(story, onFirstPage=footer, onLaterPages=footer)
        temporary.replace(destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return destination
