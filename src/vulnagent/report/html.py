"""Offline, escaped HTML projection of the existing structured report."""

from __future__ import annotations

import html
from vulnagent.report.patch_certificates import read_patch_block
from collections.abc import Mapping
from pathlib import Path
from typing import Any


_STATUS_CN = {
    "confirmed": "已确认",
    "rejected": "已排除",
    "uncertain": "待人工复核",
    "candidate": "候选",
    "verifying": "复核中",
    # AUD-06: no independent VerificationResult exists; discovery status is
    # never promoted into a conclusion.
    "unverified": "未独立验证",
}
_RESEARCH_ACTIVITY_CN = {
    "decision_only": "已记录决策，未记录动作开始",
    "observed": "动作结果已观察",
    "failed_unknown": "动作失败，结果可能未知",
    "interrupted_unknown": "动作开始后没有观察结果",
    "conflict": "事件身份或引用冲突",
}
#: AUD-06b: a report without any verified finding must not advertise a
#: "highest risk level"; the machine token stays visible to readers.
_OVERALL_LEVEL_DISPLAY = {
    "no_verified_finding": "未验证（不计风险等级）",
    "NONE": "无",
}


def _escape(value: Any) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        value = str(value).lower()
    return html.escape(str(value), quote=True)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _display_path(value: Any) -> Any:
    """Prefer repository-relative paths in portable offline reports."""

    if not isinstance(value, str) or not value:
        return value
    candidate = Path(value)
    if not candidate.is_absolute():
        return candidate.as_posix()
    repository_root = Path(__file__).resolve().parents[3]
    try:
        return candidate.resolve().relative_to(repository_root).as_posix()
    except (OSError, ValueError):
        return value


def _guidance(value: Any) -> str:
    items = _list(value)
    if items:
        return '<ul class="guidance">{}</ul>'.format(
            "".join(f"<li>{_escape(item)}</li>" for item in items)
        )
    return f"<p>{_escape(value)}</p>"


_CALL_MODE_CN = {
    "async": "异步（async）",
    "sync": "同步（sync）",
    "mixed": "混合（同步 + 异步）",
}


def _recorded(value: Any) -> str:
    """Model-info cells: a missing value reads 未记录, never ``null`` or ``—``."""

    if value is None or value == "":
        return "未记录"
    return _escape(value)


def _recorded_distribution(value: Any) -> str:
    items = _list(value)
    parts = []
    for raw in items:
        item = _mapping(raw)
        parts.append(
            f"{_escape(item.get('value'))} ×{_escape(item.get('calls', item.get('count')))}"
        )
    return "、".join(parts) or "未记录"


def _recorded_tokens(value: Any) -> str:
    item = _mapping(value)
    parts = [
        f"{key} {_escape(item[key])}"
        for key in ("prompt_tokens", "completion_tokens", "total_tokens")
        if item.get(key) is not None
    ]
    return " / ".join(parts) or "未记录"


def _model_info_panel(report: Mapping[str, Any]) -> str:
    """Course requirement: disclose model version, parameters and call mode."""

    info = _mapping(report.get("model_info"))
    if not info:
        return ""
    limitations = _mapping(report.get("limitations"))
    incomplete = _list(limitations.get("model_info_incomplete"))
    no_calls = info.get("status") == "no_model_calls"
    call_mode = info.get("call_mode")
    rows = [
        ("提供方", _recorded(info.get("provider"))),
        ("模型", _recorded(info.get("model"))),
        ("接口地址", _recorded(info.get("base_url"))),
        ("max_tokens", _recorded_distribution(info.get("max_tokens"))),
        ("reasoning_effort", _recorded_distribution(info.get("reasoning_effort"))),
        ("temperature", _recorded_distribution(info.get("temperature"))),
        (
            "调用方式",
            _CALL_MODE_CN.get(str(call_mode), _recorded(call_mode))
            if call_mode
            else "未记录",
        ),
        ("Run ID", _recorded(info.get("run_id"))),
        ("采样条数", _recorded(info.get("sample_count"))),
        ("总 tokens", _recorded_tokens(info.get("total_tokens"))),
    ]
    notice = (
        '<p class="muted">本次任务没有记录模型调用，以上参数无法回查。</p>'
        if no_calls
        else ""
    )
    incomplete_note = (
        '<p class="muted">未记录字段：{}（历史运行可能没有记录模型参数或用量）。</p>'.format(
            "、".join(f"<code>{_escape(item)}</code>" for item in incomplete)
        )
        if incomplete
        else ""
    )
    return """
<section class="panel model-info"><h2>模型调用信息</h2>
{notice}<table><thead><tr><th>字段</th><th>值</th></tr></thead><tbody>{rows}</tbody></table>
{incomplete_note}</section>""".format(
        notice=notice,
        rows="".join(f"<tr><td>{label}</td><td>{value}</td></tr>" for label, value in rows),
        incomplete_note=incomplete_note,
    )


def _finding_cards(rows: list[Any]) -> str:
    if not rows:
        return '<div class="empty">本次报告没有漏洞发现。</div>'
    cards: list[str] = []
    for index, raw_row in enumerate(rows, 1):
        row = _mapping(raw_row)
        finding = _mapping(row.get("finding"))
        # G4: use the verification-bound severity_assessment as the authoritative
        # grade; the discovery-side "severity" block is only a secondary
        # suggestion labeled "未核定".
        severity = _mapping(
            row.get("severity_assessment") or row.get("severity"))
        reasoning = _mapping(row.get("reasoning"))
        assessment = _mapping(row.get("verification_assessment"))
        remediation = _mapping(row.get("remediation"))
        verification = _mapping(row.get("verification"))
        location = _mapping(finding.get("location"))
        status = str(reasoning.get("status") or finding.get("status") or "candidate")
        status_label = _STATUS_CN.get(status, status)
        # AUD-06b: surface WHERE the status came from.  A discovery-side status
        # must never look like an independent verification outcome.
        authority = str(
            row.get("status_authority")
            or ("verification" if verification else "discovery")
        )
        if authority == "verification":
            authority_badge = (
                '<span class="authority authority-verification">已独立验证</span>'
            )
        else:
            authority_badge = (
                '<span class="authority authority-discovery">未验证 · 仅发现侧</span>'
            )
        superseded_items = []
        for raw_superseded in _list(row.get("superseded_by")):
            previous = _mapping(raw_superseded)
            previous_status = str(previous.get("status") or "unknown")
            superseded_items.append(
                "{}（已被 {} 取代）".format(
                    _escape(_STATUS_CN.get(previous_status, previous_status)),
                    _escape(status_label),
                )
            )
        superseded_html = (
            '<p class="superseded">历史判定：{}</p>'.format(
                "；".join(superseded_items)
            )
            if superseded_items
            else ""
        )
        evidence_rows = []
        for evidence in _list(row.get("evidence")):
            item = _mapping(evidence)
            evidence_rows.append(
                "<tr><td><code>{id}</code></td><td>{kind}</td><td>{source}</td>"
                "<td>{reliability}</td><td>{description}</td></tr>".format(
                    id=_escape(item.get("evidence_id")),
                    kind=_escape(item.get("evidence_type")),
                    source=_escape(item.get("source")),
                    reliability=_escape(item.get("reliability")),
                    description=_escape(item.get("description")),
                )
            )
        evidence_html = (
            "<table><thead><tr><th>Evidence ID</th><th>类型</th><th>来源</th>"
            "<th>可靠度</th><th>说明</th></tr></thead><tbody>{}</tbody></table>".format(
                "".join(evidence_rows)
            )
            if evidence_rows
            else '<div class="empty">没有可展示的关联 Evidence。</div>'
        )
        location_text = " · ".join(
            part
            for part in (
                str(_display_path(location.get("file_path")) or ""),
                str(location.get("function_name") or ""),
                f"line {location['line_start']}" if location.get("line_start") else "",
                str(location.get("binary_address") or ""),
            )
            if part
        )
        cards.append(
            """
<article class="finding">
  <div class="finding-head">
    <div><span class="index">#{index}</span><h3>{title}</h3></div>
    <div class="badges"><span class="severity severity-{severity_class}">{severity}</span><span class="status status-{status_class}">{status_label}</span>{authority_badge}</div>
  </div>
  <div class="facts">
    <span><b>{cwe}</b></span><span><b>类型</b> {kind}</span><span><b>置信度</b> {confidence}</span><span><b>位置</b> {location}</span>
  </div>
  {superseded_html}
  <p>{description}</p>
  <div class="two-col">
    <section><h4>独立复核</h4><p>{note}</p><p><b>依据：</b>{rationale}</p><p><b>复核置信度：</b>{verification_confidence}</p><p><b>分项状态：</b>{assessment_summary}</p><p><b>Crash 生命周期：</b>{lifecycle_summary}</p></section>
    <section><h4>修复建议</h4><p><b>{priority}</b></p><div>{guidance}</div><p class="muted">{disclaimer}</p></section>
  </div>
  <details><summary>关联证据（{evidence_count}）</summary>{evidence_html}</details>
</article>
""".format(
                index=index,
                title=_escape(finding.get("title")),
                severity_class=_escape(str(severity.get("label") or "unknown").casefold()),
                severity=_escape(severity.get("label") or finding.get("severity") or "UNKNOWN"),
                status_class=_escape(status.casefold()),
                status_label=_escape(status_label),
                authority_badge=authority_badge,
                superseded_html=superseded_html,
                cwe=_escape(finding.get("cwe_id")),
                kind=_escape(finding.get("vulnerability_type")),
                confidence=_escape(finding.get("confidence")),
                location=_escape(location_text),
                description=_escape(finding.get("description")),
                note=_escape(reasoning.get("note")),
                rationale=_escape(
                    assessment.get("display_rationale")
                    or verification.get("rationale")
                    or reasoning.get("rationale")
                ),
                verification_confidence=_escape(
                    verification.get("confidence") or reasoning.get("confidence")
                ),
                assessment_summary=_escape(assessment.get("summary")),
                lifecycle_summary=_escape(
                    _mapping(assessment.get("crash_lifecycle")).get("summary")
                    or "未提供生命周期记录"
                ),
                priority=_escape(remediation.get("priority_label")),
                guidance=_guidance(remediation.get("guidance")),
                disclaimer=_escape(remediation.get("disclaimer")),
                evidence_count=len(evidence_rows),
                evidence_html=evidence_html,
            )
        )
    return "".join(cards)


def _timeline_rows(rows: list[Any]) -> str:
    body = []
    for raw in rows:
        item = _mapping(raw)
        body.append(
            "<tr><td>{time}</td><td><code>{id}</code></td><td>{kind}</td>"
            "<td>{source}</td><td>{description}</td></tr>".format(
                time=_escape(item.get("timestamp")),
                id=_escape(item.get("evidence_id")),
                kind=_escape(item.get("evidence_type")),
                source=_escape(item.get("source")),
                description=_escape(item.get("description")),
            )
        )
    return "".join(body) or '<tr><td colspan="5" class="empty">无 Evidence 时间线。</td></tr>'


def _research_activity_panel(raw: Any) -> str:
    activity = _mapping(raw)
    operations = _list(activity.get("operations"))
    if not operations:
        legacy_count = activity.get("legacy_event_count_without_operation_id", 0)
        if not legacy_count:
            return ""
        return (
            '<section class="panel"><h2>研究动作记录</h2>'
            '<p>存在无法关联到 operation ID 的旧事件：{}</p></section>'
        ).format(_escape(legacy_count))

    rows: list[str] = []
    for raw_operation in operations:
        operation = _mapping(raw_operation)
        actual = _mapping(operation.get("actual_action"))
        calls = _list(actual.get("calls"))
        if calls:
            first_call = _mapping(calls[0])
            actual_text = (
                f"{actual.get('call_count', len(calls))} 次 Runner 调用；"
                f"{first_call.get('runner', 'unknown')} · "
                f"{first_call.get('image', 'unknown')} · 命令 SHA-256 "
                f"{str(first_call.get('inner_command_sha256') or '')[:16]}…"
            )
        else:
            actual_text = operation.get("actual_action") or operation.get(
                "actual_action_status", "unknown",
            )
        status = str(operation.get("state") or "unknown")
        label = _RESEARCH_ACTIVITY_CN.get(status, status)
        rows.append(
            "<tr><td>{round_no}</td><td><code>{operation_id}</code></td>"
            "<td>{action}</td><td>{state}</td><td>{actual}</td></tr>".format(
                round_no=_escape(operation.get("round_no")),
                operation_id=_escape(str(operation.get("operation_id") or "")[:20]),
                action=_escape(" / ".join(
                    str(value) for value in (
                        operation.get("requested_action"),
                        operation.get("adapter_action"),
                    ) if value
                )),
                state=_escape(label),
                actual=_escape(actual_text),
            )
        )
    return (
        '<section class="panel"><h2>研究动作记录</h2>'
        '<p>未决动作：{unresolved}；身份冲突：{conflicts}</p>'
        '<table><thead><tr><th>回合</th><th>Operation</th><th>请求/Adapter</th>'
        '<th>状态</th><th>实际 Runner 调用摘要</th></tr></thead><tbody>{rows}</tbody></table>'
        '</section>'
    ).format(
        unresolved=_escape(activity.get("unresolved_operation_count", 0)),
        conflicts=_escape(activity.get("task_identity_mismatch_count", 0)),
        rows="".join(rows),
    )


def _binary_protection_panel(raw: Any) -> str:
    chapter = _mapping(raw)
    if not chapter:
        return ""
    protection = _mapping(chapter.get("protection"))
    restoration = _mapping(chapter.get("restoration"))
    validation = _mapping(restoration.get("validation"))
    metrics = _mapping(restoration.get("metrics"))
    deobfuscation = _mapping(chapter.get("deobfuscation"))
    readability = _mapping(deobfuscation.get("readability"))
    chain_rows = "".join(
        "<tr><td>{stage}</td><td><code>{id}</code></td><td>{source}</td></tr>".format(
            stage=_escape(_mapping(item).get("stage")),
            id=_escape(_mapping(item).get("evidence_id")),
            source=_escape(_mapping(item).get("source")),
        )
        for item in _list(chapter.get("evidence_chain"))
    ) or '<tr><td colspan="3" class="empty">无专项 Evidence。</td></tr>'
    detected = "、".join(map(str, _list(deobfuscation.get("detected_types")))) or "未检出"
    return """
<section class="panel protection-panel"><h2>{title}</h2>
<div class="facts"><span><b>保护类型</b> {family}</span><span><b>强度</b> L{level}</span>
<span><b>置信度</b> {confidence}</span><span><b>还原状态</b> {status}</span></div>
<div class="two-col"><section><h4>结构修复与反编译校验</h4>
<p>成功：{success}　可解析：{parseable}　导入符号：{imports}　耗时：{elapsed} ms</p>
</section><section><h4>混淆还原与可读性</h4>
<p>类型：{detected}</p><p>评分：{before} → {after}</p></section></div>
<table><thead><tr><th>阶段</th><th>Evidence ID</th><th>来源</th></tr></thead><tbody>{chain}</tbody></table>
</section>""".format(
        title=_escape(chapter.get("title") or "二进制程序保护分析专项"),
        family=_escape(protection.get("family") or "未归因"),
        level=_escape(protection.get("level") or 0),
        confidence=_escape(protection.get("confidence")),
        status=_escape(restoration.get("status") or "not_run"),
        success=_escape(bool(restoration.get("success"))),
        parseable=_escape(bool(validation.get("parseable"))),
        imports=_escape(validation.get("imports") or 0),
        elapsed=_escape(metrics.get("elapsed_ms") or 0),
        detected=_escape(detected),
        before=_escape(readability.get("before") or 0),
        after=_escape(readability.get("after") or 0),
        chain=chain_rows,
    )


def _coverage_panel(raw: Any) -> str:
    """F2: three-layer coverage projection (target / harness / dep)."""
    cov = _mapping(raw)
    if not cov:
        return ""
    status = str(cov.get("status") or "unknown")
    counts = _mapping(cov.get("counts"))
    identity = _mapping(cov.get("identity"))
    rate = cov.get("target_coverage_rate")
    rate_text = (
        f"{float(rate) * 100:.1f}%" if isinstance(rate, (int, float)) else "unknown"
    )

    def _count(name: str) -> str | int:
        value = counts.get(name)
        return value if isinstance(value, int) else "未知"

    rows = "".join(
        "<tr><td>{label}</td><td>{value}</td></tr>".format(
            label=_escape(label), value=_escape(value)
        )
        for label, value in (
            ("测量状态", status),
            ("已插桩函数 (instrumented)", _count("instrumented_universe")),
            ("静态可达 (static_reachable)", _count("static_reachable")),
            ("动态命中 (dynamic_observed)", _count("dynamic_observed")),
            ("目标源码层 (target_observed)", _count("target_observed")),
            ("Harness 层 (harness_observed)", _count("harness_observed")),
            ("第三方依赖层 (dep_observed)", _count("dep_observed")),
            ("目标覆盖率 (target_coverage_rate)", rate_text),
            ("源码 hash", identity.get("source_hash", "unknown")),
            ("cov binary hash", identity.get("binary_hash", "unknown")),
            ("profile hash", identity.get("profile_hash", "unknown")),
            ("corpus id", identity.get("corpus_id", "unknown")),
        )
    )
    return (
        '<section class="panel"><h2>源码覆盖（llvm-cov 实测，非 ft 边数）</h2>'
        '<table><tbody>{rows}</tbody></table>'
        '<p class="muted">三层分栏：目标源码 / Harness / 第三方依赖；'
        '未知测量显示为“未知”，不伪装成有效 0%。</p></section>'.format(rows=rows)
    )


def _software_code_panel(raw: Any) -> str:
    chapter = _mapping(raw)
    if not chapter:
        return ""
    dossiers = _list(chapter.get("dossiers"))
    cards: list[str] = []
    for raw_dossier in dossiers:
        dossier = _mapping(raw_dossier)
        location = _mapping(dossier.get("source_location"))
        assessment = _mapping(dossier.get("agent_assessment"))
        remediation = _mapping(dossier.get("remediation"))
        dynamic = _mapping(dossier.get("dynamic_validation"))
        chain = _list(dossier.get("evidence_chain"))
        location_text = " · ".join(
            part
            for part in (
                str(_display_path(location.get("file_path")) or ""),
                str(location.get("function_name") or ""),
                f"line {location['line_start']}" if location.get("line_start") else "",
            )
            if part
        )
        chain_rows = "".join(
            "<tr><td>{stage}</td><td><code>{evidence_id}</code></td><td>{source}</td></tr>".format(
                stage=_escape(_mapping(item).get("stage")),
                evidence_id=_escape(_mapping(item).get("evidence_id")),
                source=_escape(_mapping(item).get("source")),
            )
            for item in chain
        ) or '<tr><td colspan="3" class="empty">暂无关联证据。</td></tr>'
        dynamic_text = (
            "用例 {cases}，异常 {anomalies}，环境重置 {reset}".format(
                cases=_escape(dynamic.get("case_count", 0)),
                anomalies=_escape(dynamic.get("anomaly_count", 0)),
                reset=_escape(dynamic.get("reset_completed", False)),
            )
            if dynamic
            else "未执行受控动态验证"
        )
        cards.append(
            """
<article class="finding"><div class="finding-head"><div><h3>{title}</h3></div>
<div class="badges"><span class="severity severity-{severity_class}">{severity}</span><span class="status status-{status_class}">{status}</span></div></div>
<div class="facts"><span><b>类型</b> {kind}</span><span><b>CWE</b> {cwe}</span><span><b>源码定位</b> {location}</span></div>
<div class="two-col"><section><h4>智能体研判</h4><p>{assessment}</p><p class="muted">该结论仅为辅助证据，最终状态以独立复核为准。</p></section>
<section><h4>受控验证与修复</h4><p>{dynamic}</p><p>{remediation}</p></section></div>
<details><summary>证据链（{chain_count}）</summary><table><thead><tr><th>阶段</th><th>Evidence ID</th><th>来源</th></tr></thead><tbody>{chain}</tbody></table></details>
</article>""".format(
                title=_escape(dossier.get("title")),
                severity_class=_escape(str(dossier.get("risk_level") or "unknown").casefold()),
                severity=_escape(dossier.get("risk_level")),
                status_class=_escape(str(dossier.get("status") or "candidate").casefold()),
                status=_escape(dossier.get("status")),
                kind=_escape(dossier.get("vulnerability_type")),
                cwe=_escape(dossier.get("cwe_id")),
                location=_escape(location_text),
                assessment=_escape(assessment.get("summary") or "尚无智能体研判"),
                dynamic=dynamic_text,
                remediation=_escape(
                    assessment.get("remediation_summary")
                    or remediation.get("agent_summary")
                    or remediation.get("priority_label")
                ),
                chain_count=len(chain),
                chain=chain_rows,
            )
        )
    return """
<section class="panel"><h2>{title}</h2><p>{notice}</p>
<div class="facts"><span><b>代码风险数</b> {count}</span><span><b>高风险</b> {high}</span><span><b>中风险</b> {medium}</span></div></section>
{cards}""".format(
        title=_escape(chapter.get("title") or "大模型服务代码安全审计"),
        notice=_escape(chapter.get("compliance_notice")),
        count=_escape(chapter.get("finding_count", 0)),
        high=_escape(_mapping(chapter.get("risk_level_distribution")).get("HIGH", 0)),
        medium=_escape(_mapping(chapter.get("risk_level_distribution")).get("MEDIUM", 0)),
        cards="".join(cards),
    )


def _termination_panel(risk: Mapping[str, Any]) -> str:
    """AUD-16: show the structured termination code and its explanation.

    A completed run carries neither field, so the panel is omitted rather than
    printed as an empty placeholder.
    """

    code = risk.get("termination_code")
    detail = risk.get("termination_detail")
    if not code and not detail:
        return ""
    rows = []
    if code:
        rows.append(f"<p><b>终止码：</b><code>{_escape(code)}</code></p>")
    if detail:
        rows.append(f"<p><b>终止说明：</b>{_escape(detail)}</p>")
    return '<section class="panel"><h2>终止说明</h2>{}</section>'.format("".join(rows))


_BADGE_CLASS = {
    "complete": "evidence-complete",
    "partial": "evidence-partial",
    "unavailable": "evidence-unavailable",
    "executed": "evidence-complete",
    "ablated": "evidence-partial",
    "skipped": "evidence-unavailable",
    "failed": "evidence-failed",
    "supported": "evidence-complete",
    "refuted": "evidence-failed",
    "uncertain": "evidence-partial",
}


def _badge(status: Any) -> str:
    text = str(status or "unknown")
    css = _BADGE_CLASS.get(text.casefold(), "evidence-unavailable")
    return f'<span class="evidence-badge {css}">{_escape(text)}</span>'


def _execution_certificates_panel(raw: Any) -> str:
    """Stage 4.2: ``execution-certificate/1`` projection."""
    block = _mapping(raw)
    if not block:
        return ""
    counts = _mapping(block.get("counts"))
    rows = "".join(
        "<tr><td><code>{vid}</code></td><td>{status}</td><td><code>{digest}</code></td>"
        "<td><code>{poc}</code></td><td>{repro}</td><td>{exits}</td><td>{reasons}</td></tr>".format(
            vid=_escape(_mapping(item).get("vulnerability_id")),
            status=_badge(_mapping(item).get("status")),
            digest=_escape(str(_mapping(item).get("image_digest") or "")[:16]),
            poc=_escape(str(_mapping(item).get("poc_sha256") or "")[:16]),
            repro=_escape(_mapping(item).get("repro_count")),
            exits=_escape(
                "{v}→{f}".format(
                    v=_mapping(item).get("vul_exit_code"),
                    f=_mapping(item).get("fix_exit_code"),
                )
            ),
            reasons=_escape("；".join(_mapping(item).get("reasons") or []) or "-"),
        )
        for item in _list(block.get("certificates"))
    ) or '<tr><td colspan="7" class="empty">{}</td></tr>'.format(
        _escape(block.get("reason") or "无执行证书。")
    )
    return """
<section class="panel"><h2>执行证据证书（ExecutionCertificate）</h2>
<div class="facts"><span><b>complete</b> {complete}</span><span><b>partial</b> {partial}</span><span><b>unavailable</b> {unavailable}</span></div>
<table><thead><tr><th>Finding</th><th>状态</th><th>vuln digest</th><th>PoC sha256</th><th>复现次数</th><th>vuln→fix exit</th><th>未通过原因</th></tr></thead><tbody>{rows}</tbody></table>
<p class="muted">证书只投影独立复核阶段已落盘的哈希与退出码，本报告不重新计算、不升级状态。</p></section>""".format(
        complete=_escape(counts.get("complete", 0)),
        partial=_escape(counts.get("partial", 0)),
        unavailable=_escape(counts.get("unavailable", 0)),
        rows=rows,
    )


def _collaboration_panel(raw: Any) -> str:
    block = _mapping(raw)
    plan = _mapping(block.get("plan"))
    review = _mapping(block.get("review"))
    requested = " → ".join(map(str, _list(plan.get("requested"))))
    routes = "".join(
        f"<li><b>{_escape(row.get('route'))}</b> {_escape(row.get('reason'))}</li>"
        for row in _list(block.get("dispatches")) if isinstance(row, dict)
    )
    notes = "".join(
        f"<li>{_escape(note)}</li>"
        for note in [*_list(review.get("notes")), *_list(review.get("advisories"))]
    )
    return (
        '<section class="panel"><h2>计划、派发与结构复核</h2>'
        f'<p>计划　{_escape(requested or "未记录")}</p>'
        f'<p>模型建议用途　{_escape(plan.get("advisory_use", "未记录"))}</p>'
        f'<ol>{routes}</ol><p>复核　{_escape(review.get("status", "未记录"))}</p>'
        f'<ul>{notes}</ul></section>'
    )


def _patch_certificates_panel(raw: Any) -> str:
    """Stage 4.2: ``patch-certificate/1`` projection (opt-in loop)."""
    block = _mapping(raw)
    if not block:
        return ""
    block = read_patch_block(dict(block))
    cards: list[str] = []
    for item in _list(block.get("certificates")):
        cert = _mapping(item)
        audit = _mapping(cert.get("semantic_audit"))
        audit_text = ", ".join(f"{key}={value}" for key, value in audit.items()) or "-"
        logs = _mapping(cert.get("logs"))
        log_rows = "".join(
            "<tr><td>{name}</td><td><code>{path}</code></td></tr>".format(
                name=_escape(name), path=_escape(_display_path(path))
            )
            for name, path in logs.items()
        ) or '<tr><td colspan="2" class="empty">无日志</td></tr>'
        projection = _mapping(cert.get("acceptance_projection"))
        historical = _mapping(projection.get("historical_claim"))
        current = _mapping(projection.get("current_acceptance"))
        history_text = (
            "曾标记通过" if historical.get("recorded_verified") is True
            else "未声明通过"
        )
        current_text = str(current.get("review_status") or "未记录")
        missing = [str(item) for item in _list(projection.get("missing_originals"))]
        missing_text = "、".join(missing) if missing else "无"
        quality = _mapping(cert.get("repair_quality"))
        diff = str(cert.get("diff_preview") or "")
        cards.append(
            """
<article class="finding"><div class="finding-head"><div><h3><code>{cid}</code></h3></div>
<div class="badges">{verified}{simulated}</div></div>
<div class="facts"><span><b>PoC 退出码</b> {before}→{after}</span><span><b>ft 边数</b> {ftb}→{ftf}（{pct}）</span><span><b>build identity 变化</b> {changed}</span><span><b>LSan</b> {lsan}</span></div>
<div class="facts"><span><b>历史声明</b> {history}</span><span><b>当前验收</b> {current}</span><span><b>缺失原件</b> {missing}</span></div>
<div class="facts"><span><b>语义审计</b> {audit}</span><span><b>patch sha256</b> <code>{patch}</code></span></div>
<p><b>修复质量参考</b> {quality}</p>
<p>{notes}</p>
<details><summary>构建 / 复现 / 回归日志</summary><table><tbody>{logs}</tbody></table></details>
<details><summary>补丁 diff（只读预览）</summary><pre>{diff}</pre></details>
</article>""".format(
                cid=_escape(cert.get("candidate_id")),
                verified=_badge("complete" if cert.get("verified") else "partial"),
                simulated=(
                    '<span class="evidence-badge evidence-unavailable">simulated</span>'
                    if cert.get("simulated")
                    else ""
                ),
                before=_escape(cert.get("poc_exit_code_before")),
                after=_escape(cert.get("poc_exit_code_after")),
                ftb=_escape(cert.get("ft_baseline")),
                ftf=_escape(cert.get("ft_fixed")),
                pct=_escape(cert.get("ft_change_pct")),
                changed=_escape(cert.get("build_identity_changed")),
                lsan=_escape(cert.get("leak_check_status")),
                history=_escape(history_text),
                current=_escape(current_text),
                missing=_escape(missing_text),
                quality=_escape(quality.get("summary_zh", "未评分")),
                audit=_escape(audit_text),
                patch=_escape(str(cert.get("patch_sha256") or "")[:32]),
                notes=_escape(" · ".join([
                    str(cert.get("review_status", "unverified")),
                    *map(str, _list(cert.get("review_reasons"))),
                ])),
                logs=log_rows,
                diff=_escape(diff[:4000]),
            )
        )
    body = "".join(cards) or (
        '<p class="empty">{}</p>'.format(_escape(block.get("reason") or "无补丁证书。"))
    )
    return """
<section class="panel"><h2>补丁回归门（PatchCertificate）</h2>
<div class="facts"><span><b>补丁证书</b> {count}</span><span><b>verified</b> {verified}</span><span><b>严格原件齐备</b> {strict}</span><span><b>fix_validated</b> {fixed}</span></div>
<p class="muted">补丁验证是显式 opt-in 能力；未开启时此处为空，绝不视为“修复已验证”。</p></section>
{body}""".format(
        count=_escape(block.get("count", 0)),
        verified=_escape(block.get("verified_count", 0)),
        strict=_escape(block.get("strict_verified_count", 0)),
        fixed=_escape(block.get("fix_validated_count", 0)),
        body=body,
    )


def _skeptic_panel(raw: Any) -> str:
    """Stage 4.2: line-level skeptic refutations."""
    block = _mapping(raw)
    if not block:
        return ""
    rows = "".join(
        "<tr><td><code>{cid}</code></td><td>{verdict}</td><td>{kind}</td>"
        "<td><code>{loc}</code></td><td>{quote}</td><td>{verified}</td></tr>".format(
            cid=_escape(_mapping(item).get("candidate_id")),
            verdict=_badge(_mapping(item).get("verdict")),
            kind=_escape(_mapping(item).get("refutation_kind")),
            loc=_escape(_mapping(item).get("evidence_location")),
            quote=_escape(_mapping(item).get("evidence_quote")),
            verified=_escape(_mapping(item).get("quote_verified")),
        )
        for item in _list(block.get("reviews"))
    ) or '<tr><td colspan="6" class="empty">{}</td></tr>'.format(
        _escape(block.get("reason") or "无 Skeptic 记录。")
    )
    return """
<section class="panel"><h2>Skeptic 源码行级反证</h2>
<div class="facts"><span><b>审阅数</b> {reviewed}</span><span><b>已证实反证</b> {refuted}</span></div>
<table><thead><tr><th>候选</th><th>结论</th><th>反证类型</th><th>文件:行</th><th>原文引用</th><th>引用已校验</th></tr></thead><tbody>{rows}</tbody></table>
<p class="muted">只有引用经过回查（quote_verified=True）且指明反证机制，才允许下调候选排序。</p></section>""".format(
        reviewed=_escape(block.get("reviewed", 0)),
        refuted=_escape(block.get("refuted", 0)),
        rows=rows,
    )


def _stage_lineage_panel(raw: Any) -> str:
    """Stage 4.2: discovery stage lineage (executed / ablated / skipped)."""
    block = _mapping(raw)
    if not block:
        return ""
    counts = _mapping(block.get("counts"))
    rows = "".join(
        "<tr><td>{stage}</td><td>{status}</td><td>{events}</td><td>{elapsed}</td><td>{reasons}</td></tr>".format(
            stage=_escape(_mapping(item).get("stage")),
            status=_badge(_mapping(item).get("status")),
            events=_escape(_mapping(item).get("events")),
            elapsed=_escape(_mapping(item).get("elapsed_seconds")),
            reasons=_escape("；".join(_mapping(item).get("reasons") or []) or "-"),
        )
        for item in _list(block.get("stages"))
    ) or '<tr><td colspan="5" class="empty">{}</td></tr>'.format(
        _escape(block.get("reason") or "无阶段血缘。")
    )
    return """
<section class="panel"><h2>发现阶段血缘（消融对照）</h2>
<div class="facts"><span><b>executed</b> {executed}</span><span><b>ablated</b> {ablated}</span><span><b>skipped</b> {skipped}</span><span><b>failed</b> {failed}</span></div>
<table><thead><tr><th>阶段</th><th>状态</th><th>事件数</th><th>观测耗时(s)</th><th>原因</th></tr></thead><tbody>{rows}</tbody></table>
<p class="muted">耗时取自该阶段证据时间戳跨度（阶段自身计时器未落盘），单事件阶段不推断耗时。</p></section>""".format(
        executed=_escape(counts.get("executed", 0)),
        ablated=_escape(counts.get("ablated", 0)),
        skipped=_escape(counts.get("skipped", 0)),
        failed=_escape(counts.get("failed", 0)),
        rows=rows,
    )


def render_report_html(
    report: Mapping[str, Any],
    *,
    title: str = "VulnAgent 漏洞分析报告",
) -> str:
    """Render a self-contained HTML report without changing public schemas."""

    task = _mapping(report.get("task"))
    target = _mapping(task.get("target"))
    summary = _mapping(report.get("summary"))
    risk = _mapping(report.get("risk_summary"))
    counts = _mapping(risk.get("counts"))
    limitations = _mapping(report.get("limitations"))
    missing = _list(limitations.get("missing_evidence_ids"))
    unverified = _list(limitations.get("unverified_finding_ids"))
    mock_notice = (
        '<div class="notice">此报告来自 Mock 输入，仅用于架构测试。</div>'
        if report.get("mock")
        else ""
    )
    compliance_notice = report.get("compliance_notice") or "仅用于安全审计与防御研究，仅限教学实验使用"
    limitations_html = "".join(
        (
            '<li>缺失 Evidence ID：{}</li>'.format(
                ", ".join(f"<code>{_escape(item)}</code>" for item in missing)
            )
            if missing
            else "<li>没有缺失的 Evidence ID。</li>",
            '<li>尚未独立复核的 Finding：{}</li>'.format(
                ", ".join(f"<code>{_escape(item)}</code>" for item in unverified)
            )
            if unverified
            else "<li>没有未复核 Finding。</li>",
            "<li>本报告是结构化事实的展示层，不等同于漏洞可利用性证明。</li>",
        )
    )
    return """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>{title}</title><style>
:root{{--ink:#172033;--muted:#657189;--line:#dce3ef;--bg:#f4f7fb;--brand:#3157d5;--card:#fff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 "Segoe UI","Microsoft YaHei",sans-serif}}
.wrap{{max-width:1120px;margin:0 auto;padding:32px 22px 56px}}header{{background:linear-gradient(135deg,#172554,#3157d5);color:#fff;padding:28px;border-radius:18px;box-shadow:0 12px 35px #1d3b8b26}}
h1{{margin:0 0 8px;font-size:28px}}h2{{font-size:19px;margin:30px 0 12px}}h3{{display:inline;font-size:17px}}h4{{margin:0 0 7px}}p{{margin:8px 0}}.subtitle{{opacity:.82}}.grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:18px}}
.metric,.panel,.finding{{background:var(--card);border:1px solid var(--line);border-radius:14px}}.metric{{padding:14px}}.metric b{{display:block;font-size:24px;color:#183b9a}}.metric span,.muted{{color:var(--muted);font-size:12px}}
.panel{{padding:18px;margin:12px 0}}.finding{{padding:20px;margin:12px 0}}.finding-head{{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}}.index{{color:var(--brand);font-weight:700;margin-right:8px}}
.badges{{display:flex;gap:7px}}.severity,.status{{border-radius:999px;padding:3px 9px;font-size:12px;font-weight:700}}.severity-critical{{background:#fee2e2;color:#991b1b}}.severity-high{{background:#ffedd5;color:#9a3412}}.severity-medium{{background:#fef3c7;color:#92400e}}.severity-low,.severity-info,.severity-unknown{{background:#e8eef8;color:#385070}}
.status-confirmed{{background:#dcfce7;color:#166534}}.status-rejected{{background:#e5e7eb;color:#374151}}.status-uncertain,.status-candidate,.status-verifying,.status-unverified{{background:#e0e7ff;color:#3730a3}}
.authority{{border-radius:999px;padding:3px 9px;font-size:12px;font-weight:700}}.authority-verification{{background:#dcfce7;color:#166534;border:1px solid #86efac}}.authority-discovery{{background:#fff7ed;color:#9a3412;border:1px dashed #fb923c}}
.superseded{{margin:8px 0;padding:8px 10px;background:#fffbeb;border-left:3px solid #f59e0b;border-radius:6px;color:#7c2d12;font-size:12px}}
.evidence-badge{{border-radius:999px;padding:2px 9px;font-size:12px;font-weight:700;display:inline-block}}
.evidence-complete{{background:#dcfce7;color:#166534}}.evidence-partial{{background:#fef3c7;color:#92400e}}.evidence-unavailable{{background:#e5e7eb;color:#374151}}.evidence-failed{{background:#fee2e2;color:#991b1b}}
pre{{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:10px;overflow-x:auto;font-size:12px;line-height:1.45}}
.facts{{display:flex;flex-wrap:wrap;gap:8px 18px;margin:13px 0;color:#475569}}.two-col{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:14px 0}}.two-col section{{background:#f8fafc;border-radius:10px;padding:13px}}
table{{width:100%;border-collapse:collapse;margin-top:10px;font-size:12px}}th,td{{border-bottom:1px solid #e8edf5;padding:8px;text-align:left;vertical-align:top}}th{{color:#526078;background:#f8fafc}}code{{overflow-wrap:anywhere;color:#2648a8}}details{{margin-top:12px}}summary{{cursor:pointer;font-weight:650;color:#2848a2}}.notice{{margin:12px 0;padding:12px;background:#fff4ce;border:1px solid #f2d16b;border-radius:10px}}.empty{{color:var(--muted);padding:12px}}ul{{margin:7px 0;padding-left:22px}}.guidance{{margin:7px 0;padding-left:20px}}
@media(max-width:760px){{.grid{{grid-template-columns:repeat(2,1fr)}}.two-col{{grid-template-columns:1fr}}.finding-head{{display:block}}.badges{{margin-top:8px}}}}
@media print{{body{{background:#fff}}.wrap{{max-width:none;padding:0}}header,.metric,.panel,.finding{{box-shadow:none;break-inside:avoid}}details{{display:block}}}}
</style></head><body><main class="wrap">
<header><h1>{title}</h1><div class="subtitle">Task {task_id} · Target {target_id} · {target_type} · 状态 {task_status}</div></header>
<div class="notice">{compliance_notice}</div>
{mock_notice}
<section class="grid">
<div class="metric"><b>{finding_count}</b><span>Findings</span></div><div class="metric"><b>{evidence_count}</b><span>Evidence</span></div><div class="metric"><b>{confirmed}</b><span>Confirmed</span></div><div class="metric"><b>{rejected}</b><span>Rejected</span></div><div class="metric"><b>{overall}</b><span>最高风险</span></div>
</section>
<section class="panel"><h2>任务与风险摘要</h2><p>{headline}</p><p><b>目标路径：</b><code>{target_path}</code></p><p><b>创建时间：</b>{created_at}</p></section>
{termination_panel}
{collaboration_panel}
{model_info_panel}
{binary_protection_panel}
{coverage_panel}
{execution_certificates_panel}
{patch_certificates_panel}
{skeptic_panel}
{stage_lineage_panel}
{software_code_panel}
{research_activity_panel}
<h2>漏洞发现与独立复核</h2>{finding_cards}
<section class="panel"><h2>Evidence 时间线</h2><table><thead><tr><th>时间</th><th>Evidence ID</th><th>类型</th><th>来源</th><th>说明</th></tr></thead><tbody>{timeline}</tbody></table></section>
<section class="panel"><h2>限制与完整性检查</h2><ul>{limitations}</ul></section>
</main></body></html>""".format(
        title=_escape(title),
        task_id=_escape(task.get("task_id")),
        target_id=_escape(target.get("target_id")),
        target_type=_escape(target.get("target_type")),
        task_status=_escape(task.get("status")),
        mock_notice=mock_notice,
        compliance_notice=_escape(compliance_notice),
        finding_count=_escape(summary.get("finding_count", 0)),
        evidence_count=_escape(summary.get("evidence_count", 0)),
        confirmed=_escape(counts.get("confirmed", 0)),
        rejected=_escape(counts.get("rejected", 0)),
        overall=_escape(_OVERALL_LEVEL_DISPLAY.get(
            str(risk.get("overall_level") or "NONE"),
            risk.get("overall_level") or "NONE",
        )),
        headline=_escape(risk.get("headline")),
        target_path=_escape(_display_path(target.get("path"))),
        created_at=_escape(task.get("created_at")),
        model_info_panel=_model_info_panel(report),
        collaboration_panel=_collaboration_panel(report.get("collaboration")),
        binary_protection_panel=_binary_protection_panel(report.get("binary_protection_analysis")),
        coverage_panel=_coverage_panel(report.get("coverage")),
        execution_certificates_panel=_execution_certificates_panel(
            report.get("execution_certificates")
        ),
        patch_certificates_panel=_patch_certificates_panel(
            report.get("patch_certificates")
        ),
        skeptic_panel=_skeptic_panel(report.get("skeptic_reviews")),
        stage_lineage_panel=_stage_lineage_panel(report.get("stage_lineage")),
        software_code_panel=_software_code_panel(report.get("software_code_security")),
        research_activity_panel=_research_activity_panel(report.get("research_activity")),
        finding_cards=_finding_cards(_list(report.get("findings"))),
        timeline=_timeline_rows(_list(report.get("evidence_timeline"))),
        limitations=limitations_html,
        termination_panel=_termination_panel(risk),
    )


def write_report_html(
    report: Mapping[str, Any],
    output_path: Path,
    *,
    title: str = "VulnAgent 漏洞分析报告",
) -> Path:
    """Atomically write a self-contained UTF-8 report and return its path."""

    destination = output_path.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(render_report_html(report, title=title), encoding="utf-8")
    temporary.replace(destination)
    return destination
