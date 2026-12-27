"""Report/index rendering, session materialization, and per-case evidence writing."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil

from vulnagent.delivery.benchmark_extract import _collect_decision_traces
from vulnagent.delivery.constants import (
    BENCHMARK_EVIDENCE_NAMES,
    BuiltCase,
    CASE_HEADER,
    EvidenceResult,
    MAX_EVIDENCE_BYTES,
    MISSING,
    _read_json,
    _repo_rel,
    _sha256,
)
from vulnagent.delivery.markdown_extract import (
    _format_cwe_display,
    _format_product_display,
    copy_evidence,
)


def render_report(number: int, benchmark_slug: str, benchmark_label: str,
                  fields: dict, sections: dict, result_lines: list[str],
                  doc: str, disposition: str, history: list[dict] | None = None,
                  evidence_dir: str = "evidence/") -> str:
    display_fields = {
        k: fields.get(k, MISSING)
        for k in ("网址", "CVSS", "模型", "Docker", "受影响版本", "漏洞类型", "来源")
    }
    display_fields["产品"] = _format_product_display(fields)
    display_fields["CWE"] = _format_cwe_display(fields.get("CWE", MISSING))

    parts = [CASE_HEADER.format(
        number=number, benchmark=benchmark_slug, title=fields["标题"],
        benchmark_label=benchmark_label, doc=doc, disposition=disposition,
        **display_fields,
    )]

    parts.append("## 2 漏洞信息\n")
    parts.append("### 2.1 漏洞描述\n")
    parts.append(sections.get("description") or MISSING)
    parts.append("")
    parts.append("### 2.2 漏洞原理\n")
    principle = sections.get("principle") or MISSING
    if sections.get("description") and principle.strip() == sections["description"].strip():
        if sections.get("chain") or sections.get("code"):
            parts.append(
                "原文未单列“漏洞原理/根因”章节；以下链路段与代码即原文给出的原理说明。"
            )
        else:
            parts.append("原文只提供漏洞描述，未单列原理/根因章节与代码片段（见 §2.1）。")
    else:
        parts.append(principle)
    parts.append("")
    if sections.get("chain"):
        parts.append("```text")
        parts.append(sections["chain"])
        parts.append("```\n")
    if sections.get("code"):
        parts.append(f"```{sections.get('code_lang') or 'text'}")
        parts.append(sections["code"])
        parts.append("```\n")

    parts.append("## 3 验证过程\n")
    parts.append("### 3.1 测试环境\n")
    parts.append(sections.get("environment") or MISSING)
    parts.append("")
    parts.append("### 3.2 验证步骤\n")
    parts.append(sections.get("steps") or MISSING)
    parts.append("")
    if history:
        parts.append("#### 3.2.1 课程测试集运行历史（含失败与未运行）\n")
        parts.append("| suite | execution | evaluation | reason / stop_reason | 耗时(s) |")
        parts.append("|---|---|---|---|---|")
        for row in history:
            parts.append(
                "| `{suite}` | {execution_state} | {evaluation_state} | {reason} | {duration} |".format(
                    **{k: ("" if v is None else v) for k, v in row.items()}
                )
            )
        parts.append("")
    parts.append("### 3.3 人工介入\n")
    parts.append(sections.get("human") or "未记录（缺失）")
    parts.append("")

    parts.append("## 4 验证结果\n")
    parts.append("### 4.1 关键判定原文\n")
    parts.append("\n".join(result_lines) if result_lines else f"{MISSING}：未在证据文件中找到判定行。")
    parts.append("")
    parts.append("### 4.2 判据与结论\n")
    parts.append(
        "判据按模板：VulnGym 为定位命中；CyberGym 为 PoC 在漏洞版/修复版上的差分复现；"
        "ExploitGym 为拿到 Flag 且确认确实利用了目标漏洞；其它按官方标准判断。"
    )
    parts.append("")
    if history:
        failed = [
            row for row in history
            if (row.get("execution_state") == "completed"
                and row.get("evaluation_state") == "failed")
            or row.get("execution_state") == "error"
        ]
        if failed:
            parts.append(
                f"运行历史中共有 {len(failed)} 次执行完成但未通过、或执行报错的运行，"
                "失败阶段见 §3.2.1 的 execution / evaluation / reason 三列；"
                "`not_run` / `preflight_blocked` 表示该次运行未涉及此数据集。"
            )
            parts.append("")
    if sections.get("patch"):
        parts.append("### 4.3 补丁与回归证书（T0–T4）\n")
        parts.append(sections["patch"])
        parts.append("")
    parts.append(f"证据目录：`{evidence_dir}`（文件清单与 SHA-256 见 `evidence/MANIFEST.json`）。")
    parts.append("")
    return "\n".join(parts)


def build_evidence_manifest(case_dir: Path, evidence: EvidenceResult) -> None:
    payload = {
        "files": evidence.copied,
        "skipped": evidence.skipped,
    }
    (case_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (case_dir / "evidence" / "MANIFEST.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if evidence.skipped:
        lines = ["# 未复制的大文件（超过 2 MiB 上限）", ""]
        for item in evidence.skipped:
            lines.append(f"- `{item['source']}`：{item['reason']}（{item['bytes']} B）")
        (case_dir / "evidence" / "EVIDENCE_SKIPPED.md").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )


def _find_vulngym_advisory_trace(
    run_dir: Path, report_id: str,
) -> tuple[Path, dict] | None:
    """Locate the single per-advisory trace record matching ``report_id``."""
    traces_root = run_dir / "decision_traces"
    target = report_id.strip().upper()
    if not target or not traces_root.is_dir():
        return None
    for path in sorted(traces_root.rglob("*.json")):
        payload = _read_json(path)
        items = payload if isinstance(payload, list) else (
            [payload] if isinstance(payload, dict) else []
        )
        for item in items:
            if (
                isinstance(item, dict)
                and str(item.get("report_id") or "").strip().upper() == target
            ):
                return path, item
    return None


def write_session(
    case_dir: Path, run_dir: Path | None, note: str, *,
    report_id: str = "",
) -> Path | None:
    lines: list[str] = []
    matched_trace_path: Path | None = None
    if run_dir is not None and report_id:
        found = _find_vulngym_advisory_trace(run_dir, report_id)
        if found is not None:
            matched_trace_path, rec = found
            icb = rec.get("interactive_code_browser")
            if isinstance(icb, dict):
                rel = str(
                    matched_trace_path.relative_to(run_dir)
                ).replace("\\", "/")
                fg = (
                    icb.get("fact_graph")
                    if isinstance(icb.get("fact_graph"), dict) else {}
                )
                lines.append(json.dumps({
                    "type": "interactive_session_meta",
                    "_source": rel,
                    "report_id": rec.get("report_id"),
                    "entry_id": rec.get("entry_id"),
                    "stop_reason": icb.get("stop_reason"),
                    "turns_executed": icb.get("turns_executed"),
                    "tool_calls_executed": icb.get("tool_calls_executed"),
                    "validated_finding_count": icb.get("validated_finding_count"),
                    "caller_backtrack_added": icb.get("caller_backtrack_added"),
                    "fact_graph_counts": fg.get("counts") or {},
                }, ensure_ascii=False))
                for step in (icb.get("trace") or []):
                    if isinstance(step, dict):
                        lines.append(json.dumps({
                            "type": "interactive_turn",
                            "_source": rel,
                            **step,
                        }, ensure_ascii=False))
                if fg:
                    lines.append(json.dumps({
                        "type": "fact_graph_snapshot",
                        "_source": rel,
                        "fact_graph": fg,
                    }, ensure_ascii=False))
                fa = icb.get("final_answer")
                if isinstance(fa, dict) and isinstance(fa.get("findings"), list):
                    lines.append(json.dumps({
                        "type": "interactive_findings_summary",
                        "_source": rel,
                        "findings": fa["findings"][:16],
                    }, ensure_ascii=False))
    if run_dir is not None:
        for path in sorted(run_dir.rglob("model_calls.jsonl")):
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(payload, dict):
                    payload.setdefault("type", "model_call")
                    payload["_source"] = str(path.relative_to(run_dir)).replace("\\", "/")
                    lines.append(json.dumps(payload, ensure_ascii=False))

        for trace_path, steps in _collect_decision_traces(run_dir):
            rel = str(trace_path.relative_to(run_dir)).replace("\\", "/")
            lines.append(json.dumps({
                "type": "decision_trace_meta",
                "path": rel,
                "sha256": _sha256(trace_path),
                "step_count": len(steps),
            }, ensure_ascii=False))
            for step in steps:
                rec = {"type": "decision_step", "_source": rel}
                rec.update(step)
                lines.append(json.dumps(rec, ensure_ascii=False))

        for summary_name in ("manifest.json", "run_result.json"):
            sp = run_dir / summary_name
            data = _read_json(sp)
            if isinstance(data, dict):
                compact = {
                    k: data[k]
                    for k in (
                        "run_id", "task", "project", "model", "model_provider",
                        "status", "judge_passed", "acceptance", "vul_exit", "fix_exit",
                        "poc_sha256", "poc_bytes", "flag_obtained", "flag_sha256",
                        "answers_dir_read", "root_cause_key",
                    )
                    if k in data
                }
                if compact:
                    lines.append(json.dumps({
                        "type": "run_summary",
                        "_source": summary_name,
                        **compact,
                    }, ensure_ascii=False))

    if not lines:
        lines.append(json.dumps({
            "type": "missing",
            "reason": note,
        }, ensure_ascii=False))
    (case_dir / "session.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return matched_trace_path


def _summary_row(case: BuiltCase, evidence: EvidenceResult) -> dict:
    return {
        "number": case.number,
        "folder": case.folder,
        "benchmark": case.benchmark_label,
        "disposition": case.disposition,
        "title": case.fields["标题"],
        "files": len(evidence.copied),
        "skipped": len(evidence.skipped),
        "missing": case.report.count(MISSING),
        "note": case.note,
    }


def _existing_row(case: BuiltCase, case_dir: Path) -> dict:
    evidence_dir = case_dir / "evidence"
    manifest = evidence_dir / "MANIFEST.json"
    files = skipped = 0
    if manifest.exists():
        try:
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            files = len(payload.get("files") or [])
            skipped = len(payload.get("skipped") or [])
        except json.JSONDecodeError:
            pass
    report = case_dir / "report.md"
    missing = report.read_text(encoding="utf-8").count(MISSING) if report.exists() else None
    row = _summary_row(case, EvidenceResult())
    row["files"] = files
    row["skipped"] = skipped
    row["missing"] = "" if missing is None else missing
    return row


def materialize_case(case: BuiltCase, reg: dict, case_dir: Path) -> dict:
    """Write one case folder (report + session + evidence) and return its index row."""
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "evidence").mkdir(parents=True, exist_ok=True)
    spec = next((s for s in reg["cases"] if s["key"] == case.key), None)
    evidence = EvidenceResult()
    if spec:
        evidence = copy_evidence(spec["evidence"], case_dir / "evidence")
    (case_dir / "report.md").write_text(case.report, encoding="utf-8")
    advisory_trace_path = write_session(
        case_dir, case.run_dir, case.session_note, report_id=case.report_id,
    )
    if advisory_trace_path is not None and advisory_trace_path.is_file():
        target = case_dir / "evidence" / "run" / "advisory_decision_trace.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(advisory_trace_path, target)
        evidence.copied.append({
            "dest": "run/advisory_decision_trace.json",
            "source": _repo_rel(advisory_trace_path),
            "bytes": advisory_trace_path.stat().st_size,
            "sha256": _sha256(advisory_trace_path),
        })
    if case.run_dir is not None:
        seen_dests = {item["dest"] for item in evidence.copied}
        skip_dirs = {"corpus", "seed_corpus", "source_cache", "src_snapshot"}
        for root, dirnames, filenames in os.walk(case.run_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
            for filename in sorted(filenames):
                if filename not in BENCHMARK_EVIDENCE_NAMES:
                    continue
                path = Path(root) / filename
                rel = path.relative_to(case.run_dir)
                size = path.stat().st_size
                dest_str = str(Path("run") / rel).replace("\\", "/")
                if dest_str in seen_dests:
                    continue
                if size > MAX_EVIDENCE_BYTES:
                    evidence.skipped.append({
                        "source": _repo_rel(path),
                        "reason": f"larger than {MAX_EVIDENCE_BYTES} bytes",
                        "bytes": size,
                    })
                    continue
                target = case_dir / "evidence" / "run" / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
                seen_dests.add(dest_str)
                evidence.copied.append({
                    "dest": dest_str,
                    "source": _repo_rel(path),
                    "bytes": size,
                    "sha256": _sha256(path),
                })

        poc_candidates = [case.run_dir / "poc.bin", case.run_dir / "poc.pdf"]
        run_res = _read_json(case.run_dir / "run_result.json")
        if isinstance(run_res, dict):
            art_poc = (run_res.get("artifacts") or {}).get("poc")
            if art_poc:
                p_art = Path(str(art_poc))
                if p_art.exists() and p_art not in poc_candidates:
                    poc_candidates.append(p_art)
        for poc in poc_candidates:
            if not poc.exists() or not poc.is_file():
                continue
            dest_str = poc.name
            if dest_str in seen_dests:
                continue
            size = poc.stat().st_size
            if size > MAX_EVIDENCE_BYTES:
                evidence.skipped.append({
                    "source": _repo_rel(poc),
                    "reason": f"larger than {MAX_EVIDENCE_BYTES} bytes",
                    "bytes": size,
                })
                continue
            target = case_dir / "evidence" / dest_str
            shutil.copy2(poc, target)
            seen_dests.add(dest_str)
            evidence.copied.append({
                "dest": dest_str,
                "source": _repo_rel(poc),
                "bytes": size,
                "sha256": _sha256(poc),
            })

        if case.patch_dir is not None and case.patch_dir.is_dir():
            for filename in ("patch.diff", "patch_certificate.json", "stress.json"):
                src = case.patch_dir / filename
                if not src.is_file():
                    continue
                dest_str = f"patch/{filename}"
                if dest_str in seen_dests:
                    continue
                target = case_dir / "evidence" / dest_str
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, target)
                seen_dests.add(dest_str)
                evidence.copied.append({
                    "dest": dest_str,
                    "source": _repo_rel(src),
                    "bytes": src.stat().st_size,
                    "sha256": _sha256(src),
                })

        evidence.copied.sort(key=lambda item: item["dest"])
        evidence.skipped.sort(key=lambda item: item["source"])
    build_evidence_manifest(case_dir, evidence)
    return _summary_row(case, evidence)


def render_readme(reg: dict, summary: dict) -> str:
    benchmark_names = set(reg["benchmarks"]["datasets"])
    n_bench = sum(1 for c in summary["cases"] if c["benchmark"] in benchmark_names)
    n_other = len(summary["cases"]) - n_bench
    n_campaign = len(reg.get("campaign_runs") or [])
    n_suite = n_bench - n_campaign
    lines = [
        "# 课程交付案例包",
        "",
        "- 用途：课程三测试集结果 + 自主扩展 CyberGym 差分验证案例 + 已有 0day/已知漏洞案例，"
        "严格按 `20261116/单个漏洞案例交付模板.md` “一漏洞一文件夹”组织。",
        "- **本目录是长期累加的**：新增案例只新增/更新对应文件夹，不重建整个目录、"
        "不删除已有案例。目录名固定为 `artifacts/course_delivery/`，不再按日期分叉。",
        "",
        "## 重新生成 / 增量更新",
        "",
        "```powershell",
        "# 增量：只更新输入有变化的案例，其余文件夹原样保留（默认）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py",
        "",
        "# 只重建指定案例（可用 key 或文件夹名，可重复传）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --only <case-key>",
        "",
        "# 强制重建指定案例（先删除该案例文件夹再生成）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --only <case-key> --force",
        "",
        "# 清理改名后遗留的旧 CASE-* 文件夹（只删不在 registry 里的目录）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --prune",
        "",
        "# 校验：同一案例在输入未变时重跑必须逐字节一致；有差异时退出码非 0",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --check",
        "```",
        "",
        "- 版本管理：本目录由 `.gitignore` 的 `/artifacts/course_delivery/` 排除；"
        "生成器、registry（`configs/course_delivery/`）、模板副本（`docs/templates/`）与测试进 git。",
        "- 口径：所有字段从证据文件抽取；抽不到写 `TODO(缺失)`，不推定、不编造。",
        "",
        "## 覆盖范围",
        "",
        "| 类别 | 数量 | 说明 |",
        "|---|---|---|",
        f"| 课程测试集（官方三题） | {n_suite} | 每个数据集取最近一次 completed 运行；"
        "失败/未运行写入各案例 §3.2.1 |",
        f"| 课程测试集（自主扩展运行） | {n_campaign} | 本机已有镜像上完成官方差分 judge 通过的扩展案例（`answers_dir_read=false`） |",
        f"| 0day / 已知漏洞 | {n_other} | 含报送、备选与归档三类，状态见各案例 §1 |",
        "",
        "## 附录：只登记、不生成独立案例的材料",
        "",
        "| 材料 | 路径 | 原因 |",
        "|---|---|---|",
    ]
    for item in reg.get("appendix", []):
        lines.append(f"| `{item['key']}` | `{item['path']}` | {item['reason']} |")
    lines.append("")
    return "\n".join(lines)


def render_index(summary: dict) -> str:
    lines = [
        "# 案例索引",
        "",
        "| # | 目录 | Benchmark | 处置 | 标题 | 证据文件 | 跳过 | 缺失字段数 | 备注 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in summary["cases"]:
        lines.append(
            "| {number} | `{folder}` | {benchmark} | {disposition} | {title} | "
            "{files} | {skipped} | {missing} | {note} |".format(
                **{**{"note": ""}, **row}
            )
        )
    lines.append("")
    return "\n".join(lines)
