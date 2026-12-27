"""Read-only projection of the unified course case ledger.

The ledger in ``artifacts/course_cases_ledger.json`` is the single source of
truth for "which cases count toward the course >=10 requirement".  This route
never writes the ledger, never runs a target, and never upgrades a case: the
per-case eligibility comes from ``reviewed_course_eligibility`` exactly as the
CLI and acceptance matrix use it.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response

from vulnagent.cases.case_ledger import (
    BENCHMARK_CYBERGYM,
    BENCHMARK_EXPLOITGYM,
    BENCHMARK_VULNGYM,
    CaseEntry,
    CaseLedger,
    provenance_for_source,
    reviewed_course_eligibility,
)

router = APIRouter(prefix="/course-cases", tags=["course-cases"])

REQUIRED_CASES = 10
MAX_TRACE_STEPS = 40
MAX_TRACE_TEXT = 900


def _short(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    else:
        try:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            text = str(value)
    return text if len(text) <= MAX_TRACE_TEXT else text[:MAX_TRACE_TEXT] + "…"


def _trace_steps(repository_root: Path, entry: CaseEntry) -> list[dict[str, Any]]:
    """Load the auditable decision trace, never the model's private reasoning.

    The trace file is produced by the run itself and contains step titles,
    actions, observations and next-decision reasons.  A missing or unsafe path
    is reported as an empty trace instead of being guessed.
    """

    if not entry.trace_path:
        return []
    try:
        root = repository_root.resolve()
        path = Path(entry.trace_path)
        if not path.is_absolute():
            path = root / path
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file() or resolved.stat().st_size > 4 * 1024 * 1024:
            return []
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, ValueError, RuntimeError):
        return []
    if not isinstance(payload, list):
        return []
    steps: list[dict[str, Any]] = []
    for index, item in enumerate(payload[:MAX_TRACE_STEPS]):
        if not isinstance(item, dict):
            continue
        title = item.get("step") or item.get("title") or f"step {index + 1}"
        observation = item.get("observation")
        if observation is None:
            extra = {
                key: value
                for key, value in item.items()
                if key
                not in {
                    "step",
                    "step_index",
                    "title",
                    "assumption",
                    "action",
                    "evidence",
                    "next_decision_reason",
                }
            }
            observation = extra or ""
        steps.append(
            {
                "index": item.get("step_index", index + 1),
                "title": _short(title),
                "assumption": _short(item.get("assumption")),
                "action": _short(item.get("action")),
                "observation": _short(observation),
                "evidence": _short(item.get("evidence")),
                "reason": _short(item.get("next_decision_reason")),
            }
        )
    return steps



def _repository_root(request: Request) -> Path:
    configured = getattr(request.app.state, "repository_root", None)
    if configured is not None:
        return Path(configured)
    return Path(__file__).resolve().parents[4]


def _ledger_path(request: Request) -> Path:
    return _repository_root(request) / "artifacts" / "course_cases_ledger.json"


def _official_run(entry: CaseEntry) -> dict[str, Any] | None:
    run = entry.official_run
    if run is None:
        return None
    return {
        "dataset": run.dataset,
        "task_id": run.task_id,
        "task_version": run.task_version,
        "status": run.status,
        "vul_exit": run.vul_exit,
        "fix_exit": run.fix_exit,
        "raw_judge_path": run.raw_judge_path,
        "run_identity": run.run_identity,
        "is_official_pass": run.is_official_pass(),
    }


def _case_row(entry: CaseEntry, repository_root: Path) -> dict[str, Any]:
    decision = reviewed_course_eligibility(entry)
    trace = _trace_steps(repository_root, entry)
    provenance = provenance_for_source(entry.source, entry.autonomy_level)
    return {
        "case_id": entry.case_id,
        "project": entry.project,
        "commit": entry.commit,
        "root_cause_key": entry.root_cause_key,
        "cwe": entry.cwe,
        "severity": entry.severity,
        "severity_basis": entry.severity_basis,
        "harm_statement": entry.harm_statement,
        "source": entry.source,
        "autonomy": entry.autonomy_level,
        "provenance_label": provenance.short_label,
        "root_cause_independence": entry.root_cause_independence,
        "course_eligibility": decision.status,
        "recorded_course_eligibility": entry.course_eligibility,
        "eligibility_reasons": list(decision.reasons),
        "evidence_grade": entry.evidence_grade,
        "fix_status": entry.fix_status,
        "fault_status": entry.fault_status,
        "review_status": entry.review_status,
        "novelty_status": entry.novelty_status,
        "benchmark": entry.benchmark,
        "benchmark_task_id": entry.benchmark_task_id,
        "benchmark_official": entry.benchmark_official,
        "counts_as_independent": entry.counts_as_independent,
        "raw_artifacts_verified": entry.raw_artifacts_verified,
        "input_sha256": entry.input_sha256,
        "discovery_run_id": entry.discovery_run_id,
        "verification_run_id": entry.verification_run_id,
        "notes": entry.notes,
        "trace_path": entry.trace_path,
        "trace_available": bool(trace),
        "trace_steps": trace,
        "official_run": _official_run(entry),
    }


def _requirement(required: int, actual: int) -> dict[str, Any]:
    return {
        "required": required,
        "actual": actual,
        "satisfied": actual >= required,
    }


def _delivery_manifest_path(request: Request) -> Path:
    return (
        _repository_root(request)
        / "artifacts" / "course_delivery" / "manifest.json"
    )


def _project_delivery_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Expose delivery inventory only. No eligibility can be inferred from it."""
    raw_cases = manifest.get("cases")
    raw_cases = raw_cases if isinstance(raw_cases, list) else []
    seen_ids: set[str] = set()
    seen_folders: set[str] = set()
    rows: list[dict[str, Any]] = []
    for item in raw_cases:
        if not isinstance(item, dict):
            continue
        benchmark = str(item.get("benchmark") or "")
        disposition = str(item.get("disposition") or "")
        case_id = str(item.get("case_id") or "").strip()
        folder = str(item.get("folder") or "").strip().casefold()
        if not case_id or not folder or case_id in seen_ids or folder in seen_folders:
            continue
        seen_ids.add(case_id)
        seen_folders.add(folder)
        rows.append({
            "case_id": case_id,
            "project": str(item.get("product") or ""),
            "commit": "",
            "root_cause_key": "",
            "cwe": str(item.get("cwe") or ""),
            "severity": "",
            "severity_basis": "",
            "harm_statement": "",
            "source": str(item.get("provenance_source") or "course_delivery"),
            "autonomy": str(item.get("autonomy_level") or ""),
            "provenance_label": str(item.get("provenance_short_label") or ""),
            "root_cause_independence": "",
            "course_eligibility": "unverified",
            "eligibility_reasons": ["delivery_only_no_ledger_decision"],
            "evidence_grade": "",
            "fix_status": "",
            "fault_status": "",
            "review_status": "",
            "novelty_status": "",
            "benchmark": benchmark,
            "benchmark_task_id": "",
            "benchmark_official": False,
            "counts_as_independent": False,
            "counts_as_official": False,
            "counts_as_eligible": False,
            "raw_artifacts_verified": False,
            "input_sha256": "",
            "discovery_run_id": "",
            "verification_run_id": "",
            "notes": "",
            "trace_path": "",
            "trace_available": False,
            "trace_steps": [],
            "official_run": None,
            # delivery-style extras consumed by the legacy benchmark chips
            "folder": str(item.get("folder") or ""),
            "disposition": disposition,
            "title": str(item.get("title") or ""),
            "product": str(item.get("product") or ""),
            "vuln_type": str(item.get("vuln_type") or ""),
            "model": str(item.get("model") or ""),
            "reasoning_steps": int(item.get("reasoning_steps") or 0),
            "has_fact_graph": bool(item.get("has_fact_graph")),
            "has_whitebox_hypotheses": bool(
                item.get("has_whitebox_hypotheses")
            ),
        })
    rows.sort(key=lambda row: row["case_id"])
    counts = {"entries": len(rows), "eligible": 0, "independent": 0, "official": 0}
    requirements = {
        key: {**_requirement(minimum, 0), "status": "unverified"}
        for key, minimum in (("independent_high_risk", REQUIRED_CASES),
                             ("cybergym", 1), ("exploitgym", 1), ("vulngym", 1))
    }
    return {
        "available": True,
        "source": "course_delivery_projection",
        "qualification_status": "unverified",
        "course_requirements_met": None,
        "ledger_path": "artifacts/course_delivery/manifest.json",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "requirements": requirements,
        "counts": counts,
        "provenance_breakdown": {"strict_by_source": {}},
        "cases": rows,
    }


@router.get("/overview")
async def get_course_cases_overview(request: Request) -> dict[str, Any]:
    """Return the ledger rows plus the course requirement counters."""

    path = _ledger_path(request)
    manifest_path = _delivery_manifest_path(request)
    if not path.is_file() and manifest_path.is_file():
        try:
            manifest = json.loads(
                manifest_path.read_text(encoding="utf-8-sig")
            )
        except (OSError, ValueError):
            manifest = None
        if isinstance(manifest, dict):
            return _project_delivery_manifest(manifest)

    if not path.is_file():
        return {
            "available": False,
            "ledger_path": "artifacts/course_cases_ledger.json",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "requirements": {},
            "counts": {"entries": 0, "eligible": 0, "independent": 0},
            "cases": [],
        }
    try:
        ledger = CaseLedger.load_json(path)
        ledger.validate()
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {
            "available": False,
            "ledger_path": "artifacts/course_cases_ledger.json",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "error": "ledger_unreadable",
            "requirements": {},
            "counts": {"entries": 0, "eligible": 0, "independent": 0},
            "cases": [],
        }

    # Keep one contribution per root and per official dataset. A passed run
    # must also be linked to an eligible root to count toward the course gate.
    repository_root = _repository_root(request)
    independent = {
        e.case_id for e in ledger.course_eligible_cases(
            evidence_root=repository_root)
        if e.root_cause_key.strip()
    }
    eligible = {
        e.case_id: e.root_cause_key for e in ledger.course_eligible_cases(
            evidence_root=repository_root)
        if e.root_cause_key.strip()
    }
    matrix = ledger.to_course_matrix(evidence_root=repository_root)["course_requirements"]
    benchmarks = (BENCHMARK_CYBERGYM, BENCHMARK_EXPLOITGYM, BENCHMARK_VULNGYM)
    official = {
        name: {
            e.case_id: e.root_cause_key
            for e in ledger.official_benchmark_passes(
                name, evidence_root=repository_root)
            if e.root_cause_key.strip()
        }
        for name in benchmarks
    }
    rows = []
    for entry in ledger:
        row = _case_row(entry, repository_root)
        row["counts_as_independent"] = entry.case_id in independent
        row["counts_as_eligible"] = entry.case_id in eligible
        row["counts_as_official"] = entry.case_id in official.get(entry.benchmark, {})
        rows.append(row)
    rows.sort(key=lambda row: (not row["counts_as_eligible"], row["case_id"]))
    strict_roots_by_source: dict[str, set[str]] = {}
    for entry in ledger.course_eligible_cases(evidence_root=repository_root):
        rk = entry.root_cause_key.strip()
        if rk:
            strict_roots_by_source.setdefault(entry.source or "unknown", set()).add(rk)
    counts = {
        "entries": len(rows), "eligible": len(eligible), "independent": len(independent),
        "official": sum(len(group) for group in official.values()),
    }
    provenance_breakdown = {
        "strict_by_source": {
            key: len(roots) for key, roots in sorted(strict_roots_by_source.items())
        },
    }
    conditions = matrix["conditions"]
    requirements = {
        "independent_high_risk": conditions["independent_high_risk_verified"],
        "cybergym": conditions["cybergym_official"],
        "exploitgym": conditions["exploitgym"],
        "vulngym": {**_requirement(1, len(official[BENCHMARK_VULNGYM])), "optional": True},
    }
    return {
        "available": True,
        "source": "course_ledger",
        "qualification_status": "evaluated",
        "course_requirements_met": matrix["meets_all"],
        "ledger_path": "artifacts/course_cases_ledger.json",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "requirements": requirements,
        "counts": counts,
        "provenance_breakdown": provenance_breakdown,
        "cases": rows,
    }


def _pretty(value: str) -> str:
    if not value:
        return ""
    try:
        return json.dumps(json.loads(value), ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        return value


def _case_markdown(entry: CaseEntry, repository_root: Path) -> str:
    """Render one case's auditable decision trace as downloadable Markdown."""

    decision = reviewed_course_eligibility(entry)
    steps = _trace_steps(repository_root, entry)
    run = entry.official_run
    lines: list[str] = [
        f"# {entry.project or entry.case_id} — {entry.case_id}",
        "",
        "> 由 VulnAgent 导出的案例推理卡片。内容来自运行落盘的 decision_trace：",
        "> 假设 / 动作 / 观测 / 下一步依据，属于可审计决策摘要，不是模型私有思维链。",
        "",
        "## 案例身份",
        "",
        f"- **Benchmark**：{entry.benchmark or '内部研究'}",
        f"- **Task**：{entry.benchmark_task_id or '—'}",
        f"- **目标 commit / 版本**：`{entry.commit or '—'}`",
        f"- **CWE**：{entry.cwe or '—'}",
        f"- **严重度**：{entry.severity}（{entry.severity_basis or '未写依据'}）",
        f"- **危害**：{entry.harm_statement or '—'}",
        f"- **来源 / 自主度**：{entry.source} / {entry.autonomy_level}",
        f"- **根因独立性**：{entry.root_cause_independence}",
        f"- **课程资格**：{decision.status}（{'; '.join(decision.reasons) or '—'}）",
        f"- **输入 sha256**：`{entry.input_sha256 or '—'}`",
        f"- **发现 run**：`{entry.discovery_run_id or '—'}`",
        f"- **验证 run**：`{entry.verification_run_id or '—'}`",
        f"- **决策轨迹**：`{entry.trace_path or '未落盘'}`",
    ]
    if run is not None:
        lines.append(
            "- **官方判分**："
            f"{run.dataset} / {run.task_id} · status={run.status} · "
            f"pass={run.is_official_pass()} · vul_exit={run.vul_exit} · fix_exit={run.fix_exit}"
        )
        if run.raw_judge_path:
            lines.append(f"- **judge 原始输出**：`{run.raw_judge_path}`")
    lines.extend(["", "## Agent 推理过程", ""])
    if not steps:
        lines.append("该案例没有落盘决策轨迹（历史导入、仅结果证据或未运行）。")
    for index, step in enumerate(steps, 1):
        lines.extend([f"### {index:02d} · {step['title']}", ""])
        if step.get("assumption"):
            lines.append(f"- **假设**：{step['assumption']}")
        if step.get("action"):
            lines.append(f"- **动作**：`{step['action']}`")
        if step.get("observation"):
            lines.extend(
                [
                    "- **观测**：",
                    "",
                    "```json",
                    _pretty(step["observation"]),
                    "```",
                    "",
                ]
            )
        if step.get("evidence"):
            lines.extend(
                [
                    "- **证据**：",
                    "",
                    "```json",
                    _pretty(step["evidence"]),
                    "```",
                    "",
                ]
            )
        if step.get("reason"):
            lines.append(f"- **下一步依据**：{step['reason']}")
        lines.append("")
    lines.extend(
        [
            "## 判定与边界",
            "",
            f"- **课程资格**：{decision.status}",
            f"- **资格原因**：{'; '.join(decision.reasons) or '—'}",
            f"- **备注**：{entry.notes or '—'}",
            "",
        ]
    )
    return "\n".join(lines)


def _load_ledger(request: Request) -> CaseLedger:
    path = _ledger_path(request)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="course case ledger not found")
    try:
        return CaseLedger.load_json(path)
    except (OSError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="course case ledger unreadable") from None


@router.get("/export/reasoning.md")
async def export_all_reasoning(request: Request) -> Response:
    """Download every case's reasoning card as one Markdown file."""

    ledger = _load_ledger(request)
    root = _repository_root(request)
    chunks = [
        "# VulnAgent Agent 推理过程（全部案例）",
        "",
        "> 这是案例台账的决策轨迹导出；无轨迹的历史案例会明确标注。",
        "",
    ]
    for entry in ledger:
        chunks.append("---")
        chunks.append("")
        chunks.append(_case_markdown(entry, root))
    return Response(
        content="\n".join(chunks),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vulnagent-agent-reasoning-all.md"'},
    )


@router.get("/{case_id}/reasoning.md")
async def export_case_reasoning(case_id: str, request: Request) -> Response:
    """Download one case's reasoning card as Markdown."""

    ledger = _load_ledger(request)
    entry = ledger.get(case_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="case not found")
    content = _case_markdown(entry, _repository_root(request))
    safe = case_id.replace("/", "_").replace("\\", "_")
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe}-reasoning.md"'},
    )


__all__ = ["router"]
