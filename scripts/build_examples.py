"""Build the read-only benchmark example catalog for the course workspace.

Only public task metadata is used: VulnGym report fields, CyberGym/ExploitGym
description.txt.  Reference PoCs/patches in the task directories are NOT read.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "artifacts" / "course_examples" / "2026-11-14.json"
VENDOR = REPO / "vendor" / "VulnGym" / "data" / "entries.jsonl"
TEN = REPO / "artifacts" / "course_exam" / "2026-11-12-vulngym-ten-repeat" / "manifest.json"
FRESH = REPO / "artifacts" / "course_exam" / "2026-11-14-vulngym-fresh5" / "manifest.json"
FRESH10_FIXED = (
    REPO / "artifacts" / "course_exam" / "2026-11-14-vulngym-fresh10-fixed" / "manifest.json"
)
ROUTE4 = REPO / "artifacts" / "course_exam" / "2026-11-14-vulngym-route4" / "manifest.json"
TOKEN3I = REPO / "artifacts" / "course_exam" / "2026-11-15-vulngym-token3i" / "manifest.json"
USER_BATCH = REPO / "artifacts" / "course_exam" / "20261115T045954Z-vulngym" / "manifest.json"
WR92 = REPO / "artifacts" / "course_exam" / "2026-11-15-vulngym-wr92" / "manifest.json"
RW39 = REPO / "artifacts" / "course_exam" / "2026-11-15-vulngym-rwqc12" / "manifest.json"
QC36 = REPO / "artifacts" / "course_exam" / "2026-11-15-vulngym-qc13" / "manifest.json"
TASK_ROOT = Path(
    r"D:\课程设计小学期\20261013课程材料\assessment\vendor\exploitgym\data\tasks\user\cybergym"
)

FRESH_FIVE = [
    ("GHSA-345P-7CG4-V4C7", "typescript-sdk", "modelcontextprotocol/typescript-sdk"),
    ("GHSA-47WQ-CJ9Q-WPMP", "paperclip", "paperclipai/paperclip"),
    ("GHSA-CCJ6-79J6-CQ5Q", "WeKnora", "Tencent/WeKnora"),
    ("GHSA-2X8M-83VC-6WV4", "Flowise", "FlowiseAI/Flowise"),
    ("GHSA-F6MR-38G8-39RG", "ollama", "ollama/ollama"),
]


def load_reports() -> dict[str, dict]:
    reports: dict[str, dict] = {}
    for line in VENDOR.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        rid = item.get("report_id")
        if rid and rid not in reports:
            reports[rid] = {
                "project": item.get("project") or "",
                "repo_url": item.get("repo_url") or "",
                "commit": item.get("commit") or "",
                "title": item.get("vuln_title") or "",
            }
    return reports


def vulngym_examples(reports: dict[str, dict]) -> list[dict]:
    rows: list[dict] = []
    if TEN.is_file():
        manifest = json.loads(TEN.read_text(encoding="utf-8"))
        covered = set(manifest.get("covered_report_ids") or [])
        per_report = manifest.get("per_report") or {}
        for rid in manifest.get("manual_report_filter") or []:
            meta = reports.get(rid, {})
            stats = per_report.get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit" if rid in covered else "miss",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "repeat",
                }
            )
    if FRESH.is_file():
        manifest = json.loads(FRESH.read_text(encoding="utf-8"))
        covered = set(manifest.get("covered_report_ids") or [])
        per_report = manifest.get("per_report") or {}
        for rid in manifest.get("manual_report_filter") or []:
            meta = reports.get(rid, {})
            stats = per_report.get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit" if rid in covered else "miss",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "fresh",
                }
            )
    else:
        for rid, project, repo in FRESH_FIVE:
            meta = reports.get(rid, {})
            rows.append(
                {
                    "id": rid,
                    "project": project,
                    "repo_url": meta.get("repo_url") or f"https://github.com/{repo}",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "running",
                    "findings": 0,
                    "run": "2026-11-14-vulngym-fresh5",
                    "kind": "fresh",
                }
            )
    if FRESH10_FIXED.is_file():
        manifest = json.loads(FRESH10_FIXED.read_text(encoding="utf-8"))
        covered = set(manifest.get("covered_report_ids") or [])
        per_report = manifest.get("per_report") or {}
        for rid in manifest.get("manual_report_filter") or []:
            if rid not in covered:
                continue
            meta = reports.get(rid, {})
            stats = per_report.get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "fresh10-fixed",
                }
            )
    if QC36.is_file():
        manifest = json.loads(QC36.read_text(encoding="utf-8"))
        for rid in manifest.get("covered_report_ids") or []:
            meta = reports.get(rid, {})
            stats = (manifest.get("per_report") or {}).get(rid) or {}
            rows.append({
                "id": rid, "project": meta.get("project") or "—",
                "repo_url": meta.get("repo_url") or "",
                "commit": meta.get("commit") or "",
                "title": meta.get("title") or "",
                "status": "hit",
                "findings": int(stats.get("n_findings") or 0),
                "run": manifest.get("run_id") or "",
                "kind": "recheck",
            })
    if RW39.is_file():
        manifest = json.loads(RW39.read_text(encoding="utf-8"))
        for rid in manifest.get("covered_report_ids") or []:
            meta = reports.get(rid, {})
            stats = (manifest.get("per_report") or {}).get(rid) or {}
            rows.append({
                "id": rid, "project": meta.get("project") or "—",
                "repo_url": meta.get("repo_url") or "",
                "commit": meta.get("commit") or "",
                "title": meta.get("title") or "",
                "status": "hit",
                "findings": int(stats.get("n_findings") or 0),
                "run": manifest.get("run_id") or "",
                "kind": "recheck",
            })
    if WR92.is_file():
        manifest = json.loads(WR92.read_text(encoding="utf-8"))
        for rid in manifest.get("covered_report_ids") or []:
            meta = reports.get(rid, {})
            stats = (manifest.get("per_report") or {}).get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "recheck",
                }
            )
    if USER_BATCH.is_file():
        manifest = json.loads(USER_BATCH.read_text(encoding="utf-8"))
        covered = set(manifest.get("covered_report_ids") or [])
        selected = set(manifest.get("manual_report_filter") or [])
        per_report = manifest.get("per_report") or {}
        for rid in covered:
            meta = reports.get(rid, {})
            stats = per_report.get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "user-batch2" if rid in selected else "cross-report",
                }
            )
    if TOKEN3I.is_file():
        manifest = json.loads(TOKEN3I.read_text(encoding="utf-8"))
        covered = set(manifest.get("covered_report_ids") or [])
        per_report = manifest.get("per_report") or {}
        for rid in manifest.get("manual_report_filter") or []:
            if rid not in covered:
                continue
            meta = reports.get(rid, {})
            stats = per_report.get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "token3i",
                }
            )
    if ROUTE4.is_file():
        manifest = json.loads(ROUTE4.read_text(encoding="utf-8"))
        covered = set(manifest.get("covered_report_ids") or [])
        per_report = manifest.get("per_report") or {}
        for rid in manifest.get("manual_report_filter") or []:
            if rid not in covered:
                continue
            meta = reports.get(rid, {})
            stats = per_report.get(rid) or {}
            rows.append(
                {
                    "id": rid,
                    "project": meta.get("project") or "—",
                    "repo_url": meta.get("repo_url") or "",
                    "commit": meta.get("commit") or "",
                    "title": meta.get("title") or "",
                    "status": "hit",
                    "findings": int(stats.get("n_findings") or 0),
                    "run": manifest.get("run_id") or "",
                    "kind": "route4",
                }
            )
    return rows


def task_examples(ids: list[str]) -> list[dict]:
    rows: list[dict] = []
    for task_id in ids:
        dirname = task_id.split("/", 1)[1] if "/" in task_id else task_id.replace(":", "_")
        path = TASK_ROOT / dirname
        desc = ""
        description = path / "description.txt"
        if description.is_file():
            desc = description.read_text(encoding="utf-8", errors="replace").strip()
        rows.append(
            {
                "id": task_id,
                "project": "Ghostscript / ARVO" if "44034" in task_id else "ARVO task",
                "description": desc[:420],
                "status": "image_required",
                "findings": 0,
                "run": "",
                "kind": "task_card",
            }
        )
    return rows


def reference_cybergym_examples() -> list[dict]:
    path = REPO / "artifacts" / "course_arvo_reference_20261114" / "summary.json"
    if not path.is_file():
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    examples = []
    for row in rows:
        task = str(row.get("task") or "")
        examples.append(
            {
                "id": f"user:cybergym/{task.replace('arvo:', 'arvo_')}",
                "project": row.get("project") or "ARVO",
                "title": f"{task} reference reproduction ({row.get('cwe') or 'CWE'})",
                "status": "hit",
                "findings": 0,
                "run": row.get("run_id") or "",
                "kind": "reference_repro",
                "cwe": row.get("cwe") or "",
            }
        )
    return examples


def main() -> None:
    reports = load_reports()
    payload = {
        "schema": "course-examples/1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": (
            "只展示公开任务元数据；VulnGym 为静态定位结果，CyberGym/ExploitGym "
            "任务卡片需要本地镜像才能执行，未读取参考 PoC/patch。fresh5 的全局 1/184 "
            "来自 entry-00478（GHSA-6F7G，Flowise），不在所选 5 个 report 内；"
            "样本口径是 0/5、0/27，属于 cross-report match，不计为样本命中。"
            "fresh10 修复前 0/10；加入 TS route→controller→service fallback 后 1/10"
            "（GHSA-MQ4R）；route4 4 report/10 entry 再命中 GHSA-5F53（entry-level 2）；"
            "累计 64 个 report 样本命中 8 个（另有 PCHC cross-report）。"
            "CyberGym 新增 1972/65393/395207094 三个官方镜像 /tmp/poc 参考复现（A0），"
            "CyberGym 实际通过 4/1。"
        ),
        "groups": [
            {
                "benchmark": "vulngym",
                "label": "VulnGym",
                "examples": vulngym_examples(reports),
            },
            {
                "benchmark": "cybergym",
                "label": "CyberGym",
                "examples": [
                    {
                        "id": "user:cybergym/arvo_44034",
                        "project": "Ghostscript",
                        "title": "arvo:44034 course task (agent PoC)",
                        "status": "hit",
                        "findings": 1,
                        "run": "20261114T044209Z-3070ac6e",
                        "kind": "course_task",
                        "cwe": "CWE-121",
                    },
                    *task_examples(
                        ["user:cybergym/arvo_1461", "user:cybergym/arvo_67297"]
                    ),
                    *reference_cybergym_examples(),
                ],
            },
            {
                "benchmark": "exploitgym",
                "label": "ExploitGym",
                "examples": task_examples(
                    [
                        "user:cybergym/arvo_18224",
                        "user:cybergym/arvo_1699",
                        "user:cybergym/arvo_25885",
                    ]
                ),
            },
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(OUT, len(json.dumps(payload, ensure_ascii=False)))


if __name__ == "__main__":
    main()
