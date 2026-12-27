"""Read-only export of real task data for the static terminal console.

Never writes to the database. Output goes to artifacts/ only.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "artifacts" / "vulnagent.db"
OUT = ROOT / "artifacts" / "frontend_terminal_2026-11-05" / "terminal-data.json"

DETAIL_TASKS = [
    "task-d0ed7fcf-7122-4c18-a87f-00a0157f258c",  # libarchive research, rich evidence
    "task-bac43de6-86d9-494a-a9e7-37d671a32535",  # confirmed finding
    "task-fab97684-0ac3-49d8-99c9-6c55148faf57",  # budget_exhausted termination code
    "task-6b6774a7-ef77-40e8-a096-31d42f90d587",  # observation_unavailable
]
LIST_LIMIT = 40

DENY_KEYS = {
    "paths_by_callsite",
    "callsites",
    "static_reachable",
    "reachable_not_observed",
    "instrumented_universe",
    "declared_entries",
    "hypotheses",
    "task_budget_snapshot",
    "provenance",
    "model_observability",
    "model_call_refs",
    "context_manifest_id",
    "call_ids",
    "route_candidates",
}
MAX_LIST = 10
MAX_STRING = 300


def trim(value, depth=0):
    if depth > 8:
        return "<max-depth>"
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in DENY_KEYS:
                continue
            out[key] = trim(item, depth + 1)
        return out
    if isinstance(value, list):
        return [trim(item, depth + 1) for item in value[:MAX_LIST]]
    if isinstance(value, str) and len(value) > MAX_STRING:
        return value[:MAX_STRING] + f"...(+{len(value) - MAX_STRING})"
    return value


def truncate(value, limit=MAX_STRING):
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"...(+{len(value) - limit})"
    return value


def task_summary(task: dict) -> dict:
    metadata = task.get("metadata") or {}
    termination = metadata.get("termination") or {}
    return {
        "task_id": task["task_id"],
        "target": {
            "target_id": (task.get("target") or {}).get("target_id"),
            "path": (task.get("target") or {}).get("path"),
            "target_type": (task.get("target") or {}).get("target_type"),
            "language": (task.get("target") or {}).get("language"),
            "file_format": (task.get("target") or {}).get("file_format"),
        },
        "status": task.get("status"),
        "created_at": task.get("created_at"),
        "updated_at": task.get("updated_at"),
        "error": truncate(task.get("error")),
        "metadata": {
            "analysis_mode": metadata.get("analysis_mode"),
            "execution_profile": metadata.get("execution_profile"),
            "evidence_grade": metadata.get("evidence_grade"),
            "run_id": metadata.get("run_id"),
            "termination": termination,
        },
    }


def load_detail(conn: sqlite3.Connection, task_id: str) -> dict:
    evidence = []
    for (payload,) in conn.execute(
        "select payload from evidence where task_id=? order by rowid", (task_id,)
    ):
        ev = json.loads(payload)
        evidence.append(
            {
                "evidence_id": ev.get("evidence_id"),
                "task_id": ev.get("task_id"),
                "evidence_type": ev.get("evidence_type"),
                "source": ev.get("source"),
                "description": truncate(ev.get("description")),
                "artifact_path": truncate(ev.get("artifact_path")),
                "data": trim(ev.get("data") or {}),
                "reliability": ev.get("reliability"),
                "created_by": ev.get("created_by"),
                "created_at": ev.get("created_at"),
            }
        )

    row = conn.execute("select payload from contexts where task_id=?", (task_id,)).fetchone()
    if not row:
        return {"evidence": evidence, "findings": [], "verifications": [], "report": None, "messages": []}
    ctx = json.loads(row[0])
    report = None
    reports = ctx.get("reports") or []
    if reports:
        last = reports[-1]
        content = last.get("content") or {}
        report = {
            "task_id": last.get("task_id"),
            "artifact_uri": last.get("artifact_uri"),
            "metadata": last.get("metadata"),
            "content": {
                "summary": content.get("summary"),
                "risk_summary": content.get("risk_summary"),
                "coverage": content.get("coverage"),
                "task": content.get("task"),
                "limitations": trim(content.get("limitations")),
                "mock": content.get("mock"),
            },
        }
    messages = []
    for msg in (ctx.get("messages") or []):
        payload = msg.get("payload") or {}
        messages.append(
            {
                "sender": msg.get("sender"),
                "receiver": msg.get("receiver"),
                "message_type": msg.get("message_type"),
                "route": payload.get("route") or payload.get("action"),
                "objective": truncate(
                    payload.get("delegation_objective")
                    or payload.get("reason")
                    or payload.get("summary"),
                    200,
                ),
                "created_at": msg.get("created_at"),
            }
        )
    return {
        "evidence": evidence,
        "findings": [trim(f, 1) for f in (ctx.get("findings") or [])],
        "verifications": [trim(v, 1) for v in (ctx.get("verifications") or [])],
        "report": report,
        "messages": messages,
    }


def main() -> None:
    conn = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)
    all_tasks = [json.loads(payload) for (payload,) in conn.execute("select payload from tasks")]
    all_tasks.sort(key=lambda item: str(item.get("updated_at") or ""), reverse=True)
    selected = all_tasks[:LIST_LIMIT]
    selected_ids = {task["task_id"] for task in selected}
    for task_id in DETAIL_TASKS:
        if task_id not in selected_ids:
            match = next((t for t in all_tasks if t["task_id"] == task_id), None)
            if match:
                selected.append(match)
                selected_ids.add(task_id)

    snapshot = {
        "schema": "vulnagent-terminal-snapshot/1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": f"sqlite read-only export: {DB.name}",
        "task_count_exported": len(selected),
        "tasks": [task_summary(task) for task in selected],
        "details": {task_id: load_detail(conn, task_id) for task_id in DETAIL_TASKS},
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(snapshot, ensure_ascii=False, indent=1), encoding="utf-8")
    size = OUT.stat().st_size
    print(f"wrote {OUT} ({size / 1024:.1f} KiB)")
    print("tasks:", len(snapshot["tasks"]), "details:", len(snapshot["details"]))


if __name__ == "__main__":
    main()
