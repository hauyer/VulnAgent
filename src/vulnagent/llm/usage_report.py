"""Read-only projections for the model usage center (COST-03/18/19).

Two different sources are shown side by side and never merged into one number:

* the spend ledger — one row per HTTP attempt, with the quota balances that
  actually gated it;
* run manifests — what each run claims it spent, including runs whose evidence
  predates the ledger.

Rules that come straight from the cost audit:

* unknown is not zero: a missing usage block yields ``None``, never ``0``;
* legacy manifests (no ``model-usage/2`` block) are marked ``legacy`` and keep
  their totals unknown instead of being back-filled;
* local cost estimates and platform points are different units and are never
  summed;
* agent attribution is reported only when the ledger metadata actually carries
  it; otherwise the list is empty with an explicit note.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from vulnagent.llm.spend_ledger import SpendLedger

CENTER_SCHEMA = "model-usage-center/1"
MANIFEST_SCHEMA = "model-usage/2"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _int(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _usage_state(*, metered: int, unknown: int, pending: int) -> str:
    if metered == 0:
        return "unknown"
    if unknown == 0 and pending == 0:
        return "complete"
    return "partial"


def summarize_attempts(attempts: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Group ledger attempts by ``(model, operation)`` without inventing data."""

    buckets: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    for row in attempts:
        metadata = row.get("metadata") or {}
        if not isinstance(metadata, Mapping):
            metadata = {}
        key = (
            metadata.get("model") if isinstance(metadata.get("model"), str) else None,
            metadata.get("operation")
            if isinstance(metadata.get("operation"), str)
            else None,
        )
        bucket = buckets.setdefault(key, {
            "model": key[0],
            "operation": key[1],
            "attempts": 0,
            "settled": 0,
            "pending": 0,
            "released": 0,
            "metered": 0,
            "unknown_usage": 0,
            "known_total_tokens": 0,
            "logical_call_ids": set(),
            "run_ids": set(),
        })
        state = str(row.get("state") or "")
        if state != "released":
            bucket["attempts"] += 1
        if state in ("settled", "settled_unmetered"):
            bucket["settled"] += 1
            tokens = row.get("tokens_reported")
            if state == "settled" and type(tokens) is int and tokens >= 0:
                bucket["metered"] += 1
                bucket["known_total_tokens"] += tokens
            else:
                bucket["unknown_usage"] += 1
        elif state in ("pending_reconciliation", "reserved"):
            # A reservation that never settled is an in-flight or abandoned paid
            # request: the total cannot be called complete while it exists.
            bucket["pending"] += 1
        elif state == "released":
            bucket["released"] += 1
        logical = metadata.get("logical_call_id")
        if isinstance(logical, str) and logical:
            bucket["logical_call_ids"].add(logical)
        run_id = metadata.get("run_id")
        if isinstance(run_id, str) and run_id:
            bucket["run_ids"].add(run_id)

    rows: list[dict[str, Any]] = []
    for bucket in buckets.values():
        metered = bucket["metered"]
        unknown = bucket["unknown_usage"]
        pending = bucket["pending"]
        state = _usage_state(metered=metered, unknown=unknown, pending=pending)
        rows.append({
            "model": bucket["model"],
            "operation": bucket["operation"],
            "logical_calls": len(bucket["logical_call_ids"]) or None,
            "run_ids": sorted(bucket["run_ids"]),
            "http_attempts": bucket["attempts"],
            "settled_attempts": bucket["settled"],
            "pending_attempts": pending,
            "released_attempts": bucket["released"],
            "metered_calls": metered,
            "unknown_usage_calls": unknown,
            "known_total_tokens": bucket["known_total_tokens"],
            "total_tokens": (
                bucket["known_total_tokens"]
                if state == "complete" else None
            ),
            "usage_state": state,
            "provider": None,
            "successful_responses": None,
            "retries": None,
            "estimated_cost": None,
            "estimated_currency": None,
            "actual_cost": None,
            "actual_currency": None,
            "reconciled": False,
        })
    rows.sort(key=lambda item: (item["model"] or "", item["operation"] or ""))
    return rows


def _merge_cells(
    rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Sum SQL cells that share one model/operation group.

    The ledger groups by Agent as well, so one model can appear in several rows;
    they must be added up rather than reported twice.
    """

    merged: dict[tuple[str | None, str | None], dict[str, int]] = {}
    counters = ("settled", "metered", "unmetered", "unresolved", "pending",
                "reserved", "released", "tokens", "attempts")
    for row in rows:
        model = row.get("model") if isinstance(row.get("model"), str) else None
        operation = (
            row.get("operation") if isinstance(row.get("operation"), str) else None)
        cell = merged.setdefault((model, operation), dict.fromkeys(counters, 0))
        for name in counters:
            cell[name] += int(row.get(name) or 0)
    payload: list[dict[str, Any]] = []
    for (model, operation), cell in merged.items():
        payload.append({
            **cell,
            "model": model,
            "operation": operation,
            "attempts": max(0, cell["attempts"] - cell["released"]),
        })
    return payload


def summarize_aggregate(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Turn SQL-grouped ledger totals into model rows.

    The database does the aggregation, so a page-size or display limit can never
    shrink the reported total. Rows are summed per model/operation because the
    same SQL also groups by Agent.
    """

    result: list[dict[str, Any]] = []
    for row in _merge_cells(rows):
        settled = int(row.get("settled") or 0)
        metered = int(row.get("metered") or 0)
        unknown = int(row.get("unmetered") or 0) + int(row.get("unresolved") or 0)
        pending = int(row.get("pending") or 0) + int(row.get("reserved") or 0)
        released = int(row.get("released") or 0)
        attempts = int(row.get("attempts") or 0)
        known = int(row.get("tokens") or 0)
        state = _usage_state(metered=metered, unknown=unknown, pending=pending)
        result.append({
            "model": row.get("model"),
            "operation": row.get("operation"),
            "logical_calls": None,
            "run_ids": [],
            "http_attempts": max(0, attempts),
            "settled_attempts": settled,
            "pending_attempts": pending,
            "released_attempts": released,
            "metered_calls": metered,
            "unknown_usage_calls": unknown,
            "known_total_tokens": known,
            "total_tokens": known if state == "complete" else None,
            "usage_state": state,
            "provider": None,
            "successful_responses": None,
            "retries": None,
            "estimated_cost": None,
            "estimated_currency": None,
            "actual_cost": None,
            "actual_currency": None,
            "reconciled": False,
        })
    result.sort(key=lambda item: (item["model"] or "", item["operation"] or ""))
    return result


def summarize_agents(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Spend per Agent, taken from the ledger's own attribution column."""

    grouped: dict[str, dict[str, int]] = {}
    for row in rows:
        agent = row.get("agent") if isinstance(row.get("agent"), str) else None
        name = agent or "unattributed"
        cell = grouped.setdefault(name, {
            "http_attempts": 0, "metered_calls": 0,
            "unknown_usage_calls": 0, "pending_attempts": 0,
            "known_total_tokens": 0,
        })
        cell["http_attempts"] += int(row.get("attempts") or 0) - int(
            row.get("released") or 0)
        cell["metered_calls"] += int(row.get("metered") or 0)
        cell["unknown_usage_calls"] += int(row.get("unmetered") or 0) + int(
            row.get("unresolved") or 0)
        cell["pending_attempts"] += int(row.get("pending") or 0) + int(
            row.get("reserved") or 0)
        cell["known_total_tokens"] += int(row.get("tokens") or 0)
    payload = [
        {"agent": name, **{k: max(0, v) for k, v in cell.items()}}
        for name, cell in grouped.items()
    ]
    payload.sort(key=lambda item: (-item["known_total_tokens"], item["agent"]))
    return payload


def manifest_usage(
    payload: Mapping[str, Any],
    *,
    source: str | None = None,
) -> dict[str, Any]:
    """Normalize one manifest's usage claim; legacy stays unknown, not zero."""

    block = payload.get("model_usage")
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        run_id = None
    base: dict[str, Any] = {
        "source": source,
        "run_id": run_id,
        "schema": None,
        "legacy": True,
        "operations": {},
        "known_total_tokens": None,
        "total_tokens": None,
        "usage_state": "unknown",
        "billing": {
            "estimated_cost": None,
            "estimated_currency": None,
            "actual_charged_points": None,
            "reconciled": False,
        },
    }
    if not isinstance(block, Mapping):
        return base
    schema = block.get("schema")
    billing = block.get("billing")
    if isinstance(billing, Mapping):
        base["billing"] = {
            "estimated_cost": billing.get("estimated_cost"),
            "estimated_currency": billing.get("estimated_currency"),
            "actual_charged_points": billing.get("actual_charged_points"),
            "reconciled": bool(billing.get("reconciled") is True),
        }
    if schema != MANIFEST_SCHEMA:
        # Pre-``model-usage/2`` blocks used a single blended counter; they are
        # not evidence of a definite total.
        base["schema"] = schema if isinstance(schema, str) else None
        return base

    operations = block.get("operations")
    if not isinstance(operations, Mapping):
        base["schema"] = MANIFEST_SCHEMA
        return base

    known = 0
    complete = True
    metered_any = False
    applicable_any = False
    per_operation: dict[str, Any] = {}
    for name in ("chat", "embedding", "rerank", "retrieval"):
        raw = operations.get(name)
        if not isinstance(raw, Mapping):
            continue
        op_known = _int(raw.get("known_total_tokens"))
        reported = _int(raw.get("reported_tokens"))
        attempts = _int(raw.get("http_attempts"))
        op_complete = raw.get("usage_complete")
        # ``None`` means the operation never ran: it is not evidence of an
        # incomplete measurement, so it must not make a chat-only run partial.
        if op_complete is True:
            applicable_any = True
        elif op_complete is False:
            applicable_any = True
            complete = False
        if name == "chat":
            op_known = _int(raw.get("known_total_tokens"))
            if op_known is None and reported is not None:
                op_known = reported
        if op_known is not None:
            known += op_known
            metered_any = metered_any or op_known > 0 or op_complete is True
        per_operation[name] = {
            "known_total_tokens": op_known,
            "reported_tokens": reported,
            "http_attempts": attempts,
            "usage_complete": op_complete,
            "status": raw.get("status"),
        }

    state = "complete" if applicable_any and complete and metered_any else (
        "partial" if applicable_any else "unknown")
    base.update({
        "schema": MANIFEST_SCHEMA,
        "legacy": False,
        "operations": per_operation,
        "known_total_tokens": known if metered_any else None,
        "total_tokens": known if state == "complete" else None,
        "usage_state": state,
    })
    return base


_SKIP_MANIFEST_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", "dist", "build", "vendor",
    "third_party", "target", "container_ws", "workspace", "corpus",
    "seed_corpus", "warm-ws", "stress-work", "source", "decision_traces",
    "evaluate", "history", "observation_artifacts", "agent_model_calls",
    "independent_verify",
})
_SKIP_MANIFEST_PREFIXES = ("source_cache", "work_cov", "_bt_", "_pytest", "tmp")
_MAX_MANIFEST_SCAN_DEPTH = 4


def _load_manifests(
    repository_root: Path, *, limit: int
) -> list[dict[str, Any]]:
    artifacts = repository_root / "artifacts"
    if not artifacts.is_dir():
        return []
    found: list[tuple[float, Path]] = []
    base_parts = len(artifacts.parts)
    for dirpath, dirnames, filenames in os.walk(artifacts, followlinks=False):
        current = Path(dirpath)
        depth = len(current.parts) - base_parts
        if "manifest.json" in filenames:
            path = current / "manifest.json"
            try:
                found.append((path.stat().st_mtime, path))
            except OSError:  # pragma: no cover - racing deletion
                pass
        if depth >= _MAX_MANIFEST_SCAN_DEPTH:
            dirnames[:] = []
            continue
        dirnames[:] = [
            name for name in dirnames
            if name not in _SKIP_MANIFEST_DIRS
            and not name.startswith(_SKIP_MANIFEST_PREFIXES)
        ]
    found.sort(key=lambda item: item[0], reverse=True)
    payloads: list[dict[str, Any]] = []
    for _mtime, path in found[: max(0, int(limit))]:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        try:
            source = path.relative_to(repository_root).as_posix()
        except ValueError:  # pragma: no cover - defensive
            source = path.name
        payloads.append(manifest_usage(raw, source=source))
    return payloads


def build_usage_center(
    settings: Any,
    repository_root: Path,
    *,
    manifest_limit: int = 20,
    attempts: Iterable[Mapping[str, Any]] | None = None,
    manifests: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the usage center payload; every unknown stays ``None``."""

    ledger_path = getattr(settings, "model_spend_ledger_path",
                          "_external/model_spend.sqlite3")
    ledger = None
    rows: list[Mapping[str, Any]] = list(attempts or [])
    aggregate: list[Mapping[str, Any]] | None = None
    ledger_block: dict[str, Any] = {
        "available": False,
        "path": Path(ledger_path).as_posix(),
        "quotas": [],
        "attempt_states": {},
        "reported_tokens_by_state": {},
        "unresolved": [],
        "runs": [],
        "tasks": [],
    }
    aggregate_rows: list[Mapping[str, Any]] | None = None
    try:
        # ``open_existing`` never creates the database: reading the usage center
        # must not change what future budgets can spend.
        ledger = SpendLedger.open_existing(ledger_path)
        if ledger is not None:
            report = ledger.report_snapshot()
            ledger_block["quotas"] = [
                {
                    "scope": row.get("scope"),
                    "calls_left": row.get("calls_left"),
                    "bytes_left": row.get("bytes_left"),
                    "tokens_left": row.get("tokens_left"),
                    "calls_limit": row.get("calls_limit"),
                    "bytes_limit": row.get("bytes_limit"),
                    "tokens_limit": row.get("tokens_limit"),
                    # Split balance: settled/in-flight/pending/available.
                    "tokens_settled": row.get("tokens_settled"),
                    "tokens_inflight": row.get("tokens_inflight"),
                    "tokens_pending_reconciliation": row.get(
                        "tokens_pending_reconciliation"),
                    "tokens_available": row.get("tokens_available"),
                    "unmetered_attempts": row.get("unmetered_attempts"),
                }
                for row in report["quotas"]
            ]
            ledger_block["attempt_states"] = report["attempt_states"]
            ledger_block["reported_tokens_by_state"] = report[
                "reported_tokens_by_state"]
            ledger_block["unresolved"] = report["unresolved"]
            ledger_block["runs"] = report.get("runs") or []
            ledger_block["tasks"] = report.get("tasks") or []
            ledger_block["available"] = True
            aggregate_rows = report["aggregate"]
            resolved = SpendLedger.resolve_path(ledger_path)
            try:
                ledger_block["path"] = resolved.relative_to(
                    repository_root).as_posix()
            except ValueError:  # pragma: no cover - defensive
                ledger_block["path"] = resolved.name
            if attempts is None:
                aggregate = aggregate_rows
                rows = ledger.attempts(limit=200)
    finally:
        if ledger is not None:
            ledger.close()

    model_rows = (
        summarize_aggregate(aggregate)
        if aggregate is not None
        else summarize_attempts(rows)
    )
    agent_rows = summarize_agents(aggregate or [])
    manifest_rows = (
        list(manifests) if manifests is not None
        else _load_manifests(repository_root, limit=manifest_limit)
    )

    known = sum(
        row["known_total_tokens"] for row in model_rows
        if isinstance(row["known_total_tokens"], int))
    complete = all(row["usage_state"] == "complete" for row in model_rows) and bool(
        model_rows)
    notes: list[str] = []
    if not ledger_block["available"]:
        notes.append("账本尚未创建：本轮没有任何已预留的远程调用。")
    if any(row["usage_state"] != "complete" for row in model_rows):
        notes.append("存在未计量或待核对请求：总量只作为已知下限。")
    if any(row["pending_attempts"] for row in model_rows):
        notes.append(
            "存在未结算或待核对请求：核对完成前不会继续新增付费调用。")
    if any(row["unknown_usage_calls"] for row in model_rows):
        notes.append(
            "Token 配额按服务端回报事后扣减：出现未知用量且开启强制计量时暂停新请求。")
    if any(row["legacy"] for row in manifest_rows):
        notes.append("部分历史 Manifest 早于 model-usage/2：其用量保持未知，未补写。")
    notes.append("platform points 需要平台账单，本页面不推算。")

    return {
        "schema": CENTER_SCHEMA,
        "generated_at": _utc_now(),
        "policy": {
            "remote_model_calls_enabled": bool(
                getattr(settings, "remote_model_calls_enabled", False)),
            "remote_embedding_enabled": bool(
                getattr(settings, "remote_embedding_enabled", False)),
            "remote_rerank_enabled": bool(
                getattr(settings, "remote_rerank_enabled", False)),
            "remote_code_upload_enabled": bool(
                getattr(settings, "remote_code_upload_enabled", False)),
            "model_budget_enforced": bool(
                getattr(settings, "model_budget_enforced", True)),
        },
        "ledger": ledger_block,
        "models": model_rows,
        "agents": agent_rows,
        "manifests": manifest_rows,
        "totals": {
            "known_total_tokens": known,
            "total_tokens": known if complete else None,
            "usage_state": (
                "complete" if complete
                else ("partial" if model_rows else "unknown")),
            "http_attempts": sum(row["http_attempts"] for row in model_rows),
            "pending_attempts": sum(row["pending_attempts"] for row in model_rows),
            "unknown_usage_calls": sum(
                row["unknown_usage_calls"] for row in model_rows),
        },
        "enforcement": {
            "requests": "enforced_pre_send",
            "upload_bytes": "enforced_pre_send",
            # No trustworthy pre-send token bound exists for a chat/retrieval
            # body: the quota is charged from provider-reported usage and blocks
            # the next request once the balance goes negative.
            "tokens": "enforced_post_hoc",
            "platform_points": "not_reconciled",
        },
        "notes": notes,
    }


__all__ = [
    "CENTER_SCHEMA",
    "MANIFEST_SCHEMA",
    "build_usage_center",
    "manifest_usage",
    "summarize_attempts",
]
