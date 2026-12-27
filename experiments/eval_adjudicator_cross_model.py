#!/usr/bin/env python
"""Overnight V6 stage 4: zero-exploration cross-model adjudicator re-ranking.

This experiment reads the already-frozen ``pre_adjudicator`` candidate lists from
the VulnGym stage-1 artifacts and the corresponding local source snapshots.  It
does not run any VulnGym exploration, download snapshots, or call any tool other
than the listwise adjudicator LLM endpoint.

Budget adaptation and infeasible model arm (recorded in Table 4):
- We use a fixed, seed-independent 8-candidate slate per task: the first 8
  findings in the frozen ``pre_adjudicator`` order (or all findings when a task
  has fewer than 8).  Every seed permutes this *same* slate, and the prompt omits
  the free-text ``note`` field and reads 1-line snippets (``snippet_radius=0``).
  Adjusting the slate after seeing seed/order results is never allowed; the slate
  is a pure function of the frozen pre-adjudicator list.
- The final findings ordering for each task is the adjudicator's permutation of
  the 8-candidate slate followed by all remaining candidates in their original
  pre-adjudicator order.  Candidate count and payload are lossless relative to
  the frozen findings (we re-insert original candidate objects when assembling
  the findings JSONL).
- ``deepseek-v4.1-flash`` could not be run under the fixed 120s / 4096-token /
  500,000-token hard caps: calibration attempts returned reasoning-only content
  after exhausting 4,096 completion tokens in ~59-60s (and one cancelled retry
  was reconciled conservatively).  The arm is therefore explicitly marked
  unavailable rather than fabricated; Table 4 reports the two complete arms
  (``deepseek-v4-flash`` and ``qwen3.8-27b``) and all calibration spend stays in
  the ledger.

All scoring is done by the untouched official
``vendor/VulnGym/examples/evaluate.py`` script.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import random
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

OUT_DIR = REPO / "artifacts" / "overnight_v6" / "stage4_adjudicator_transfer"
LEDGER_REL = "_external/model_spend_overnight_v6_s4_adjudicator_3models_20261225.sqlite3"
LEDGER_PATH = REPO / LEDGER_REL
OFFICIAL_EVALUATE = REPO / "vendor" / "VulnGym" / "examples" / "evaluate.py"

VENDOR_ENTRIES = REPO / "vendor" / "VulnGym" / "data" / "entries.jsonl"
ENTRIES = {
    json.loads(line)["entry_id"]: json.loads(line)
    for line in VENDOR_ENTRIES.open(encoding="utf-8")
    if line.strip()
}
CACHE_ROOTS = [
    REPO / "artifacts/overhaul_v4/stage1_vulngym/shared_source_cache",
    REPO / "artifacts/overnight_20261214/route_b_p5_complete/exp_b_uncovered20/source_cache",
    REPO / "artifacts/course_exam_v2/2026-12-07-v2-balanced-20a/source_cache",
]
MODELS = ("deepseek-v4-flash", "deepseek-v4.1-flash", "qwen3.8-27b")
UNAVAILABLE_MODELS = {
    "deepseek-v4.1-flash": {
        "status": "unavailable_after_bounded_calibration",
        "reason": (
            "On this gateway, deepseek-v4.1-flash returned reasoning-only content "
            "after exhausting max_tokens=4096 in ~59-60s for the adjudicator prompt "
            "under each tested effort/thinking combination (requested low + "
            "enable_thinking=false, off + enable_thinking=false, and "
            "enable_thinking=false without reasoning_effort). One initial retry "
            "escalated to 8192 tokens and was cancelled at the 120s timeout; that "
            "unknown attempt was conservatively reconciled at 13,109 tokens. "
            "A 120-call arm would require at least >490K completion tokens alone, "
            "exceeding the remaining 500,000-token cap, so the arm was stopped "
            "rather than burning the ledger or fabricating values."
        ),
        "calibration_attempts_in_ledger": 5,
        "calibration_tokens_in_ledger": 33_959,
        "calibration_note": (
            "12 earlier slate-8 deepseek-v4-flash preflight calls (16,603 tokens) "
            "are reused as valid cache for this arm."
        ),
    }
}
RUNNABLE_MODELS = tuple(m for m in MODELS if m not in UNAVAILABLE_MODELS)
SEEDS = (101, 202, 303)
SLATE_SIZE = 8
MAX_CANDIDATES = 36
TOP_K = 8
SNIPPET_RADIUS = 0
ADJUDICATOR_TIMEOUT_SECONDS = 120.0
TOKEN_CAP = 500_000
CALL_CAP = 400
BOOTSTRAP_REPS = 10_000
BOOTSTRAP_SEED = 20261225
ENDPOINT = "https://myai.bupt.edu.cn/llm-gw/v1"
NO_PROXY_VALUE = "myai.bupt.edu.cn,localhost,127.0.0.1"


# ---------------------------------------------------------------------------
# Task loading and frozen-slate helpers
# ---------------------------------------------------------------------------
def source_root(repo_url: str, commit: str) -> Path:
    """Resolve the already-downloaded source snapshot for a repo/commit."""
    owner, repo = repo_url.rstrip("/").split("/")[-2:]
    slug = f"{owner}__{repo}__{commit[:12]}"
    for base in CACHE_ROOTS:
        extracted = base / slug / "extracted"
        if extracted.is_dir():
            subs = [p for p in extracted.iterdir() if p.is_dir()]
            if len(subs) == 1:
                return subs[0]
    raise FileNotFoundError(f"source snapshot missing for {slug}")


def trace_step(rdir: Path, artifact: Mapping[str, Any]) -> dict[str, Any]:
    data = json.loads((rdir / str(artifact["path"])).read_text(encoding="utf-8"))
    return data[0] if isinstance(data, list) else data


def load_tasks() -> list[dict[str, Any]]:
    """Load the 40 frozen tasks (fresh12 + manifest8 + uncovered20)."""
    tasks: list[dict[str, Any]] = []
    fresh_root = REPO / "artifacts/overhaul_v4/stage1_vulngym"
    pre_path = fresh_root / "audit_fresh12/findings_pre_adjudicator.jsonl"
    pre_rows = [
        json.loads(line)
        for line in pre_path.open(encoding="utf-8")
        if line.strip()
    ]
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in pre_rows:
        by_key.setdefault((row["repo_url"], row["commit"]), []).append(row)
    for rdir in (fresh_root / "fresh_smoke2", fresh_root / "fresh_rest10"):
        manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
        for da in manifest["decision_trace_artifacts"]:
            step = trace_step(rdir, da)
            entry = ENTRIES[step["entry_id"]]
            key = (entry["repo_url"], entry["commit"])
            tasks.append({
                "subset": "fresh12",
                "entry_id": step["entry_id"],
                "report_id": step["report_id"],
                "repo_url": entry["repo_url"],
                "commit": entry["commit"],
                "title": step.get("vuln_title") or "",
                "category": step.get("category") or "",
                "findings": by_key.pop(key),
                "source_root": source_root(entry["repo_url"], entry["commit"]),
            })
    if by_key:
        raise AssertionError(f"unmatched fresh findings groups: {list(by_key)}")

    def load_sequential(name: str, rdir: Path, findings_path: Path, subset: str) -> None:
        manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
        rows = [
            json.loads(line)
            for line in findings_path.open(encoding="utf-8")
            if line.strip()
        ]
        pos = 0
        for da in manifest["decision_trace_artifacts"]:
            step = trace_step(rdir, da)
            entry = ENTRIES[step["entry_id"]]
            count = int((step.get("synthesize") or {}).get("n_findings") or 0)
            chunk = rows[pos:pos + count]
            pos += count
            if not all(
                row["repo_url"] == entry["repo_url"]
                and row["commit"] == entry["commit"]
                for row in chunk
            ):
                raise AssertionError(f"{name}: chunk repo/commit mismatch at {step['entry_id']}")
            tasks.append({
                "subset": subset,
                "entry_id": step["entry_id"],
                "report_id": step["report_id"],
                "repo_url": entry["repo_url"],
                "commit": entry["commit"],
                "title": step.get("vuln_title") or "",
                "category": step.get("category") or "",
                "findings": chunk,
                "source_root": source_root(entry["repo_url"], entry["commit"]),
            })
        if pos != len(rows):
            raise AssertionError(f"{name}: consumed {pos} of {len(rows)} findings")

    load_sequential(
        "manifest8",
        REPO / "artifacts/overhaul_v2_20261222/stage1_vulngym_final/manifest8",
        REPO / "artifacts/overhaul_v2_20261222/stage1_vulngym_final/manifest8/findings.jsonl",
        "manifest8",
    )
    load_sequential(
        "uncovered20_v4",
        REPO / "artifacts/overhaul_v3_overnight/stage1_vulngym/uncovered20_v4",
        REPO / "artifacts/overhaul_v3_overnight/stage1_vulngym/uncovered20_v4/findings.jsonl",
        "uncovered20_v4",
    )
    validate_tasks(tasks)
    return tasks


def validate_tasks(tasks: Sequence[Mapping[str, Any]]) -> None:
    if len(tasks) != 40:
        raise AssertionError(f"expected 40 tasks, got {len(tasks)}")
    if len({str(t["report_id"]) for t in tasks}) != 40:
        raise AssertionError("report_id values are not unique across the 40 tasks")
    if len({str(t["entry_id"]) for t in tasks}) != 40:
        raise AssertionError("entry_id values are not unique across the 40 tasks")
    for task in tasks:
        if len(task["findings"]) < 5:
            raise AssertionError(f"task {task['entry_id']} has fewer than 5 findings")
        if not Path(task["source_root"]).is_dir():
            raise AssertionError(f"missing source root {task['source_root']}")


def select_slate_indices(task: Mapping[str, Any], limit: int = SLATE_SIZE) -> list[int]:
    """Seed-independent fixed slate: first ``limit`` frozen candidate indices."""
    n = len(task["findings"])
    return list(range(min(int(limit), n)))


def permute_slate(indices: Sequence[int], seed: int, entry_id: str) -> list[int]:
    """Deterministic per-(task, seed) permutation of the fixed slate."""
    rng = random.Random(f"{seed}:{entry_id}")
    shuffled = [int(i) for i in indices]
    rng.shuffle(shuffled)
    return shuffled


def slate_prompt_items(
    task: Mapping[str, Any],
    input_indices: Sequence[int],
) -> list[dict[str, Any]]:
    """Prompt-side copies with helper index and without free-text note."""
    out: list[dict[str, Any]] = []
    findings = task["findings"]
    for original_index in input_indices:
        copy = dict(findings[int(original_index)])
        copy.pop("note", None)
        copy["_s4_orig_index"] = int(original_index)
        out.append(copy)
    return out


def kendall_tau(rank_a: Sequence[float], rank_b: Sequence[float]) -> float:
    """Kendall tau-a for two equal-length tie-free ranking vectors."""
    n = len(rank_a)
    if n != len(rank_b) or n < 2:
        return 0.0
    concordant = discordant = 0
    for i in range(n):
        for j in range(i + 1, n):
            da = rank_a[i] - rank_a[j]
            db = rank_b[i] - rank_b[j]
            product = da * db
            if product > 0:
                concordant += 1
            elif product < 0:
                discordant += 1
    total = n * (n - 1) // 2
    return (concordant - discordant) / total if total else 0.0


def mcnemar_exact(model_only: int, baseline_only: int) -> float:
    """Two-sided exact McNemar p-value (binomial test on discordant pairs)."""
    b = int(model_only)
    c = int(baseline_only)
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def _quantile(values: Sequence[float], q: float) -> float:
    ordered = sorted(float(v) for v in values)
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    low = int(math.floor(pos))
    high = int(math.ceil(pos))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


def paired_bootstrap_ci(
    differences: Sequence[float],
    *,
    reps: int = BOOTSTRAP_REPS,
    seed: int = BOOTSTRAP_SEED,
) -> list[float]:
    """Percentile 95% CI of the mean paired difference (task bootstrap)."""
    diffs = [float(v) for v in differences]
    n = len(diffs)
    if n == 0:
        return [0.0, 0.0]
    rng = random.Random(int(seed))
    means = []
    for _ in range(max(1, int(reps))):
        total = 0.0
        for _ in range(n):
            total += diffs[rng.randrange(n)]
        means.append(total / n)
    return [round(_quantile(means, 0.025), 6), round(_quantile(means, 0.975), 6)]


# ---------------------------------------------------------------------------
# Remote execution
# ---------------------------------------------------------------------------
def _usage_dict(usage: Any) -> dict[str, Any]:
    if usage is None:
        return {}
    return {
        "prompt_tokens": getattr(usage, "prompt_tokens", None),
        "completion_tokens": getattr(usage, "completion_tokens", None),
        "total_tokens": getattr(usage, "total_tokens", None),
        "cached_prompt_tokens": getattr(usage, "cached_prompt_tokens", None),
    }


def call_cache_path(model: str, seed: int, entry_id: str) -> Path:
    return OUT_DIR / "calls" / model / f"seed_{seed}" / f"{entry_id}.json"


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def ledger_summary(path: Path = LEDGER_PATH) -> dict[str, Any]:
    out: dict[str, Any] = {
        "path": str(path),
        "relative_path": str(path.relative_to(REPO)) if path.is_absolute() and path.is_relative_to(REPO) else str(path),
        "exists": path.is_file(),
        "attempts": 0,
        "settled": 0,
        "pending_reconciliation": 0,
        "settled_unmetered": 0,
        "released": 0,
        "reserved": 0,
        "pending_total": 0,
        "tokens_reported": 0,
        "states": {},
        "quotas": [],
    }
    if not path.is_file():
        return out
    import sqlite3

    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        states = {
            str(row["state"]): int(row["n"])
            for row in conn.execute(
                "SELECT state, COUNT(*) AS n FROM attempts GROUP BY state ORDER BY state"
            )
        }
        tokens = conn.execute(
            "SELECT COALESCE(SUM(COALESCE(tokens_reported, 0)), 0) AS t FROM attempts"
        ).fetchone()["t"]
        attempts = int(conn.execute("SELECT COUNT(*) AS n FROM attempts").fetchone()["n"])
        quotas = []
        for row in conn.execute(
            "SELECT scope, calls_left, bytes_left, tokens_left, "
            "calls_limit, bytes_limit, tokens_limit FROM quotas ORDER BY scope"
        ):
            quotas.append(dict(row))
        out.update({
            "attempts": attempts,
            "settled": states.get("settled", 0),
            "pending_reconciliation": states.get("pending_reconciliation", 0),
            "settled_unmetered": states.get("settled_unmetered", 0),
            "released": states.get("released", 0),
            "reserved": states.get("reserved", 0),
            "pending_total": sum(
                n for state, n in states.items() if state not in {"settled", "released"}
            ),
            "tokens_reported": int(tokens or 0),
            "states": states,
            "quotas": quotas,
        })
    finally:
        conn.close()
    return out


class Stage4DeepSeekAdapter:
    """Thin experiment-side adapter wrapper for per-model gateway options."""

    def __init__(self, adapter: Any, model: str) -> None:
        self._adapter = adapter
        self.model = model

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> Any:
        kwargs = dict(kwargs)
        if self.model == "deepseek-v4.1-flash":
            kwargs["max_tokens"] = 4096
            # Calibration with reasoning_effort=low and with off/none both
            # returned reasoning-only content at the full 4096-token budget
            # (~59s) while reasoning_effort was present in the payload.  The
            # gateway's thinking disable is sent via extra_body
            # enable_thinking=false without a competing reasoning_effort field.
            kwargs.pop("reasoning_effort", None)
            # Keep extra_body enable_thinking=false.
        kwargs.setdefault("contains_source", True)
        return await self._adapter.generate_with_usage(prompt, **kwargs)

    async def generate(self, prompt: str, **kwargs: Any) -> Any:
        return await self.generate_with_usage(prompt, **kwargs)


def _make_adapter(model: str, ledger: Any, settings: Any) -> Stage4DeepSeekAdapter:
    from vulnagent.llm.openai_compatible import DeepSeekAdapter
    from vulnagent.llm.remote_policy import RemoteCallPolicy
    from vulnagent.llm.spend_ledger import day_scope

    class _PatchedDeepSeekAdapter(DeepSeekAdapter):
        def _build_base_payload(self, **kwargs: Any) -> dict[str, Any]:
            payload = super()._build_base_payload(**kwargs)
            if str(getattr(self, "model", "") or "").lower().startswith("qwen"):
                payload["chat_template_kwargs"] = {"enable_thinking": False}
            return payload

    api_key = str(getattr(settings, "deepseek_api_key", "") or "").strip()
    if not api_key:
        raise SystemExit("refused: deepseek_api_key missing from Settings")
    adapter = _PatchedDeepSeekAdapter(
        api_key=api_key,
        base_url=ENDPOINT,
        model=model,
        timeout_seconds=180.0,
        remote_policy=RemoteCallPolicy.from_settings(settings),
        spend_ledger=ledger,
        spend_scopes=("account:local-gateway", day_scope()),
        spend_metadata={"component": "stage4_adjudicator", "model": model},
        require_usage_reporting=True,
        chat_contains_source=True,
    )
    if model == "deepseek-v4.1-flash":
        # Enforce the declared max_tokens=4096 without an automatic 4096->8192
        # reasoning-only retry that would violate the call contract and risk
        # 120s timeout cancellation / pending_reconciliation.
        adapter.reasoning_escalation_max_upgrades = 0
    return Stage4DeepSeekAdapter(adapter, model)


def _configure_remote_env() -> None:
    if os.environ.get("NO_PROXY") != NO_PROXY_VALUE:
        raise SystemExit(
            "refused: NO_PROXY must be exactly "
            f"{NO_PROXY_VALUE!r}, got {os.environ.get('NO_PROXY')!r}"
        )
    os.environ.setdefault("no_proxy", NO_PROXY_VALUE)
    os.environ["REMOTE_MODEL_CALLS_ENABLED"] = "true"
    os.environ["REMOTE_CODE_UPLOAD_ENABLED"] = "true"
    os.environ["REMOTE_EMBEDDING_ENABLED"] = "false"
    os.environ["REMOTE_RERANK_ENABLED"] = "false"
    os.environ["DEEPSEEK_BASE_URL"] = ENDPOINT
    os.environ["MODEL_SPEND_LEDGER_PATH"] = str(LEDGER_PATH)
    os.environ["MODEL_ACCOUNT_TOKEN_BUDGET"] = str(TOKEN_CAP)
    os.environ["MODEL_DAILY_TOKEN_BUDGET"] = str(TOKEN_CAP)
    os.environ["MODEL_ACCOUNT_REQUEST_BUDGET"] = str(CALL_CAP)
    os.environ["MODEL_DAILY_REQUEST_BUDGET"] = str(CALL_CAP)
    os.environ["MODEL_REQUIRE_USAGE_REPORTING"] = "true"
    os.environ["MODEL_MAX_INFLIGHT_ATTEMPTS_PER_SCOPE"] = "1"


def _write_progress(
    tasks: Sequence[Mapping[str, Any]],
    *,
    phase: str,
    current: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cached = 0
    by_model: dict[str, dict[str, Any]] = {}
    status_counts: dict[str, int] = {}
    for model in RUNNABLE_MODELS:
        model_tokens = 0
        model_calls = 0
        model_ok = 0
        model_elapsed = 0.0
        for seed in SEEDS:
            for task in tasks:
                path = call_cache_path(model, seed, task["entry_id"])
                if not path.is_file():
                    continue
                try:
                    rec = json.loads(path.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001
                    continue
                cached += 1
                status = str(rec.get("status") or "")
                status_counts[status] = status_counts.get(status, 0) + 1
                usage = rec.get("usage_records") or []
                tokens = sum(
                    int(u.get("total_tokens") or 0)
                    for u in usage
                    if isinstance(u, Mapping)
                )
                model_tokens += tokens
                model_calls += 1
                if status == "ok":
                    model_ok += 1
                model_elapsed += float(rec.get("elapsed_seconds") or 0.0)
        by_model[model] = {
            "cached_calls": model_calls,
            "ok_calls": model_ok,
            "tokens_reported": model_tokens,
            "avg_tokens_per_call": round(model_tokens / model_calls, 1) if model_calls else 0.0,
            "avg_elapsed_seconds": round(model_elapsed / model_calls, 2) if model_calls else 0.0,
        }
    progress = {
        "schema": "overnight-v6-stage4-progress/1",
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "phase": phase,
        "current": current,
        "expected_calls_all40": len(tasks) * len(RUNNABLE_MODELS) * len(SEEDS),
        "expected_calls_planned_3models": len(tasks) * len(MODELS) * len(SEEDS),
        "unavailable_models": {
            m: dict(UNAVAILABLE_MODELS[m]) for m in UNAVAILABLE_MODELS
        },
        "cached_calls": cached,
        "status_counts": status_counts,
        "by_model": by_model,
        "ledger": ledger_summary(),
        "extra": dict(extra or {}),
    }
    write_json_atomic(OUT_DIR / "progress" / "run_progress.json", progress)
    return progress


async def run_remote(
    tasks: Sequence[Mapping[str, Any]],
    *,
    max_calls: int = 0,
    models: Sequence[str] = RUNNABLE_MODELS,
) -> None:
    """Run serial remote adjudicator calls, writing one cache record per call."""
    chosen_models = tuple(models)
    _configure_remote_env()
    from vulnagent.research.code_browser import WorkspaceCodeBrowser
    from vulnagent.research.listwise_adjudicator import ListwiseEvidenceAdjudicator
    from vulnagent.settings import Settings
    from vulnagent.llm.spend_ledger import SpendLedger
    from vulnagent.llm.refusals import classify_refusal

    settings = Settings()
    if not getattr(settings, "remote_model_calls_enabled", False):
        raise SystemExit("refused: remote_model_calls_enabled is false")
    ledger = SpendLedger.from_settings(settings)
    browsers = {
        task["entry_id"]: WorkspaceCodeBrowser(task["source_root"])
        for task in tasks
    }
    adapters = {model: _make_adapter(model, ledger, settings) for model in chosen_models}

    calls_made = 0
    consecutive_errors = 0
    try:
        for seed in SEEDS:
            for model in chosen_models:
                for task in tasks:
                    if max_calls and calls_made >= max_calls:
                        print(json.dumps({"phase": "max_calls_reached", "calls_made": calls_made}))
                        return
                    cache_path = call_cache_path(model, seed, task["entry_id"])
                    if cache_path.is_file():
                        try:
                            cached = json.loads(cache_path.read_text(encoding="utf-8"))
                            if cached.get("schema") == "overnight-v6-stage4-call/1":
                                continue
                        except Exception:  # noqa: BLE001
                            pass
                    slate_indices = select_slate_indices(task)
                    input_order = permute_slate(slate_indices, seed, task["entry_id"])
                    prompt_items = slate_prompt_items(task, input_order)
                    adjudicator = ListwiseEvidenceAdjudicator(
                        adapters[model],
                        browsers[task["entry_id"]],
                        max_candidates=MAX_CANDIDATES,
                        top_k=TOP_K,
                        max_output_tokens=1024,
                        timeout_seconds=ADJUDICATOR_TIMEOUT_SECONDS,
                        snippet_radius=SNIPPET_RADIUS,
                    )
                    prompt_chars = len(adjudicator._build_prompt(
                        title=task["title"], category=task["category"], slate=prompt_items,
                    ))
                    started = time.perf_counter()
                    try:
                        result = await adjudicator.adjudicate(
                            prompt_items,
                            title=task["title"],
                            category=task["category"],
                        )
                    except BaseException as exc:  # noqa: BLE001
                        refusal = classify_refusal(exc)
                        if refusal is not None or isinstance(exc, (KeyboardInterrupt, SystemExit)):
                            raise
                        elapsed = time.perf_counter() - started
                        telemetry = {
                            "schema": "stage4-adjudicator-error/1",
                            "status": "exception",
                            "error": type(exc).__name__,
                            "model": model,
                        }
                        rec = {
                            "schema": "overnight-v6-stage4-call/1",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "subset": task["subset"],
                            "entry_id": task["entry_id"],
                            "report_id": task["report_id"],
                            "model": model,
                            "seed": seed,
                            "candidate_count": len(task["findings"]),
                            "slate_size": len(slate_indices),
                            "slate_indices_canonical": slate_indices,
                            "input_order_orig_indices": input_order,
                            "slate_order_orig_indices": input_order,
                            "prompt_chars": prompt_chars,
                            "status": "exception",
                            "telemetry": telemetry,
                            "usage_records": [],
                            "provider_attempt_records": [],
                            "elapsed_seconds": round(elapsed, 3),
                        }
                        write_json_atomic(cache_path, rec)
                        raise
                    elapsed = time.perf_counter() - started
                    output_order: list[int] = []
                    for item in result.findings:
                        raw_idx = item.get("_s4_orig_index")
                        if raw_idx is None:
                            # Fallback: map by coordinates from the input slate.
                            raw_idx = _match_original_index(item, task, input_order)
                        output_order.append(int(raw_idx))
                    if sorted(output_order) != sorted(int(i) for i in slate_indices):
                        raise AssertionError(
                            f"lossless slate permutation violated for {model}/{seed}/{task['entry_id']}: "
                            f"{output_order} vs {slate_indices}"
                        )
                    status = str((result.telemetry or {}).get("status") or "")
                    usage_records = [_usage_dict(u) for u in (result.usage_records or [])]
                    rec = {
                        "schema": "overnight-v6-stage4-call/1",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "subset": task["subset"],
                        "entry_id": task["entry_id"],
                        "report_id": task["report_id"],
                        "model": model,
                        "seed": seed,
                        "candidate_count": len(task["findings"]),
                        "slate_size": len(slate_indices),
                        "slate_indices_canonical": slate_indices,
                        "input_order_orig_indices": input_order,
                        "slate_order_orig_indices": output_order,
                        "prompt_chars": prompt_chars,
                        "status": status,
                        "telemetry": result.telemetry,
                        "usage_records": usage_records,
                        "provider_attempt_records": result.provider_attempt_records,
                        "elapsed_seconds": round(elapsed, 3),
                    }
                    write_json_atomic(cache_path, rec)
                    calls_made += 1
                    tokens = sum(int(u.get("total_tokens") or 0) for u in usage_records)
                    print(json.dumps({
                        "call": calls_made,
                        "subset": task["subset"],
                        "entry_id": task["entry_id"],
                        "model": model,
                        "seed": seed,
                        "status": status,
                        "tokens": tokens,
                        "elapsed": round(elapsed, 2),
                        "slate_changed": output_order != input_order,
                        "pending_total": ledger_summary()["pending_total"],
                    }, ensure_ascii=False), flush=True)
                    _write_progress(tasks, phase="remote", current=f"{model}/{seed}/{task['entry_id']}")
                    pending = ledger_summary()
                    if pending["pending_reconciliation"] > 0 or pending["settled_unmetered"] > 0:
                        raise SystemExit(
                            "stop_loss_pending_reconciliation: "
                            f"states={pending['states']} tokens={pending['tokens_reported']}"
                        )
                    if status == "ok":
                        consecutive_errors = 0
                    else:
                        consecutive_errors += 1
                        if consecutive_errors >= 3:
                            raise SystemExit(
                                f"stop_loss_consecutive_errors={consecutive_errors}"
                            )
    finally:
        try:
            ledger.close()
        except Exception:  # noqa: BLE001
            pass
    _write_progress(tasks, phase="remote_complete", current=None)


def _match_original_index(
    item: Mapping[str, Any], task: Mapping[str, Any], input_order: Sequence[int]
) -> int:
    """Fallback mapping if a test double strips helper fields."""
    ep = item.get("entry_point") or {}
    co = item.get("critical_operation") or {}
    for idx in input_order:
        candidate = task["findings"][int(idx)]
        c_ep = candidate.get("entry_point") or {}
        c_co = candidate.get("critical_operation") or {}
        if (
            ep.get("file") == c_ep.get("file")
            and int(ep.get("line") or 0) == int(c_ep.get("line") or 0)
            and co.get("file") == c_co.get("file")
            and int(co.get("line") or 0) == int(c_co.get("line") or 0)
        ):
            return int(idx)
    raise AssertionError("could not map adjudicator output item back to input slate")


# ---------------------------------------------------------------------------
# Official evaluation assembly and metrics
# ---------------------------------------------------------------------------
def _scoped_entries_paths() -> dict[str, Path]:
    return {
        "fresh12": REPO / "artifacts/overhaul_v4/stage1_vulngym/audit_fresh12/scoped_entries.jsonl",
        "manifest8": REPO / "artifacts/overhaul_v2_20261222/stage1_vulngym_final/manifest8/evaluate/scoped_entries.20261222T220815-ecf9eb.jsonl",
        "uncovered20_v4": REPO / "artifacts/overhaul_v3_overnight/stage1_vulngym/uncovered20_v4/evaluate/scoped_entries.20261224T041542-fb69e1.jsonl",
    }


def load_scoped_entries() -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    paths = _scoped_entries_paths()
    subsets: dict[str, list[dict[str, Any]]] = {}
    for name, path in paths.items():
        rows = [
            json.loads(line)
            for line in path.open(encoding="utf-8")
            if line.strip()
        ]
        subsets[name] = rows
    merged: dict[str, dict[str, Any]] = {}
    for name, rows in subsets.items():
        for row in rows:
            eid = str(row["entry_id"])
            if eid in merged and merged[eid] != row:
                raise AssertionError(f"conflicting scoped entry_id {eid}")
            merged[eid] = row
    return subsets, [merged[k] for k in sorted(merged)]


def _write_jsonl(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def assemble_findings(
    tasks: Sequence[Mapping[str, Any]],
    *,
    subset: str,
    model: str | None,
    seed: int | None,
) -> Path:
    """Write a findings JSONL for baseline or a (model, seed) arm."""
    out_rows: list[dict[str, Any]] = []
    for task in tasks:
        if subset != "all40" and task["subset"] != subset:
            continue
        base = list(task["findings"])
        n_slate = len(select_slate_indices(task))
        if model is None:
            order = list(range(n_slate))
        else:
            cache_path = call_cache_path(model, int(seed), task["entry_id"])
            if not cache_path.is_file():
                raise FileNotFoundError(f"missing call cache {cache_path}")
            rec = json.loads(cache_path.read_text(encoding="utf-8"))
            if rec.get("schema") != "overnight-v6-stage4-call/1":
                raise AssertionError(f"bad cache schema {cache_path}")
            order = [int(i) for i in rec["slate_order_orig_indices"]]
            if sorted(order) != list(range(n_slate)):
                raise AssertionError(
                    f"invalid slate order in {cache_path}: {order} vs {n_slate}"
                )
        ordered = [dict(base[i]) for i in order] + [dict(row) for row in base[n_slate:]]
        out_rows.extend(ordered)
    arm = "baseline" if model is None else f"{model}__seed{int(seed)}"
    out_path = OUT_DIR / "outputs" / arm / f"findings_{subset}.jsonl"
    _write_jsonl(out_path, out_rows)
    return out_path


def run_official_evaluate(
    findings_path: Path,
    entries_path: Path,
    json_out: Path,
) -> dict[str, Any]:
    json_out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            sys.executable,
            str(OFFICIAL_EVALUATE),
            "--entries", str(entries_path),
            "--json-out", str(json_out),
            str(findings_path),
        ],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"official evaluate failed rc={proc.returncode}: {proc.stderr[-1000:]}"
        )
    return json.loads(json_out.read_text(encoding="utf-8"))


def _task_offsets(
    tasks: Sequence[Mapping[str, Any]], subset: str
) -> dict[str, tuple[int, int]]:
    offsets: dict[str, tuple[int, int]] = {}
    pos = 0
    for task in tasks:
        if subset != "all40" and task["subset"] != subset:
            continue
        end = pos + len(task["findings"])
        offsets[str(task["entry_id"])] = (pos, end)
        pos = end
    return offsets


def task_level_metrics(
    official_report: Mapping[str, Any],
    task: Mapping[str, Any],
    start: int,
    end: int,
) -> dict[str, Any]:
    details = official_report.get("findings") or []
    report_id = str(task["report_id"])
    hits: list[bool] = []
    for detail in details[int(start):int(end)]:
        matched = {str(x) for x in (detail.get("matched_report_ids") or [])}
        hits.append(report_id in matched)
    n = len(hits)
    if n == 0:
        return {
            "task_hit_at5": 0.0,
            "task_hit_at10": 0.0,
            "task_precision_at5": 0.0,
            "task_mrr": 0.0,
            "top5_hits": 0,
            "top_n_hits": 0,
        }
    mrr = 0.0
    for pos, hit in enumerate(hits, start=1):
        if hit:
            mrr = 1.0 / pos
            break
    return {
        "task_hit_at5": 1.0 if any(hits[:5]) else 0.0,
        "task_hit_at10": 1.0 if any(hits[:10]) else 0.0,
        "task_precision_at5": sum(1 for hit in hits[:5] if hit) / 5.0,
        "task_mrr": mrr,
        "top5_hits": sum(1 for hit in hits[:5] if hit),
        "top_n_hits": sum(1 for hit in hits if hit),
    }


def compute_metrics_from_official(
    official_report: Mapping[str, Any],
    tasks: Sequence[Mapping[str, Any]],
    subset: str,
    task_metrics: Mapping[str, Mapping[str, float]],
) -> dict[str, Any]:
    keys = ("task_hit_at5", "task_hit_at10", "task_precision_at5", "task_mrr")
    n = len(task_metrics)
    avg = {
        key: round(sum(float(m[key]) for m in task_metrics.values()) / n, 6) if n else 0.0
        for key in keys
    }
    recall = official_report.get("recall") or {}
    return {
        "at_k5_recall": avg["task_hit_at5"],
        "at_k10_recall": avg["task_hit_at10"],
        "precision_at5": avg["task_precision_at5"],
        "mrr": avg["task_mrr"],
        "official_advisory_recall": round(
            float((recall.get("advisory_level") or {}).get("value") or 0.0), 6
        ),
        "official_entry_recall": round(
            float((recall.get("entry_level") or {}).get("value") or 0.0), 6
        ),
        "official_findings_count": int(
            ((official_report.get("totals") or {}).get("findings")) or 0
        ),
        "official_usable_advisories": int(
            ((official_report.get("totals") or {}).get("usable_advisories")) or 0
        ),
        "official_usable_entries": int(
            ((official_report.get("totals") or {}).get("usable_entries")) or 0
        ),
        "tasks": n,
        "task_metrics": dict(task_metrics),
    }


def _mean_std(values: Sequence[float]) -> dict[str, float]:
    vals = [float(v) for v in values]
    if not vals:
        return {"mean": 0.0, "std": 0.0}
    mean = sum(vals) / len(vals)
    if len(vals) == 1:
        return {"mean": round(mean, 6), "std": 0.0}
    var = sum((v - mean) ** 2 for v in vals) / (len(vals) - 1)
    return {"mean": round(mean, 6), "std": round(math.sqrt(var), 6)}


def _call_records_for(
    tasks_for_subset: Sequence[Mapping[str, Any]],
    *,
    model: str,
    seed: int,
) -> list[dict[str, Any]]:
    records = []
    for task in tasks_for_subset:
        path = call_cache_path(model, seed, task["entry_id"])
        if path.is_file():
            records.append(json.loads(path.read_text(encoding="utf-8")))
    return records


def _rank_vector(order_orig_indices: Sequence[int]) -> list[float]:
    return [float(pos + 1) for pos in range(len(order_orig_indices))]


def _seed_rank_vectors(
    tasks_for_subset: Sequence[Mapping[str, Any]],
    *,
    model: str,
) -> dict[int, dict[str, list[float]]]:
    out: dict[int, dict[str, list[float]]] = {seed: {} for seed in SEEDS}
    for seed in SEEDS:
        for task in tasks_for_subset:
            rec = json.loads(call_cache_path(model, seed, task["entry_id"]).read_text(encoding="utf-8"))
            n_slate = len(select_slate_indices(task))
            order = [int(i) for i in rec["slate_order_orig_indices"]]
            if sorted(order) != list(range(n_slate)):
                raise AssertionError(f"bad slate order {rec.get('entry_id')}")
            rank_by_candidate = [0.0] * n_slate
            for pos, cand_idx in enumerate(order, start=1):
                rank_by_candidate[cand_idx] = float(pos)
            out[seed][str(task["entry_id"])] = rank_by_candidate
    return out


def build_subset_result(
    tasks: Sequence[Mapping[str, Any]],
    subset: str,
    entries_map: dict[str, list[dict[str, Any]]],
    merged_entries: list[dict[str, Any]],
    *,
    entries_path: Path,
) -> dict[str, Any]:
    subset_tasks = [t for t in tasks if subset == "all40" or t["subset"] == subset]
    offsets = _task_offsets(tasks, subset)
    if subset == "all40":
        entries = merged_entries
    else:
        entries = entries_map[subset]
    entries_path.parent.mkdir(parents=True, exist_ok=True)
    if subset == "all40":
        _write_jsonl(entries_path, entries)
    # Verify the scoped entries correspond to this subset's report_ids.
    expected_reports = {str(t["report_id"]) for t in subset_tasks}
    entry_reports = {str(e["report_id"]) for e in entries}
    if entry_reports != expected_reports:
        raise AssertionError(
            f"{subset}: entry report ids mismatch: extra={entry_reports - expected_reports} "
            f"missing={expected_reports - entry_reports}"
        )

    baseline_findings = assemble_findings(tasks, subset=subset, model=None, seed=None)
    baseline_report_path = OUT_DIR / "eval_results" / "baseline" / f"{subset}.json"
    baseline_report = run_official_evaluate(baseline_findings, entries_path, baseline_report_path)
    baseline_task_metrics = {
        str(t["entry_id"]): task_level_metrics(
            baseline_report, t, offsets[str(t["entry_id"])][0], offsets[str(t["entry_id"])][1]
        )
        for t in subset_tasks
    }
    baseline_metrics = compute_metrics_from_official(
        baseline_report, tasks, subset, baseline_task_metrics
    )
    baseline_metrics["official_report_path"] = str(baseline_report_path.relative_to(REPO))

    models_out: dict[str, Any] = {}
    completed_models = tuple(m for m in RUNNABLE_MODELS if m in MODELS)
    for model in completed_models:
        seeds_out: dict[str, Any] = {}
        seed_task_metrics: dict[int, dict[str, dict[str, float]]] = {}
        for seed in SEEDS:
            findings_path = assemble_findings(tasks, subset=subset, model=model, seed=seed)
            report_path = OUT_DIR / "eval_results" / model / f"seed_{seed}_{subset}.json"
            report = run_official_evaluate(findings_path, entries_path, report_path)
            per_task = {
                str(t["entry_id"]): task_level_metrics(
                    report, t,
                    offsets[str(t["entry_id"])][0], offsets[str(t["entry_id"])][1],
                )
                for t in subset_tasks
            }
            seed_task_metrics[seed] = per_task
            metrics = compute_metrics_from_official(report, tasks, subset, per_task)
            metrics["official_report_path"] = str(report_path.relative_to(REPO))
            metrics["findings_path"] = str(findings_path.relative_to(REPO))
            calls = _call_records_for(subset_tasks, model=model, seed=seed)
            status_counts: dict[str, int] = {}
            for rec in calls:
                status = str(rec.get("status") or "")
                status_counts[status] = status_counts.get(status, 0) + 1
            tokens = sum(
                int(u.get("total_tokens") or 0)
                for rec in calls
                for u in (rec.get("usage_records") or [])
                if isinstance(u, Mapping)
            )
            elapsed = sum(float(rec.get("elapsed_seconds") or 0.0) for rec in calls)
            metrics["calls_ok"] = status_counts.get("ok", 0)
            metrics["status_counts"] = status_counts
            metrics["avg_tokens_per_call"] = round(tokens / len(calls), 1) if calls else 0.0
            metrics["avg_elapsed_seconds"] = round(elapsed / len(calls), 2) if calls else 0.0
            metrics["total_tokens"] = tokens
            metrics["total_elapsed_seconds"] = round(elapsed, 2)
            # Paired tests vs baseline at the task level for this seed.
            diffs_at5 = [
                per_task[eid]["task_hit_at5"] - baseline_task_metrics[eid]["task_hit_at5"]
                for eid in per_task
            ]
            diffs_prec = [
                per_task[eid]["task_precision_at5"] - baseline_task_metrics[eid]["task_precision_at5"]
                for eid in per_task
            ]
            diffs_mrr = [
                per_task[eid]["task_mrr"] - baseline_task_metrics[eid]["task_mrr"]
                for eid in per_task
            ]
            b = sum(
                1 for eid in per_task
                if per_task[eid]["task_hit_at5"] > baseline_task_metrics[eid]["task_hit_at5"]
            )
            c = sum(
                1 for eid in per_task
                if per_task[eid]["task_hit_at5"] < baseline_task_metrics[eid]["task_hit_at5"]
            )
            metrics["vs_baseline"] = {
                "mcnemar_at_k5": {
                    "model_only": b,
                    "baseline_only": c,
                    "p_value": round(mcnemar_exact(b, c), 8),
                },
                "delta_at_k5": round(sum(diffs_at5) / len(diffs_at5), 6) if diffs_at5 else 0.0,
                "delta_precision_at5": round(sum(diffs_prec) / len(diffs_prec), 6) if diffs_prec else 0.0,
                "delta_mrr": round(sum(diffs_mrr) / len(diffs_mrr), 6) if diffs_mrr else 0.0,
                "bootstrap_95ci_delta_at_k5": paired_bootstrap_ci(
                    diffs_at5, seed=BOOTSTRAP_SEED + seed % 1000
                ),
                "bootstrap_95ci_delta_precision_at5": paired_bootstrap_ci(
                    diffs_prec, seed=BOOTSTRAP_SEED + 100 + seed % 1000
                ),
                "bootstrap_95ci_delta_mrr": paired_bootstrap_ci(
                    diffs_mrr, seed=BOOTSTRAP_SEED + 200 + seed % 1000
                ),
            }
            seeds_out[str(seed)] = metrics

        # Seed aggregate metrics.
        metric_keys = ("at_k5_recall", "at_k10_recall", "precision_at5", "mrr",
                       "official_advisory_recall", "official_entry_recall")
        aggregate: dict[str, Any] = {}
        for key in metric_keys:
            aggregate[key] = _mean_std([seeds_out[str(seed)][key] for seed in SEEDS])
        for key in ("avg_tokens_per_call", "avg_elapsed_seconds", "calls_ok"):
            aggregate[key] = _mean_std([seeds_out[str(seed)][key] for seed in SEEDS])
        # Task-level seed-averaged metrics and paired tests vs baseline.
        task_ids = [str(t["entry_id"]) for t in subset_tasks]
        major_b = major_c = 0
        pool_b = pool_c = 0
        diffs_at5_avg: list[float] = []
        diffs_prec_avg: list[float] = []
        diffs_mrr_avg: list[float] = []
        for eid in task_ids:
            base_at5 = baseline_task_metrics[eid]["task_hit_at5"]
            base_prec = baseline_task_metrics[eid]["task_precision_at5"]
            base_mrr = baseline_task_metrics[eid]["task_mrr"]
            seed_hits = [seed_task_metrics[seed][eid]["task_hit_at5"] for seed in SEEDS]
            mean_at5 = sum(seed_hits) / len(SEEDS)
            mean_prec = sum(seed_task_metrics[seed][eid]["task_precision_at5"] for seed in SEEDS) / len(SEEDS)
            mean_mrr = sum(seed_task_metrics[seed][eid]["task_mrr"] for seed in SEEDS) / len(SEEDS)
            diffs_at5_avg.append(mean_at5 - base_at5)
            diffs_prec_avg.append(mean_prec - base_prec)
            diffs_mrr_avg.append(mean_mrr - base_mrr)
            majority_hit = 1.0 if sum(1 for x in seed_hits if x > 0.5) >= 2 else 0.0
            if majority_hit > base_at5:
                major_b += 1
            elif majority_hit < base_at5:
                major_c += 1
            for hit in seed_hits:
                if hit > base_at5:
                    pool_b += 1
                elif hit < base_at5:
                    pool_c += 1
        aggregate["seed_majority_mcnemar_at_k5"] = {
            "model_only": major_b,
            "baseline_only": major_c,
            "p_value": round(mcnemar_exact(major_b, major_c), 8),
        }
        aggregate["seed_pooled_mcnemar_at_k5"] = {
            "model_only": pool_b,
            "baseline_only": pool_c,
            "n_pairs": len(task_ids) * len(SEEDS),
            "p_value": round(mcnemar_exact(pool_b, pool_c), 8),
            "note": "Descriptive: task-seed pairs are not independent within a task.",
        }
        aggregate["delta_at_k5"] = round(sum(diffs_at5_avg) / len(diffs_at5_avg), 6) if diffs_at5_avg else 0.0
        aggregate["bootstrap_95ci_delta_at_k5"] = paired_bootstrap_ci(
            diffs_at5_avg, seed=BOOTSTRAP_SEED + 11
        )
        aggregate["bootstrap_95ci_delta_precision_at5"] = paired_bootstrap_ci(
            diffs_prec_avg, seed=BOOTSTRAP_SEED + 12
        )
        aggregate["bootstrap_95ci_delta_mrr"] = paired_bootstrap_ci(
            diffs_mrr_avg, seed=BOOTSTRAP_SEED + 13
        )
        # Cross-seed Kendall-tau consistency on the fixed slate.
        rank_vectors = _seed_rank_vectors(subset_tasks, model=model)
        pair_taus: list[float] = []
        per_task_tau_means: list[float] = []
        pair_defs = ((101, 202), (101, 303), (202, 303))
        for eid in task_ids:
            taus_for_task = []
            for a, bseed in pair_defs:
                tau = kendall_tau(rank_vectors[a][eid], rank_vectors[bseed][eid])
                pair_taus.append(tau)
                taus_for_task.append(tau)
            per_task_tau_means.append(sum(taus_for_task) / len(taus_for_task))
        aggregate["kendall_tau_across_seeds"] = {
            "mean": round(sum(pair_taus) / len(pair_taus), 6) if pair_taus else 0.0,
            "std": _mean_std(pair_taus)["std"] if pair_taus else 0.0,
            "n_task_seed_pairs": len(pair_taus),
            "per_task_mean_std": _mean_std(per_task_tau_means) if per_task_tau_means else {"mean": 0.0, "std": 0.0},
        }
        # Agreement with canonical pre-adjudicator order on the fixed slate.
        vs_baseline_taus: list[float] = []
        canonical = [[float(i + 1) for i in range(len(select_slate_indices(t)))] for t in subset_tasks]
        for seed in SEEDS:
            for idx, task in enumerate(subset_tasks):
                eid = str(task["entry_id"])
                vs_baseline_taus.append(kendall_tau(rank_vectors[seed][eid], canonical[idx]))
        aggregate["kendall_tau_vs_canonical_slate_order"] = _mean_std(vs_baseline_taus)
        models_out[model] = {
            "seeds": seeds_out,
            "seed_aggregate": aggregate,
            "status_counts_all_seeds": _merge_status_counts(
                [seeds_out[str(seed)]["status_counts"] for seed in SEEDS]
            ),
        }

    # Cross-model ranking agreement on the same task/seed (extra transfer check).
    cross_model: dict[str, Any] = {}
    rank_vectors_by_model = {
        model: _seed_rank_vectors(subset_tasks, model=model)
        for model in completed_models
    }
    for i, model_a in enumerate(completed_models):
        for model_b in completed_models[i + 1:]:
            taus = []
            for seed in SEEDS:
                for task in subset_tasks:
                    eid = str(task["entry_id"])
                    taus.append(kendall_tau(
                        rank_vectors_by_model[model_a][seed][eid],
                        rank_vectors_by_model[model_b][seed][eid],
                    ))
            cross_model[f"{model_a}__vs__{model_b}"] = _mean_std(taus)
    return {
        "subset": subset,
        "tasks": len(subset_tasks),
        "entries": len(entries),
        "entries_path": str(entries_path.relative_to(REPO)),
        "baseline": baseline_metrics,
        "models": models_out,
        "unavailable_models": {
            m: dict(UNAVAILABLE_MODELS[m]) for m in MODELS if m not in completed_models
        },
        "cross_model_ranking_agreement": cross_model,
    }


def _merge_status_counts(items: Sequence[Mapping[str, int]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        for key, value in item.items():
            out[str(key)] = out.get(str(key), 0) + int(value)
    return out


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def _fmt_pct(value: float) -> str:
    return f"{100.0 * float(value):.1f}%"


def _fmt_mean_std(item: Mapping[str, float], pct: bool = False) -> str:
    if pct:
        return f"{100.0 * item['mean']:.1f} ± {100.0 * item['std']:.1f}%"
    return f"{item['mean']:.3f} ± {item['std']:.3f}"


def render_markdown(table: Mapping[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# Table 4 — Cross-model ListwiseEvidenceAdjudicator transfer & position-bias robustness")
    lines.append("")
    meth = table["methodology"]
    lines.append("## Protocol")
    lines.append("")
    lines.append(f"- Scope: 40 frozen tasks — **fresh12** ({meth['subsets']['fresh12']['tasks']} tasks, confirmatory independent), "
                 f"**manifest8** ({meth['subsets']['manifest8']['tasks']}), **uncovered20_v4** ({meth['subsets']['uncovered20_v4']['tasks']}); "
                 "all three subsets are reported separately and never pooled without labeling.")
    lines.append("- Zero exploration calls and zero downloads; official scorer: unmodified "
                 f"`vendor/VulnGym/examples/evaluate.py` (sha256 `{meth['official_evaluate_sha256']}`).")
    lines.append(f"- Fixed seed-independent slate: first **{meth['slate_size']}** frozen `pre_adjudicator` candidates per task "
                 f"(or all candidates if fewer); snippet radius={meth['snippet_radius']}, free-text `note` omitted from the prompt; "
                 "remaining candidates keep their original order after the slate.")
    lines.append("- Each seed permutes the *same* slate: `random.Random(f\"{seed}:{entry_id}\")`; "
                 "seeds `{101, 202, 303}`.  Therefore cross-seed differences isolate position bias, not candidate-set sampling.")
    lines.append("- Models planned: `deepseek-v4-flash` (default adjudicator call, reasoning off); "
                 "`qwen3.8-27b` (experiment-side `chat_template_kwargs.enable_thinking=false` gateway shim); "
                 "`deepseek-v4.1-flash` (`reasoning_effort=low`, `max_tokens=4096`) was **unavailable — see deviations below**, "
                 "so it has no rows and no fabricated numbers.")
    unmeth = table["methodology"].get("unavailable_models") or {}
    for name, info in unmeth.items():
        lines.append(f"  - `{name}`: {info['status']}; {info['reason']}")
    lines.append("- Metrics from official per-finding matches: `at_k@5` = per-task hit if any of top-5 matches the task's report; "
                 "`precision@5` = matched top-5 findings / 5 (micro = macro here); `MRR` = reciprocal rank of first matching finding in the task's full candidate list; "
                 "`at_k@10` = per-task hit if any of top-10 matches.")
    lines.append(f"- **Invariance note:** because the {meth['slate_size']}-candidate adjudication window is contained in the original top-10, "
                 "top-10 recall is structurally unchanged versus the no-rerank baseline; it is reported as a sanity check.")
    lines.append("- McNemar exact two-sided p-values compare paired per-task top-5 hits vs the no-rerank baseline; "
                 "bootstrap CIs are 10,000 paired task resamples (seed-averaged over the 3 input permutations for aggregate rows).")
    lines.append("")

    for subset_key, title in (
        ("fresh12", "Fresh12 (independent confirmatory, 12 tasks)"),
        ("manifest8", "Manifest8 (retrospective multi-repo control, 8 tasks)"),
        ("uncovered20_v4", "Uncovered20_v4 (retrospective control, 20 tasks)"),
        ("all40", "All 40 tasks (12 fresh + 8 manifest + 20 uncovered; mixed subsets labeled)"),
    ):
        block = table["subsets"][subset_key]
        lines.append(f"## {title}")
        lines.append("")
        lines.append(f"Baseline (no rerank): at_k@5 {_fmt_pct(block['baseline']['at_k5_recall'])}, "
                     f"precision@5 {block['baseline']['precision_at5']:.3f}, MRR {block['baseline']['mrr']:.3f}, "
                     f"at_k@10 {_fmt_pct(block['baseline']['at_k10_recall'])}, "
                     f"official advisory recall {_fmt_pct(block['baseline']['official_advisory_recall'])}.")
        lines.append("")
        lines.append("| Model | Seed | at_k@5 | precision@5 | MRR | at_k@10 | adv recall | ok calls | avg tokens/call | avg latency (s) |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for model in block["models"]:
            for seed in SEEDS:
                row = block["models"][model]["seeds"][str(seed)]
                lines.append(
                    f"| {model} | {seed} | {_fmt_pct(row['at_k5_recall'])} | {row['precision_at5']:.3f} | "
                    f"{row['mrr']:.3f} | {_fmt_pct(row['at_k10_recall'])} | "
                    f"{_fmt_pct(row['official_advisory_recall'])} | {row['calls_ok']} | "
                    f"{row['avg_tokens_per_call']:.1f} | {row['avg_elapsed_seconds']:.2f} |"
                )
        lines.append("")
        lines.append("| Model | at_k@5 mean ± std | precision@5 mean ± std | MRR mean ± std | at_k@10 mean ± std | Kendall-τ cross-seed | McNemar p (majority) | Δat_k@5 bootstrap 95% CI |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
        for model in block["models"]:
            agg = block["models"][model]["seed_aggregate"]
            mcn = agg["seed_majority_mcnemar_at_k5"]
            ci = agg["bootstrap_95ci_delta_at_k5"]
            lines.append(
                f"| {model} | {_fmt_mean_std(agg['at_k5_recall'], True)} | "
                f"{_fmt_mean_std(agg['precision_at5'])} | {_fmt_mean_std(agg['mrr'])} | "
                f"{_fmt_mean_std(agg['at_k10_recall'], True)} | "
                f"{_fmt_mean_std(agg['kendall_tau_across_seeds'])} | "
                f"{mcn['p_value']:.4g} (b={mcn['model_only']}, c={mcn['baseline_only']}) | "
                f"{ci[0]:+.3f} .. {ci[1]:+.3f} |"
            )
        lines.append("")
        lines.append("Cross-model ranking agreement (Kendall-τ over fixed slate):")
        lines.append("")
        for pair, val in block["cross_model_ranking_agreement"].items():
            lines.append(f"- `{pair}`: {_fmt_mean_std(val)}")
        lines.append("")
        lines.append("Per-seed paired tests vs baseline:")
        lines.append("")
        lines.append("| Model | Seed | model-only | baseline-only | McNemar p | Δat_k@5 | bootstrap 95% CI |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")
        for model in block["models"]:
            for seed in SEEDS:
                row = block["models"][model]["seeds"][str(seed)]
                mc = row["vs_baseline"]["mcnemar_at_k5"]
                ci = row["vs_baseline"]["bootstrap_95ci_delta_at_k5"]
                lines.append(
                    f"| {model} | {seed} | {mc['model_only']} | {mc['baseline_only']} | "
                    f"{mc['p_value']:.4g} | {row['vs_baseline']['delta_at_k5']:+.3f} | "
                    f"{ci[0]:+.3f} .. {ci[1]:+.3f} |"
                )
        lines.append("")

    ledger = table["ledger"]
    lines.append("## Ledger")
    lines.append("")
    lines.append(f"- Ledger: `{ledger['relative_path']}`")
    lines.append(f"- Attempts: **{ledger['attempts']}**; settled: **{ledger['settled']}**; "
                 f"pending_reconciliation: **{ledger['pending_reconciliation']}**; "
                 f"settled_unmetered: **{ledger['settled_unmetered']}**; pending_total: **{ledger['pending_total']}**")
    lines.append(f"- Tokens reported: **{ledger['tokens_reported']}** / cap {TOKEN_CAP}; "
                 f"calls: {ledger['attempts']} / cap {CALL_CAP}")
    lines.append(f"- States: `{json.dumps(ledger['states'], ensure_ascii=False)}`")
    lines.append("")
    lines.append("## Methodological deviations recorded")
    lines.append("")
    lines.append(f"- {meth['budget_adaptation_note']}")
    lines.append("")
    return "\n".join(lines)


def build_table4(tasks: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    entries_map, merged_entries = load_scoped_entries()
    all_entries_path = OUT_DIR / "scoped_entries_all40.jsonl"
    subsets_out: dict[str, Any] = {}
    for subset in ("fresh12", "manifest8", "uncovered20_v4", "all40"):
        subsets_out[subset] = build_subset_result(
            tasks,
            subset,
            entries_map,
            merged_entries,
            entries_path=(
                all_entries_path if subset == "all40"
                else _scoped_entries_paths()[subset]
            ),
        )
    ledger = ledger_summary()
    table = {
        "schema": "overnight-v6-stage4-table4/1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "methodology": {
            "source": "frozen pre_adjudicator candidate lists; zero exploration calls",
            "official_evaluate_path": str(OFFICIAL_EVALUATE.relative_to(REPO)),
            "official_evaluate_sha256": _sha256(OFFICIAL_EVALUATE),
            "unmodified_official_evaluator": True,
            "slate_size": SLATE_SIZE,
            "max_candidates": MAX_CANDIDATES,
            "top_k": TOP_K,
            "snippet_radius": SNIPPET_RADIUS,
            "prompt_note_omitted": True,
            "seed_permutation_formula": "random.Random(f\"{seed}:{entry_id}\").shuffle(fixed_slate_indices)",
            "seeds": list(SEEDS),
            "models": list(RUNNABLE_MODELS),
            "unavailable_models": {
                m: dict(UNAVAILABLE_MODELS[m]) for m in MODELS if m not in RUNNABLE_MODELS
            },
            "model_options": {
                "deepseek-v4-flash": "adjudicator defaults (reasoning_effort=off, enable_thinking=false)",
                "deepseek-v4.1-flash": "unavailable after bounded calibration (requested reasoning_effort=low, max_tokens=4096; reasoning-only at full 4096-token budget in ~59-60s; see unavailable_models)",
                "qwen3.8-27b": "experiment-side chat_template_kwargs={'enable_thinking': False}",
            },
            "subsets": {
                name: {
                    "tasks": sum(1 for t in tasks if t["subset"] == name),
                    "definition": {
                        "fresh12": "independent new tasks (fresh_smoke2 + fresh_rest10)",
                        "manifest8": "retrospective multi-repo control",
                        "uncovered20_v4": "retrospective uncovered-20 control",
                    }[name],
                }
                for name in ("fresh12", "manifest8", "uncovered20_v4")
            },
            "precision_at5_definition": "matched top-5 findings / 5; task report_id match; micro = macro because all tasks have >=5 findings",
            "kendall_tau_definition": "Kendall tau-a between final adjudicator ranks of the fixed slate across seeds, averaged over tasks and seed pairs",
            "bootstrap": {"reps": BOOTSTRAP_REPS, "seed": BOOTSTRAP_SEED, "paired": True, "unit": "task"},
            "mcnemar_definition": "two-sided exact binomial test on discordant per-task top-5 hit pairs",
            "budget_adaptation_note": (
                "Production adjudicator allows max_candidates=36, snippet_radius=1 and free-text notes. "
                "This experiment fixes the seed-independent slate to the first 8 frozen pre_adjudicator candidates "
                "for every task, sets snippet_radius=0, and omits the note field; candidate set is identical across "
                "seeds and only input order changes. The full 8-candidate slate is returned losslessly, with remaining "
                "candidates after it in original pre_adjudicator order. Top-10 recall is invariant because the "
                "8-candidate window lies inside the original top-10; top-5 precision/recall and MRR are the sensitive metrics. "
                "The ledger's 50,562 tokens include 12 reused slate-8 deepseek-v4-flash preflight calls (16,603 tokens) and "
                "five deepseek-v4.1-flash calibration attempts (33,959 tokens): 5,355 settled for a reasoning-only 4096-token "
                "response, one cancelled retry reconciled conservatively at 13,109 tokens (4,917 request bytes + 8,192 max "
                "completion tokens), and three further single calibration calls (5,165 tokens each, ~59-60s) that also returned "
                "reasoning-only content at max_tokens=4096 under low+enable_thinking=false, off+enable_thinking=false, and "
                "enable_thinking=false without reasoning_effort. Because every v4.1 call consumes >=4,096 completion tokens "
                "without final content and a 120-call arm would exceed the remaining token cap, deepseek-v4.1-flash was "
                "stopped and marked unavailable; no v4.1 rows are fabricated. All aborted caches are archived outside the "
                "active calls directory; the ledger records exact settled/pending counts."
            ),
        },
        "ledger": ledger,
        "subsets": subsets_out,
    }
    write_json_atomic(OUT_DIR / "table4_cross_model_adjudicator.json", table)
    (OUT_DIR / "table4_cross_model_adjudicator.md").write_text(
        render_markdown(table), encoding="utf-8"
    )
    return table


def _print_status(tasks: Sequence[Mapping[str, Any]]) -> None:
    _write_progress(tasks, phase="status", current=None)
    path = OUT_DIR / "progress" / "run_progress.json"
    print(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--allow-remote", action="store_true")
    parser.add_argument("--subsets", default="all",
                        help="comma-separated: fresh12,manifest8,uncovered20_v4,all")
    parser.add_argument("--no-remote", action="store_true")
    parser.add_argument("--models", default="all",
                        help="comma-separated model names or all")
    parser.add_argument("--max-calls", type=int, default=0)
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--table4", action="store_true")
    args = parser.parse_args()

    if args.status:
        tasks = load_tasks()
        _print_status(tasks)
        return 0

    tasks = load_tasks()
    if args.table4:
        table = build_table4(tasks)
        print(json.dumps({
            "table4_json": str((OUT_DIR / "table4_cross_model_adjudicator.json").relative_to(REPO)),
            "ledger": table["ledger"],
        }, ensure_ascii=False))
        return 0

    if args.no_remote:
        _print_status(tasks)
        return 0
    if not args.allow_remote:
        print(json.dumps({"refused": "allow_remote_flag_missing"}))
        return 2
    wanted = {item.strip() for item in args.subsets.split(",") if item.strip()}
    if "all" in wanted:
        selected = tasks
    else:
        unknown = wanted - {"fresh12", "manifest8", "uncovered20_v4"}
        if unknown:
            raise SystemExit(f"unknown subsets: {sorted(unknown)}")
        selected = [t for t in tasks if t["subset"] in wanted]
        if not selected:
            raise SystemExit("no tasks selected")
    model_wanted = {item.strip() for item in args.models.split(",") if item.strip()}
    if not model_wanted or "all" in model_wanted:
        chosen_models = RUNNABLE_MODELS
    else:
        unknown_models = model_wanted - set(MODELS)
        if unknown_models:
            raise SystemExit(f"unknown models: {sorted(unknown_models)}")
        unavailable = model_wanted & set(UNAVAILABLE_MODELS)
        if unavailable:
            raise SystemExit(
                f"refused: unavailable model arm(s) {sorted(unavailable)}: "
                f"{UNAVAILABLE_MODELS[sorted(unavailable)[0]]['reason']}"
            )
        chosen_models = tuple(m for m in RUNNABLE_MODELS if m in model_wanted)
    asyncio.run(run_remote(selected, max_calls=args.max_calls, models=chosen_models))
    _print_status(tasks)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())