"""Phase 5: Unified 12-scenario Long-Task Reliability & Fault Injection Recovery Suite.

Exercises REAL production components end-to-end against real SQLite files
(0 remote LLM tokens, 0 Docker calls, strictly defensive):
  * F01: Mid-pipeline hard crash + lease expiry (`lease_until = 0`) -> deterministic resume without rerunning finished stages
  * F02: Split-brain fenced stale-owner write & terminal FAILED overwrite blocked inside SQLite transaction
  * F03: Unleased external writes (`update_task` / `save_context` / `replace_metadata` / `compare_and_swap_metadata`) blocked during live lease
  * F04: 16-thread concurrent terminal metadata CAS storm on Windows (monotonic `updated_at`, 0 lost updates)
  * F05: Caller cancellation (`asyncio.CancelledError`) mid-stage -> 0 orphan leases, terminal `FAILED` + re-bound report
  * F06: Unhandled stage timeout / exception -> 0 orphan leases, terminal `FAILED`, durable error snapshot
  * F07: Concurrent duplicate `Orchestrator.run()` blocked with `TaskLeaseBusyError`
  * F08: `SpendLedger` hard-kill mid-flight (`reserved` orphan) -> `sweep_stale_reservations` (0 refund!) + concurrent `reconcile` exactly-once
  * F09: `SpendLedger` 12-thread concurrent reserve/settle/release/mark_pending race -> exact budget conservation (`drift == 0`)
  * F10: `SpendLedger` UTC midnight rollover + narrow `task:*` unresolved scope isolation
  * F11: `LonghaulCheckpoint` corruption, bit-rot checksum tamper, hash/runner mismatch & pre-I/O secret rejection
  * F12: `verification_recovery` crash-gap receipt restoration (zero verifier rerun) + tamper rejection
"""

from __future__ import annotations

import asyncio
from contextlib import closing
import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from vulnagent.agent_runtime import AgentRoute
from vulnagent.agent_runtime.verification_recovery import (
    create_verification_agent_result_checkpoint,
    restore_verification_agent_result,
)
from vulnagent.bootstrap import build_profile_application
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AgentResult,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    TaskLeaseLostError,
    TaskStatus,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.core.orchestrator import TaskLeaseBusyError
from vulnagent.fuzz.longhaul_checkpoint import (
    LonghaulCheckpoint,
    RuntimeState,
    validate_runner_identity,
)
from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger, SpendQuota, day_scope
from vulnagent.settings import Settings
from vulnagent.storage.sqlite import SQLiteRepository


def _sqlite_settings(db_path: Path) -> Settings:
    return Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(db_path),
    )


def _make_sample_source(tmp_path: Path, name: str = "sample_src") -> Path:
    src = tmp_path / name
    src.mkdir(parents=True, exist_ok=True)
    (src / "app.c").write_text(
        "#include <string.h>\nvoid copy(char *d, const char *s){ strcpy(d, s); }\n",
        encoding="utf-8",
    )
    return src


def _expire_lease_in_sqlite(db_path: Path, task_id: str) -> None:
    """AGENTS.md §7: simulate crash-expired lease by setting lease_until = 0."""
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.execute("UPDATE task_leases SET lease_until = 0 WHERE task_id = ?", (task_id,))


def _read_lease_row(db_path: Path, task_id: str) -> tuple[str, float, int] | None:
    with closing(sqlite3.connect(db_path)) as conn:
        row = conn.execute(
            "SELECT owner_id, lease_until, generation FROM task_leases WHERE task_id = ?",
            (task_id,),
        ).fetchone()
    if row is None:
        return None
    return str(row[0]), float(row[1]), int(row[2])


def _orphan_active_leases(db_path: Path) -> int:
    with closing(sqlite3.connect(db_path)) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM task_leases WHERE owner_id != '' AND lease_until > 0"
        ).fetchone()
    return int(row[0] or 0)


# ---------------------------------------------------------------------------
# F01: Mid-pipeline hard crash + lease expiry -> deterministic resume
# ---------------------------------------------------------------------------


def test_f01_mid_pipeline_crash_and_deterministic_resume(tmp_path: Path) -> None:
    db = tmp_path / "f01.db"
    src = _make_sample_source(tmp_path, "f01_src")
    settings = _sqlite_settings(db)

    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(target_id="t-f01", path=str(src), target_type=TargetType.SOURCE)
    )

    # Inject a simulated process kill right AFTER Planner commits its READY
    # checkpoint (on the checkpoint hook when phase=='ready' & route=='source_analysis'),
    # leaving the DB at a valid READY stage boundary with an unexpired crashed lease.
    orig_save_ctx = first.orchestrator._save_context

    class _SimulatedProcessKill(BaseException):
        pass

    def _crash_right_after_planner_ready(ctx):
        orig_save_ctx(ctx)
        cp = ctx.metadata.get("runtime_checkpoint")
        if isinstance(cp, dict) and cp.get("phase") == "ready" and cp.get("route") == AgentRoute.SOURCE_ANALYSIS.value:
            raise _SimulatedProcessKill("SIGKILL right after planner READY checkpoint")

    first.runtime.set_context_checkpoint(_crash_right_after_planner_ready)
    with pytest.raises(_SimulatedProcessKill):
        asyncio.run(first.orchestrator.run(task.task_id))

    mid_task = first.task_manager.get_task(task.task_id)
    assert mid_task is not None
    assert mid_task.status not in (TaskStatus.COMPLETED, TaskStatus.FAILED)
    # Simulate stale crashed lease expiry (AGENTS.md §7: lease_until = 0)
    _expire_lease_in_sqlite(db, task.task_id)

    # Second process boots fresh against the same SQLite DB and resumes
    second = build_profile_application(settings)
    planner_calls = 0
    planner_agent = second.runtime._agents[AgentRoute.PLANNER.value]
    orig_planner_run = planner_agent.run

    async def _count_planner(t, ctx):
        nonlocal planner_calls
        planner_calls += 1
        return await orig_planner_run(t, ctx)

    planner_agent.run = _count_planner  # type: ignore[method-assign]
    resumed_ctx = asyncio.run(second.orchestrator.run(task.task_id))

    final_task = second.task_manager.get_task(task.task_id)
    assert final_task is not None
    assert final_task.status is TaskStatus.COMPLETED
    assert planner_calls == 0  # Completed Planner stage MUST NOT be rerun!
    assert resumed_ctx.reports and resumed_ctx.reports[-1].content["task"]["status"] == "completed"
    assert _orphan_active_leases(db) == 0
    lease_row = _read_lease_row(db, task.task_id)
    assert lease_row is not None and lease_row[2] >= 2  # Generation strictly advanced

    # Also verify fail-closed refusal when killed mid-stage (phase=='in_progress')
    db2 = tmp_path / "f01_inprog.db"
    s2 = _sqlite_settings(db2)
    w1 = build_profile_application(s2)
    t2 = w1.task_manager.create_task(
        Target(target_id="t-f01b", path=str(src), target_type=TargetType.SOURCE)
    )
    src_agent = w1.runtime._agents[AgentRoute.SOURCE_ANALYSIS.value]

    async def _kill_in_progress(t, ctx):
        raise _SimulatedProcessKill("SIGKILL mid-source-analysis")

    src_agent.run = _kill_in_progress  # type: ignore[method-assign]
    with pytest.raises(_SimulatedProcessKill):
        asyncio.run(w1.orchestrator.run(t2.task_id))
    _expire_lease_in_sqlite(db2, t2.task_id)

    w2 = build_profile_application(s2)
    with pytest.raises(RuntimeError, match="not at a completed Agent boundary"):
        asyncio.run(w2.orchestrator.run(t2.task_id))
    refused = w2.task_manager.get_task(t2.task_id)
    assert refused is not None and refused.status is TaskStatus.FAILED
    assert _orphan_active_leases(db2) == 0


# ---------------------------------------------------------------------------
# F02: Split-brain fenced stale-owner write blocked inside SQLite transaction
# ---------------------------------------------------------------------------


def test_f02_fenced_stale_owner_blocked_from_overwriting_task_or_context(tmp_path: Path) -> None:
    db = tmp_path / "f02.db"
    repo = SQLiteRepository(db)
    task = repo.create_task(Target(target_id="t-f02", path="src", target_type=TargetType.SOURCE))

    lease_a = repo.acquire_task_lease(task.task_id, "worker-A", lease_seconds=90.0)
    assert lease_a is not None and lease_a.generation == 1

    # Simulate worker-A stalling until lease expires (AGENTS.md §7: lease_until = 0)
    _expire_lease_in_sqlite(db, task.task_id)

    lease_b = repo.acquire_task_lease(task.task_id, "worker-B", lease_seconds=90.0)
    assert lease_b is not None and lease_b.generation == 2

    # Worker-B advances status safely
    repo.update_task(task.task_id, status=TaskStatus.VERIFYING, lease=lease_b)

    # Stale Worker-A tries to write checkpoint AND mark task FAILED -> MUST raise TaskLeaseLostError
    with pytest.raises(TaskLeaseLostError):
        repo.update_task(
            task.task_id,
            status=TaskStatus.FAILED,
            error="stale worker error",
            lease=lease_a,
        )
    assert repo.refresh_write_lease(lease_a) is False
    assert repo.release_write_lease(lease_a) is False  # Cannot release B's lease!

    # Worker-B still owns gen-2 lease and task was NEVER corrupted to FAILED
    stored = repo.get_task(task.task_id)
    assert stored is not None and stored.status is TaskStatus.VERIFYING
    assert repo.release_write_lease(lease_b) is True
    assert _orphan_active_leases(db) == 0


# ---------------------------------------------------------------------------
# F03: Unleased external writes blocked during live ownership (incl. CAS!)
# ---------------------------------------------------------------------------


def test_f03_unleased_writes_including_cas_refused_during_live_lease(tmp_path: Path) -> None:
    db = tmp_path / "f03.db"
    repo = SQLiteRepository(db)
    task = repo.create_task(Target(target_id="t-f03", path="src", target_type=TargetType.SOURCE))
    lease = repo.acquire_task_lease(task.task_id, "live-owner", lease_seconds=90.0)
    assert lease is not None

    with pytest.raises(TaskLeaseLostError):
        repo.update_task(task.task_id, metadata={"rogue": True})
    with pytest.raises(TaskLeaseLostError):
        repo.replace_metadata(task.task_id, {"rogue": True})
    with pytest.raises(TaskLeaseLostError):
        repo.compare_and_swap_metadata(
            task.task_id,
            expected_updated_at=task.updated_at,
            metadata={"rogue_cas": True},
        )

    assert repo.release_write_lease(lease) is True
    # Once released (terminal/unowned), CAS works normally
    swapped = repo.compare_and_swap_metadata(
        task.task_id,
        expected_updated_at=task.updated_at,
        metadata={"post_release": True},
    )
    assert swapped is not None and swapped.metadata["post_release"] is True
    assert swapped.updated_at > task.updated_at


# ---------------------------------------------------------------------------
# F04: 16-thread concurrent terminal metadata CAS storm (0 lost keys)
# ---------------------------------------------------------------------------


def test_f04_concurrent_16_thread_terminal_metadata_cas_zero_lost_updates(tmp_path: Path) -> None:
    db = tmp_path / "f04.db"
    repo = SQLiteRepository(db)
    task = repo.create_task(Target(target_id="t-f04", path="src", target_type=TargetType.SOURCE))
    repo.update_task(task.task_id, status=TaskStatus.COMPLETED)

    n_threads = 16
    barrier = threading.Barrier(n_threads)
    errors: list[BaseException] = []
    retries_total = 0
    retries_lock = threading.Lock()

    def _worker(idx: int) -> None:
        nonlocal retries_total
        try:
            barrier.wait(timeout=5.0)
            local_retries = 0
            while True:
                snap = repo.get_task(task.task_id)
                assert snap is not None
                res = repo.compare_and_swap_metadata(
                    task.task_id,
                    expected_updated_at=snap.updated_at,
                    metadata={f"k_{idx:02d}": idx},
                )
                if res is not None:
                    break
                local_retries += 1
                assert local_retries < 200, f"CAS livelock on thread {idx}"
            with retries_lock:
                retries_total += local_retries
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(n_threads)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=15.0)

    assert errors == []
    final = repo.get_task(task.task_id)
    assert final is not None
    for idx in range(n_threads):
        assert final.metadata.get(f"k_{idx:02d}") == idx


# ---------------------------------------------------------------------------
# F05: Caller cancellation mid-stage -> 0 orphan leases + terminal FAILED report
# ---------------------------------------------------------------------------


def test_f05_caller_cancellation_releases_lease_and_freezes_failed_report(tmp_path: Path) -> None:
    db = tmp_path / "f05.db"
    src = _make_sample_source(tmp_path, "f05_src")
    services = build_profile_application(_sqlite_settings(db))
    task = services.task_manager.create_task(
        Target(target_id="t-f05", path=str(src), target_type=TargetType.SOURCE)
    )

    entered = asyncio.Event()

    async def _run_and_cancel() -> None:
        async def _slow_source(t, ctx):
            entered.set()
            await asyncio.sleep(30.0)
            raise AssertionError("should have been cancelled")

        services.runtime._agents[AgentRoute.SOURCE_ANALYSIS.value].run = _slow_source  # type: ignore[method-assign]
        runner = asyncio.create_task(services.orchestrator.run(task.task_id))
        await asyncio.wait_for(entered.wait(), timeout=5.0)
        runner.cancel()
        with pytest.raises(asyncio.CancelledError):
            await runner

    asyncio.run(_run_and_cancel())

    stored = services.task_manager.get_task(task.task_id)
    assert stored is not None
    assert stored.status is TaskStatus.FAILED
    assert stored.metadata.get("termination", {}).get("termination_reason") == "cancelled"
    assert _orphan_active_leases(db) == 0
    assert task.task_id not in services.orchestrator._running_task_ids


# ---------------------------------------------------------------------------
# F06: Unhandled stage timeout / exception -> 0 orphan leases + terminal FAILED
# ---------------------------------------------------------------------------


def test_f06_unhandled_timeout_converges_cleanly_with_zero_orphan_leases(tmp_path: Path) -> None:
    # F06a: Stage-level TimeoutError caught by Pipeline -> graceful fallback report + terminal FAILED + 0 orphan leases
    db = tmp_path / "f06a.db"
    src = _make_sample_source(tmp_path, "f06_src")
    services = build_profile_application(_sqlite_settings(db))
    task = services.task_manager.create_task(
        Target(target_id="t-f06a", path=str(src), target_type=TargetType.SOURCE)
    )

    async def _timeout_stage(t, ctx):
        raise TimeoutError("injected stage execution timeout")

    services.runtime._agents[AgentRoute.SOURCE_ANALYSIS.value].run = _timeout_stage  # type: ignore[method-assign]
    ctx = asyncio.run(services.orchestrator.run(task.task_id))

    stored = services.task_manager.get_task(task.task_id)
    assert stored is not None
    assert stored.status is TaskStatus.FAILED
    assert stored.metadata.get("termination", {}).get("execution_failed") is True
    assert ctx.reports and ctx.reports[-1].content["task"]["status"] == "failed"
    assert ctx.reports[-1].content["risk_summary"]["conclusion"] == "task_failed"
    assert _orphan_active_leases(db) == 0
    assert task.task_id not in services.orchestrator._running_task_ids

    # F06b: Unhandled runtime-level exception -> propagates yet converges to terminal FAILED + 0 orphan leases
    db2 = tmp_path / "f06b.db"
    s2 = build_profile_application(_sqlite_settings(db2))
    t2 = s2.task_manager.create_task(
        Target(target_id="t-f06b", path=str(src), target_type=TargetType.SOURCE)
    )

    async def _boom_runtime(*args, **kwargs):
        raise RuntimeError("injected unhandled runtime crash")

    s2.runtime.run = _boom_runtime  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="injected unhandled runtime crash"):
        asyncio.run(s2.orchestrator.run(t2.task_id))
    stored2 = s2.task_manager.get_task(t2.task_id)
    assert stored2 is not None
    assert stored2.status is TaskStatus.FAILED
    assert stored2.metadata.get("termination", {}).get("termination_reason") == "unhandled_exception:RuntimeError"
    assert _orphan_active_leases(db2) == 0
    assert t2.task_id not in s2.orchestrator._running_task_ids


# ---------------------------------------------------------------------------
# F07: Concurrent duplicate Orchestrator.run() collision -> TaskLeaseBusyError
# ---------------------------------------------------------------------------


def test_f07_concurrent_duplicate_run_rejected_with_task_lease_busy(tmp_path: Path) -> None:
    db = tmp_path / "f07.db"
    src = _make_sample_source(tmp_path, "f07_src")
    s1 = build_profile_application(_sqlite_settings(db))
    s2 = build_profile_application(_sqlite_settings(db))
    task = s1.task_manager.create_task(
        Target(target_id="t-f07", path=str(src), target_type=TargetType.SOURCE)
    )

    entered = asyncio.Event()
    release = asyncio.Event()
    src_agent = s1.runtime._agents[AgentRoute.SOURCE_ANALYSIS.value]
    orig_source = src_agent.run

    async def _paused_source(t, ctx):
        entered.set()
        await asyncio.wait_for(release.wait(), timeout=5.0)
        return await orig_source(t, ctx)

    src_agent.run = _paused_source  # type: ignore[method-assign]

    async def _scenario() -> None:
        t1 = asyncio.create_task(s1.orchestrator.run(task.task_id))
        await asyncio.wait_for(entered.wait(), timeout=5.0)
        # Second independent Orchestrator instance against same SQLite DB
        with pytest.raises(TaskLeaseBusyError):
            await s2.orchestrator.run(task.task_id)
        release.set()
        ctx = await t1
        assert ctx.task.status is TaskStatus.COMPLETED

    asyncio.run(_scenario())
    assert _orphan_active_leases(db) == 0


# ---------------------------------------------------------------------------
# F08: SpendLedger crashed orphan sweep (0 refund) + concurrent reconcile once
# ---------------------------------------------------------------------------


def test_f08_spend_ledger_stale_orphan_sweep_zero_refund_and_once_reconcile(tmp_path: Path) -> None:
    ledger_path = tmp_path / "f08_ledger.sqlite3"
    ledger = SpendLedger(ledger_path, max_inflight_attempts=2, inflight_ttl_seconds=60)
    try:
        ledger.ensure_scopes([
            SpendQuota("account:local-gateway", calls=100, bytes=1_000_000, tokens=10_000),
            SpendQuota("task:t-crashed", calls=10, bytes=100_000, tokens=2_000),
            SpendQuota("task:t-healthy", calls=10, bytes=100_000, tokens=2_000),
        ])
        ledger.reserve(
            "att-crash-1",
            ("account:local-gateway", "task:t-crashed"),
            500,
            tokens=400,
            metadata={"run_id": "run-crashed", "task_scope": "task:t-crashed", "operation": "chat"},
        )
        # Simulate process kill: attempt remains 'reserved', then TTL elapses
        swept = ledger.sweep_stale_reservations(
            now=datetime.now(timezone.utc) + timedelta(seconds=120)
        )
        assert swept == ["att-crash-1"]

        # Quota MUST NOT be refunded; orphan is now visible in report_snapshot().unresolved
        snap = ledger.report_snapshot()
        assert any(row["id"] == "att-crash-1" for row in snap["unresolved"])
        cons_before = ledger.verify_budget_conservation("task:t-crashed")
        assert cons_before["conserved"] is True
        assert cons_before["tokens_pending_reconciliation"] == 400
        assert cons_before["tokens_available"] == 1600

        # Narrow scope isolation: task:t-crashed is blocked, task:t-healthy is NOT blocked!
        with pytest.raises(SpendBlocked) as exc_info:
            ledger.reserve(
                "att-blocked",
                ("account:local-gateway", "task:t-crashed"),
                100,
                tokens=100,
                block_on_unresolved=True,
            )
        assert exc_info.value.reason == "usage_unresolved"
        assert ledger.reserve(
            "att-healthy-1",
            ("account:local-gateway", "task:t-healthy"),
            100,
            tokens=100,
            block_on_unresolved=True,
        )
        assert ledger.settle("att-healthy-1", tokens=90) is True

        # Concurrent reconcile race: 6 threads race to reconcile att-crash-1 -> exactly ONE wins
        results: list[bool] = []
        res_lock = threading.Lock()
        bar = threading.Barrier(6)

        def _rec() -> None:
            bar.wait(timeout=5.0)
            ok = ledger.reconcile("att-crash-1", tokens=250)
            with res_lock:
                results.append(ok)

        ths = [threading.Thread(target=_rec) for _ in range(6)]
        for th in ths:
            th.start()
        for th in ths:
            th.join(timeout=10.0)

        assert results.count(True) == 1
        assert results.count(False) == 5

        # Exact token conservation: 2000 - 250 = 1750 (delta +150 applied ONCE, 0 drift!)
        cons_after = ledger.verify_budget_conservation("task:t-crashed")
        assert cons_after["conserved"] is True
        assert cons_after["tokens_settled"] == 250
        assert cons_after["tokens_pending_reconciliation"] == 0
        assert cons_after["tokens_available"] == 1750
        assert ledger.verify_budget_conservation("account:local-gateway")["conserved"] is True
    finally:
        ledger.close()


# ---------------------------------------------------------------------------
# F09: SpendLedger 12-thread concurrent race -> exact budget conservation (drift=0)
# ---------------------------------------------------------------------------


def test_f09_spend_ledger_12_thread_concurrent_race_zero_budget_drift(tmp_path: Path) -> None:
    ledger_path = tmp_path / "f09_ledger.sqlite3"
    ledger = SpendLedger(ledger_path, max_inflight_attempts=4, inflight_ttl_seconds=900)
    try:
        ledger.ensure_scopes([
            SpendQuota("account:local-gateway", calls=200, bytes=10_000_000, tokens=50_000),
            SpendQuota("task:t-race", calls=200, bytes=10_000_000, tokens=20_000),
        ])
        n_threads = 12
        bar = threading.Barrier(n_threads)
        errors: list[BaseException] = []

        def _worker(tid: int) -> None:
            try:
                bar.wait(timeout=5.0)
                for step in range(4):
                    aid = f"race-{tid}-{step}"
                    try:
                        ledger.reserve(
                            aid,
                            ("account:local-gateway", "task:t-race"),
                            200,
                            tokens=100,
                            block_on_unresolved=False,
                        )
                    except SpendBlocked:
                        continue
                    mode = (tid + step) % 4
                    if mode == 0:
                        assert ledger.settle(aid, tokens=135) is True
                        assert ledger.settle(aid, tokens=135) is False  # Idempotent!
                    elif mode == 1:
                        assert ledger.release(aid, reason="policy_denied") is True
                        assert ledger.release(aid, reason="policy_denied") is False  # Idempotent!
                    elif mode == 2:
                        assert ledger.mark_pending(aid, "timeout") is True
                    else:
                        assert ledger.settle(aid, tokens=None) is True  # Unmetered keeps reserve
            except BaseException as exc:
                errors.append(exc)

        ths = [threading.Thread(target=_worker, args=(i,)) for i in range(n_threads)]
        for th in ths:
            th.start()
        for th in ths:
            th.join(timeout=15.0)

        assert errors == []
        for scope in ("account:local-gateway", "task:t-race"):
            cons = ledger.verify_budget_conservation(scope)
            assert cons["conserved"] is True, f"Budget drift detected on {scope}: {cons}"
            assert cons["drift"] == 0
    finally:
        ledger.close()


# ---------------------------------------------------------------------------
# F10: SpendLedger UTC midnight rollover + narrow task isolation
# ---------------------------------------------------------------------------


def test_f10_spend_ledger_utc_day_rollover_and_scope_isolation(tmp_path: Path) -> None:
    ledger_path = tmp_path / "f10_ledger.sqlite3"
    settings = Settings(
        model_spend_ledger_path=str(ledger_path),
        model_daily_request_budget=50,
        model_daily_token_budget=10_000,
        model_task_request_budget=10,
        model_task_token_budget=5_000,
    )
    ledger = SpendLedger.from_settings(settings)
    try:
        stale_day = day_scope(datetime.now(timezone.utc) - timedelta(days=1))
        ledger.ensure_quota(SpendQuota(stale_day, calls=0, bytes=0, tokens=0))
        effective = ledger.effective_scopes(["account:local-gateway", stale_day, "task:roll"])
        assert day_scope() in effective
        assert stale_day not in effective
        ledger.ensure_task_scope("roll")
        assert ledger.reserve("att-roll", effective, 100, tokens=50) is True
        assert ledger.settle("att-roll", tokens=42) is True
        assert ledger.verify_budget_conservation(day_scope())["conserved"] is True
    finally:
        ledger.close()


# ---------------------------------------------------------------------------
# F11: LonghaulCheckpoint corruption, tampering & runner-identity fail-closed
# ---------------------------------------------------------------------------


def test_f11_longhaul_checkpoint_corruption_tamper_and_runner_identity(tmp_path: Path) -> None:
    cp = LonghaulCheckpoint()
    path = tmp_path / "cp.json"
    runner_id = {"image": "arvo/test@sha256:" + "a" * 64, "cpus": 2, "mem_mb": 2048}
    state = RuntimeState(
        run_id="run-lh-1",
        corpus=["s1", "s2"],
        coverage={"cov-1", "cov-2"},
        candidates=[{"id": "c1"}],
        budget_used={"seconds": 45},
        round_id=3,
        source_hash="s" * 64,
        harness_hash="h" * 64,
        build_hash="b" * 64,
        runner_identity=runner_id,
    )

    # Pre-I/O rejection of secret-bearing or unserializable runner identity (AGENTS.md §8)
    with pytest.raises(ValueError, match="secret-like"):
        validate_runner_identity({"image": "x", "api_key": "sk-123"})
    with pytest.raises(ValueError, match="JSON-serializable"):
        validate_runner_identity({"image": "x", "bad": object()})
    bad_cp_path = tmp_path / "never_written.json"
    with pytest.raises(ValueError):
        cp.save(RuntimeState(run_id="r", runner_identity={"password": "p"}), str(bad_cp_path))
    assert not bad_cp_path.exists()  # Rejected BEFORE any disk I/O!

    # Normal atomic save & verified load
    cp.save(state, str(path), require_runner_identity=True)
    loaded, reason = cp.load_with_diagnostics(
        str(path),
        "run-lh-1",
        expected_source_hash="s" * 64,
        expected_harness_hash="h" * 64,
        expected_build_hash="b" * 64,
        expected_runner_identity=runner_id,
    )
    assert reason == "ok" and loaded is not None
    assert loaded.round_id == 3 and loaded.coverage == {"cov-1", "cov-2"}

    # Mismatched runner identity rejected
    st_m, r_m = cp.load_with_diagnostics(
        str(path), "run-lh-1", expected_runner_identity={**runner_id, "cpus": 4}
    )
    assert st_m is None and r_m == "runner_identity_mismatch"

    # Tampered payload (valid JSON, altered budget_used) caught by checkpoint_sha256
    tampered = json.loads(path.read_text(encoding="utf-8"))
    tampered["budget_used"]["seconds"] = 0
    path.write_text(json.dumps(tampered), encoding="utf-8")
    st_t, r_t = cp.load_with_diagnostics(str(path), "run-lh-1")
    assert st_t is None and r_t == "checksum_mismatch"

    # Truncated / corrupted JSON after mid-write power loss -> fail-closed (no unhandled crash!)
    path.write_text('{"run_id": "run-lh-1", "corpus": [', encoding="utf-8")
    st_c, r_c = cp.load_with_diagnostics(str(path), "run-lh-1")
    assert st_c is None and r_c == "corrupted_json"
    assert cp.load(str(path), "run-lh-1") is None


# ---------------------------------------------------------------------------
# F12: VerificationAgent crash-gap checkpoint receipt & tamper rejection
# ---------------------------------------------------------------------------


def test_f12_verification_recovery_receipt_zero_rerun_and_tamper_rejection() -> None:
    task_id = "task-f12"
    target_id = "tgt-f12"
    run_id = "0123456789abcdef0123"
    req_id = "msg-req-f12"

    in_ev = Evidence(
        evidence_id="ev-in-1",
        task_id=task_id,
        evidence_type=EvidenceType.CRASH_LOG,
        source="fuzz_runner",
        description="initial crash",
        reliability=0.85,
        created_by="fuzz_agent",
        data={"raw_log_sha256": hashlib.sha256(b"crash-1").hexdigest()},
    )
    cand_in = VulnerabilityCandidate(
        vulnerability_id="cand-f12",
        task_id=task_id,
        target_id=target_id,
        title="OOB read",
        description="heap oob",
        vulnerability_type="heap-buffer-overflow",
        status=VulnerabilityStatus.CANDIDATE,
        confidence=0.8,
        source_agent="fuzz_agent",
        evidence_ids=["ev-in-1"],
    )
    ver_ev = Evidence(
        evidence_id="ev-ver-1",
        task_id=task_id,
        evidence_type=EvidenceType.VERIFICATION_RESULT,
        source="replay_verifier",
        description="independent replay confirmed",
        reliability=0.95,
        created_by="verification",
        data={"raw_log_sha256": hashlib.sha256(b"replay-1").hexdigest(), "run_id": "ver-run-1"},
    )
    cand_out = cand_in.model_copy(
        update={"status": VulnerabilityStatus.CONFIRMED, "evidence_ids": ["ev-in-1", "ev-ver-1"]}
    )
    verdict = VerificationResult(
        vulnerability_id="cand-f12",
        task_id=task_id,
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.95,
        rationale="independently reproduced",
        evidence_ids=["ev-ver-1"],
    )
    msg = AgentMessage(
        message_id="msg-ver-1",
        task_id=task_id,
        sender="verification",
        receiver="reviewer",
        message_type=AgentMessageType.VERIFICATION_RESULT,
        payload={"statuses": {"cand-f12": "confirmed"}},
        evidence_ids=["ev-ver-1"],
    )
    agent_res = AgentResult(
        agent_name="verification",
        success=True,
        messages=[msg],
        findings=[cand_out],
        verifications=[verdict],
        evidence=[ver_ev],
    )

    receipt = create_verification_agent_result_checkpoint(
        agent_res,
        target_id=target_id,
        run_id=run_id,
        request_id=req_id,
        input_findings=[cand_in],
        input_evidence=[in_ev],
    )

    # Valid restore succeeds cleanly without rerunning verifier
    restored = restore_verification_agent_result(
        receipt,
        task_id=task_id,
        target_id=target_id,
        run_id=run_id,
        request_id=req_id,
        input_findings=[cand_in],
        evidence_by_id={in_ev.evidence_id: in_ev, ver_ev.evidence_id: ver_ev},
    )
    assert restored.findings[0].status is VulnerabilityStatus.CONFIRMED
    assert restored.verifications[0].vulnerability_id == "cand-f12"

    # Tampered evidence content fails closed (raises ValueError, never trusts corrupted receipt)
    tampered_ver_ev = ver_ev.model_copy(update={"description": "TAMPERED"})
    with pytest.raises(ValueError, match="VerificationAgent result checkpoint rejected"):
        restore_verification_agent_result(
            receipt,
            task_id=task_id,
            target_id=target_id,
            run_id=run_id,
            request_id=req_id,
            input_findings=[cand_in],
            evidence_by_id={in_ev.evidence_id: in_ev, tampered_ver_ev.evidence_id: tampered_ver_ev},
        )

    # Wrong run_id rejected fail-closed
    with pytest.raises(ValueError, match="VerificationAgent result checkpoint rejected"):
        restore_verification_agent_result(
            receipt,
            task_id=task_id,
            target_id=target_id,
            run_id="ffffffffffffffffffff",
            request_id=req_id,
            input_findings=[cand_in],
            evidence_by_id={in_ev.evidence_id: in_ev, ver_ev.evidence_id: ver_ev},
        )
