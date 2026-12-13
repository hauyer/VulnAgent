"""Atomic multi-scope reservations and idempotent settlement (COST-02)."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from vulnagent.llm.spend_ledger import (
    SpendBlocked,
    SpendLedger,
    SpendQuota,
)


def _ledger(path: Path, *, calls: int = 2, body: int = 100, tokens: int | None = None) -> SpendLedger:
    ledger = SpendLedger(path)
    ledger.ensure_scopes([
        SpendQuota("account:test", calls, body, tokens),
        SpendQuota("day:test", calls, body, tokens),
    ])
    return ledger


def test_reservation_deducts_every_scope(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3")
    assert ledger.reserve("attempt-1", ("account:test", "day:test"), 10)
    snapshot = ledger.snapshot()
    for quota in snapshot["quotas"]:
        assert quota["calls_left"] == 1
        assert quota["bytes_left"] == 90
    attempt = ledger.attempt("attempt-1")
    assert attempt is not None and attempt["state"] == "reserved"


def test_insufficient_scope_rolls_back_every_scope(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3", body=100)
    ledger.reserve("attempt-1", ("account:test", "day:test"), 90)
    with pytest.raises(SpendBlocked):
        ledger.reserve("attempt-2", ("account:test", "day:test"), 20)
    snapshot = ledger.snapshot()
    for quota in snapshot["quotas"]:
        assert quota["calls_left"] == 1
        assert quota["bytes_left"] == 10
    assert ledger.attempt("attempt-2") is None


def test_missing_scope_is_refused(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3")
    with pytest.raises(SpendBlocked):
        ledger.reserve("attempt-1", ("account:test", "day:unknown"), 10)
    assert ledger.attempt("attempt-1") is None


def test_duplicate_attempt_id_does_not_deduct_twice(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3")
    assert ledger.reserve("attempt-1", ("account:test",), 10) is True
    assert ledger.reserve("attempt-1", ("account:test",), 10) is False
    quota = ledger.snapshot()["quotas"][0]
    assert quota["calls_left"] == 1


def test_settlement_is_idempotent(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3")
    ledger.reserve("attempt-1", ("account:test",), 10)
    assert ledger.settle("attempt-1", tokens=42) is True
    assert ledger.settle("attempt-1", tokens=42) is False
    attempt = ledger.attempt("attempt-1")
    assert attempt is not None
    assert attempt["state"] == "settled"
    assert attempt["tokens_reported"] == 42


def test_timeout_keeps_the_reservation_pending(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3")
    ledger.reserve("attempt-1", ("account:test",), 10)
    assert ledger.mark_pending("attempt-1", "timeout") is True
    attempt = ledger.attempt("attempt-1")
    assert attempt is not None and attempt["state"] == "pending_reconciliation"
    # The quota stays spent: a timeout is not proof the server did nothing.
    assert ledger.snapshot()["quotas"][0]["calls_left"] == 1


def test_release_refunds_an_unsent_reservation(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3")
    ledger.reserve("attempt-1", ("account:test", "day:test"), 10)
    assert ledger.release("attempt-1", "policy_denied") is True
    assert ledger.release("attempt-1", "policy_denied") is False
    for quota in ledger.snapshot()["quotas"]:
        assert quota["calls_left"] == 2
        assert quota["bytes_left"] == 100


def test_token_quota_is_reserved_only_when_supplied(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3", tokens=100)
    ledger.reserve("attempt-1", ("account:test",), 10, tokens=80)
    with pytest.raises(SpendBlocked):
        ledger.reserve("attempt-2", ("account:test",), 10, tokens=30)
    assert ledger.snapshot()["quotas"][0]["tokens_left"] == 20


def test_restart_keeps_spend(tmp_path: Path) -> None:
    path = tmp_path / "spend.sqlite3"
    ledger = _ledger(path)
    ledger.reserve("attempt-1", ("account:test",), 10)
    ledger.close()
    reopened = _ledger(path)
    assert reopened.snapshot()["quotas"][0]["calls_left"] == 1


def test_concurrent_reservations_cannot_overspend(tmp_path: Path) -> None:
    path = tmp_path / "spend.sqlite3"
    ledger = _ledger(path, calls=1)
    results: list[str] = []
    lock = threading.Lock()

    def compete(attempt_id: str) -> None:
        try:
            granted = ledger.reserve(attempt_id, ("account:test",), 5)
            outcome = "granted" if granted else "duplicate"
        except SpendBlocked:
            outcome = "blocked"
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=compete, args=(f"a-{i}",)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ["blocked", "granted"]


def test_unbounded_reservations_are_capped_while_in_flight(tmp_path: Path) -> None:
    """Without a pre-send token bound, cap concurrency instead of overspending."""

    path = tmp_path / "spend.sqlite3"
    ledger = SpendLedger(path, max_inflight_attempts=2)
    ledger.ensure_scopes([SpendQuota("account:test", 10, 100, 5)])
    assert ledger.reserve("a-1", ("account:test",), 1) is True
    assert ledger.reserve("a-2", ("account:test",), 1) is True
    with pytest.raises(SpendBlocked) as exc:
        ledger.reserve("a-3", ("account:test",), 1)
    assert exc.value.reason == "inflight_limit"
    assert ledger.settle("a-1", tokens=7) is True
    # The still-unbounded second attempt has not reported yet; its 7 arrives at
    # settlement, so the bounded overshoot is visible after both settle.
    assert ledger.snapshot()["quotas"][0]["tokens_left"] == -2
    assert ledger.settle("a-2", tokens=7) is True
    assert ledger.snapshot()["quotas"][0]["tokens_left"] == -9
    with pytest.raises(SpendBlocked):
        ledger.reserve("a-4", ("account:test",), 1)


def test_stale_reserved_attempts_stop_blocking_new_calls(tmp_path: Path) -> None:
    """A killed process cannot settle; its slot must not be permanently lost."""

    path = tmp_path / "spend.sqlite3"
    ledger = SpendLedger(path, max_inflight_attempts=1,
                         inflight_ttl_seconds=900)
    ledger.ensure_scopes([SpendQuota("account:test", 10, 100, None)])
    assert ledger.reserve("a-1", ("account:test",), 1, tokens=5) is True
    with pytest.raises(SpendBlocked) as exc:
        ledger.reserve("a-2", ("account:test",), 1, tokens=5)
    assert exc.value.reason == "inflight_limit"
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "UPDATE attempts SET created_at = '2026-01-01T00:00:00+00:00' "
            "WHERE id = 'a-1'")
        connection.commit()
    finally:
        connection.close()
    assert ledger.reserve("a-3", ("account:test",), 1, tokens=5) is True
    # The stale row keeps its reservation; the new call is a separate attempt.
    assert ledger.attempt("a-1")["state"] == "reserved"
    assert ledger.attempt("a-3")["state"] == "reserved"


def test_token_upper_bound_can_be_required(tmp_path: Path) -> None:
    path = tmp_path / "spend.sqlite3"
    ledger = SpendLedger(
        path, max_inflight_attempts=0, require_token_upper_bound=True)
    ledger.ensure_scopes([SpendQuota("account:test", 10, 100, 5)])
    with pytest.raises(SpendBlocked) as exc:
        ledger.reserve("a-1", ("account:test",), 1)
    assert exc.value.reason == "token_upper_bound_required"
    assert ledger.reserve("a-2", ("account:test",), 1, tokens=5) is True


def test_snapshot_separates_settled_inflight_and_pending(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3", calls=10, tokens=100)
    ledger.reserve("a-1", ("account:test",), 10, tokens=10)
    ledger.settle("a-1", tokens=7)
    ledger.reserve("a-2", ("account:test",), 10, tokens=20)
    ledger.reserve("a-3", ("account:test",), 10, tokens=30)
    ledger.mark_pending("a-3", "timeout")
    quota = ledger.snapshot()["quotas"][0]
    assert quota["tokens_settled"] == 7
    assert quota["tokens_inflight"] == 20
    assert quota["tokens_pending_reconciliation"] == 30
    assert quota["tokens_available"] == 43


def test_report_attributes_spend_to_run_and_task(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3", calls=10, tokens=100)
    ledger.reserve("a-1", ("account:test",), 1,
                   metadata={"run_id": "run-1", "task_scope": "task-1"})
    ledger.settle("a-1", tokens=5)
    ledger.reserve("a-2", ("account:test",), 1,
                   metadata={"run_id": "run-1", "task_scope": "task-2"})
    ledger.settle("a-2", tokens=7)
    report = ledger.report_snapshot()
    assert report["runs"] == [{
        "run_id": "run-1", "attempts": 2, "settled": 2, "pending": 0,
        "inflight": 0, "tokens": 12,
    }]
    by_task = {row["task_scope"]: row for row in report["tasks"]}
    assert by_task["task-1"]["tokens"] == 5
    assert by_task["task-2"]["tokens"] == 7
    # attempt ids are the primary key, so retries are new rows, not duplicates.
    assert len({attempt["id"] for attempt in ledger.attempts()}) == 2


def test_cjk_scope_is_matched_exactly(tmp_path: Path) -> None:
    """Scopes are JSON members, not substrings; CJK must not depend on escapes."""

    path = tmp_path / "spend.sqlite3"
    ledger = SpendLedger(path, max_inflight_attempts=1)
    ledger.ensure_scopes([
        SpendQuota("task:中文任务", 5, 100, 100),
        SpendQuota("task:中文任务2", 5, 100, 100),
    ])
    assert ledger.reserve("a-1", ("task:中文任务",), 1) is True
    with pytest.raises(SpendBlocked) as exc:
        ledger.reserve("a-2", ("task:中文任务",), 1)
    assert exc.value.reason == "inflight_limit"
    # A prefix-sharing scope is independent.
    assert ledger.reserve("a-3", ("task:中文任务2",), 1) is True
    snapshot = ledger.snapshot(scope="task:中文任务")
    assert snapshot["attempt_states"].get("reserved") == 1
    assert snapshot["quotas"][0]["scope"] == "task:中文任务"


def test_like_wildcards_in_scope_names_do_not_cross_block(tmp_path: Path) -> None:
    ledger = SpendLedger(tmp_path / "spend.sqlite3", max_inflight_attempts=0)
    ledger.ensure_scopes([
        SpendQuota("task:a_b", 5, 100, 100),
        SpendQuota("task:axb", 5, 100, 100),
    ])
    ledger.reserve("a-1", ("task:axb",), 1)
    ledger.mark_pending("a-1", "timeout")
    # ``_`` is a LIKE wildcard; exact membership must not treat axb as a_b.
    assert ledger.reserve(
        "a-2", ("task:a_b",), 1, block_on_unresolved=True) is True


def test_cjk_unresolved_blocks_only_the_exact_scope(tmp_path: Path) -> None:
    ledger = SpendLedger(tmp_path / "spend.sqlite3", max_inflight_attempts=0)
    ledger.ensure_scopes([
        SpendQuota("task:中文任务", 5, 100, 100),
        SpendQuota("task:中文任务2", 5, 100, 100),
    ])
    ledger.reserve("a-1", ("task:中文任务",), 1)
    ledger.mark_pending("a-1", "timeout")
    with pytest.raises(SpendBlocked) as exc:
        ledger.reserve("a-2", ("task:中文任务",), 1, block_on_unresolved=True)
    assert exc.value.reason == "usage_unresolved"
    assert ledger.reserve(
        "a-3", ("task:中文任务2",), 1, block_on_unresolved=True) is True


def test_lowering_and_restoring_a_limit_keeps_spend(tmp_path: Path) -> None:
    """A limit change must not forget consumption that exceeded the new cap."""

    ledger = _ledger(tmp_path / "spend.sqlite3", calls=10, body=100)
    for index in range(8):
        attempt = f"a-{index}"
        assert ledger.reserve(attempt, ("account:test",), 1) is True
        assert ledger.settle(attempt) is True
    assert ledger.snapshot()["quotas"][0]["calls_left"] == 2
    ledger.ensure_scopes([SpendQuota("account:test", 2, 100, None)])
    assert ledger.snapshot()["quotas"][0]["calls_left"] == -6
    ledger.ensure_scopes([SpendQuota("account:test", 10, 100, None)])
    quota = ledger.snapshot()["quotas"][0]
    assert quota["calls_left"] == 2
    # Only 2 of the restored 10 slots are genuinely available.
    assert quota["calls_limit"] - 8 == quota["calls_left"]


def test_unmetered_settlement_is_visible_as_pending(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path / "spend.sqlite3", calls=10, tokens=100)
    ledger.reserve(
        "a-1", ("account:test",), 1, tokens=10,
        metadata={"run_id": "run-1", "task_scope": "task-1"})
    ledger.settle("a-1", tokens=None, state="settled_unmetered")
    quota = ledger.snapshot()["quotas"][0]
    assert quota["tokens_available"] == 90
    assert quota["tokens_settled"] == 0
    assert quota["tokens_inflight"] == 0
    assert quota["tokens_pending_reconciliation"] == 10
    assert (
        quota["tokens_available"]
        + quota["tokens_inflight"]
        + quota["tokens_pending_reconciliation"]
        == 100
    )
    report = ledger.report_snapshot()
    assert report["runs"][0]["pending"] == 1
    assert report["tasks"][0]["pending"] == 1


def test_legacy_zero_check_is_migrated_without_losing_spend(tmp_path: Path) -> None:
    """An old ``CHECK(calls_left >= 0)`` table must not block the new balance."""

    import sqlite3

    path = tmp_path / "spend.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE quotas (
            scope TEXT PRIMARY KEY,
            calls_left INTEGER NOT NULL CHECK(calls_left >= 0),
            bytes_left INTEGER NOT NULL CHECK(bytes_left >= 0),
            tokens_left INTEGER,
            calls_limit INTEGER NOT NULL DEFAULT -1,
            bytes_limit INTEGER NOT NULL DEFAULT -1,
            tokens_limit INTEGER NOT NULL DEFAULT -1,
            updated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        "INSERT INTO quotas VALUES (?, 2, 100, 0, 10, 100, 0, 'now')",
        ("account:test",),
    )
    connection.commit()
    connection.close()

    ledger = SpendLedger(path, max_inflight_attempts=0)
    ledger.ensure_scopes([SpendQuota("account:test", 2, 100, 0)])
    assert ledger.snapshot()["quotas"][0]["calls_left"] == -6
    ledger.ensure_scopes([SpendQuota("account:test", 10, 100, 0)])
    assert ledger.snapshot()["quotas"][0]["calls_left"] == 2


def test_snapshot_scales_linearly_with_many_scopes(tmp_path: Path) -> None:
    """A snapshot must not rescan every attempt once per quota."""

    import time

    ledger = SpendLedger(tmp_path / "spend.sqlite3", max_inflight_attempts=0)
    scopes = [f"task:t{index}" for index in range(100)]
    ledger.ensure_scopes([
        SpendQuota(scope, 20, 10_000, 10_000) for scope in scopes])
    for index in range(1_000):
        ledger.reserve(
            f"a-{index}", (scopes[index % len(scopes)],), 1, tokens=2)
    started = time.monotonic()
    snapshot = ledger.snapshot()
    elapsed = time.monotonic() - started
    assert len(snapshot["quotas"]) == 100
    assert sum(
        quota["tokens_inflight"] for quota in snapshot["quotas"]) == 2_000
    # Generous bound: the old per-quota scan was 100 x 1,000 Python parses.
    assert elapsed < 10


def test_ledger_schema_is_enforced(tmp_path: Path) -> None:
    path = tmp_path / "spend.sqlite3"
    ledger = _ledger(path)
    ledger.close()
    with sqlite3.connect(path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")
        }
    assert {"quotas", "attempts"} <= tables
