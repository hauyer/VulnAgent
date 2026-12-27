"""Offline recovery regressions using independent connections and an abrupt exit."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from vulnagent.fuzz.longhaul_checkpoint import LonghaulCheckpoint, RuntimeState
from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger, SpendQuota

_SCOPE = "task:核对_%"
_OLD = "2000-01-01T00:00:00+00:00"


def _age(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE attempts SET created_at=? WHERE id='old'", (_OLD,))


def test_restart_after_hard_exit_and_concurrent_recovery(tmp_path):
    path = tmp_path / "crash.sqlite3"
    with SpendLedger(path) as ledger:
        ledger.ensure_scopes([SpendQuota(_SCOPE, 10, 1000, 2000)])
    child = """
import os, sys
from vulnagent.llm.spend_ledger import SpendLedger
ledger = SpendLedger(sys.argv[1])
ledger.reserve("old", [sys.argv[2]], 15, tokens=400)
os._exit(23)
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", child, str(path), _SCOPE],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")},
        timeout=30, capture_output=True,
    )
    assert proc.returncode == 23, proc.stderr
    _age(path)
    with SpendLedger.open_existing(path) as readonly:
        assert readonly.attempt("old")["state"] == "reserved"
    with SpendLedger(path, inflight_ttl_seconds=0) as disabled:
        assert disabled.attempt("old")["state"] == "reserved"

    def restart(_):
        with SpendLedger(path) as reopened:
            assert [r["id"] for r in reopened.report_snapshot()["unresolved"]] == ["old"]
            assert reopened.verify_budget_conservation(_SCOPE)["tokens_available"] == 1600
            with pytest.raises(SpendBlocked, match="usage_unresolved"):
                reopened.reserve("blocked", [_SCOPE], 1, block_on_unresolved=True)
            return reopened.sweep_stale_reservations()

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(restart, range(4))) == [[], [], [], []]
    with SpendLedger(path) as ledger:
        assert ledger.reconcile("old", tokens=100)
        assert not ledger.reconcile("old", tokens=100)
        assert ledger.verify_budget_conservation(_SCOPE)["tokens_available"] == 1900


def test_long_lived_writer_sweeps_legacy_before_reserve_without_refunding(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    with SpendLedger(path) as db:
        db.ensure_scopes([SpendQuota(_SCOPE, 5, 100, 2000)])
        db.reserve("old", [_SCOPE], 10, tokens=400)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("ALTER TABLE attempts DROP COLUMN owner_pid")
    with SpendLedger(path) as writer:
        _age(path)
        with pytest.raises(SpendBlocked, match="usage_unresolved"):
            writer.reserve("blocked", [_SCOPE], 1, block_on_unresolved=True)
        assert writer.attempt("old")["state"] == "pending_reconciliation"
        assert writer.attempt("blocked") is None
        assert writer.settle("old", tokens=125)
        assert not writer.reconcile("old", tokens=125)
        assert writer.verify_budget_conservation(_SCOPE)["tokens_available"] == 1875


def test_live_owner_survives_ttl_and_snapshot_is_atomic(tmp_path):
    path = tmp_path / "atomic.sqlite3"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
    with SpendLedger(path) as a:
        a.ensure_scopes([SpendQuota(_SCOPE, 10, 1000, 2000)])
        a.reserve("old", [_SCOPE], 10, tokens=400)
        _age(path)
        with SpendLedger(path) as b:
            assert b.attempt("old")["state"] == "reserved"
            commits = []

            def settle_between_reads(sql):
                if "SELECT state, COUNT(*)" in sql and not commits:
                    commits.append(b.settle("old", tokens=100))

            a._connection.set_trace_callback(settle_between_reads)
            snap = a.verify_budget_conservation(_SCOPE)
            a._connection.set_trace_callback(None)
            assert commits == [True]
            assert snap["conserved"] and snap["tokens_inflight"] == 400
            assert snap["tokens_available"] == 1600
            after = a.verify_budget_conservation(_SCOPE)
            assert after["tokens_available"] == 1900 and after["drift"] == 0
            assert after["calls_drift"] == after["bytes_drift"] == 0
            b._connection.execute("UPDATE quotas SET bytes_left=bytes_left-1")
            assert not a.verify_budget_conservation(_SCOPE)["conserved"]


@pytest.mark.parametrize("change", [
    {"round_id": -1}, {"round_id": True}, {"coverage": [{}]},
    {"candidates": ["invalid"]}, {"corpus": [4]}, {"source_hash": []},
    {"budget_used": {"seconds": -1}}, {"budget_used": {"seconds": True}},
    {"budget_used": {"seconds": float("nan")}},
    {"budget_used": {"seconds": float("inf")}},
    {"runner_identity": {"secret": "dummy"}},
])
def test_reject_malformed_legacy_state(tmp_path, change):
    p = tmp_path / "state.json"
    p.write_text(json.dumps({"run_id": "r", **change}), encoding="utf8")
    state, reason = LonghaulCheckpoint().load_with_diagnostics(str(p), "r")
    assert state is None and reason in {"malformed_payload", "runner_identity_invalid"}


def test_checkpoint_version_and_atomic_failure(tmp_path, monkeypatch):
    p = tmp_path / "state.json"
    cp = LonghaulCheckpoint()
    cp.save(RuntimeState(run_id="r"), str(p))
    previous = p.read_bytes()
    with pytest.raises(ValueError):
        cp.save(RuntimeState(run_id="r", round_id=-1), str(p))

    def disk_full(*_):
        raise OSError("disk full")

    with monkeypatch.context() as scoped:
        scoped.setattr(os, "replace", disk_full)
        with pytest.raises(OSError, match="disk full"):
            cp.save(RuntimeState(run_id="r", round_id=3), str(p))
    assert p.read_bytes() == previous and list(tmp_path.iterdir()) == [p]
    damaged = json.loads(previous)
    del damaged["checkpoint_sha256"]
    p.write_text(json.dumps(damaged), encoding="utf8")
    assert cp.load_with_diagnostics(str(p), "r") == (None, "checksum_mismatch")
    p.write_text('{"run_id":"r","round_id":2}', encoding="utf8")
    assert cp.load(str(p), "r").round_id == 2
    p.write_text('{"run_id":"r","round_id":2,"round_id":0}', encoding="utf8")
    assert cp.load_with_diagnostics(str(p), "r") == (None, "corrupted_json")
