"""Offline contract tests for the human spend-ledger reconciliation CLI."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota


def _load_cli():
    path = Path(__file__).resolve().parents[2] / "scripts" / "reconcile_spend_ledger.py"
    spec = importlib.util.spec_from_file_location("_reconcile_spend_ledger", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _pending_ledger(path: Path, *, tokens: int | None = 20) -> SpendLedger:
    ledger = SpendLedger(path)
    ledger.ensure_scopes([SpendQuota("account:test", 2, 100, tokens)])
    assert ledger.reserve("attempt-1", ("account:test",), 10, tokens=10) is True
    assert ledger.mark_pending("attempt-1", "timeout") is True
    return ledger


def test_list_is_read_only_and_exposes_unresolved_attempt(
    tmp_path: Path, capsys
) -> None:
    path = tmp_path / "spend.sqlite3"
    ledger = _pending_ledger(path)
    ledger.close()
    before = path.read_bytes()

    code = _load_cli().main(["--ledger", str(path), "--json"])

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert [row["id"] for row in payload["attempts"]] == ["attempt-1"]
    assert payload["attempts"][0]["state"] == "pending_reconciliation"
    assert path.read_bytes() == before


def test_unknown_reconcile_clears_blocker_without_refunding(
    tmp_path: Path, capsys
) -> None:
    path = tmp_path / "spend.sqlite3"
    ledger = _pending_ledger(path, tokens=20)
    ledger.close()

    code = _load_cli().main([
        "--ledger", str(path), "--attempt-id", "attempt-1",
        "--tokens", "unknown", "--json",
    ])

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["reconciled"] is True
    assert payload["tokens"] is None
    assert payload["attempt"]["state"] == "settled"
    assert payload["attempt"]["tokens_reported"] is None
    # The reservation is kept: calls_left remains 1, not refunded to 2.
    quota = payload["quota_snapshot"][0]
    assert quota["calls_left"] == 1
    assert quota["tokens_left"] == 10
    reopened = SpendLedger(path)
    assert reopened.reserve("attempt-2", ("account:test",), 10) is True
    reopened.close()
