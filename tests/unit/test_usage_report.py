"""Usage center projections: unknown never becomes zero (COST-03/18/19)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.llm.usage_report import (
    build_usage_center,
    manifest_usage,
    summarize_attempts,
)


def _attempt(*, state: str, tokens, model: str = "bge-m3", logical: str = "L1"):
    return {
        "id": f"a-{state}-{tokens}-{logical}",
        "state": state,
        "tokens_reported": tokens,
        "metadata": {
            "model": model,
            "operation": "embedding",
            "logical_call_id": logical,
            "run_id": "run-1",
        },
    }


def test_legacy_manifest_usage_stays_unknown_not_zero() -> None:
    """T22: a pre-``model-usage/2`` manifest has no defensible total."""

    legacy = {
        "run_id": "2026-12-11-conquest-batch1",
        "model_usage": {"calls": 300, "total_tokens": 2155622},
    }
    view = manifest_usage(legacy, source="manifest.json")
    assert view["legacy"] is True
    assert view["usage_state"] == "unknown"
    assert view["known_total_tokens"] is None
    assert view["total_tokens"] is None
    assert view["billing"]["actual_charged_points"] is None


def test_incomplete_manifest_usage_is_a_lower_bound_only() -> None:
    payload = {
        "run_id": "run-2",
        "model_usage": {
            "schema": "model-usage/2",
            "operations": {
                "chat": {
                    "known_total_tokens": 100,
                    "reported_tokens": None,
                    "http_attempts": 3,
                    "usage_complete": False,
                },
                "retrieval": {
                    "known_total_tokens": 900,
                    "reported_tokens": None,
                    "http_attempts": 40,
                    "usage_complete": False,
                },
            },
            "billing": {
                "estimated_cost": 0.12,
                "estimated_currency": "USD",
                "actual_charged_points": None,
                "reconciled": False,
            },
        },
    }
    view = manifest_usage(payload, source="manifest.json")
    assert view["legacy"] is False
    assert view["known_total_tokens"] == 1000
    assert view["total_tokens"] is None
    assert view["usage_state"] == "partial"
    assert view["billing"]["estimated_currency"] == "USD"
    assert view["billing"]["actual_charged_points"] is None


def test_unrun_operations_do_not_make_a_complete_run_partial() -> None:
    """A chat-only run has no retrieval evidence, not a failed measurement."""

    payload = {
        "run_id": "run-chat",
        "model_usage": {
            "schema": "model-usage/2",
            "operations": {
                "chat": {
                    "known_total_tokens": 120,
                    "reported_tokens": 120,
                    "http_attempts": 2,
                    "usage_complete": True,
                },
                "embedding": {
                    "http_attempts": 0,
                    "known_total_tokens": None,
                    "reported_tokens": None,
                    "usage_complete": None,
                },
                "rerank": {
                    "http_attempts": 0,
                    "known_total_tokens": None,
                    "reported_tokens": None,
                    "usage_complete": None,
                },
                "retrieval": {
                    "http_attempts": 0,
                    "known_total_tokens": 0,
                    "reported_tokens": None,
                    "usage_complete": None,
                },
            },
        },
    }
    view = manifest_usage(payload, source="manifest.json")
    assert view["usage_state"] == "complete"
    assert view["total_tokens"] == 120
    assert view["operations"]["embedding"]["status"] is None


def test_unmetered_attempts_keep_the_total_unknown() -> None:
    rows = summarize_attempts([
        _attempt(state="settled", tokens=120),
        _attempt(state="settled", tokens=None, logical="L2"),
    ])
    assert len(rows) == 1
    row = rows[0]
    assert row["http_attempts"] == 2
    assert row["known_total_tokens"] == 120
    assert row["total_tokens"] is None
    assert row["usage_state"] == "partial"
    assert row["logical_calls"] == 2


def test_pending_attempts_are_not_refunded_in_the_report() -> None:
    rows = summarize_attempts([
        _attempt(state="settled", tokens=50),
        _attempt(state="pending_reconciliation", tokens=None, logical="L2"),
    ])
    row = rows[0]
    assert row["pending_attempts"] == 1
    assert row["usage_state"] == "partial"
    assert row["total_tokens"] is None


def test_released_attempts_are_counted_but_not_as_requests(tmp_path: Path) -> None:
    class _Settings:
        model_spend_ledger_path = str(tmp_path / "missing.sqlite3")

    center = build_usage_center(
        _Settings(),
        tmp_path,
        attempts=[_attempt(state="released", tokens=None)],
        manifests=[],
    )
    row = center["models"][0]
    assert row["released_attempts"] == 1
    assert row["http_attempts"] == 0
    assert center["ledger"]["available"] is False
    assert center["totals"]["total_tokens"] is None


def test_reserved_attempt_keeps_the_total_partial() -> None:
    """P0-06: an in-flight reservation is not a completed, metered call."""

    rows = summarize_attempts([
        _attempt(state="settled", tokens=7),
        _attempt(state="reserved", tokens=None, logical="L2"),
    ])
    row = rows[0]
    assert row["http_attempts"] == 2
    assert row["metered_calls"] == 1
    assert row["known_total_tokens"] == 7
    assert row["pending_attempts"] == 1
    assert row["total_tokens"] is None
    assert row["usage_state"] == "partial"


def test_usage_center_totals_ignore_the_detail_page_limit(tmp_path: Path) -> None:
    """P0-05: 5,001 settled rows must report 10,002 tokens, not 10,000."""

    from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota

    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([SpendQuota("account:test", 10_000, 2 ** 31 - 1, 10**9)])
    for index in range(5_001):
        attempt_id = f"attempt-{index:05d}"
        assert ledger.reserve(attempt_id, ["account:test"], 10) is True
        assert ledger.settle(attempt_id, tokens=2) is True

    class _Settings:
        model_spend_ledger_path = str(tmp_path / "spend.sqlite3")

    center = build_usage_center(_Settings(), tmp_path, manifests=[])
    totals = center["totals"]
    assert totals["http_attempts"] == 5_001
    assert totals["known_total_tokens"] == 10_002
    assert totals["usage_state"] == "complete"
    # The ledger snapshot is the source of the balance, not the display list.
    quotas = {row["scope"]: row for row in center["ledger"]["quotas"]}
    assert quotas["account:test"]["tokens_left"] == 10**9 - 10_002


def test_account_and_day_quotas_have_different_lifetimes(tmp_path: Path) -> None:
    """P1: the account scope is cumulative; the day scope follows the date."""

    from vulnagent.llm.spend_ledger import SpendLedger, day_scope
    from vulnagent.settings import Settings

    settings = Settings(
        model_spend_ledger_path=str(tmp_path / "spend.sqlite3"),
        model_daily_request_budget=7,
        model_daily_token_budget=900,
        model_account_request_budget=70,
        model_account_token_budget=9_000,
    )
    ledger = SpendLedger.from_settings(settings)
    quotas = {row["scope"]: row for row in ledger.snapshot()["quotas"]}
    ledger.close()
    assert quotas["account:local-gateway"]["calls_limit"] == 70
    assert quotas["account:local-gateway"]["tokens_limit"] == 9_000
    assert quotas[day_scope()]["calls_limit"] == 7
    assert quotas[day_scope()]["tokens_limit"] == 900


def _client() -> TestClient:
    return TestClient(create_app())


def test_usage_center_api_reports_unknown_without_fabricating_points() -> None:
    response = _client().get("/api/usage")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema"] == "model-usage-center/1"
    totals = payload["totals"]
    assert totals["usage_state"] in {"unknown", "partial", "complete"}
    if totals["usage_state"] != "complete":
        assert totals["total_tokens"] is None
    # Platform points are never inferred locally.
    assert payload["policy"]["remote_model_calls_enabled"] is False
    assert isinstance(payload["notes"], list) and payload["notes"]


def test_ensure_quota_rebases_by_the_limit_delta(tmp_path: Path) -> None:
    """P1: re-seeding a quota must not refill what was already spent.

    Raising the configured limit adds exactly the difference; lowering it takes
    the difference away and never turns a spent balance back into a full one.
    """

    from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota

    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    quota = SpendQuota("day:test", 10, 1_000, 1_000)
    ledger.ensure_scopes([quota])
    for index in range(4):
        attempt = f"a-{index}"
        assert ledger.reserve(attempt, ["day:test"], 10) is True
        assert ledger.settle(attempt, tokens=100) is True

    ledger.ensure_scopes([SpendQuota("day:test", 10, 1_000, 1_000)])
    row = ledger.snapshot()["quotas"][0]
    assert (row["calls_left"], row["tokens_left"]) == (6, 600)

    ledger.ensure_scopes([SpendQuota("day:test", 15, 2_000, 1_500)])
    row = ledger.snapshot()["quotas"][0]
    assert (row["calls_left"], row["bytes_left"], row["tokens_left"]) == (
        11, 1_960, 1_100)
    assert (row["calls_limit"], row["tokens_limit"]) == (15, 1_500)

    ledger.ensure_scopes([SpendQuota("day:test", 2, 500, 300)])
    row = ledger.snapshot()["quotas"][0]
    # Overspend stays recorded as a negative balance instead of being clamped
    # to zero, so restoring the limit cannot invent new capacity.
    assert row["calls_left"] == -2
    assert row["bytes_left"] == 460
    assert row["tokens_left"] == -100

    ledger.ensure_scopes([SpendQuota("day:test", 10, 1_000, 1_000)])
    row = ledger.snapshot()["quotas"][0]
    assert (row["calls_left"], row["bytes_left"], row["tokens_left"]) == (
        6, 960, 600)


def test_usage_center_attributes_spend_and_lists_unresolved(tmp_path: Path) -> None:
    """P1: Agent attribution and the reconciliation queue come from the ledger."""

    from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota

    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([SpendQuota("task:demo", 10, 2 ** 31 - 1, 1_000)])
    assert ledger.reserve(
        "att-1", ["task:demo"], 10, metadata={"agent": "planner", "model": "m"})
    assert ledger.settle("att-1", tokens=30) is True
    assert ledger.reserve(
        "att-2", ["task:demo"], 10, metadata={"agent": "fuzzer", "model": "m"})
    assert ledger.settle("att-2", tokens=None, state="settled_unmetered") is True

    class _Settings:
        model_spend_ledger_path = str(tmp_path / "spend.sqlite3")

    center = build_usage_center(_Settings(), tmp_path, manifests=[])
    agents = {row["agent"]: row for row in center["agents"]}
    assert agents["planner"]["known_total_tokens"] == 30
    assert agents["planner"]["pending_attempts"] == 0
    assert agents["fuzzer"]["unknown_usage_calls"] == 1
    assert [row["id"] for row in center["ledger"]["unresolved"]] == ["att-2"]
    assert center["models"][0]["known_total_tokens"] == 30
    # One unmetered call makes the total a lower bound, not 30.
    assert center["totals"]["usage_state"] == "partial"


def test_usage_center_does_not_create_the_ledger(tmp_path: Path) -> None:
    """P1: reading the usage center must not initialize a spend database."""

    path = tmp_path / "never.sqlite3"

    class _Settings:
        model_spend_ledger_path = str(path)

    center = build_usage_center(_Settings(), tmp_path, manifests=[])
    assert center["ledger"]["available"] is False
    assert not path.exists()


def test_reconcile_endpoint_only_accepts_unresolved_attempts(tmp_path: Path) -> None:
    """P1: the manual reconciliation entry records a human-supplied reading."""

    from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota
    from vulnagent.settings import Settings

    path = tmp_path / "spend.sqlite3"
    ledger = SpendLedger(path)
    ledger.ensure_scopes([SpendQuota("task:demo", 10, 2 ** 31 - 1, 1_000)])
    assert ledger.reserve("att-park", ["task:demo"], 10, metadata={"model": "m"})
    assert ledger.settle("att-park", tokens=None, state="pending_reconciliation")
    assert ledger.reserve("att-ok", ["task:demo"], 10, metadata={"model": "m"})
    assert ledger.settle("att-ok", tokens=5) is True
    ledger.close()

    settings = Settings(model_spend_ledger_path=str(path))
    client = TestClient(create_app(settings=settings))

    missing = client.post(
        "/api/usage/reconcile", json={"attempt_id": "nope", "tokens": 1})
    assert missing.status_code == 404

    settled = client.post(
        "/api/usage/reconcile", json={"attempt_id": "att-ok", "tokens": 1})
    assert settled.status_code == 409

    fixed = client.post(
        "/api/usage/reconcile", json={"attempt_id": "att-park", "tokens": 42})
    assert fixed.status_code == 200
    assert fixed.json()["state"] == "settled"

    reopened = SpendLedger(path)
    row = reopened.get_attempt("att-park")
    reopened.close()
    assert row is not None and row["tokens_reported"] == 42
