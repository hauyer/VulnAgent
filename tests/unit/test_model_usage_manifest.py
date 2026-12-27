"""Manifest usage block separates logical calls, attempts and units (COST-03/17)."""

from __future__ import annotations

from typing import Any

from vulnagent.benchmark.course_vulngym_batch import CourseVulnGymBatchRunner


class _FakeRetrieval:
    def __init__(self, telemetry: dict[str, Any]) -> None:
        self._telemetry = telemetry

    def telemetry_snapshot(self) -> dict[str, Any]:
        return dict(self._telemetry)


def _batch(
    totals: dict[str, Any],
    telemetry: dict[str, Any] | None = None,
) -> CourseVulnGymBatchRunner:
    batch = object.__new__(CourseVulnGymBatchRunner)
    batch._usage_totals = totals
    batch._retrieval_client = (
        _FakeRetrieval(telemetry) if telemetry is not None else None)
    return batch


def _totals(**overrides: Any) -> dict[str, Any]:
    base = {
        "calls": 10,
        "prompt_tokens": 800,
        "completion_tokens": 200,
        "total_tokens": 1000,
        "cached_prompt_tokens": 0,
        "cost": 0.12,
        "currency": "USD",
        "priced_calls": 10,
        "usage_calls": 8,
        "http_attempts": 12,
        "attempt_counted_calls": 10,
    }
    base.update(overrides)
    return base


def test_partial_metering_never_reports_a_definite_total() -> None:
    block = _batch(_totals())._model_usage_block()
    assert block["schema"] == "model-usage/2"
    assert block["scope"] == "entire_run"
    assert block["unknown_usage_calls"] == 2
    chat = block["operations"]["chat"]
    assert chat["logical_calls"] == 10
    assert chat["http_attempts"] == 12
    assert chat["reported_tokens"] is None
    assert chat["known_total_tokens"] == 1000
    assert chat["usage_complete"] is False


def test_attempts_are_unknown_when_not_every_call_recorded_them() -> None:
    block = _batch(_totals(attempt_counted_calls=4))._model_usage_block()
    chat = block["operations"]["chat"]
    assert chat["http_attempts"] is None
    assert block["attempts_complete"] is False


def test_complete_run_reports_a_definite_total() -> None:
    block = _batch(_totals(usage_calls=10))._model_usage_block()
    chat = block["operations"]["chat"]
    assert chat["reported_tokens"] == 1000
    assert chat["usage_complete"] is True


def test_retrieval_attempts_come_from_client_telemetry() -> None:
    block = _batch(_totals(), telemetry={
        "usage_complete": False,
        "embed_http_attempts": 6116,
        "embed_http_successes": 6113,
        "rerank_http_attempts": 391,
        "rerank_http_successes": 391,
        "http_attempts": 6507,
        "http_successes": 6504,
        "known_total_tokens": 10_347_174,
        "reported_tokens": None,
        "unknown_usage_responses": 4,
        "invalid_usage_responses": 0,
        "timeout_attempts": 0,
    })._model_usage_block()
    operations = block["operations"]
    assert operations["embedding"]["http_attempts"] == 6116
    assert operations["embedding"]["http_successes"] == 6113
    assert operations["rerank"]["http_attempts"] == 391
    # Per-operation tokens stay unknown; the definite (or unknown) total sits
    # at the retrieval level, which is what the gateway actually reports.
    assert operations["embedding"]["reported_tokens"] is None
    assert operations["retrieval"]["known_total_tokens"] == 10_347_174
    assert operations["retrieval"]["reported_tokens"] is None
    assert operations["retrieval"]["usage_complete"] is False


def test_billing_keeps_local_estimate_and_platform_points_apart() -> None:
    block = _batch(_totals(currency="mixed", cost=None))._model_usage_block()
    billing = block["billing"]
    assert billing["estimated_cost"] is None
    assert billing["estimated_currency"] is None
    assert billing["actual_charged_points"] is None
    assert billing["reconciled"] is False


def test_disabled_retrieval_reports_zero_attempts() -> None:
    block = _batch(_totals())._model_usage_block()
    operations = block["operations"]
    assert operations["embedding"] == {
        "http_attempts": 0,
        "http_successes": 0,
        "reported_tokens": None,
        "unknown_usage_calls": 0,
        "usage_complete": None,
        "status": "not_called",
    }


def test_manifest_projection_agrees_with_task_aggregation() -> None:
    """Manifest, run summary and usage-center projection must agree on 5/30."""

    from vulnagent.llm.usage_report import manifest_usage

    first = _FakeRetrieval({
        "http_attempts": 2, "http_successes": 2,
        "known_total_tokens": 11, "metered_responses": 2,
        "usage_complete": True,
    })
    second = _FakeRetrieval({
        "http_attempts": 3, "http_successes": 3,
        "known_total_tokens": 19, "metered_responses": 3,
        "usage_complete": True,
    })
    batch = _batch(_totals(
        calls=0, usage_calls=0, total_tokens=0, prompt_tokens=0,
        completion_tokens=0, cost=None, currency=None, priced_calls=0,
        http_attempts=0, attempt_counted_calls=0))
    batch._retrieval_by_task = {"t1": first, "t2": second}
    batch._semantic_summary = {"enabled": True, "errors": []}
    block = batch._model_usage_block()
    assert block["operations"]["retrieval"]["http_attempts"] == 5
    view = manifest_usage({"run_id": "run-1", "model_usage": block})
    assert view["legacy"] is False
    assert view["known_total_tokens"] == 30
    assert view["total_tokens"] == 30
    assert view["usage_state"] == "complete"
    assert view["operations"]["retrieval"]["http_attempts"] == 5


def test_task_retrieval_clients_are_aggregated_once() -> None:
    """Every per-task client owns attempts; one summary must sum them once."""

    first = _FakeRetrieval({
        "http_attempts": 2,
        "http_successes": 2,
        "embed_http_attempts": 2,
        "embed_http_successes": 2,
        "known_total_tokens": 11,
        "metered_responses": 2,
        "usage_complete": True,
    })
    second = _FakeRetrieval({
        "http_attempts": 3,
        "http_successes": 3,
        "embed_http_attempts": 2,
        "embed_http_successes": 2,
        "rerank_http_attempts": 1,
        "rerank_http_successes": 1,
        "known_total_tokens": 19,
        "metered_responses": 3,
        "usage_complete": True,
    })
    batch = _batch(_totals())
    batch._retrieval_by_task = {"t1": first, "t2": second}
    batch._semantic_summary = {"enabled": True, "errors": []}
    operations = batch._model_usage_block()["operations"]
    retrieval = operations["retrieval"]
    assert (retrieval["http_attempts"], retrieval["known_total_tokens"]) == (5, 30)
    assert retrieval["http_successes"] == 5
    assert retrieval["usage_complete"] is True
    assert operations["embedding"]["http_attempts"] == 4
    assert operations["rerank"]["http_attempts"] == 1
    # The run-level summary consumed by the semantic block must agree.
    summary = batch._semantic_usage_summary([])
    assert summary["client_telemetry"]["http_attempts"] == 5
    assert summary["client_telemetry"]["known_total_tokens"] == 30


def test_one_client_object_is_counted_once() -> None:
    shared = _FakeRetrieval({
        "http_attempts": 2,
        "http_successes": 2,
        "known_total_tokens": 11,
        "usage_complete": True,
    })
    batch = _batch(_totals(), telemetry={"http_attempts": 2})
    batch._retrieval_client = shared
    batch._retrieval_by_task = {"t1": shared}
    batch._semantic_summary = {"enabled": True, "errors": []}
    retrieval = batch._model_usage_block()["operations"]["retrieval"]
    assert retrieval["http_attempts"] == 2
    # Sharing the object must not erase which task owns the spend.
    assert [task["task_scope"] for task in retrieval["tasks"]] == ["t1"]


def test_invalid_token_fields_never_enter_a_known_total() -> None:
    from vulnagent.llm.base import LLMUsage

    batch = _batch(_totals(
        calls=0, usage_calls=0, total_tokens=0, prompt_tokens=0,
        completion_tokens=0, http_attempts=0, attempt_counted_calls=0,
        priced_calls=0, cost=None, currency=None))
    batch._record_usage(LLMUsage(
        prompt_tokens=-5, completion_tokens=True, total_tokens=False,
        cached_prompt_tokens=-1, cost=-3))
    chat = batch._model_usage_block()["operations"]["chat"]
    assert chat["logical_calls"] == 1
    assert chat["known_total_tokens"] == 0
    assert chat["usage_complete"] is False
    assert batch._usage_totals["priced_calls"] == 0


def test_not_called_operations_do_not_inherit_unknown_counts() -> None:
    batch = _batch(_totals(
        calls=1, usage_calls=1, total_tokens=3, prompt_tokens=3,
        completion_tokens=0, http_attempts=1, attempt_counted_calls=1,
        http_successes=1, outcome_counted_attempts=1,
        priced_calls=0, cost=None, currency=None))
    batch._semantic_summary = {"enabled": False, "errors": []}
    operations = batch._model_usage_block()["operations"]
    for name in ("embedding", "rerank"):
        assert operations[name]["status"] == "not_called"
        assert operations[name]["unknown_usage_calls"] == 0


def test_partial_usage_is_not_zero() -> None:
    """``available`` only means "one field arrived"; it is not a total."""

    from vulnagent.llm.base import LLMUsage

    batch = _batch(_totals(
        calls=0, usage_calls=0, total_tokens=0, prompt_tokens=0,
        completion_tokens=0, http_attempts=0, attempt_counted_calls=0,
        priced_calls=0, cost=None, currency=None))
    batch._record_usage(LLMUsage(prompt_tokens=8))
    partial = batch._model_usage_block()["operations"]["chat"]
    assert partial["reported_tokens"] is None
    assert partial["unknown_usage_calls"] == 1
    assert partial["known_total_tokens"] == 0
    assert partial["usage_complete"] is False
    # A later definite total stays partial: one call is still unmetered.
    batch._record_usage(LLMUsage(total_tokens=4))
    mixed = batch._model_usage_block()["operations"]["chat"]
    assert mixed["known_total_tokens"] == 4
    assert mixed["reported_tokens"] is None
    assert mixed["unknown_usage_calls"] == 1
    assert mixed["usage_complete"] is False


def test_http_attempts_and_successes_are_distinct() -> None:
    from vulnagent.llm.base import LLMUsage

    batch = _batch(_totals(
        calls=0, usage_calls=0, total_tokens=0, prompt_tokens=0,
        completion_tokens=0, cost=None, currency=None, priced_calls=0,
        http_attempts=0, attempt_counted_calls=0))
    batch._record_usage(LLMUsage(total_tokens=1))
    batch._record_provider_attempts([
        {"attempt": 1, "status": "response_received", "status_code": 200,
         "error_category": None},
        {"attempt": 2, "status": "server_error_retry", "status_code": 503,
         "error_category": "server_error"},
    ])
    chat = batch._model_usage_block()["operations"]["chat"]
    assert chat["http_attempts"] == 2
    assert chat["http_successes"] == 1
    assert chat["http_failures"] == 1
    assert chat["retry_attempts"] == 1
    assert chat["timeout_attempts"] == 0
    assert chat["unknown_outcomes"] == 0


def test_timeout_attempts_are_not_counted_as_successes() -> None:
    from vulnagent.llm.base import LLMUsage

    batch = _batch(_totals(
        calls=0, usage_calls=0, total_tokens=0, prompt_tokens=0,
        completion_tokens=0, cost=None, currency=None, priced_calls=0,
        http_attempts=0, attempt_counted_calls=0))
    batch._record_usage(LLMUsage(total_tokens=1))
    batch._record_provider_attempts([
        {"attempt": 1, "status": "remote_outcome_unknown",
         "status_code": None, "error_category": "timeout"},
    ])
    chat = batch._model_usage_block()["operations"]["chat"]
    assert chat["http_successes"] == 0
    assert chat["timeout_attempts"] == 1
    assert chat["unknown_outcomes"] == 1
    assert chat["http_failures"] == 0


def test_missing_attempt_records_leave_successes_unknown() -> None:
    """Attempts without outcome records must not be presumed successful."""

    block = _batch(_totals())._model_usage_block()
    chat = block["operations"]["chat"]
    assert chat["http_attempts"] == 12
    assert chat["http_successes"] is None


