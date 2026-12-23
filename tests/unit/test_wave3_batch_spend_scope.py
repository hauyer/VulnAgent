"""Wave 3: per-entry spend-scope binding for VulnGym chat vs retrieval."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from vulnagent.benchmark.course_vulngym_batch import CourseVulnGymBatchRunner
from vulnagent.llm.call_context import (
    current_agent,
    current_run_id,
    current_task_spend_scopes,
    task_spend_scopes,
)
from vulnagent.llm.remote_policy import RemoteCallPolicy
from vulnagent.llm.retrieval_client import NeuralRetrievalClient
from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota


def _embed_response(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={
        "data": [{"index": 0, "embedding": [1.0, 0.0]}],
        "usage": {"total_tokens": 4},
    })


def test_retrieval_with_own_embed_scope_ignores_ambient_chat_task_scope(
    tmp_path: Path,
) -> None:
    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("account:test", 10, 1_000_000),
        SpendQuota("batch:run-1", 10, 2_147_483_647),
        SpendQuota("task:run-1:entry-a:embed", 10, 2_147_483_647, 150_000),
    ])
    client = NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="test-key",
        timeout_seconds=5.0,
        transport=httpx.MockTransport(_embed_response),
        sleep=lambda _seconds: None,
        policy=RemoteCallPolicy(
            enabled=True, allow_embedding=True, allow_source_upload=True),
        spend_ledger=ledger,
        spend_scopes=(
            "account:test",
            "batch:run-1",
            "task:run-1:entry-a:embed",
        ),
    )
    with task_spend_scopes(("task:run-1:entry-a",)):
        client.embed_texts(["target source"])
    attempt = next(
        row for row in ledger.attempts()
        if str(row["metadata"].get("operation")) == "embedding")
    scopes = set(attempt["scopes"])
    assert "task:run-1:entry-a:embed" in scopes
    assert "batch:run-1" in scopes
    assert "task:run-1:entry-a" not in scopes
    ledger.close()


def test_retrieval_without_own_task_scope_keeps_ambient_task_attribution(
    tmp_path: Path,
) -> None:
    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("account:test", 10, 1_000_000),
        SpendQuota("task:agent-task", 10, 2_147_483_647),
    ])
    client = NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="test-key",
        timeout_seconds=5.0,
        transport=httpx.MockTransport(_embed_response),
        sleep=lambda _seconds: None,
        policy=RemoteCallPolicy(
            enabled=True, allow_embedding=True, allow_source_upload=True),
        spend_ledger=ledger,
        spend_scopes=("account:test",),
    )
    with task_spend_scopes(("task:agent-task",)):
        client.embed_texts(["agent source"])
    attempt = next(
        row for row in ledger.attempts()
        if str(row["metadata"].get("operation")) == "embedding")
    assert "task:agent-task" in set(attempt["scopes"])
    ledger.close()


class _FakeLedger:
    def __init__(self) -> None:
        self.seeded: list[str] = []

    def ensure_task_scope(self, scope: str) -> str:
        self.seeded.append(scope)
        return f"task:{scope}"


class _ProbeRunner(CourseVulnGymBatchRunner):
    async def _localize_one(self, public):
        return {
            "entry_id": public["entry_id"],
            "task_scopes": current_task_spend_scopes(),
            "run_id": current_run_id(),
            "agent": current_agent(),
        }


def test_batch_entry_binds_chat_task_scope_and_seeds_quota() -> None:
    runner = object.__new__(_ProbeRunner)
    runner.run_id = "20261221T000000-test"
    runner.llm = type("_LLM", (), {"spend_ledger": _FakeLedger()})()
    result = asyncio.run(runner._localize_one_scoped({"entry_id": "entry-a"}))
    assert result["task_scopes"] == (
        "task:20261221T000000-test:entry-a:explore",)
    assert result["run_id"] == "20261221T000000-test"
    assert result["agent"] == "vulngym_localizer"
    assert runner.llm.spend_ledger.seeded == [
        "20261221T000000-test:entry-a"]