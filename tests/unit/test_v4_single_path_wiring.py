"""v4 single-path wiring: L3 graph reuse, Skeptic scope/demotion, real attempts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.benchmark.course_vulngym_batch import CourseVulnGymBatchRunner
from vulnagent.benchmark.vulngym.interactive_adapter import (
    interactive_localize_with_code_browser,
)
from vulnagent.llm.base import (
    BaseLLM,
    LLMProviderAttempt,
    LLMResponse,
    LLMUsage,
)
from vulnagent.research.program_graph import build_program_graph
from vulnagent.research.skeptic_verifier import (
    SkepticReview,
    SkepticVerdict,
)

_SUCCESS_ATTEMPT = LLMProviderAttempt(
    attempt=1,
    status="response_received",
    started_at="2026-12-22T00:00:00Z",
    ended_at="2026-12-22T00:00:00Z",
    duration_ms=5,
    status_code=200,
)


class _QueuedExplorerLLM(BaseLLM):
    """Scripted explorer whose responses carry real provider-attempt records."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        response = await self.generate_with_usage(prompt, **kwargs)
        return response.text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.prompts.append(prompt)
        if not self._responses:
            payload: dict[str, Any] = {
                "action": "finish",
                "answer": {"findings": []},
            }
        else:
            payload = self._responses.pop(0)
        return LLMResponse(
            text=json.dumps(payload, ensure_ascii=False),
            usage=LLMUsage(
                prompt_tokens=200,
                completion_tokens=80,
                total_tokens=280,
            ),
            provider_attempts=(_SUCCESS_ATTEMPT,),
        )


def _blank_runner() -> CourseVulnGymBatchRunner:
    batch = object.__new__(CourseVulnGymBatchRunner)
    batch._usage_totals = {
        "calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cached_prompt_tokens": 0,
        "cost": 0.0,
        "currency": None,
        "priced_calls": 0,
        "usage_calls": 0,
        "http_attempts": 0,
        "http_successes": 0,
        "http_failures": 0,
        "retry_attempts": 0,
        "timeout_attempts": 0,
        "unknown_outcomes": 0,
        "outcome_counted_attempts": 0,
        "attempt_counted_calls": 0,
    }
    batch._retrieval_client = None
    return batch


@pytest.mark.asyncio
async def test_single_path_runs_l3_graph_reuse_skeptic_scope_and_demotes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "app.py").write_text(
        "def get_item():\n"
        "    return 1\n"
        "\n"
        "def other_item():\n"
        "    return 2\n",
        encoding="utf-8",
    )
    graph = build_program_graph(tmp_path)
    explorer_llm = _QueuedExplorerLLM([
        {
            "action": "finish",
            "answer": {
                "findings": [
                    {
                        "entry_point": {"file": "app.py", "line": 1},
                        "critical_operation": {"file": "app.py", "line": 2},
                        "rationale": "first candidate",
                    },
                    {
                        "entry_point": {"file": "app.py", "line": 4},
                        "critical_operation": {"file": "app.py", "line": 5},
                        "rationale": "second candidate",
                    },
                ]
            },
        }
    ])

    captured: dict[str, Any] = {}

    class FakeSkepticVerifier:
        def __init__(self, **kwargs: Any) -> None:
            captured["kwargs"] = kwargs
            self.max_guard_probes = int(kwargs.get("max_guard_probes", 0))
            self.max_tool_calls = int(kwargs.get("max_tool_calls", 0))
            self.max_output_tokens = int(kwargs.get("max_output_tokens", 0))

        async def review(self, candidates: list[Any]) -> SkepticReview:
            from vulnagent.llm.call_context import current_task_spend_scopes

            scopes = current_task_spend_scopes()
            captured["scopes"] = scopes
            assert "task:smoke:entry-1:skeptic" in scopes
            assert "task:smoke:entry-1:explore" not in scopes
            top = candidates[0]
            verdict = SkepticVerdict(
                candidate_id=top.candidate_id,
                verdict="refuted",
                refutation_kind="auth_guard",
                evidence_file="app.py",
                evidence_line=1,
                quote_verified=True,
                reason="guard verified on disk",
            )
            return SkepticReview(
                verdicts={top.candidate_id: verdict},
                demoted_ids=[top.candidate_id],
                structured_verdicts=1,
                model_calls=1,
                elapsed_seconds=0.01,
                usage_records=[
                    LLMUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120)
                ],
                provider_attempt_records=[[{
                    "attempt": 1,
                    "status": "response_received",
                    "status_code": 200,
                    "error_category": None,
                }]],
            )

    monkeypatch.setattr(
        "vulnagent.research.skeptic_verifier.SkepticVerifier",
        FakeSkepticVerifier,
    )
    public = {
        "repo_url": "https://example.invalid/repo",
        "commit": "a" * 40,
        "project": "demo",
        "vuln_title": "Template injection in app.py",
        "vuln_category_l1": "模板注入",
        "vuln_category_l2": "服务端模板注入 (SSTI)",
    }
    audit_bundle = {
        "schema": "vulngym-slice-first/1",
        "auth_gaps": [],
        "slices": [],
        "configs": [],
        "program_graph": graph,
    }
    findings, trace = await interactive_localize_with_code_browser(
        public,
        tmp_path,
        explorer_llm,
        max_turns=3,
        max_findings=10,
        enable_title_prebrief=False,
        enable_verifier=False,
        enable_skeptic=True,
        skeptic_top_k=5,
        enable_slice_first_review=False,
        enable_repo_atlas=False,
        enable_symbol_tools=False,
        audit_bundle=audit_bundle,
        task_scope_prefix="smoke:entry-1",
    )

    assert float(captured["kwargs"]["per_candidate_timeout_seconds"]) >= 120.0
    assert float(captured["kwargs"]["total_timeout_seconds"]) >= 240.0
    assert trace["l3_telemetry"]["program_graph_reused"] is True
    assert trace["l3_telemetry"]["trace_calls_browser"] == 0
    assert trace["l3_telemetry"]["trace_calls_graph"] >= 1
    assert trace["phase_timings_seconds"]["l3_trace"] >= 0.0
    assert trace["skeptic_telemetry"]["enabled"] is True
    assert trace["skeptic_telemetry"]["structured_verdicts"] == 1
    assert trace["skeptic_telemetry"]["metered_calls"] == 1
    assert trace["skeptic_telemetry"]["demoted"] == 1
    summary = trace["skeptic_telemetry"]["verdicts_summary"]
    assert len(summary) == 1
    assert summary[0]["verdict"] == "refuted"
    assert summary[0]["refutation_kind"] == "auth_guard"
    assert summary[0]["quote_verified"] is True
    assert summary[0]["reason"] == "guard verified on disk"
    assert trace["skeptic_telemetry"]["demotions"][0]["candidate_id"] == summary[0]["candidate_id"]

    # Verified refutation moves the first candidate to the tail, never drops it.
    assert len(findings) == 2
    assert findings[0]["entry_point"]["line"] == 4
    assert findings[1]["entry_point"]["line"] == 1
    assert findings[1]["skeptic_verdict"]["verdict"] == "refuted"

    # Explorer + Skeptic usages and their real attempts stay one-to-one aligned.
    assert len(trace["llm_usage_records"]) == 2
    attempts = trace["provider_attempt_records"]
    assert len(attempts) == 2
    assert attempts[0] and attempts[0][0]["status"] == "response_received"
    assert attempts[1] and attempts[1][0]["status"] == "response_received"

    # Feeding the trace to the runner marks chat complete with real attempts.
    runner = _blank_runner()
    runner._record_interactive_trace_usage(trace)
    chat = runner._model_usage_block()["operations"]["chat"]
    assert chat["logical_calls"] == 2
    assert chat["http_attempts"] == 2
    assert chat["http_successes"] == 2
    assert chat["usage_complete"] is True


def test_runner_chat_usage_complete_requires_every_real_attempt_slot() -> None:
    runner = _blank_runner()
    trace = {
        "llm_usage_records": [
            {"total_tokens": 100, "prompt_tokens": 70, "completion_tokens": 30},
            {"total_tokens": 200, "prompt_tokens": 150, "completion_tokens": 50},
            {"total_tokens": 300, "prompt_tokens": 200, "completion_tokens": 100},
        ],
        "provider_attempt_records": [
            [{"attempt": 1, "status": "response_received", "status_code": 200}],
            [{"attempt": 1, "status": "response_received", "status_code": 200}],
            [{"attempt": 1, "status": "response_received", "status_code": 200}],
        ],
    }
    runner._record_interactive_trace_usage(trace)
    complete = runner._model_usage_block()["operations"]["chat"]
    assert complete["logical_calls"] == 3
    assert complete["http_attempts"] == 3
    assert complete["http_successes"] == 3
    assert complete["usage_complete"] is True

    partial = _blank_runner()
    missing_slot = {
        "llm_usage_records": trace["llm_usage_records"],
        "provider_attempt_records": trace["provider_attempt_records"][:2],
    }
    partial._record_interactive_trace_usage(missing_slot)
    chat = partial._model_usage_block()["operations"]["chat"]
    assert chat["logical_calls"] == 3
    assert partial._usage_totals["attempt_counted_calls"] == 2
    assert chat["http_attempts"] is None
    assert chat["usage_complete"] is False