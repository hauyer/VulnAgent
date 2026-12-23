"""Unit tests for Stage-1 monorepo adaptive depth, balanced Slice-First, and dual attempt tracking."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from vulnagent.benchmark.vulngym.slice_first import review_audit_bundle_with_llm
from vulnagent.llm.base import LLMResponse, LLMUsage


class _StubLLM:
    def __init__(self, reply_text: str) -> None:
        self.reply_text = reply_text
        self.prompts: list[str] = []

    async def generate_with_usage(
        self,
        prompt: str,
        *,
        max_tokens: int = 1024,
        temperature: float = 0.0,
        reasoning_effort: str = "off",
    ) -> LLMResponse:
        self.prompts.append(prompt)
        return LLMResponse(
            text=self.reply_text,
            usage=LLMUsage(
                prompt_tokens=100,
                completion_tokens=40,
                total_tokens=140,
            ),
            provider_attempts=({"http_status": 200, "outcome": "ok"},),
        )


def test_slice_first_balances_auth_and_slice_quotas_and_falls_back_on_typo(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "routes.ts").write_text(
        "\n".join(f"const line{i} = {i};" for i in range(1, 30)),
        encoding="utf-8",
    )
    (tmp_path / "src" / "exec.ts").write_text(
        "\n".join(f"const s{i} = {i};" for i in range(1, 30)),
        encoding="utf-8",
    )
    bundle = {
        "auth_gaps": [
            {
                "packet_id": f"auth-{i}",
                "route": {"file": "src/routes.ts", "line": i + 1, "method": "POST", "path": f"/api/exec{i}"},
                "handler_line": i + 2,
                "score": 90.0 - i,
                "cwe_guess": "CWE-862",
                "missing_auth": True,
                "reason": "missing auth exec route",
            }
            for i in range(6)
        ],
        "slices": [
            {
                "packet_id": f"slice-{i}",
                "entry_file": "src/routes.ts",
                "entry_line": i + 10,
                "sink_file": "src/exec.ts",
                "sink_line": i + 5,
                "sink_kind": "cmd_exec",
                "sink_symbol": "execFile",
                "entry_label": "POST /api/exec",
                "score": 50.0 - i,
                "unguarded": True,
                "hop_count": 1,
                "cwe_guess": "CWE-78",
            }
            for i in range(4)
        ],
        "configs": [],
    }
    # LLM marks slice-0 vulnerable but omits directory prefix ("routes.ts" instead of "src/routes.ts")
    reply = (
        '[{"packet_id":"slice-0","vulnerable":true,'
        '"entry_file":"routes.ts","entry_line":10,'
        '"sink_file":"exec.ts","sink_line":5,"cwe":"CWE-78","confidence":0.85,"reason":"cmd injection"}]'
    )
    llm = _StubLLM(reply)
    attempts: list[list[dict[str, object]]] = []
    public = {"title": "Command injection in exec route", "category_l1": "Injection", "category_l2": "Command"}
    findings, telemetry, usages = asyncio.run(
        review_audit_bundle_with_llm(
            bundle,
            tmp_path,
            llm,
            public,
            attempt_records=attempts,
        )
    )
    assert telemetry["auth_selected"] == 3
    assert telemetry["slice_selected"] == 3
    assert telemetry["rejected_disk_mismatch"] == 0
    assert len(findings) == 1
    assert findings[0]["entry_point"] == {"file": "src/routes.ts", "line": 10}
    assert findings[0]["critical_operation"] == {"file": "src/exec.ts", "line": 5}
    assert len(usages) == 1
    assert len(attempts) == 1 and attempts[0][0]["http_status"] == 200


def test_slice_first_falls_back_to_unguarded_slices_when_relevance_is_zero(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("def handle():\n    eval(x)\n", encoding="utf-8")
    bundle = {
        "auth_gaps": [],
        "slices": [
            {
                "packet_id": "slice-unguarded",
                "entry_file": "app/main.py",
                "entry_line": 1,
                "sink_file": "app/main.py",
                "sink_line": 2,
                "sink_kind": "code_eval",
                "sink_symbol": "eval",
                "entry_label": "handle",
                "score": 40.0,
                "unguarded": True,
                "hop_count": 1,
                "cwe_guess": "CWE-94",
            }
        ],
        "configs": [],
    }
    llm = _StubLLM('[{"packet_id":"slice-unguarded","vulnerable":false}]')
    public = {"title": "Completely unrelated wording foo bar baz", "category_l1": "Other", "category_l2": ""}
    _findings, telemetry, _usages = asyncio.run(
        review_audit_bundle_with_llm(bundle, tmp_path, llm, public)
    )
    assert telemetry["packets_selected"] == 1
    assert telemetry["slice_selected"] == 1
    assert telemetry["status"] == "reviewed"
