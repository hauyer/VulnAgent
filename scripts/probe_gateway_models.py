#!/usr/bin/env python
"""Bounded gateway probe for ``deepseek-v4.1-flash`` (at most 3 tiny requests).

The probe is refused by default. Sending requires **both** the explicit CLI flag
``--allow-remote`` and a configured ``RemoteCallPolicy`` that authorizes chat
(``REMOTE_MODEL_CALLS_ENABLED=true``). Every paid request goes through the
shared :class:`~vulnagent.llm.spend_ledger.SpendLedger` (hard request/token
caps come from the active ``Settings`` / environment) and the adapter's
``with_usage`` path so each attempt is reserved and settled.

Recorded fields are operational only: latency, HTTP/error classification,
``finish_reason``, presence/size of final content or tool calls, token usage
and escalation count. Prompt text, final content, tool arguments and any
private ``reasoning_content`` are never written to the output file.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from vulnagent.llm.base import (  # noqa: E402
    LLMMessage,
    LLMToolDefinition,
)
from vulnagent.llm.openai_compatible import (  # noqa: E402
    DeepSeekAdapter,
    LLMProviderError,
)
from vulnagent.llm.remote_policy import (  # noqa: E402
    RemoteCallDenied,
    RemoteCallPolicy,
)
from vulnagent.llm.spend_ledger import (  # noqa: E402
    SpendBlocked,
    SpendLedger,
    day_scope,
)
from vulnagent.settings import Settings  # noqa: E402

DEFAULT_MODEL = "deepseek-v4.1-flash"
DEFAULT_OUT = "artifacts/upgrade_20261221/v41_gateway_probe.json"
MAX_REQUESTS_HARD_CAP = 3
DEFAULT_TOKEN_GUARD = 15_000
PROBE_SCHEMA = "gateway-model-probe/1"


def _usage_dict(usage: Any) -> dict[str, int | None] | None:
    if usage is None:
        return None
    return {
        "prompt_tokens": getattr(usage, "prompt_tokens", None),
        "completion_tokens": getattr(usage, "completion_tokens", None),
        "total_tokens": getattr(usage, "total_tokens", None),
    }


def _error_fields(exc: BaseException) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "error_type": type(exc).__name__,
        "error_category": getattr(exc, "category", None),
        "status_code": getattr(exc, "status_code", None),
        "error_reason": getattr(exc, "reason", None),
    }
    usage = _usage_dict(getattr(exc, "usage", None))
    if usage is not None:
        fields["usage"] = usage
    finish_reason = getattr(exc, "finish_reason", None)
    if finish_reason is not None:
        fields["finish_reason"] = finish_reason
    escalation = getattr(exc, "reasoning_token_escalation", None)
    if escalation is not None:
        fields["reasoning_token_escalation"] = escalation
    return fields


def _safe_reason(exc: BaseException) -> str:
    # Only whitelisted classification fields; never str(exc) wholesale for
    # provider errors, which could contain untrusted upstream detail.
    category = getattr(exc, "category", None)
    return str(category or type(exc).__name__)


async def _run_probe(
    adapter: DeepSeekAdapter,
    probe: dict[str, Any],
    runner: Any,
) -> dict[str, Any]:
    started = asyncio.get_running_loop().time()
    record: dict[str, Any] = {
        "name": probe["name"],
        "description": probe["description"],
        "max_tokens": probe["max_tokens"],
        "reasoning_effort": probe.get("reasoning_effort"),
        "forced_tool": probe.get("forced_tool"),
        "accepted": False,
        "elapsed_ms": None,
        "finish_reason": None,
        "has_final_content": False,
        "content_chars": 0,
        "tool_calls_count": 0,
        "tool_call_names": [],
        "usage": None,
        "reasoning_token_escalation": 0,
        "provider_attempts": 0,
    }
    try:
        response = await runner()
    except RemoteCallDenied as exc:
        record.update(_error_fields(exc))
    except SpendBlocked as exc:
        record.update(_error_fields(exc))
    except LLMProviderError as exc:
        record.update(_error_fields(exc))
    except Exception as exc:  # noqa: BLE001 - classify, never echo content
        record.update(_error_fields(exc))
    else:
        text = str(getattr(response, "text", "") or "")
        tool_calls = tuple(getattr(response, "tool_calls", ()) or ())
        record.update({
            "accepted": True,
            "finish_reason": getattr(response, "finish_reason", None),
            "has_final_content": bool(text.strip()),
            "content_chars": len(text),
            "tool_calls_count": len(tool_calls),
            "tool_call_names": [str(tc.name) for tc in tool_calls],
            "usage": _usage_dict(getattr(response, "usage", None)),
            "reasoning_token_escalation": int(
                getattr(response, "reasoning_token_escalation", 0) or 0),
            "provider_attempts": len(
                tuple(getattr(response, "provider_attempts", ()) or ())),
        })
    finally:
        record["elapsed_ms"] = int(
            (asyncio.get_running_loop().time() - started) * 1000)
    return record


async def run_gateway_probe(
    *,
    allow_remote: bool,
    model: str,
    out_path: Path,
    settings: Settings | None = None,
    token_guard: int = DEFAULT_TOKEN_GUARD,
    max_requests: int = MAX_REQUESTS_HARD_CAP,
) -> tuple[int, dict[str, Any]]:
    """Run the bounded probe; return ``(exit_code, report_dict)``."""

    cfg = settings or Settings()
    report: dict[str, Any] = {
        "schema": PROBE_SCHEMA,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "gateway_host": urlparse(str(cfg.deepseek_base_url)).hostname or "",
        "requested_allow_remote": bool(allow_remote),
        "policy": RemoteCallPolicy.from_settings(cfg).as_dict(),
        "ledger_path": str(getattr(cfg, "model_spend_ledger_path", "")),
        "hard_caps": {
            "max_requests": min(MAX_REQUESTS_HARD_CAP, max(0, int(max_requests))),
            "token_guard": max(1, int(token_guard)),
        },
        "probes": [],
        "summary": {},
    }

    if not allow_remote:
        report["refused"] = "allow_remote_flag_missing"
        return 2, report

    api_key = str(getattr(cfg, "deepseek_api_key", "") or "").strip()
    if not api_key:
        report["refused"] = "deepseek_api_key_missing"
        return 2, report

    policy = RemoteCallPolicy.from_settings(cfg)
    if not policy.allows("chat"):
        report["refused"] = "remote_chat_not_authorized"
        return 2, report

    ledger = SpendLedger.from_settings(cfg)
    scopes = ("account:local-gateway", day_scope())
    adapter = DeepSeekAdapter(
        api_key=api_key,
        base_url=cfg.deepseek_base_url,
        model=model,
        timeout_seconds=float(getattr(cfg, "deepseek_timeout_seconds", 300.0)),
        remote_policy=policy,
        spend_ledger=ledger,
        spend_scopes=scopes,
        require_usage_reporting=True,
        # The probe sends only synthetic instructions, never target source.
        chat_contains_source=False,
    )

    tool = LLMToolDefinition(
        name="submit_probe",
        description="Record a probe acknowledgement.",
        parameters={
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
            "required": ["ok"],
        },
    )
    probes: list[dict[str, Any]] = [
        {
            "name": "max_tokens_16384",
            "description": "Does the gateway accept max_tokens=16384?",
            "max_tokens": 16_384,
            "run": lambda: adapter.generate_with_usage(
                "Reply with the single word OK.",
                max_tokens=16_384,
                contains_source=False,
            ),
        },
        {
            "name": "forced_single_tool_call",
            "description": (
                "Forced single-function tool_choice: non-empty tool_calls + latency"
            ),
            "max_tokens": 8_192,
            "forced_tool": "submit_probe",
            "run": lambda: adapter.chat_with_tools(
                [LLMMessage(
                    role="user",
                    content='Call submit_probe with {"ok": true}.',
                )],
                tools=[tool],
                max_tokens=8_192,
                tool_choice={
                    "type": "function",
                    "function": {"name": "submit_probe"},
                },
            ),
        },
        {
            "name": "reasoning_effort_low",
            "description": (
                "Gateway response to reasoning_effort=low (medium left unprobed "
                "to honour the 3-request cap)"
            ),
            "max_tokens": 4_096,
            "reasoning_effort": "low",
            "run": lambda: adapter.generate_with_usage(
                "Reply with the single word OK.",
                max_tokens=4_096,
                reasoning_effort="low",
                contains_source=False,
            ),
        },
    ]

    limit = min(MAX_REQUESTS_HARD_CAP, max(0, int(max_requests)))
    spent_tokens = 0
    try:
        for probe in probes[:limit]:
            quota_rows = ledger.snapshot(scope="account:local-gateway")["quotas"]
            tokens_left = (
                int(quota_rows[0].get("tokens_left", 0)) if quota_rows else 0
            )
            if tokens_left <= 0 or spent_tokens >= token_guard:
                report["probes"].append({
                    "name": probe["name"],
                    "skipped": True,
                    "reason": "token_guard_or_hard_cap_reached",
                })
                break
            record = await _run_probe(adapter, probe, probe["run"])
            report["probes"].append(record)
            usage = record.get("usage") or {}
            total = usage.get("total_tokens")
            if isinstance(total, int) and total >= 0:
                spent_tokens += total
    finally:
        ledger.close()

    by_name = {item["name"]: item for item in report["probes"]}
    probe_16384 = by_name.get("max_tokens_16384", {})
    tool_probe = by_name.get("forced_single_tool_call", {})
    effort_probe = by_name.get("reasoning_effort_low", {})
    report["summary"] = {
        "probes_sent": sum(1 for item in report["probes"] if "skipped" not in item),
        "accepted_16384": bool(probe_16384.get("accepted")),
        "content_nonempty_16384": bool(probe_16384.get("has_final_content")),
        "forced_tool_accepted": bool(tool_probe.get("accepted")),
        "forced_tool_calls_nonempty": int(
            tool_probe.get("tool_calls_count", 0) or 0) > 0,
        "reasoning_effort_low_accepted": bool(effort_probe.get("accepted")),
        "reasoning_effort_low_content_nonempty": bool(
            effort_probe.get("has_final_content")),
        "total_tokens_reported": spent_tokens,
        "adapter_reasoning_token_escalations": int(
            adapter.reasoning_token_escalations),
        "structured_output_viable": bool(
            (probe_16384.get("accepted") and probe_16384.get("has_final_content"))
            or (tool_probe.get("accepted")
                and int(tool_probe.get("tool_calls_count", 0) or 0) > 0)
        ),
    }
    out_path = out_path if out_path.is_absolute() else REPO_ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    report["output_path"] = str(out_path)
    return 0, report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bounded deepseek-v4.1-flash gateway micro-probe")
    parser.add_argument("--allow-remote", action="store_true", default=False,
                        help="explicitly authorize up to 3 tiny remote requests")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--out", type=Path, default=Path(DEFAULT_OUT))
    parser.add_argument("--token-guard", type=int, default=DEFAULT_TOKEN_GUARD,
                        help="stop sending once reported tokens reach this value")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    code, report = asyncio.run(run_gateway_probe(
        allow_remote=bool(args.allow_remote),
        model=str(args.model),
        out_path=args.out,
        token_guard=int(args.token_guard),
    ))
    print(json.dumps({
        "exit_code": code,
        "refused": report.get("refused"),
        "summary": report.get("summary", {}),
        "output_path": report.get("output_path", ""),
    }, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())