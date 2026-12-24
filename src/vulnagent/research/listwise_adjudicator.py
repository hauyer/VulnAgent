"""Single-shot evidence-grounded listwise adjudicator for ranked candidates.

Decouples *multi-perspective exploration* from *comparative Top-K ranking*.
Heuristic scoring and pointwise refutation cannot compare competing
``(entry_point, critical_operation)`` pairs head-to-head against the actual
source lines on disk.  This module reads the exact on-disk lines around every
candidate's entry and sink (``line ± radius``) and asks an injected
:class:`BaseLLM` once, in a single non-thinking structured JSON call, to
produce a lossless comparative ordering over existing candidate IDs.

Hard invariants:
- Task-agnostic: belongs to ``research/`` and never imports ``benchmark``,
  ``agents``, ``core``, ``verification``, or ``report``.
- Lossless reordering only: never drops candidates, never synthesizes new
  coordinates, and never upgrades a candidate's vulnerability status.
- Strict refusal propagation: ``SpendBlocked`` / ``RemoteCallDenied`` (via
  :func:`vulnagent.llm.refusals.classify_refusal`) are always re-raised.
- Fail-closed: parse, timeout, or non-refusal transport errors leave the input
  order byte-for-byte unchanged and record honest telemetry.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from vulnagent.llm.base import LLMUsage, provider_attempt_dicts
from vulnagent.llm.refusals import classify_refusal

LISTWISE_ADJUDICATOR_SCHEMA = "listwise-evidence-adjudicator/1"

_JSON_OBJECT_RE = re.compile(r"\{.*\}", re.DOTALL)
_CAND_ID_RE = re.compile(r"^[Cc]?(\d+)$")


@dataclass(frozen=True, slots=True)
class AdjudicationResult:
    """Lossless permutation plus auditable telemetry and aligned billing logs."""

    findings: list[dict[str, Any]]
    telemetry: dict[str, Any]
    usage_records: list[LLMUsage] = field(default_factory=list)
    provider_attempt_records: list[list[dict[str, Any]]] = field(default_factory=list)


def _extract_json_payload(raw_text: str) -> dict[str, Any] | None:
    """Parse one JSON object from raw model text (tolerating markdown fences)."""
    text = str(raw_text or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, Mapping):
            return dict(parsed)
    except ValueError:
        pass
    match = _JSON_OBJECT_RE.search(text)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, Mapping):
                return dict(parsed)
        except ValueError:
            pass
    return None


def _short_origin(origin: str) -> str:
    text = str(origin or "").strip()
    if ":" in text:
        return text.rsplit(":", 1)[-1]
    return text or "unknown"


def _finding_key(item: Mapping[str, Any]) -> tuple[str, int, str, int]:
    ep = item.get("entry_point") or {}
    co = item.get("critical_operation") or {}
    try:
        ep_l = int(ep.get("line") or 0)
    except (TypeError, ValueError):
        ep_l = 0
    try:
        co_l = int(co.get("line") or 0)
    except (TypeError, ValueError):
        co_l = 0
    return (
        str(ep.get("file") or ""),
        ep_l,
        str(co.get("file") or ""),
        co_l,
    )


class ListwiseEvidenceAdjudicator:
    """Evidence-grounded comparative Top-K adjudicator over disk-verified pairs."""

    def __init__(
        self,
        llm: Any,
        browser: Any,
        *,
        max_candidates: int = 28,
        top_k: int = 8,
        max_output_tokens: int = 1024,
        timeout_seconds: float = 90.0,
        snippet_radius: int = 1,
    ) -> None:
        self.llm = llm
        self.browser = browser
        self.max_candidates = max(2, min(int(max_candidates), 40))
        self.top_k = max(1, min(int(top_k), self.max_candidates))
        self.max_output_tokens = max(256, min(int(max_output_tokens), 4096))
        self.timeout_seconds = max(5.0, float(timeout_seconds))
        self.snippet_radius = max(0, min(int(snippet_radius), 3))

    def _read_snippet(self, relpath: str, target_line: int) -> str:
        """Read ``target_line ± snippet_radius`` directly from disk via browser."""
        if not relpath or target_line < 1 or self.browser is None:
            return "(unavailable)"
        start_line = max(1, target_line - self.snippet_radius)
        end_line = target_line + self.snippet_radius
        try:
            res = self.browser.read_lines(
                relpath, start_line=start_line, end_line=end_line,
            )
        except Exception:  # noqa: BLE001 - best-effort read for snippet
            return "(unreadable)"
        if not isinstance(res, Mapping) or res.get("error"):
            return "(unreadable)"
        content = str(res.get("content") or "")
        if not content:
            return "(empty)"
        compact_lines: list[str] = []
        for raw in content.splitlines():
            line_no_str, sep, body = raw.partition(": ")
            body_clean = " ".join(body.strip().split())
            if not body_clean:
                continue
            marker = ">>" if sep and line_no_str.strip().isdigit() and int(line_no_str.strip()) == target_line else "  "
            compact_lines.append(f"{marker}{line_no_str.strip()}: {body_clean[:95]}")
        return " | ".join(compact_lines)[:240] or "(blank)"

    def _build_prompt(
        self,
        *,
        title: str,
        category: str,
        slate: Sequence[dict[str, Any]],
    ) -> str:
        """Construct a compact, evidence-grounded comparative ranking prompt."""
        lines: list[str] = [
            "You are a precision security code-audit adjudicator.",
            "Compare the disk-verified candidate (entry_point -> critical_operation) pairs below "
            "against the public vulnerability advisory and rank the best candidates.",
            "",
            f"Advisory title: {str(title or '').strip()[:260] or '(unspecified)'}",
            f"Advisory category: {str(category or '').strip()[:140] or '(unspecified)'}",
            "",
            "Selection criteria (apply strictly based on the actual code excerpts):",
            "1. ENTRY POINT precision: prefer the real externally reachable boundary declaration "
            "(HTTP/RPC/WebSocket route, handler, webhook, CLI/tool/public API function declaration) "
            "matching the advisory's attack surface over generic helpers or unrelated sibling endpoints.",
            "2. CRITICAL OPERATION precision: prefer the exact line performing the vulnerable action "
            "(dangerous sink, missing auth/ownership/signature check, policy bypass, path/command/SQL/template op) "
            "over mere wrapper delegations or distant lines.",
            "3. Counterfactual elimination: demote candidates marked skeptic=refuted (verified blocking guard on disk), "
            "candidates whose code excerpt contradicts the advisory mechanism, or degenerate same-line (EP==CO) pairs "
            "whenever a concrete multi-line or cross-file root-cause pair is present.",
            "4. Top-5 diversity: keep the strongest root-cause pairs in ranks 1-5 without filling all 5 slots with "
            "near-duplicate line offsets of one uncertain guess.",
            "",
            f"Candidate slate (C1..C{len(slate)}, currently in heuristic priority order):",
        ]
        for idx, item in enumerate(slate, start=1):
            ep_f, ep_l, co_f, co_l = _finding_key(item)
            origin = _short_origin(str(item.get("origin") or ""))
            flags: list[str] = [f"origin={origin}"]
            if origin in {"dual_consensus", "ensemble_consensus"}:
                flags.append("CONSENSUS")
            raw_sv = item.get("skeptic_verdict")
            skeptic_v = (
                str(raw_sv.get("verdict") or "").strip().lower()
                if isinstance(raw_sv, Mapping)
                else str(raw_sv or "").strip().lower()
            )
            if skeptic_v in {"supported", "refuted", "uncertain"}:
                flags.append(f"skeptic={skeptic_v}")
            if ep_f == co_f and abs(ep_l - co_l) <= 2:
                flags.append("SAME_LINE")
            ep_snip = self._read_snippet(ep_f, ep_l)
            co_snip = (
                "(same line as EP)"
                if (ep_f == co_f and ep_l == co_l)
                else self._read_snippet(co_f, co_l)
            )
            note = " ".join(str(item.get("note") or "").strip().split())[:110]
            lines.append(
                f"[C{idx}] {' '.join(flags)} | EP={ep_f}:{ep_l} -> CO={co_f}:{co_l}"
            )
            if note:
                lines.append(f"  note: {note}")
            lines.append(f"  EP_CODE: {ep_snip}")
            lines.append(f"  CO_CODE: {co_snip}")

        lines.extend([
            "",
            f"Return ONLY ONE valid JSON object ranking up to {self.top_k} distinct candidate IDs "
            f"(from C1..C{len(slate)}), best first, with a brief reason (<=70 chars each):",
            '{"ranked_ids": ["C1", "C4", "C2"], "reasons": {"C1": "exact route handler -> unguarded sink"}}',
            "Rules: ONLY use IDs from the slate above; no prose outside the JSON object.",
        ])
        return "\n".join(lines)

    async def adjudicate(
        self,
        findings: Sequence[dict[str, Any]],
        *,
        title: str,
        category: str = "",
    ) -> AdjudicationResult:
        """Return a lossless permutation of ``findings`` plus telemetry & billing."""
        items = list(findings)
        started = time.perf_counter()
        model_name = str(getattr(self.llm, "model", "") or "")
        base_telemetry: dict[str, Any] = {
            "schema": LISTWISE_ADJUDICATOR_SCHEMA,
            "enabled": True,
            "status": "skipped",
            "model": model_name,
            "candidates_total": len(items),
            "candidates_evaluated": 0,
            "selected_top_k": 0,
            "changed_top5": False,
            "top_picks": [],
            "elapsed_seconds": 0.0,
            "error": "",
        }
        if len(items) <= 1 or self.llm is None:
            base_telemetry["status"] = "skipped_trivial" if len(items) <= 1 else "skipped_no_llm"
            base_telemetry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
            return AdjudicationResult(findings=items, telemetry=base_telemetry)

        slate = items[: self.max_candidates]
        tail = items[self.max_candidates :]
        base_telemetry["candidates_evaluated"] = len(slate)
        prompt = self._build_prompt(title=title, category=category, slate=slate)
        call_kwargs: dict[str, Any] = {
            "max_tokens": self.max_output_tokens,
            "reasoning_effort": "off",
            "extra_body": {"enable_thinking": False},
            "response_format": {"type": "json_object"},
        }

        usage_records: list[LLMUsage] = []
        attempt_records: list[list[dict[str, Any]]] = []
        raw_text = ""

        try:
            gen_with_usage = getattr(self.llm, "generate_with_usage", None)
            if callable(gen_with_usage):
                try:
                    response = await asyncio.wait_for(
                        gen_with_usage(prompt, **call_kwargs),
                        timeout=self.timeout_seconds,
                    )
                except TypeError:
                    # Lightweight test doubles may only accept (prompt,) or max_tokens.
                    response = await asyncio.wait_for(
                        gen_with_usage(prompt),
                        timeout=self.timeout_seconds,
                    )
                raw_text = str(getattr(response, "text", "") or "")
                usage = getattr(response, "usage", None)
                if isinstance(usage, LLMUsage):
                    usage_records.append(usage)
                else:
                    usage_records.append(LLMUsage())
                attempt_records.append(
                    provider_attempt_dicts(getattr(response, "provider_attempts", ()))
                )
            else:
                gen = getattr(self.llm, "generate", None)
                if not callable(gen):
                    base_telemetry["status"] = "skipped_no_llm"
                    base_telemetry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
                    return AdjudicationResult(findings=items, telemetry=base_telemetry)
                try:
                    raw_resp = await asyncio.wait_for(
                        gen(prompt, **call_kwargs),
                        timeout=self.timeout_seconds,
                    )
                except TypeError:
                    raw_resp = await asyncio.wait_for(
                        gen(prompt),
                        timeout=self.timeout_seconds,
                    )
                raw_text = str(getattr(raw_resp, "text", raw_resp) or "")
                usage = getattr(raw_resp, "usage", None)
                usage_records.append(
                    usage if isinstance(usage, LLMUsage) else LLMUsage()
                )
                attempt_records.append(
                    provider_attempt_dicts(getattr(raw_resp, "provider_attempts", ()))
                )
        except Exception as exc:  # noqa: BLE001 - refusals re-raise; others fail closed
            if classify_refusal(exc) is not None:
                raise
            base_telemetry["status"] = (
                "timeout" if isinstance(exc, asyncio.TimeoutError) else "error"
            )
            base_telemetry["error"] = type(exc).__name__
            base_telemetry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
            return AdjudicationResult(
                findings=items,
                telemetry=base_telemetry,
                usage_records=usage_records,
                provider_attempt_records=attempt_records,
            )

        payload = _extract_json_payload(raw_text)
        if not isinstance(payload, dict):
            base_telemetry["status"] = "parse_failed"
            base_telemetry["error"] = "no_json_object"
            base_telemetry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
            return AdjudicationResult(
                findings=items,
                telemetry=base_telemetry,
                usage_records=usage_records,
                provider_attempt_records=attempt_records,
            )

        raw_ids = payload.get("ranked_ids")
        if not isinstance(raw_ids, list):
            raw_ids = payload.get("ranking") or payload.get("top_ids") or []
        reasons_raw = payload.get("reasons")
        reasons_map = reasons_raw if isinstance(reasons_raw, Mapping) else {}

        chosen_indices: list[int] = []
        seen_idx: set[int] = set()
        for raw_id in raw_ids:
            if len(chosen_indices) >= self.top_k:
                break
            match = _CAND_ID_RE.fullmatch(str(raw_id or "").strip())
            if not match:
                continue
            one_based = int(match.group(1))
            if 1 <= one_based <= len(slate) and (one_based - 1) not in seen_idx:
                seen_idx.add(one_based - 1)
                chosen_indices.append(one_based - 1)

        if not chosen_indices:
            base_telemetry["status"] = "no_valid_ids"
            base_telemetry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
            return AdjudicationResult(
                findings=items,
                telemetry=base_telemetry,
                usage_records=usage_records,
                provider_attempt_records=attempt_records,
            )

        reordered: list[dict[str, Any]] = []
        top_picks: list[dict[str, Any]] = []
        for rank_pos, orig_idx in enumerate(chosen_indices, start=1):
            cid = f"C{orig_idx + 1}"
            reason_txt = str(
                reasons_map.get(cid)
                or reasons_map.get(cid.lower())
                or reasons_map.get(str(orig_idx + 1))
                or ""
            ).strip()[:120]
            updated = dict(slate[orig_idx])
            updated["adjudicator_rank"] = rank_pos
            if reason_txt:
                updated["adjudicator_reason"] = reason_txt
            reordered.append(updated)
            ep_f, ep_l, co_f, co_l = _finding_key(updated)
            top_picks.append({
                "rank": rank_pos,
                "from_index": orig_idx,
                "id": cid,
                "entry": f"{ep_f}:{ep_l}",
                "sink": f"{co_f}:{co_l}",
                "reason": reason_txt,
            })

        for idx, item in enumerate(slate):
            if idx not in seen_idx:
                reordered.append(item)
        reordered.extend(tail)

        old_top5 = [_finding_key(it) for it in items[:5]]
        new_top5 = [_finding_key(it) for it in reordered[:5]]
        base_telemetry.update({
            "status": "ok",
            "selected_top_k": len(chosen_indices),
            "changed_top5": old_top5 != new_top5,
            "top_picks": top_picks,
            "elapsed_seconds": round(time.perf_counter() - started, 3),
        })
        return AdjudicationResult(
            findings=reordered,
            telemetry=base_telemetry,
            usage_records=usage_records,
            provider_attempt_records=attempt_records,
        )


__all__ = [
    "LISTWISE_ADJUDICATOR_SCHEMA",
    "AdjudicationResult",
    "ListwiseEvidenceAdjudicator",
]
