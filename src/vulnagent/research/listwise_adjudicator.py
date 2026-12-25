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

LISTWISE_ADJUDICATOR_SCHEMA = "listwise-evidence-adjudicator/2"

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


_PRIORITY_ORIGINS = frozenset({"cross_wave_bridge", "callee_forward_hop1"})
_PRIMARY_ORIGINS = frozenset({
    "bottom_up_sink", "top_down_entry", "single_explorer", "dual_consensus",
    "ensemble_consensus", "slice_first_reviewed", "selective_deep_wave",
})


def _select_slate_indices(items: Sequence[dict[str, Any]], limit: int) -> list[int]:
    """Reserve adjudication slots for deep structural candidates, then fill by rank."""
    priority = [
        idx for idx, item in enumerate(items)
        if _short_origin(str(item.get("origin") or "")) in _PRIORITY_ORIGINS
    ]
    selected = priority[:limit]
    selected_set = set(selected)
    selected.extend(
        idx for idx in range(len(items))
        if idx not in selected_set and len(selected) < limit
    )
    return sorted(selected)


def _skeptic_verdict(item: Mapping[str, Any]) -> str:
    raw = item.get("skeptic_verdict")
    if isinstance(raw, Mapping):
        raw = raw.get("verdict")
    return str(raw or "").strip().lower()


def _is_primary_finding(item: Mapping[str, Any]) -> bool:
    if "is_primary" in item:
        return bool(item.get("is_primary"))
    return _short_origin(str(item.get("origin") or "")) in _PRIMARY_ORIGINS


def _has_call_chain_support(item: Mapping[str, Any]) -> bool:
    return any(bool(item.get(key)) for key in (
        "graph_supported", "call_chain_supported", "mitm_supported", "call_path",
    ))


def prune_adjudicated_findings(
    findings: Sequence[dict[str, Any]],
    adjudication: Any,
    *,
    max_keep: int = 12,
) -> list[dict[str, Any]]:
    """Conservatively prune adjudicated findings without mutating the input.

    Near-duplicate coordinates are always collapsed by highest adjudicator rank.
    Aggressive orphan/noise removal and the repository cap are enabled only when
    at least two primary, non-refuted high-tier findings have a disk-verified
    quote.  ``adjudication`` is accepted as the run-level audit context; the
    per-finding annotations are authoritative because they survive JSONL export.
    """
    del adjudication  # annotations on each finding are the durable evidence
    cap = max(1, int(max_keep))

    def rank_key(pair: tuple[int, dict[str, Any]]) -> tuple[int, int]:
        pos, item = pair
        raw_rank = item.get("adjudicator_rank")
        rank = int(raw_rank) if isinstance(raw_rank, int) and not isinstance(raw_rank, bool) else 10_000
        return rank, pos

    ordered = [item for _pos, item in sorted(enumerate(findings), key=rank_key)]
    deduplicated: list[dict[str, Any]] = []
    for item in ordered:
        ep_f, ep_l, co_f, co_l = _finding_key(item)
        duplicate = False
        for kept in deduplicated:
            k_ep_f, k_ep_l, k_co_f, k_co_l = _finding_key(kept)
            if (
                ep_f == k_ep_f and co_f == k_co_f
                and abs(ep_l - k_ep_l) <= 15
                and abs(co_l - k_co_l) <= 15
            ):
                duplicate = True
                break
        if not duplicate:
            deduplicated.append(item)

    trusted_high = sum(
        1 for item in deduplicated
        if str(item.get("adjudicator_tier") or "") == "high"
        and item.get("adjudicator_quote_valid") is True
        and _skeptic_verdict(item) != "refuted"
        and _is_primary_finding(item)
    )
    if trusted_high < 2:
        return deduplicated

    filtered: list[dict[str, Any]] = []
    for pos, item in enumerate(deduplicated):
        origin = _short_origin(str(item.get("origin") or ""))
        if origin == "enclosing_entry_anchor" and not _has_call_chain_support(item):
            continue
        if str(item.get("adjudicator_tier") or "") == "noise" and pos >= 5:
            continue
        filtered.append(item)
    return filtered[:cap]


class ListwiseEvidenceAdjudicator:
    """Evidence-grounded comparative Top-K adjudicator over disk-verified pairs."""

    def __init__(
        self,
        llm: Any,
        browser: Any,
        *,
        max_candidates: int = 36,
        top_k: int = 8,
        max_output_tokens: int = 1024,
        timeout_seconds: float = 90.0,
        snippet_radius: int = 3,
        anti_position_bias: bool = False,
    ) -> None:
        self.llm = llm
        self.browser = browser
        self.max_candidates = max(2, min(int(max_candidates), 40))
        self.top_k = max(1, min(int(top_k), self.max_candidates))
        self.max_output_tokens = max(256, min(int(max_output_tokens), 4096))
        self.timeout_seconds = max(5.0, float(timeout_seconds))
        self.snippet_radius = max(0, min(int(snippet_radius), 8))
        self.anti_position_bias = bool(anti_position_bias)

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
            compact_lines.append(f"{marker}{line_no_str.strip()}: {body_clean[:100]}")
        return " | ".join(compact_lines)[:420] or "(blank)"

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
            f"(from C1..C{len(slate)}), best first, with a brief reason (<=70 chars each). "
            "Optionally annotate evidence for any slate candidate using candidate_evidence; "
            "quoted_symbol must be copied verbatim from that candidate's EP_CODE or CO_CODE card:",
            '{"ranked_ids": ["C1", "C4", "C2"], '
            '"reasons": {"C1": "exact route handler -> unguarded sink"}, '
            '"candidate_evidence": {"C1": {"tier": "high", "quoted_symbol": "runTask"}, '
            '"C4": {"tier": "noise"}}}',
            "Rules: ONLY use IDs from the slate above; tier is high|medium|noise; "
            "no prose outside the JSON object.",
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

        slate_indices = _select_slate_indices(items, self.max_candidates)
        slate = [items[idx] for idx in slate_indices]
        priority_total = sum(
            1 for item in items
            if _short_origin(str(item.get("origin") or "")) in _PRIORITY_ORIGINS
        )
        base_telemetry.update({
            "candidates_evaluated": len(slate),
            "priority_candidates_total": priority_total,
            "priority_candidates_evaluated": sum(
                1 for item in slate
                if _short_origin(str(item.get("origin") or "")) in _PRIORITY_ORIGINS
            ),
            "priority_candidates_deferred": max(0, priority_total - len([
                item for item in slate
                if _short_origin(str(item.get("origin") or "")) in _PRIORITY_ORIGINS
            ])),
            "quoted_symbols_verified": 0,
            "quoted_symbols_rejected": 0,
            "high_tier_demoted": 0,
        })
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

        async def _call_model_once(prompt_text: str) -> str:
            gen_with_usage = getattr(self.llm, "generate_with_usage", None)
            if callable(gen_with_usage):
                try:
                    response = await asyncio.wait_for(
                        gen_with_usage(prompt_text, **call_kwargs),
                        timeout=self.timeout_seconds,
                    )
                except TypeError:
                    response = await asyncio.wait_for(
                        gen_with_usage(prompt_text),
                        timeout=self.timeout_seconds,
                    )
                usage = getattr(response, "usage", None)
                usage_records.append(
                    usage if isinstance(usage, LLMUsage) else LLMUsage()
                )
                attempt_records.append(
                    provider_attempt_dicts(getattr(response, "provider_attempts", ()))
                )
                return str(getattr(response, "text", "") or "")
            gen = getattr(self.llm, "generate", None)
            if not callable(gen):
                raise RuntimeError("no_llm_generate_method")
            try:
                raw_resp = await asyncio.wait_for(
                    gen(prompt_text, **call_kwargs),
                    timeout=self.timeout_seconds,
                )
            except TypeError:
                raw_resp = await asyncio.wait_for(
                    gen(prompt_text),
                    timeout=self.timeout_seconds,
                )
            usage = getattr(raw_resp, "usage", None)
            usage_records.append(
                usage if isinstance(usage, LLMUsage) else LLMUsage()
            )
            attempt_records.append(
                provider_attempt_dicts(getattr(raw_resp, "provider_attempts", ()))
            )
            return str(getattr(raw_resp, "text", raw_resp) or "")

        try:
            raw_text = await _call_model_once(prompt)
        except RuntimeError as exc:
            if str(exc) == "no_llm_generate_method":
                base_telemetry["status"] = "skipped_no_llm"
                base_telemetry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
                return AdjudicationResult(findings=items, telemetry=base_telemetry)
            raise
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
        evidence_raw = payload.get("candidate_evidence")
        if not isinstance(evidence_raw, Mapping):
            evidence_raw = payload.get("evidence")
        evidence_map = evidence_raw if isinstance(evidence_raw, Mapping) else {}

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

        base_telemetry["position_bias_passes"] = 1
        if self.anti_position_bias and len(slate) >= 2:
            rev_slate = list(reversed(slate))
            rev_prompt = self._build_prompt(
                title=title, category=category, slate=rev_slate,
            )
            rev_chosen_canonical: list[int] = []
            try:
                rev_raw = await _call_model_once(rev_prompt)
                rev_payload = _extract_json_payload(rev_raw)
                if isinstance(rev_payload, dict):
                    rev_ids = rev_payload.get("ranked_ids")
                    if not isinstance(rev_ids, list):
                        rev_ids = rev_payload.get("ranking") or rev_payload.get("top_ids") or []
                    rev_seen: set[int] = set()
                    n_slate = len(slate)
                    for raw_id in rev_ids:
                        if len(rev_chosen_canonical) >= self.top_k:
                            break
                        m = _CAND_ID_RE.fullmatch(str(raw_id or "").strip())
                        if not m:
                            continue
                        rev_pos = int(m.group(1)) - 1
                        if 0 <= rev_pos < n_slate:
                            canon_idx = n_slate - 1 - rev_pos
                            if canon_idx not in rev_seen:
                                rev_seen.add(canon_idx)
                                rev_chosen_canonical.append(canon_idx)
            except Exception as exc:  # noqa: BLE001 - refusals still re-raise
                if classify_refusal(exc) is not None:
                    raise
                base_telemetry["reverse_pass_error"] = type(exc).__name__
            if rev_chosen_canonical:
                # Dual-pass Reciprocal-Rank Fusion cancels positional order bias.
                fwd_pos = {idx: r for r, idx in enumerate(chosen_indices)}
                rev_pos = {idx: r for r, idx in enumerate(rev_chosen_canonical)}
                all_pool = list(dict.fromkeys([*chosen_indices, *rev_chosen_canonical]))
                unranked_pen = len(slate) + 2
                fused_scores = {
                    idx: (
                        1.0 / (fwd_pos.get(idx, unranked_pen) + 2.0)
                        + 1.0 / (rev_pos.get(idx, unranked_pen) + 2.0)
                    )
                    for idx in all_pool
                }
                chosen_indices = sorted(
                    all_pool,
                    key=lambda idx: (-fused_scores[idx], fwd_pos.get(idx, unranked_pen)),
                )[: self.top_k]
                seen_idx = set(chosen_indices)
                # Compute pairwise Kendall tau-a on union pool for auditability.
                concordant = 0
                discordant = 0
                for a_i in range(len(all_pool)):
                    for b_i in range(a_i + 1, len(all_pool)):
                        u, v = all_pool[a_i], all_pool[b_i]
                        df = fwd_pos.get(u, unranked_pen) - fwd_pos.get(v, unranked_pen)
                        dr = rev_pos.get(u, unranked_pen) - rev_pos.get(v, unranked_pen)
                        if df * dr > 0:
                            concordant += 1
                        elif df * dr < 0:
                            discordant += 1
                total_pairs = len(all_pool) * (len(all_pool) - 1) // 2
                base_telemetry["position_bias_passes"] = 2
                base_telemetry["forward_reverse_kendall_tau"] = (
                    round((concordant - discordant) / total_pairs, 4)
                    if total_pairs > 0 else 1.0
                )

        annotated_slate: list[dict[str, Any]] = []
        for slate_pos, item in enumerate(slate):
            cid = f"C{slate_pos + 1}"
            evidence = evidence_map.get(cid) or evidence_map.get(cid.lower()) or {}
            if not isinstance(evidence, Mapping):
                evidence = {}
            tier = str(evidence.get("tier") or "").strip().lower()
            if tier not in {"high", "medium", "noise"}:
                tier = ""
            quoted_symbol = str(evidence.get("quoted_symbol") or "").strip()[:240]
            ep_f, ep_l, co_f, co_l = _finding_key(item)
            ep_card = self._read_snippet(ep_f, ep_l)
            co_card = (
                ep_card if (ep_f == co_f and ep_l == co_l)
                else self._read_snippet(co_f, co_l)
            )
            quote_valid = bool(quoted_symbol) and (
                quoted_symbol in ep_card or quoted_symbol in co_card
            )
            updated = dict(item)
            if quoted_symbol:
                updated["adjudicator_quoted_symbol"] = quoted_symbol
                updated["adjudicator_quote_valid"] = quote_valid
                telemetry_key = "quoted_symbols_verified" if quote_valid else "quoted_symbols_rejected"
                base_telemetry[telemetry_key] += 1
            if tier == "high" and quoted_symbol and not quote_valid:
                tier = "medium"
                base_telemetry["high_tier_demoted"] += 1
            if tier:
                updated["adjudicator_tier"] = tier
            annotated_slate.append(updated)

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
            updated = dict(annotated_slate[orig_idx])
            updated["adjudicator_rank"] = rank_pos
            if reason_txt:
                updated["adjudicator_reason"] = reason_txt
            reordered.append(updated)
            ep_f, ep_l, co_f, co_l = _finding_key(updated)
            top_picks.append({
                "rank": rank_pos,
                "from_index": slate_indices[orig_idx],
                "id": cid,
                "tier": str(updated.get("adjudicator_tier") or ""),
                "quote_valid": updated.get("adjudicator_quote_valid"),
                "entry": f"{ep_f}:{ep_l}",
                "sink": f"{co_f}:{co_l}",
                "reason": reason_txt,
            })

        chosen_original_indices = {slate_indices[idx] for idx in seen_idx}
        slate_position_by_original = {
            original_idx: slate_pos for slate_pos, original_idx in enumerate(slate_indices)
        }
        for original_idx, item in enumerate(items):
            if original_idx in chosen_original_indices:
                continue
            slate_pos = slate_position_by_original.get(original_idx)
            reordered.append(
                annotated_slate[slate_pos] if slate_pos is not None else item
            )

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
    "prune_adjudicated_findings",
]
