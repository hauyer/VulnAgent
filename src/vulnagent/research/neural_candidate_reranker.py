"""Source-snippet cross-encoder reranker for localisation candidates.

The Stage-3 linear reranker saw 11 tabular features. That cannot tell
``validate_path(user_input)`` from ``fs.writeFile(user_input)`` — both look like
"file I/O near a boundary". A cross-encoder reads the actual source window and
scores it against the public advisory, which is the dimension the table model
was missing.

Guardrails:

* it **only reorders** — no candidate is added or removed, and no vulnerability
  status is touched;
* fusion is deterministic RRF over the neural rank and the existing heuristic
  rank, with the neural signal weighted 1.4x (bounded, not a free parameter
  tuned on the evaluation set);
* if the gateway is unavailable the original order is returned unchanged and
  the failure reason is recorded in telemetry.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from vulnagent.llm.retrieval_client import NeuralRetrievalClient, RetrievalError
from vulnagent.research.code_browser import WorkspaceCodeBrowser

LOGGER = logging.getLogger(__name__)

RERANK_SCHEMA = "neural-candidate-rerank/1"
WINDOW = 10
MAX_CARD_CHARS = 1500
MAX_CANDIDATES = 30
NEURAL_WEIGHT = 1.4
HEURISTIC_WEIGHT = 1.0
RRF_K = 60.0


@dataclass(frozen=True)
class CandidateCard:
    """Evidence card for one ``(entry, sink)`` candidate."""

    index: int
    key: tuple[str, int, str, int]
    text: str


def source_window(
    browser: WorkspaceCodeBrowser,
    relpath: str,
    line: int,
    *,
    window: int = WINDOW,
    max_lines: int = 40,
) -> str:
    """Read ``line ± window`` with line numbers; empty string on any miss."""
    if not relpath or line < 1:
        return ""
    start = max(1, int(line) - window)
    end = max(start, int(line) + window)
    try:
        payload = browser.read_lines(relpath, start_line=start, end_line=end)
    except Exception:  # noqa: BLE001 - a card without evidence is still a card
        return ""
    if payload.get("error"):
        return ""
    content = str(payload.get("content") or "")
    lines = content.splitlines()[:max_lines]
    return "\n".join(lines)


def build_card_text(
    *,
    entry_file: str,
    entry_line: int,
    sink_file: str,
    sink_line: int,
    origin: str,
    entry_window: str,
    sink_window: str,
    route_slice: str = "",
    guard_summary: str = "",
    max_chars: int = MAX_CARD_CHARS,
) -> str:
    """Assemble one bounded evidence card from real disk windows."""
    parts = [
        f"CANDIDATE {entry_file}:{entry_line} -> {sink_file}:{sink_line}",
        f"origin={origin or 'unknown'}",
    ]
    if route_slice:
        parts.append(f"route_slice={route_slice[:200]}")
    if guard_summary:
        parts.append(f"guards={guard_summary[:200]}")
    if entry_window:
        parts.append(f"ENTRY ({entry_file}):\n{entry_window}")
    if sink_window and (sink_file, sink_line) != (entry_file, entry_line):
        parts.append(f"SINK ({sink_file}):\n{sink_window}")
    text = "\n".join(parts)
    return text[:max_chars]


class NeuralCandidateReranker:
    """Cross-encoder ordering for a bounded candidate pool."""

    version = "bge-reranker-v2-m3/source-card-v1"

    def __init__(
        self,
        client: NeuralRetrievalClient,
        source_root: str | Path,
        *,
        browser: WorkspaceCodeBrowser | None = None,
        max_candidates: int = MAX_CANDIDATES,
        window: int = WINDOW,
    ) -> None:
        self.client = client
        self.source_root = Path(source_root).resolve()
        self.browser = browser or WorkspaceCodeBrowser(self.source_root)
        self.max_candidates = max(1, int(max_candidates))
        self.window = max(2, int(window))
        self.last_telemetry: dict[str, Any] = {}

    # ------------------------------------------------------------------ cards
    def build_cards(
        self,
        records: Sequence[dict[str, Any]],
        *,
        guard_summary: dict[str, Any] | None = None,
    ) -> list[CandidateCard]:
        cards: list[CandidateCard] = []
        for index, rec in enumerate(records[: self.max_candidates]):
            key = tuple(rec.get("key") or ())  # type: ignore[arg-type]
            if len(key) != 4:
                continue
            entry_file, entry_line, sink_file, sink_line = key
            text = build_card_text(
                entry_file=str(entry_file),
                entry_line=int(entry_line),
                sink_file=str(sink_file),
                sink_line=int(sink_line),
                origin=str(rec.get("origin") or ""),
                entry_window=source_window(
                    self.browser, str(entry_file), int(entry_line), window=self.window),
                sink_window=source_window(
                    self.browser, str(sink_file), int(sink_line), window=self.window),
                route_slice=str(rec.get("sink_category") or ""),
                guard_summary=str(
                    (guard_summary or {}).get(str(entry_file), "")
                    if isinstance(guard_summary, dict) else ""
                ),
            )
            cards.append(CandidateCard(
                index=index,
                key=(str(entry_file), int(entry_line), str(sink_file), int(sink_line)),
                text=text,
            ))
        return cards

    def rerank_findings(
        self,
        findings: list[dict[str, Any]],
        query: str,
        *,
        guard_summary: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Reorder a validated ``{entry_point, critical_operation}`` list.

        Kept separate from :meth:`rerank` because the single-explorer path
        already emitted public finding dicts, while the dual path still holds
        internal records keyed by ``key``.
        """
        index_of: list[int] = []
        records: list[dict[str, Any]] = []
        for idx, item in enumerate(findings):
            ep = item.get("entry_point") or {}
            co = item.get("critical_operation") or {}
            records.append({
                "key": (
                    str(ep.get("file") or ""),
                    int(ep.get("line") or 0),
                    str(co.get("file") or ""),
                    int(co.get("line") or 0),
                ),
                "origin": str(item.get("origin") or ""),
                "_finding_index": idx,
            })
            index_of.append(idx)
        ordered, telemetry = self.rerank(records, query, guard_summary=guard_summary)
        self.last_telemetry = telemetry
        if telemetry.get("status") != "ok":
            return list(findings)
        return [findings[int(rec["_finding_index"])] for rec in ordered]

    # ----------------------------------------------------------------- rerank
    def rerank(
        self,
        records: list[dict[str, Any]],
        query: str,
        *,
        guard_summary: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Return a reordered copy (lossless) plus telemetry."""
        telemetry: dict[str, Any] = {
            "schema": RERANK_SCHEMA,
            "enabled": True,
            "version": self.version,
            "status": "ok",
            "candidates": len(records),
            "scored": 0,
            "reordered": 0,
            "seconds": 0.0,
        }
        if len(records) < 2 or not str(query or "").strip():
            telemetry["status"] = "skipped"
            telemetry["reason"] = "too_few_candidates" if len(records) < 2 else "empty_query"
            return list(records), telemetry
        cards = self.build_cards(records, guard_summary=guard_summary)
        if not cards:
            telemetry["status"] = "skipped"
            telemetry["reason"] = "no_usable_cards"
            return list(records), telemetry
        began = time.perf_counter()
        try:
            order = self.client.rerank(query, [card.text for card in cards])
        except RetrievalError as exc:
            telemetry["status"] = "unavailable"
            telemetry["reason"] = exc.reason
            telemetry["seconds"] = round(time.perf_counter() - began, 3)
            return list(records), telemetry
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            telemetry["status"] = "unavailable"
            telemetry["reason"] = type(exc).__name__
            telemetry["seconds"] = round(time.perf_counter() - began, 3)
            return list(records), telemetry
        telemetry["seconds"] = round(time.perf_counter() - began, 3)

        # Neural score per original candidate index.
        score_by_index = {idx: float(score) for idx, score in order}
        neural_rank: dict[int, int] = {
            idx: rank for rank, idx in enumerate(score_by_index)
        }
        heuristic_rank = {idx: idx for idx in range(len(cards))}
        fused: list[tuple[float, int]] = []
        for idx in range(len(cards)):
            n_rank = neural_rank.get(idx, len(cards))
            h_rank = heuristic_rank[idx]
            value = (
                NEURAL_WEIGHT / (RRF_K + n_rank)
                + HEURISTIC_WEIGHT / (RRF_K + h_rank)
            )
            fused.append((value, idx))
        fused.sort(key=lambda item: (-item[0], item[1]))
        reordered: list[dict[str, Any]] = []
        for _, idx in fused:
            rec = dict(records[idx])
            rec["neural_rerank_score"] = round(score_by_index.get(idx, 0.0), 6)
            rec["neural_rank"] = neural_rank.get(idx)
            rec["heuristic_rank"] = heuristic_rank[idx]
            reordered.append(rec)
        # Candidates beyond the cap keep their relative order at the tail.
        for rec in records[len(cards):]:
            tail = dict(rec)
            tail["neural_rerank_score"] = None
            tail["neural_rank"] = None
            tail["heuristic_rank"] = None
            reordered.append(tail)
        telemetry["scored"] = len(score_by_index)
        telemetry["reordered"] = sum(
            1 for new_pos, rec in enumerate(reordered[: len(cards)])
            if rec.get("heuristic_rank") != new_pos
        )
        scores = list(score_by_index.values())
        if scores:
            telemetry["score_min"] = round(min(scores), 6)
            telemetry["score_max"] = round(max(scores), 6)
            telemetry["score_distinct"] = len({round(value, 6) for value in scores})
        return reordered, telemetry


__all__ = [
    "CandidateCard",
    "NeuralCandidateReranker",
    "RERANK_SCHEMA",
    "build_card_text",
    "source_window",
]