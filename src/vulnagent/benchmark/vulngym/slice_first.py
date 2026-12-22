"""Slice-First deterministic audit packet builder for VulnGym.

This module is the thin bridge between the Stage 1 deterministic kernels
(``auth_matrix_analyzer``, ``repo_slice_engine``, ``config_surface_analyzer``)
and the interactive/batch localizer.  It performs no model calls: it builds a
bounded audit bundle, renders a compact prompt brief, and turns packet
locations into provable ``(entry_point, critical_operation)`` seeds.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
import time
from typing import Any, Mapping

from vulnagent.research.auth_matrix_analyzer import AuthMatrixAnalyzer
from vulnagent.research.config_surface_analyzer import ConfigSurfaceAnalyzer
from vulnagent.research.program_graph import (
    PRODUCTION_FILTER_VERSION,
    build_program_graph,
    is_non_production_path,
)
from vulnagent.research.repo_slice_engine import InterprocSliceEngine

__all__ = [
    "build_audit_bundle",
    "format_packet_brief",
    "packet_guard_context",
    "packet_seed_candidates",
    "review_audit_bundle_with_llm",
    "validate_pair_on_disk",
]

_SCHEMA = "vulngym-slice-first/1"


def build_audit_bundle(
    source_root: str | Path,
    *,
    max_files: int = 800,
    max_hops: int = 3,
    top_auth: int = 20,
    top_slices: int = 25,
    top_config: int = 5,
) -> dict[str, Any]:
    """Run the three deterministic surfaces and return a compact audit bundle.

    Default ``max_files=800`` with ``prioritize_core=True`` scans production
    source roots first so the bounded file budget covers route/handler code
    before auxiliary directories.  ``program_graph`` is returned as a reuse
    reference for the in-memory L3 trace; callers must not JSON-serialize it.
    """
    root = Path(source_root).resolve()
    started = time.perf_counter()
    graph = build_program_graph(
        root, max_files=max_files, prioritize_core=True)
    graph_seconds = round(time.perf_counter() - started, 3)
    auth_started = time.perf_counter()
    auth_matrix = AuthMatrixAnalyzer(graph).analyze(top_n=top_auth)
    auth_seconds = round(time.perf_counter() - auth_started, 3)
    slice_started = time.perf_counter()
    slice_report = InterprocSliceEngine(graph, max_hops=max_hops).analyze(top_n=top_slices)
    slice_seconds = round(time.perf_counter() - slice_started, 3)
    config_started = time.perf_counter()
    config_report = ConfigSurfaceAnalyzer(root).analyze(top_n=top_config)
    config_seconds = round(time.perf_counter() - config_started, 3)
    elapsed = round(time.perf_counter() - started, 3)
    bundle = {
        "schema": _SCHEMA,
        "root": str(root),
        "auth_gaps": [packet.as_dict() for packet in auth_matrix.gaps],
        "slices": [packet.as_dict() for packet in slice_report.packets],
        "configs": [packet.as_dict() for packet in config_report.packets],
        "summary": {
            "scan_filter": PRODUCTION_FILTER_VERSION,
            "files_indexed": len(graph.files_indexed),
            "routes": len(graph.routes),
            "public_apis": len(graph.public_apis),
            "symbols": len(graph.symbols()),
            "auth_gaps": len(auth_matrix.gaps),
            "auth_gap_packets_total": len(auth_matrix.gaps),
            "auth_gap_packets_emitted": min(top_auth, len(auth_matrix.gaps)),
            "auth_gap_cwes": _count_cwes(packet.cwe_guess for packet in auth_matrix.gaps),
            "slices": len(slice_report.packets),
            "slice_packets_total": len(slice_report.packets),
            "slice_packets_emitted": min(top_slices, len(slice_report.packets)),
            "slice_sinks": _count_cwes(packet.sink_kind for packet in slice_report.packets),
            "configs": len(config_report.packets),
            "config_packets_total": len(config_report.packets),
            "config_packets_emitted": min(top_config, len(config_report.packets)),
            "config_kinds": _count_kinds(config_report.packets),
            "config_files_scanned": config_report.scanned_files,
            "workflow_files": config_report.workflow_files,
            "slice_entries_scanned": slice_report.entries_scanned,
            "scan_seconds": elapsed,
            "scan_timings_seconds": {
                "program_graph": graph_seconds,
                "auth_matrix": auth_seconds,
                "slice_engine": slice_seconds,
                "config_surface": config_seconds,
            },
        },
        # Non-serialized reuse handle; JSON/report projections read summary only.
        "program_graph": graph,
    }
    return bundle


def _count_cwes(values: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        key = str(value or "")
        if not key:
            continue
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def _count_kinds(packets: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for packet in packets:
        if isinstance(packet, Mapping):
            key = str(packet.get("kind") or "")
        else:
            key = str(getattr(packet, "kind", "") or "")
        if key:
            out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def _first_line(text: str, limit: int = 150) -> str:
    for line in str(text or "").splitlines():
        cleaned = " ".join(line.strip().split())
        if cleaned:
            return cleaned[:limit]
    return ""


def packet_guard_context(packet: Mapping[str, Any], kind: str) -> str:
    """Compact on-disk context for Skeptic arbitration (no model prose)."""
    if kind == "auth_gap":
        route = packet.get("route") or {}
        ref = packet.get("sibling_reference") or {}
        ref_route = ref.get("route") or {}
        parts = [
            f"auth_packet cwe={packet.get('cwe_guess')}",
            f"route={route.get('method')} {route.get('path')} @ {route.get('file')}:{route.get('line')}",
            f"has_auth={packet.get('has_auth')} has_role={packet.get('has_role_check')} "
            f"has_ownership={packet.get('has_ownership_check')} "
            f"requires_ownership={packet.get('requires_ownership')}",
            f"missing_auth={packet.get('missing_auth')} missing_ownership={packet.get('missing_ownership')}",
        ]
        if ref_route:
            parts.append(
                "sibling_ref="
                f"{ref_route.get('method')} {ref_route.get('path')} @ "
                f"{ref_route.get('file')}:{ref_route.get('line')} "
                f"has_auth={ref.get('has_auth')} has_ownership={ref.get('has_ownership_check')}"
            )
            if ref.get("ownership_signals"):
                parts.append("sibling_ownership_signals=" + ",".join(
                    str(item) for item in ref.get("ownership_signals", [])[:4]))
            snippet_line = _first_line(str(ref.get("snippet") or ""), 140)
            if snippet_line:
                parts.append("sibling_code=" + snippet_line)
        return " | ".join(parts)[:900]
    if kind == "slice":
        guards = packet.get("guards") or []
        guard_text = ",".join(str(item.get("pattern") or "") for item in guards[:4]) or "none"
        path = " -> ".join(str(item) for item in (packet.get("call_path") or [])[:6])
        return (
            f"slice_packet cwe={packet.get('cwe_guess')} sink_kind={packet.get('sink_kind')} "
            f"unguarded={packet.get('unguarded')} guards={guard_text} "
            f"path={path} sink={packet.get('sink_symbol')}@"
            f"{packet.get('sink_file')}:{packet.get('sink_line')}"
        )[:900]
    return (
        f"config_packet kind={packet.get('kind')} rule={packet.get('rule')} "
        f"cwe={packet.get('cwe_guess')} @ {packet.get('file')}:{packet.get('line')} "
        f"evidence={_first_line(str(packet.get('evidence') or ''), 180)}"
    )[:900]


def format_packet_brief(
    bundle: Mapping[str, Any] | None,
    *,
    max_auth: int = 20,
    max_slices: int = 25,
    max_configs: int = 5,
    max_chars: int | None = None,
) -> str:
    """Render the deterministic packet inventory into the explorer prompt.

    By default every packet in each bounded category is emitted (no global
    7,000-character cliff that silently drops trailing categories).  An
    explicit ``max_chars`` remains available for callers that need a hard
    budget; the header records total/emitted counts for each category.
    """
    if not isinstance(bundle, Mapping):
        return ""
    all_auth = list(bundle.get("auth_gaps") or [])
    all_slices = list(bundle.get("slices") or [])
    all_configs = list(bundle.get("configs") or [])
    auth_gaps = all_auth[:max_auth]
    slices = all_slices[:max_slices]
    configs = all_configs[:max_configs]
    summary = bundle.get("summary") if isinstance(bundle.get("summary"), Mapping) else {}
    auth_total = int(summary.get("auth_gap_packets_total", len(all_auth)) or 0)
    slice_total = int(summary.get("slice_packets_total", len(all_slices)) or 0)
    config_total = int(summary.get("config_packets_total", len(all_configs)) or 0)
    lines: list[str] = [
        "Deterministic Slice-First audit packets (0-token static facts; "
        "verify exact 1-based lines with code.read_lines/read_symbol):",
        f"PACKET INVENTORY auth_gaps={len(auth_gaps)}/{auth_total} "
        f"slices={len(slices)}/{slice_total} configs={len(configs)}/{config_total}",
    ]
    if auth_gaps:
        lines.append(
            f"AUTH GAP PACKETS ({len(auth_gaps)}/{auth_total} emitted; ranked; "
            "compare with protected sibling):")
        for packet in auth_gaps:
            route = packet.get("route") or {}
            lines.append(
                f"- [{packet.get('cwe_guess')} score={packet.get('score')}] "
                f"{route.get('method')} {route.get('path')} @ {route.get('file')}:"
                f"{route.get('line')} handler_line={packet.get('handler_line')} "
                f"missing_auth={packet.get('missing_auth')} "
                f"missing_ownership={packet.get('missing_ownership')} "
                f"siblings={packet.get('sibling_count')} "
                f"auth_cov={packet.get('sibling_auth_coverage')} "
                f"reason={str(packet.get('reason') or '')[:120]}"
            )
    if slices:
        lines.append(
            f"INTERPROCEDURAL SLICE PACKETS ({len(slices)}/{slice_total} emitted; "
            "entry -> sink, <=3 hops):")
        for packet in slices:
            lines.append(
                f"- [{packet.get('sink_kind')} {packet.get('cwe_guess')} "
                f"score={packet.get('score')} unguarded={packet.get('unguarded')}] "
                f"{packet.get('entry_label')} @ {packet.get('entry_file')}:"
                f"{packet.get('entry_line')} -> {packet.get('sink_symbol')} @ "
                f"{packet.get('sink_file')}:{packet.get('sink_line')} "
                f"hops={packet.get('hop_count')}"
            )
    if configs:
        lines.append(
            f"CONFIG / TRUST-BOUNDARY PACKETS ({len(configs)}/{config_total} emitted):")
        for packet in configs:
            lines.append(
                f"- [{packet.get('kind')} {packet.get('cwe_guess')}] "
                f"{packet.get('file')}:{packet.get('line')} "
                f"{str(packet.get('title') or '')[:100]} "
                f"({str(packet.get('reason') or '')[:100]})"
            )
    text = "\n".join(lines)
    if max_chars is not None and len(text) > max_chars:
        text = text[:max_chars].rstrip() + "\n- [packet brief truncated]"
    return text


def _file_has_line(root: Path, rel: str, line: int) -> bool:
    if not rel or int(line) < 1:
        return False
    path = (root / rel).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return False
    try:
        with path.open("rb") as handle:
            count = 0
            for _ in handle:
                count += 1
                if count >= int(line):
                    return True
    except OSError:
        return False
    return False


def packet_seed_candidates(
    bundle: Mapping[str, Any] | None,
    source_root: str | Path,
    public: Mapping[str, Any],
    *,
    max_auth: int = 12,
    max_slices: int = 12,
    max_configs: int = 5,
    max_seeds: int = 24,
) -> list[dict[str, Any]]:
    """Convert top packet locations into disk-validated candidate seeds."""
    if not isinstance(bundle, Mapping):
        return []
    root = Path(source_root).resolve()
    seeds: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()

    def _add(
        *,
        kind: str,
        packet: Mapping[str, Any],
        ep_file: str,
        ep_line: int,
        co_file: str,
        co_line: int,
        note: str,
    ) -> None:
        if len(seeds) >= max_seeds:
            return
        ep_file = str(ep_file or "").replace("\\", "/")
        co_file = str(co_file or "").replace("\\", "/")
        ep_line = int(ep_line or 0)
        co_line = int(co_line or 0)
        if not _file_has_line(root, ep_file, ep_line):
            return
        if not _file_has_line(root, co_file, co_line):
            return
        key = (ep_file, ep_line, co_file, co_line)
        if key in seen:
            return
        seen.add(key)
        seeds.append({
            "repo_url": public.get("repo_url", ""),
            "commit": public.get("commit", ""),
            "origin": "interactive_code_browser:slice_first_packet",
            "note": note[:160],
            "entry_point": {"file": ep_file, "line": ep_line},
            "critical_operation": {"file": co_file, "line": co_line},
            "guard_context": packet_guard_context(packet, kind),
            "packet_kind": kind,
            "packet_id": str(packet.get("packet_id") or ""),
            "packet_score": float(packet.get("score") or 0.0),
        })

    for packet in list(bundle.get("auth_gaps") or [])[:max_auth]:
        route = packet.get("route") or {}
        ep_file = str(route.get("file") or "")
        ep_line = int(route.get("line") or 0)
        co_file = ep_file
        co_line = int(packet.get("handler_line") or ep_line)
        note = (
            f"{packet.get('cwe_guess')} {route.get('method')} {route.get('path')} "
            f"missing_auth={packet.get('missing_auth')} "
            f"missing_ownership={packet.get('missing_ownership')}"
        )
        _add(kind="auth_gap", packet=packet, ep_file=ep_file, ep_line=ep_line,
             co_file=co_file, co_line=co_line, note=note)
    for packet in list(bundle.get("slices") or [])[:max_slices]:
        ep_file = str(packet.get("entry_file") or "")
        ep_line = int(packet.get("entry_line") or 0)
        co_file = str(packet.get("sink_file") or ep_file)
        co_line = int(packet.get("sink_line") or 0)
        note = (
            f"{packet.get('cwe_guess')} slice -> {packet.get('sink_symbol')} "
            f"hops={packet.get('hop_count')} unguarded={packet.get('unguarded')}"
        )
        _add(kind="slice", packet=packet, ep_file=ep_file, ep_line=ep_line,
             co_file=co_file, co_line=co_line, note=note)
    for packet in list(bundle.get("configs") or [])[:max_configs]:
        file = str(packet.get("file") or "")
        line = int(packet.get("line") or 0)
        note = f"{packet.get('kind')} {packet.get('rule')} {packet.get('cwe_guess')}"
        _add(kind="config", packet=packet, ep_file=file, ep_line=line,
             co_file=file, co_line=line, note=note)
    return seeds


def validate_pair_on_disk(
    source_root: str | Path,
    entry_file: str,
    entry_line: int,
    sink_file: str,
    sink_line: int,
) -> bool:
    """Return True iff both locations exist on disk in non-test production code."""
    root = Path(source_root).resolve()
    ep = str(entry_file or "").replace("\\", "/").lstrip("./")
    co = str(sink_file or "").replace("\\", "/").lstrip("./")
    if not ep or not co:
        return False
    if is_non_production_path(ep) or is_non_production_path(co):
        return False
    return _file_has_line(root, ep, int(entry_line or 0)) and _file_has_line(
        root, co, int(sink_line or 0))


def _packet_review_entries(bundle: Mapping[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for kind, key in (("auth_gap", "auth_gaps"), ("slice", "slices"), ("config", "configs")):
        for idx, packet in enumerate(list(bundle.get(key) or [])):
            if not isinstance(packet, Mapping):
                continue
            pid = str(packet.get("packet_id") or f"{kind}:{idx}")
            if kind == "auth_gap":
                route = packet.get("route") or {}
                ep_file = str(route.get("file") or "")
                ep_line = int(route.get("line") or 0)
                co_file = ep_file
                co_line = int(packet.get("handler_line") or ep_line or 0)
                summary = (
                    f"{packet.get('cwe_guess')} {route.get('method')} {route.get('path')} "
                    f"missing_auth={packet.get('missing_auth')} "
                    f"missing_ownership={packet.get('missing_ownership')} "
                    f"reason={str(packet.get('reason') or '')[:140]}"
                )
            elif kind == "slice":
                ep_file = str(packet.get("entry_file") or "")
                ep_line = int(packet.get("entry_line") or 0)
                co_file = str(packet.get("sink_file") or ep_file)
                co_line = int(packet.get("sink_line") or 0)
                summary = (
                    f"{packet.get('cwe_guess')} {packet.get('sink_kind')} "
                    f"unguarded={packet.get('unguarded')} "
                    f"entry={packet.get('entry_label')} sink={packet.get('sink_symbol')} "
                    f"hops={packet.get('hop_count')}"
                )
            else:
                ep_file = str(packet.get("file") or "")
                ep_line = int(packet.get("line") or 0)
                co_file = ep_file
                co_line = ep_line
                summary = (
                    f"{packet.get('kind')} rule={packet.get('rule')} "
                    f"{packet.get('cwe_guess')} {str(packet.get('title') or '')[:120]}"
                )
            entries.append({
                "packet_id": pid,
                "kind": kind,
                "packet": packet,
                "entry_file": ep_file,
                "entry_line": ep_line,
                "sink_file": co_file,
                "sink_line": co_line,
                "score": float(packet.get("score") or 0.0),
                "summary": summary,
                "guard_context": packet_guard_context(packet, kind),
            })
    return entries


def _compact_window(
    root: Path, rel: str, line: int, *, radius: int = 4, max_chars: int = 440,
) -> str:
    if not rel or int(line) < 1:
        return ""
    path = (root / rel).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    start = max(1, int(line) - radius)
    end = min(len(lines), int(line) + radius)
    chunks = [f"{idx}: {lines[idx - 1][:220]}" for idx in range(start, end + 1)]
    return "\n".join(chunks)[:max_chars]


def _build_slice_review_prompt(
    source_root: Path,
    entries: list[dict[str, Any]],
    public: Mapping[str, Any],
) -> str:
    lines = [
        "Defensive static review of deterministic audit packets. Decide for each "
        "packet whether it is a real, reachable vulnerability in production code. "
        "Do not invent files or lines; a false positive is preferable to an "
        "ungrounded claim. Check auth/ownership guards and sibling-route parallels.",
        f"Advisory: {str(public.get('vuln_title') or '')[:180]}",
        f"Category: {public.get('vuln_category_l1', '')}/{public.get('vuln_category_l2', '')}",
        "Return ONLY a JSON array; one object per packet:",
        '[{"packet_id":"...","vulnerable":true,"entry_file":"rel/path","entry_line":1,'
        '"sink_file":"rel/path","sink_line":2,"cwe":"CWE-862","confidence":0.0,'
        '"reason":"<=160 chars"}]',
    ]
    for entry in entries:
        packet = entry["packet"]
        lines.append(f"\nPACKET {entry['packet_id']} kind={entry['kind']} score={entry['score']}")
        lines.append(f"summary: {entry['summary']}")
        lines.append(f"location: {entry['entry_file']}:{entry['entry_line']} -> "
                     f"{entry['sink_file']}:{entry['sink_line']}")
        lines.append(f"guard_context: {entry['guard_context']}")
        if entry["kind"] == "auth_gap":
            ref = packet.get("sibling_reference") or {}
            if ref:
                lines.append(
                    "sibling_auth_comparison: "
                    f"route={ref.get('route')} has_auth={ref.get('has_auth')} "
                    f"has_ownership={ref.get('has_ownership_check')} "
                    f"signals={list(ref.get('ownership_signals') or [])[:4]}")
        if entry["kind"] == "slice":
            lines.append(
                "call_path: " + " -> ".join(
                    str(item) for item in (packet.get("call_path") or [])[:6]))
            lines.append("guards: " + json.dumps(
                list(packet.get("guards") or [])[:4], ensure_ascii=False, default=str)[:400])
        window_files = list(dict.fromkeys(
            item for item in (entry["entry_file"], entry["sink_file"]) if item))
        for rel in window_files[:2]:
            target_line = entry["entry_line"] if rel == entry["entry_file"] else entry["sink_line"]
            window = _compact_window(source_root, rel, target_line)
            if window:
                lines.append(f"source_window {rel}:{target_line}\n{window}")
    return "\n".join(lines)


def _parse_review_array(text: str) -> list[dict[str, Any]] | None:
    raw = str(text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    candidates = [raw]
    start, end = raw.find("["), raw.rfind("]")
    if start >= 0 and end > start:
        candidates.append(raw[start:end + 1])
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except (TypeError, ValueError):
            continue
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
        if isinstance(value, dict) and isinstance(value.get("findings"), list):
            return [item for item in value["findings"] if isinstance(item, dict)]
    return None


async def review_audit_bundle_with_llm(
    bundle: Mapping[str, Any] | None,
    source_root: str | Path,
    llm: Any,
    public: Mapping[str, Any],
    *,
    max_auth: int = 12,
    max_slices: int = 15,
    max_configs: int = 3,
    batch_size: int = 7,
    max_tokens: int = 1800,
    reasoning_effort: str = "off",
) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any]]:
    """Deep-review the top bounded packets with one fast LLM per small batch.

    Only disk-validated, non-test, structured ``vulnerable=true`` answers become
    findings.  Paid-call policy/budget refusals propagate; ordinary transport or
    parse failures are reported in telemetry rather than silently converted to
    findings.
    """
    telemetry: dict[str, Any] = {
        "enabled": bool(llm is not None and isinstance(bundle, Mapping)),
        "status": "disabled",
        "packets_total": 0,
        "packets_selected": 0,
        "auth_selected": 0,
        "slice_selected": 0,
        "config_selected": 0,
        "batches": 0,
        "llm_calls": 0,
        "metered_calls": 0,
        "vulnerable_reported": 0,
        "findings": 0,
        "rejected_disk_mismatch": 0,
        "rejected_non_production": 0,
        "parse_failures": 0,
        "usage_records": 0,
        "errors": [],
    }
    usage_records: list[Any] = []
    if llm is None or not isinstance(bundle, Mapping):
        return [], telemetry, usage_records
    root = Path(source_root).resolve()
    all_entries = _packet_review_entries(bundle)
    selected = [
        *all_entries[:0],
    ]
    auth_entries = [e for e in all_entries if e["kind"] == "auth_gap"][:max(0, max_auth)]
    slice_entries = [e for e in all_entries if e["kind"] == "slice"][:max(0, max_slices)]
    config_entries = [e for e in all_entries if e["kind"] == "config"][:max(0, max_configs)]
    selected = [*auth_entries, *slice_entries, *config_entries]
    telemetry.update({
        "status": "ready",
        "packets_total": len(all_entries),
        "packets_selected": len(selected),
        "auth_selected": len(auth_entries),
        "slice_selected": len(slice_entries),
        "config_selected": len(config_entries),
        "reviewed_packet_ids": [entry["packet_id"] for entry in selected],
    })
    if not selected:
        return [], telemetry, usage_records

    by_id = {entry["packet_id"]: entry for entry in selected}
    size = max(1, int(batch_size))
    batches = [selected[idx:idx + size] for idx in range(0, len(selected), size)]
    findings: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, int, str, int]] = set()
    from vulnagent.llm.refusals import is_refusal

    semaphore = asyncio.Semaphore(2)

    async def _review_batch(batch: list[dict[str, Any]]) -> tuple[str, Any]:
        prompt = _build_slice_review_prompt(root, batch, public)
        async with semaphore:
            if callable(getattr(llm, "generate_with_usage", None)):
                try:
                    response = await llm.generate_with_usage(
                        prompt,
                        max_tokens=int(max_tokens),
                        temperature=0.0,
                        reasoning_effort=reasoning_effort,
                    )
                except TypeError:
                    response = await llm.generate_with_usage(prompt)
                return "response", response
            response = await llm.generate(
                prompt,
                max_tokens=int(max_tokens),
                temperature=0.0,
                reasoning_effort=reasoning_effort,
            )
            return "response", response

    async def _safe_review_batch(batch: list[dict[str, Any]]) -> tuple[str, Any]:
        try:
            return await _review_batch(batch)
        except Exception as exc:  # noqa: BLE001 - refusals propagate; other errors recorded
            if is_refusal(exc):
                raise
            return "error", f"{type(exc).__name__}: {exc}"[:240]

    results = await asyncio.gather(*[_safe_review_batch(batch) for batch in batches])
    for status, outcome in results:
        if status == "error":
            telemetry["errors"].append(str(outcome))
            continue
        response = outcome
        usage = getattr(response, "usage", None)
        if usage is not None and hasattr(usage, "total_tokens"):
            usage_records.append(usage)
        text = str(getattr(response, "text", response) or "")
        telemetry["llm_calls"] += 1
        telemetry["batches"] += 1
        parsed = _parse_review_array(text)
        if parsed is None:
            telemetry["parse_failures"] += 1
            continue
        for item in parsed:
            pid = str(item.get("packet_id") or "")
            entry = by_id.get(pid)
            if entry is None:
                continue
            vulnerable = item.get("vulnerable")
            if str(vulnerable).strip().lower() not in {"1", "true", "yes"}:
                continue
            telemetry["vulnerable_reported"] += 1
            ep_file = str(item.get("entry_file") or entry["entry_file"]).replace("\\", "/").lstrip("./")
            co_file = str(item.get("sink_file") or entry["sink_file"]).replace("\\", "/").lstrip("./")
            try:
                ep_line = int(item.get("entry_line") or entry["entry_line"])
                co_line = int(item.get("sink_line") or entry["sink_line"])
            except (TypeError, ValueError):
                telemetry["rejected_disk_mismatch"] += 1
                continue
            if is_non_production_path(ep_file) or is_non_production_path(co_file):
                telemetry["rejected_non_production"] += 1
                continue
            if not validate_pair_on_disk(root, ep_file, ep_line, co_file, co_line):
                telemetry["rejected_disk_mismatch"] += 1
                continue
            pair = (ep_file, ep_line, co_file, co_line)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            guard_context = entry["guard_context"]
            cwe = str(item.get("cwe") or entry["packet"].get("cwe_guess") or "")
            note = str(item.get("reason") or "").strip()[:160] or entry["summary"][:160]
            try:
                confidence = float(item.get("confidence", 0.7))
            except (TypeError, ValueError):
                confidence = 0.7
            findings.append({
                "repo_url": public.get("repo_url", ""),
                "commit": public.get("commit", ""),
                "origin": "interactive_code_browser:slice_first_reviewed",
                "note": note,
                "entry_point": {"file": ep_file, "line": ep_line},
                "critical_operation": {"file": co_file, "line": co_line},
                "cwe": cwe,
                "confidence": max(0.0, min(1.0, confidence)),
                "guard_context": guard_context,
                "l3_guard_context": guard_context,
                "packet_kind": entry["kind"],
                "packet_id": pid,
                "packet_score": entry["score"],
                "reviewed": True,
            })
    telemetry["findings"] = len(findings)
    telemetry["usage_records"] = len(usage_records)
    telemetry["metered_calls"] = sum(
        1 for usage in usage_records if bool(getattr(usage, "available", False)))
    telemetry["status"] = "reviewed" if telemetry["llm_calls"] else "unavailable"
    return findings, telemetry, usage_records