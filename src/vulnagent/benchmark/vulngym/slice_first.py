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
from typing import Any, Mapping, Sequence

from vulnagent.llm.base import provider_attempt_dicts
from vulnagent.research.auth_matrix_analyzer import AuthMatrixAnalyzer
from vulnagent.research.business_logic_analyzer import BusinessLogicSliceAnalyzer
from vulnagent.research.config_surface_analyzer import ConfigSurfaceAnalyzer
from vulnagent.research.program_graph import (
    PRODUCTION_FILTER_VERSION,
    build_program_graph,
    extract_query_priority_terms,
    is_non_production_path,
)
from vulnagent.research.repo_slice_engine import InterprocSliceEngine

__all__ = [
    "advisory_relevance",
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
    top_logic: int = 44,
    query_text: str = "",
) -> dict[str, Any]:
    """Run the four deterministic surfaces and return a compact audit bundle.

    Default ``max_files=800`` with ``prioritize_core=True`` uses content-anchored
    and stratified file selection so bounded file budgets cover public-advisory
    subsystems and security boundaries instead of stopping alphabetically.
    ``program_graph`` is returned as a reuse reference for the in-memory L3
    trace; callers must not JSON-serialize it.
    """
    root = Path(source_root).resolve()
    started = time.perf_counter()
    priority_terms = extract_query_priority_terms(query_text) if query_text else ()
    graph = build_program_graph(
        root,
        max_files=max_files,
        prioritize_core=True,
        priority_terms=priority_terms,
        query_text=query_text,
    )
    graph_seconds = round(time.perf_counter() - started, 3)
    auth_started = time.perf_counter()
    auth_matrix = AuthMatrixAnalyzer(graph).analyze(top_n=top_auth)
    auth_seconds = round(time.perf_counter() - auth_started, 3)
    slice_started = time.perf_counter()
    slice_report = InterprocSliceEngine(
        graph, max_hops=max_hops, query_text=query_text,
    ).analyze(top_n=top_slices)
    slice_seconds = round(time.perf_counter() - slice_started, 3)
    logic_started = time.perf_counter()
    logic_report = BusinessLogicSliceAnalyzer(
        graph, query_text=query_text, max_hops=max_hops + 1,
    ).analyze(top_n=top_logic)
    logic_seconds = round(time.perf_counter() - logic_started, 3)
    config_started = time.perf_counter()
    config_report = ConfigSurfaceAnalyzer(root, query_text=query_text).analyze(top_n=top_config)
    config_seconds = round(time.perf_counter() - config_started, 3)
    elapsed = round(time.perf_counter() - started, 3)
    bundle = {
        "schema": _SCHEMA,
        "root": str(root),
        "auth_gaps": [packet.as_dict() for packet in auth_matrix.gaps],
        "slices": [packet.as_dict() for packet in slice_report.packets],
        "business_logic": [packet.as_dict() for packet in logic_report.packets],
        "configs": [packet.as_dict() for packet in config_report.packets],
        "summary": {
            "scan_filter": PRODUCTION_FILTER_VERSION,
            "priority_terms_count": len(priority_terms),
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
            "business_logic": len(logic_report.packets),
            "business_logic_packets_total": len(logic_report.packets),
            "business_logic_packets_emitted": min(top_logic, len(logic_report.packets)),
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
                "business_logic": logic_seconds,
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
    if kind in {"slice", "business_logic"}:
        guards = packet.get("guards") or []
        guard_text = ",".join(str(item.get("pattern") or "") for item in guards[:4]) or "none"
        path = " -> ".join(str(item) for item in (packet.get("call_path") or [])[:6])
        taint_note = (
            f" taint_proven={packet.get('taint_proven')} vars={','.join(packet.get('tainted_vars') or ())[:60]}"
            if kind == "business_logic" else ""
        )
        return (
            f"{kind}_packet cwe={packet.get('cwe_guess')} sink_kind={packet.get('sink_kind')} "
            f"unguarded={packet.get('unguarded')} guards={guard_text}{taint_note} "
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
    max_logic: int = 15,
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
    all_logic = list(bundle.get("business_logic") or [])
    all_configs = list(bundle.get("configs") or [])
    auth_gaps = all_auth[:max_auth]
    slices = all_slices[:max_slices]
    logic_pkts = all_logic[:max_logic]
    configs = all_configs[:max_configs]
    summary = bundle.get("summary") if isinstance(bundle.get("summary"), Mapping) else {}
    auth_total = int(summary.get("auth_gap_packets_total", len(all_auth)) or 0)
    slice_total = int(summary.get("slice_packets_total", len(all_slices)) or 0)
    logic_total = int(summary.get("business_logic_packets_total", len(all_logic)) or 0)
    config_total = int(summary.get("config_packets_total", len(all_configs)) or 0)
    lines: list[str] = [
        "Deterministic Slice-First audit packets (0-token static facts; "
        "verify exact 1-based lines with code.read_lines/read_symbol):",
        f"PACKET INVENTORY auth_gaps={len(auth_gaps)}/{auth_total} "
        f"slices={len(slices)}/{slice_total} "
        f"business_logic={len(logic_pkts)}/{logic_total} "
        f"configs={len(configs)}/{config_total}",
    ]
    if logic_pkts:
        lines.append(
            f"BUSINESS-LOGIC / AUTHZ REVERSE SLICES ({len(logic_pkts)}/{logic_total} emitted; "
            "entry -> decision/policy critical operation):")
        for packet in logic_pkts:
            lines.append(
                f"- [{packet.get('cwe_guess')} score={packet.get('score')} "
                f"taint={packet.get('taint_proven')} hops={packet.get('hop_count')}] "
                f"{packet.get('entry_label')} @ {packet.get('entry_file')}:"
                f"{packet.get('entry_line')} -> {packet.get('sink_symbol')} @ "
                f"{packet.get('sink_file')}:{packet.get('sink_line')} "
                f"lits={','.join((packet.get('matched_literals') or ())[:4])}"
            )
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
    max_auth: int = 10,
    max_slices: int = 10,
    max_configs: int = 5,
    max_logic: int = 44,
    max_seeds: int = 64,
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

    for packet in list(bundle.get("business_logic") or [])[:max_logic]:
        ep_file = str(packet.get("entry_file") or "")
        ep_line = int(packet.get("entry_line") or 0)
        co_file = str(packet.get("sink_file") or ep_file)
        co_line = int(packet.get("sink_line") or 0)
        note = (
            f"{packet.get('cwe_guess')} business_logic -> {packet.get('sink_symbol')} "
            f"hops={packet.get('hop_count')} taint={packet.get('taint_proven')}"
        )
        _add(kind="business_logic", packet=packet, ep_file=ep_file, ep_line=ep_line,
             co_file=co_file, co_line=co_line, note=note)
    for packet in list(bundle.get("auth_gaps") or [])[:max_auth]:
        route = packet.get("route") or {}
        ep_file = str(route.get("file") or "")
        ep_line = int(route.get("line") or 0)
        co_file = str(packet.get("critical_file") or ep_file)
        co_line = int(packet.get("critical_line") or packet.get("handler_line") or ep_line)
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
    for kind, key in (
        ("business_logic", "business_logic"),
        ("auth_gap", "auth_gaps"),
        ("slice", "slices"),
        ("config", "configs"),
    ):
        for idx, packet in enumerate(list(bundle.get(key) or [])):
            if not isinstance(packet, Mapping):
                continue
            pid = str(packet.get("packet_id") or f"{kind}:{idx}")
            if kind == "auth_gap":
                route = packet.get("route") or {}
                ep_file = str(route.get("file") or "")
                ep_line = int(route.get("line") or 0)
                co_file = str(packet.get("critical_file") or ep_file)
                co_line = int(packet.get("critical_line") or packet.get("handler_line") or ep_line or 0)
                summary = (
                    f"{packet.get('cwe_guess')} {route.get('method')} {route.get('path')} "
                    f"missing_auth={packet.get('missing_auth')} "
                    f"missing_ownership={packet.get('missing_ownership')} "
                    f"reason={str(packet.get('reason') or '')[:140]}"
                )
            elif kind in {"slice", "business_logic"}:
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


_ADVISORY_STOP_WORDS = {
    "the", "and", "for", "with", "from", "this", "that", "via", "into",
    "under", "over", "after", "before", "when", "where", "while", "using",
    "vulnerability", "vulnerabilities", "security", "advisory", "issue",
    "allows", "allow", "may", "can", "could", "remote", "local",
}

_AUTH_CWES = {"CWE-862", "CWE-863", "CWE-287", "CWE-306", "CWE-284", "CWE-285"}
_TEMPLATE_CWES = {"CWE-1336", "CWE-94", "CWE-95", "CWE-1336"}
_PATH_CWES = {"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-59"}
_NETWORK_CWES = {"CWE-918"}


def _advisory_text(public: Mapping[str, Any]) -> str:
    return " ".join(
        str(public.get(key) or "")
        for key in (
            "vuln_title", "vuln_category", "vuln_category_l1",
            "vuln_category_l2", "category", "cwe", "cwe_guess",
        )
    )


def _category_family(public: Mapping[str, Any]) -> str:
    """Map public advisory wording to one coarse vulnerability family."""
    text = _advisory_text(public)
    low = text.lower()
    if any(token in text for token in ("鉴权", "认证", "授权", "越权", "权限")) or any(
        token in low for token in (
            "missing auth", "authentication", "authorization", "access control",
            "auth bypass", "privilege", "idor", "cwe-862", "cwe-863",
            "cwe-287", "cwe-306", "cwe-284", "cwe-285",
        )
    ):
        return "auth_access"
    if any(token in text for token in ("模板", "注入")) or any(
        token in low for token in (
            "template", "ssti", "code injection", "command injection",
            "sql injection", "xss", "injection", "eval", "cwe-1336",
            "cwe-94", "cwe-95",
        )
    ):
        return "injection_template"
    if any(token in text for token in ("路径", "目录穿越", "文件读取", "文件写入")) or any(
        token in low for token in (
            "path traversal", "directory traversal", "arbitrary file",
            "lfi", "cwe-22", "cwe-23", "cwe-73", "cwe-59",
        )
    ):
        return "path"
    if "ssrf" in low or "服务端请求" in text or "server-side request" in low or "cwe-918" in low:
        return "network"
    if any(token in text for token in ("配置", "默认配置", "默认密钥")) or any(
        token in low for token in (
            "config", "insecure default", "default credential", "cwe-16",
            "cwe-1188", "cwe-489",
        )
    ):
        return "config"
    return ""


def _packet_family(entry: Mapping[str, Any]) -> str:
    kind = str(entry.get("kind") or "")
    packet = entry.get("packet") or {}
    cwe = str(packet.get("cwe_guess") or "").upper()
    if kind == "auth_gap" or cwe in _AUTH_CWES:
        return "auth_access"
    if kind == "config":
        return "config"
    if kind == "slice":
        sink_kind = str(packet.get("sink_kind") or "").lower()
        if sink_kind == "template" or cwe in _TEMPLATE_CWES:
            return "injection_template"
        if sink_kind in {"command", "sql", "deserialization"}:
            return "injection_other"
        if sink_kind == "path" or cwe in _PATH_CWES:
            return "path"
        if sink_kind == "network" or cwe in _NETWORK_CWES:
            return "network"
    return ""


def _advisory_terms(public: Mapping[str, Any]) -> list[str]:
    text = _advisory_text(public)
    low = text.lower()
    project = str(public.get("project") or "").lower()
    project_terms = {
        tok for tok in re.findall(r"[a-z0-9]{2,}", project.replace("-", " ").replace("_", " "))
    }
    if project:
        project_terms.add(project)
        project_terms.add(project.replace("-", "_"))
        project_terms.add(project.replace("_", "-"))
    terms: list[str] = []
    for token in re.findall(r"[A-Za-z][A-Za-z0-9_-]{2,}", low):
        token = token.strip("_-")
        if (
            token
            and token not in _ADVISORY_STOP_WORDS
            and token not in project_terms
            and not token.startswith("ghsa")
            and token not in terms
        ):
            terms.append(token)
    # File names in the title are high-signal anchors (e.g. ``mustache.py``).
    for match in re.findall(r"[\w./-]+\.(?:py|js|jsx|ts|tsx|go|java|rb|php|rs|c|cc|cpp)\b", low):
        name = match.rsplit("/", 1)[-1]
        stem = name.rsplit(".", 1)[0]
        for token in (match, name, stem):
            if token and token not in terms:
                terms.append(token)
    # Chinese category words cannot match English paths directly; project the
    # common families onto their canonical code vocabulary.
    if "模板" in text or "注入" in text:
        for token in ("template", "jinja", "mustache", "render", "injection"):
            if token not in terms:
                terms.append(token)
    if any(token in text for token in ("鉴权", "认证", "授权", "越权", "权限")):
        for token in ("auth", "permission", "authorization", "authentication", "access"):
            if token not in terms:
                terms.append(token)
    return terms[:24]


def advisory_relevance(
    entry: Mapping[str, Any],
    public: Mapping[str, Any],
    prebrief_files: Sequence[str] | None = None,
) -> float:
    """Deterministic relevance score between one packet and the public advisory.

    The score combines (1) path/symbol overlap with advisory keywords and
    title-prebrief files, and (2) agreement between the packet kind/CWE and the
    advisory category family.  ``0`` means the packet is unrelated and must not
    be sent to the review model.
    """
    terms = _advisory_terms(public)
    expected_family = _category_family(public)
    packet_family = _packet_family(entry)
    prebrief = {
        str(item).replace("\\", "/").lstrip("./").lower()
        for item in (prebrief_files or [])
        if str(item).strip()
    }
    if not terms and not expected_family and not prebrief:
        return 1.0

    packet = entry.get("packet") or {}
    files = [
        str(entry.get("entry_file") or "").replace("\\", "/").lstrip("./").lower(),
        str(entry.get("sink_file") or "").replace("\\", "/").lstrip("./").lower(),
    ]
    files = [item for item in files if item]
    symbols = " ".join([
        str(entry.get("summary") or ""),
        str(packet.get("entry_label") or ""),
        str(packet.get("sink_symbol") or ""),
        str(packet.get("title") or ""),
        str(packet.get("rule") or ""),
        str((packet.get("route") or {}).get("path") or ""),
        " ".join(str(x) for x in (packet.get("call_path") or [])[:8]),
    ]).lower()

    score = 0.0
    if prebrief and any(
        rel == pre or rel.endswith("/" + pre) or pre.endswith("/" + rel)
        for rel in files for pre in prebrief
    ):
        score += 4.0
    for term in terms:
        if term in files or any(term in Path(rel).name for rel in files):
            score += 3.0
        elif term in symbols:
            score += 1.0
    if expected_family and packet_family:
        if expected_family == packet_family:
            score += 3.0
        elif expected_family == "auth_access" and entry.get("kind") == "auth_gap":
            score += 2.0
        else:
            # A keyword collision in a different sink family (for example a CLI
            # command slice under ``namespaces/template.py``) is not relevant
            # to a server-side template injection advisory.
            score -= 3.0
    # A packet from the expected family is still meaningful even when the
    # advisory title names no file/symbol (e.g. "missing authorization").
    if score <= 0 and expected_family and packet_family == expected_family:
        score = 1.0
    return round(max(0.0, score), 3)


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
        "Return ONLY a JSON array containing vulnerable packets only; omit "
        "safe/unrelated packets entirely (do not emit vulnerable=false). "
        "Line contract: entry_line MUST point to the entry route decorator / public "
        "function or method declaration line (def / export / @router.*), and sink_line "
        "MUST point to the exact statement performing the dangerous operation or missing "
        "authorization check. If a packet's source window/call path actually shows "
        "unprotected external input reaching a dangerous operation, you MUST report it "
        "as vulnerable:true; do not return an empty array [] for such a packet.",
        '[{"packet_id":"...","vulnerable":true,"entry_file":"rel/path","entry_line":1,'
        '"sink_file":"rel/path","sink_line":2,"cwe":"CWE-862","confidence":0.0,'
        '"reason":"<=60 chars"}]',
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
        window_targets: list[tuple[str, int]] = []
        for rel, ln in (
            (entry["entry_file"], int(entry["entry_line"] or 0)),
            (entry["sink_file"], int(entry["sink_line"] or 0)),
        ):
            if rel and ln > 0 and (rel, ln) not in window_targets:
                window_targets.append((rel, ln))
        for rel, target_line in window_targets[:2]:
            window = _compact_window(source_root, rel, target_line)
            if window:
                lines.append(f"source_window {rel}:{target_line}\n{window}")
    return "\n".join(lines)


def _recover_truncated_json_objects(raw: str) -> list[dict[str, Any]]:
    """Recover complete top-level JSON objects from a truncated JSON array."""
    recovered: list[dict[str, Any]] = []
    in_str = False
    escaped = False
    depth = 0
    obj_start = -1
    for idx, ch in enumerate(raw):
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            continue
        if ch == "{":
            if depth == 0:
                obj_start = idx
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and obj_start >= 0:
                    snippet = raw[obj_start:idx + 1]
                    try:
                        parsed = json.loads(snippet)
                    except (TypeError, ValueError):
                        parsed = None
                    if isinstance(parsed, dict) and (
                        "packet_id" in parsed or "entry_file" in parsed or "vulnerable" in parsed
                    ):
                        recovered.append(parsed)
                    obj_start = -1
    return recovered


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
    recovered = _recover_truncated_json_objects(raw)
    if recovered:
        return recovered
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
    batch_size: int = 6,
    max_tokens: int = 1400,
    reasoning_effort: str = "off",
    prebrief_files: Sequence[str] | None = None,
    max_packets: int = 6,
    attempt_records: list[list[dict[str, Any]]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any]]:
    """Review only advisory-relevant top packets in one compact fast call.

    Deterministic ``advisory_relevance`` filtering precedes any paid LLM call.
    At most six packets are sent in a single batch (at most one LLM call) with
    ``max_tokens=700``.  Zero relevant packets skip the model entirely.  Only
    disk-validated, non-test, structured ``vulnerable=true`` answers become
    findings.  Paid-call policy/budget refusals propagate; ordinary transport or
    parse failures are reported in telemetry rather than silently converted to
    findings.
    """
    telemetry: dict[str, Any] = {
        "enabled": bool(llm is not None and isinstance(bundle, Mapping)),
        "status": "disabled",
        "packets_total": 0,
        "packets_selected": 0,
        "packets_filtered_out": 0,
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
    relevance_by_id = {
        entry["packet_id"]: advisory_relevance(entry, public, prebrief_files)
        for entry in all_entries
    }
    ranked = sorted(
        (
            (relevance_by_id[entry["packet_id"]], entry)
            for entry in all_entries
            if relevance_by_id[entry["packet_id"]] > 0
        ),
        key=lambda item: (-item[0], -item[1]["score"], item[1]["packet_id"]),
    )
    cap = max(0, min(int(max_packets), int(batch_size), 6))
    selected: list[dict[str, Any]] = []
    if cap > 0 and ranked:
        ranked_entries = [entry for _rel, entry in ranked]
        auth_ranked = [e for e in ranked_entries if e["kind"] == "auth_gap"]
        non_auth_ranked = [e for e in ranked_entries if e["kind"] != "auth_gap"]
        if auth_ranked and non_auth_ranked:
            auth_quota = min(len(auth_ranked), max(cap // 2, cap - len(non_auth_ranked)))
            non_auth_quota = min(len(non_auth_ranked), cap - auth_quota)
            chosen_ids: set[str] = set()
            for entry in (*auth_ranked[:auth_quota], *non_auth_ranked[:non_auth_quota]):
                if entry["packet_id"] not in chosen_ids and len(selected) < cap:
                    selected.append(entry)
                    chosen_ids.add(entry["packet_id"])
            for entry in ranked_entries:
                if entry["packet_id"] not in chosen_ids and len(selected) < cap:
                    selected.append(entry)
                    chosen_ids.add(entry["packet_id"])
        else:
            selected = ranked_entries[:cap]
    if not selected and cap > 0:
        expected_family = _category_family(public)
        if expected_family in {"auth_access", "config"}:
            family_fallback = sorted(
                (
                    entry for entry in all_entries
                    if _packet_family(entry) == expected_family
                    or (expected_family == "auth_access" and entry["kind"] in {"auth_gap", "config"})
                ),
                key=lambda item: (-item["score"], item["packet_id"]),
            )[:min(4, cap)]
            selected = family_fallback
        if not selected and all_entries:
            # Do not inject unrelated application code slices into CI/workflow
            # advisories when zero packets matched the advisory wording.
            adv_low = _advisory_text(public).lower()
            is_workflow_advisory = any(
                tok in adv_low
                for tok in ("github actions", "workflow", "action.yml", "action.yaml", ".github/")
            )
            if not is_workflow_advisory:
                # General fallback when advisory tokens do not literally match
                # route/symbol names (common in large monorepos): only fall back to
                # high-score unguarded dataflow slices (never irrelevant auth_gaps).
                unguarded_slices = [
                    item for item in all_entries
                    if item["kind"] == "slice" and bool(item["packet"].get("unguarded"))
                ]
                if unguarded_slices:
                    selected = sorted(
                        unguarded_slices,
                        key=lambda item: (-float(item["score"] or 0.0), item["packet_id"]),
                    )[:min(4, cap)]
    auth_entries = [e for e in selected if e["kind"] == "auth_gap"]
    slice_entries = [e for e in selected if e["kind"] == "slice"]
    config_entries = [e for e in selected if e["kind"] == "config"]
    telemetry.update({
        "status": "ready" if selected else "skipped_no_relevant_packets",
        "packets_total": len(all_entries),
        "packets_selected": len(selected),
        "packets_filtered_out": len(all_entries) - len(selected),
        "auth_selected": len(auth_entries),
        "slice_selected": len(slice_entries),
        "config_selected": len(config_entries),
        "reviewed_packet_ids": [entry["packet_id"] for entry in selected],
        "advisory_relevance": {
            entry["packet_id"]: relevance_by_id[entry["packet_id"]]
            for entry in selected
        },
    })
    if not selected:
        return [], telemetry, usage_records

    by_id = {entry["packet_id"]: entry for entry in selected}
    # One compact review batch (at most six packets / one LLM call).
    batches = [selected[:cap]] if cap > 0 else []
    findings: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, int, str, int]] = set()
    from vulnagent.llm.refusals import is_refusal

    semaphore = asyncio.Semaphore(1)

    async def _review_batch(batch: list[dict[str, Any]]) -> tuple[str, Any]:
        prompt = _build_slice_review_prompt(root, batch, public)
        async with semaphore:
            if callable(getattr(llm, "generate_with_usage", None)):
                # Pass reasoning_effort explicitly on every call.  Never catch a
                # TypeError here and retry without kwargs: that would silently
                # drop the non-thinking switch and pay for a slow reasoning run.
                response = await llm.generate_with_usage(
                    prompt,
                    max_tokens=int(max_tokens),
                    temperature=0.0,
                    reasoning_effort=reasoning_effort,
                )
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
            if attempt_records is not None:
                attempt_records.append(provider_attempt_dicts(
                    getattr(response, "provider_attempts", ())))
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
                parsed_ok = True
            except (TypeError, ValueError):
                ep_line = 0
                co_line = 0
                parsed_ok = False
            if is_non_production_path(ep_file) or is_non_production_path(co_file):
                telemetry["rejected_non_production"] += 1
                continue
            if not parsed_ok or not validate_pair_on_disk(root, ep_file, ep_line, co_file, co_line):
                # Safe prefix recovery ONLY when the model omitted a leading
                # directory prefix of the packet's own path (e.g. ``routes.ts``
                # for ``src/routes.ts``) while preserving valid line bounds.
                # Never rescue an out-of-bounds hallucinated line number.
                fb_ep_file = str(entry["entry_file"] or "").replace("\\", "/").lstrip("./")
                fb_co_file = str(entry["sink_file"] or "").replace("\\", "/").lstrip("./")
                ep_suffix_match = bool(
                    fb_ep_file
                    and (ep_file == fb_ep_file or fb_ep_file.endswith("/" + ep_file))
                )
                co_suffix_match = bool(
                    fb_co_file
                    and (co_file == fb_co_file or fb_co_file.endswith("/" + co_file))
                )
                if (
                    parsed_ok
                    and ep_suffix_match
                    and co_suffix_match
                    and (ep_file != fb_ep_file or co_file != fb_co_file)
                    and not is_non_production_path(fb_ep_file)
                    and not is_non_production_path(fb_co_file)
                    and validate_pair_on_disk(root, fb_ep_file, ep_line, fb_co_file, co_line)
                ):
                    ep_file, co_file = fb_ep_file, fb_co_file
                else:
                    telemetry["rejected_disk_mismatch"] += 1
                    continue
            pair = (ep_file, ep_line, co_file, co_line)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            guard_context = entry["guard_context"]
            cwe = str(item.get("cwe") or entry["packet"].get("cwe_guess") or "")
            note = str(item.get("reason") or "").strip()[:60] or entry["summary"][:60]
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