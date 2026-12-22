"""Slice-First deterministic audit packet builder for VulnGym.

This module is the thin bridge between the Stage 1 deterministic kernels
(``auth_matrix_analyzer``, ``repo_slice_engine``, ``config_surface_analyzer``)
and the interactive/batch localizer.  It performs no model calls: it builds a
bounded audit bundle, renders a compact prompt brief, and turns packet
locations into provable ``(entry_point, critical_operation)`` seeds.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from vulnagent.research.auth_matrix_analyzer import AuthMatrixAnalyzer
from vulnagent.research.config_surface_analyzer import ConfigSurfaceAnalyzer
from vulnagent.research.program_graph import build_program_graph
from vulnagent.research.repo_slice_engine import InterprocSliceEngine

__all__ = [
    "build_audit_bundle",
    "format_packet_brief",
    "packet_guard_context",
    "packet_seed_candidates",
]

_SCHEMA = "vulngym-slice-first/1"


def build_audit_bundle(
    source_root: str | Path,
    *,
    max_files: int = 1200,
    max_hops: int = 3,
    top_auth: int = 20,
    top_slices: int = 25,
    top_config: int = 5,
) -> dict[str, Any]:
    """Run the three deterministic surfaces and return a compact audit bundle."""
    root = Path(source_root).resolve()
    started = __import__("time").perf_counter()
    graph = build_program_graph(root, max_files=max_files)
    auth_matrix = AuthMatrixAnalyzer(graph).analyze(top_n=top_auth)
    slice_report = InterprocSliceEngine(graph, max_hops=max_hops).analyze(top_n=top_slices)
    config_report = ConfigSurfaceAnalyzer(root).analyze(top_n=top_config)
    elapsed = round(__import__("time").perf_counter() - started, 3)
    bundle = {
        "schema": _SCHEMA,
        "root": str(root),
        "auth_gaps": [packet.as_dict() for packet in auth_matrix.gaps],
        "slices": [packet.as_dict() for packet in slice_report.packets],
        "configs": [packet.as_dict() for packet in config_report.packets],
        "summary": {
            "routes": len(graph.routes),
            "public_apis": len(graph.public_apis),
            "symbols": len(graph.symbols()),
            "auth_gaps": len(auth_matrix.gaps),
            "auth_gap_cwes": _count_cwes(packet.cwe_guess for packet in auth_matrix.gaps),
            "slices": len(slice_report.packets),
            "slice_sinks": _count_cwes(packet.sink_kind for packet in slice_report.packets),
            "configs": len(config_report.packets),
            "config_kinds": _count_kinds(config_report.packets),
            "slice_entries_scanned": slice_report.entries_scanned,
            "scan_seconds": elapsed,
        },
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
    max_chars: int = 7000,
) -> str:
    """Render the deterministic packet inventory into the explorer prompt."""
    if not isinstance(bundle, Mapping):
        return ""
    lines: list[str] = [
        "Deterministic Slice-First audit packets (0-token static facts; "
        "verify exact 1-based lines with code.read_lines/read_symbol):"
    ]
    auth_gaps = list(bundle.get("auth_gaps") or [])[:max_auth]
    if auth_gaps:
        lines.append("AUTH GAP PACKETS (ranked; compare with protected sibling):")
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
    slices = list(bundle.get("slices") or [])[:max_slices]
    if slices:
        lines.append("INTERPROCEDURAL SLICE PACKETS (entry -> sink, <=3 hops):")
        for packet in slices:
            lines.append(
                f"- [{packet.get('sink_kind')} {packet.get('cwe_guess')} "
                f"score={packet.get('score')} unguarded={packet.get('unguarded')}] "
                f"{packet.get('entry_label')} @ {packet.get('entry_file')}:"
                f"{packet.get('entry_line')} -> {packet.get('sink_symbol')} @ "
                f"{packet.get('sink_file')}:{packet.get('sink_line')} "
                f"hops={packet.get('hop_count')}"
            )
    configs = list(bundle.get("configs") or [])[:max_configs]
    if configs:
        lines.append("CONFIG / TRUST-BOUNDARY PACKETS:")
        for packet in configs:
            lines.append(
                f"- [{packet.get('kind')} {packet.get('cwe_guess')}] "
                f"{packet.get('file')}:{packet.get('line')} "
                f"{str(packet.get('title') or '')[:100]} "
                f"({str(packet.get('reason') or '')[:100]})"
            )
    text = "\n".join(lines)
    if len(text) > max_chars:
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