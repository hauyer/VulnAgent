"""Modular interactive & M4 dual-parallel localization adapter for VulnGym (E4).

Extracted from the legacy 7,800-line ``course_vulngym_localize.py`` monolith so
the active M1-M4 / E1-E3 interactive pipeline lives in a clean, cohesive module
while ``course_vulngym_localize.py`` preserves 100% backward-compatible exports.
"""

from __future__ import annotations

import asyncio
import logging
import math
import re
import time
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

LOGGER = logging.getLogger(__name__)

from vulnagent.benchmark.course_vulngym import normalize_course_path
from vulnagent.research.sink_catalog import JS_TS_SINKS, SINK_BY_NAME
from vulnagent.research.symbol_outline import (
    extract_symbol_outline,
    find_enclosing_symbol,
)

if TYPE_CHECKING:
    from vulnagent.benchmark.course_vulngym_localize import FileHit


_JS_TS_SUFFIXES = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
)
_COMMENT_PREFIXES = ("#", "//", "/*", "*", "*/", "<!--", "--", ";", "'", '"')

#: One alternation of every dangerous-sink name, longest first so ``memcpy``
#: wins over ``memset``-style prefixes. Used to classify a sink *line* by the
#: call it actually makes, instead of guessing from the task category.
_SINK_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    + "|".join(
        re.escape(name)
        for name in sorted(SINK_BY_NAME, key=len, reverse=True)
    )
    + r")\s*\(",
)


_L3_PROBE_KIND_BY_CATEGORY = {
    "path": "path_traversal",
    "traversal": "path_traversal",
    "file": "path_traversal",
    "directory": "path_traversal",
    "zip": "path_traversal",
    "ssrf": "ssrf",
    "server-side request": "ssrf",
    "url": "ssrf",
    "command": "command_injection",
    "exec": "command_injection",
    "shell": "command_injection",
    "template": "template_injection",
    "ssti": "template_injection",
    "deserial": "insecure_deserialization",
    "prototype": "insecure_deserialization",
    "proto": "insecure_deserialization",
}

#: A benign control value per sandbox kind. The generic ``MicroSandboxRuntime``
#: answers whether this value is accepted by a bounded parser, not whether the
#: target has a guard. A rejected *benign* value is therefore the only
#: trustworthy ``refuted`` signal; an attack-shaped value being rejected is
#: recorded separately as ``attack_blocked`` and never demotes a candidate.
_L3_CONTROL_PAYLOAD = {
    "path_traversal": "public/readme.txt",
    "command_injection": "echo",
    "ssrf": "https://example.com/",
    "template_injection": "Hello",
    "insecure_deserialization": '{"probe": 1}',
}


def _l3_probe_kind(rec: dict[str, Any], category_text: str) -> str:
    """Map a sink family + advisory category to one sandbox probe kind."""
    text = " ".join([
        str(rec.get("sink_category") or ""),
        str(category_text or ""),
        str(rec.get("note") or ""),
    ]).lower()
    for token, kind in _L3_PROBE_KIND_BY_CATEGORY.items():
        if token in text:
            return kind
    return ""


def _l3_symbol_at(source_root: Path, relpath: str, line: int) -> str:
    """Return the enclosing function/method name for a candidate endpoint."""
    try:
        raw_lines = (source_root / relpath).read_text(
            encoding="utf-8", errors="replace").splitlines()
        symbols = extract_symbol_outline(relpath, raw_lines, max_symbols=2000)
    except OSError:
        return ""
    matched = find_enclosing_symbol(
        symbols,
        int(line),
        kinds=("function", "method"),
        decorator_lookahead=5,
        skip_generic_names=True,
    )
    return str((matched or {}).get("name") or "").strip()


def _l3_guard_context(rec: dict[str, Any], middleware_count: int) -> str:
    """Compact on-disk guard context for the Skeptic (no model-generated text)."""
    parts: list[str] = []
    chains = rec.get("l3_call_chain") or {}
    for path in list(chains.get("paths") or [])[:2]:
        symbols = [str(s) for s in (path.get("symbols") or [])][:5]
        if symbols:
            parts.append("call_chain: " + " -> ".join(symbols))
    middleware = rec.get("l3_middleware") or {}
    for item in list(middleware.get("route") or [])[:3]:
        arg = str(item.get("arg") or "").strip()
        if arg:
            parts.append(f"route_middleware@{item.get('line')}: {arg[:120]}")
    for item in list(middleware.get("global") or [])[:3]:
        text = str(item.get("text") or "").strip()
        if text:
            parts.append(f"global_middleware@{item.get('line')}: {text[:120]}")
    if middleware_count and not any(
        str(item.get("arg") or "").strip()
        for item in list(middleware.get("route") or [])
    ):
        parts.append("middleware_present_but_no_route_argument_guarantee")
    return " | ".join(parts)[:650]


def _candidate_key(rec: dict[str, Any]) -> tuple[str, int, str, int]:
    """Normalize both dual-path ``key`` records and single-path findings."""

    raw = rec.get("key")
    if isinstance(raw, (tuple, list)) and len(raw) == 4:
        try:
            return (str(raw[0] or ""), int(raw[1] or 0),
                    str(raw[2] or ""), int(raw[3] or 0))
        except (TypeError, ValueError):
            pass
    ep = rec.get("entry_point") if isinstance(rec.get("entry_point"), dict) else {}
    co = rec.get("critical_operation") if isinstance(rec.get("critical_operation"), dict) else {}
    try:
        return (
            str(ep.get("file") or ""),
            int(ep.get("line") or 0),
            str(co.get("file") or ""),
            int(co.get("line") or 0),
        )
    except (TypeError, ValueError):
        return ("", 0, "", 0)


def apply_deterministic_l3(
    records: list[dict[str, Any]],
    browser: Any,
    source_root: Path,
    *,
    category_text: str = "",
    max_trace: int = 10,
    max_probe: int = 5,
    enable_micro_probe: bool = True,
    program_graph: Any = None,
) -> dict[str, Any]:
    """Run zero-LLM trace + middleware + MicroPoC enrichment before reranking.

    The stage never invents a verdict: a missing symbol, a missing runtime or a
    failed sandbox process leaves the candidate's ranking untouched. The
    injected ``MicroSandboxRuntime`` is a *generic, isolated* guard probe and
    never executes the target; therefore its benign control is reported as
    ``control_accepted``/``control_rejected`` telemetry only. It cannot confirm
    or refute a target vulnerability, and it never changes rank or skips the
    Skeptic. Attack-shaped values that the generic sandbox itself rejects are
    recorded as ``attack_blocked`` and do not masquerade as a target guard.

    ``enable_micro_probe`` gates the sandbox probe loop: the batch CLI keeps it
    off by default (``--enable-generic-micro-probe`` opts in) because the
    generic probe adds latency without target-level gain; trace and middleware
    enrichment still run.
    """
    from vulnagent.research.call_graph import inspect_middleware_chain
    from vulnagent.research.micro_poc_prover import MicroPoCProver, MicroProbe

    stats: dict[str, Any] = {
        "enabled": True,
        "micro_probe_enabled": bool(enable_micro_probe),
        "trace_calls": 0,
        "trace_calls_browser": 0,
        "trace_calls_graph": 0,
        "program_graph_reused": program_graph is not None,
        "trace_paths": 0,
        "middleware_calls": 0,
        "middleware_routes_with_args": 0,
        "micro_poc_runs": 0,
        "micro_poc_control_accepted": 0,
        "micro_poc_control_rejected": 0,
        "micro_poc_unavailable": 0,
        "micro_poc_target_confirmed": 0,
        "micro_poc_target_refuted": 0,
        "micro_poc_scope": "generic_guard_control_not_target",
        "attack_blocked": 0,
        "score_changed": 0,
    }
    for rec in records[:max(0, int(max_trace))]:
        ep_f, ep_l, co_f, co_l = _candidate_key(rec)
        for file, line, tag in ((ep_f, ep_l, "entry"), (co_f, co_l, "sink")):
            symbol = _l3_symbol_at(source_root, file, line)
            if not symbol:
                continue
            graph_tracer = getattr(program_graph, "trace_symbol_calls", None)
            try:
                if program_graph is not None and callable(graph_tracer):
                    traced = graph_tracer(
                        symbol, direction="down", max_hops=3, max_paths=6)
                    stats["trace_calls_graph"] += 1
                else:
                    traced = browser.trace_calls(
                        symbol, direction="down", max_hops=3, max_paths=6)
                    stats["trace_calls_browser"] += 1
            except Exception as exc:  # noqa: BLE001 - enrichment never fatal
                traced = {"status": "error", "error": type(exc).__name__}
            paths = list(traced.get("paths") or [])
            if tag == "entry":
                rec["l3_call_chain"] = {
                    "status": str(traced.get("status") or ""),
                    "symbol": symbol,
                    "edge_count": int(traced.get("edge_count") or 0),
                    "paths": paths[:4],
                }
            stats["trace_calls"] += 1
            stats["trace_paths"] += len(paths)
        try:
            middleware = inspect_middleware_chain(source_root, ep_f, ep_l)
        except Exception as exc:  # noqa: BLE001 - textual helper, never fatal
            middleware = {"status": "error", "global": [], "route": [],
                          "error": type(exc).__name__}
        rec["l3_middleware"] = middleware
        stats["middleware_calls"] += 1
        if middleware.get("route"):
            stats["middleware_routes_with_args"] += 1
        route_args = [
            str(item.get("arg") or "").strip()
            for item in list(middleware.get("route") or [])
            if str(item.get("arg") or "").strip()
        ]
        rec["l3_effective_middleware"] = route_args[:6]
        rec["l3_guard_context"] = _l3_guard_context(rec, len(route_args))

    # Generic sandbox probes are opt-in: without the flag the loop is skipped
    # entirely (no subprocess spawn), keeping trace/middleware enrichment.
    for rec in (
        records[:max(0, int(max_probe))] if enable_micro_probe else []
    ):
        kind = _l3_probe_kind(rec, category_text)
        if not kind:
            continue
        runtime = getattr(browser, "micro_poc_runtime", None)
        if runtime is None:
            rec["micro_poc_status"] = "unavailable"
            rec["micro_poc_evidence"] = {
                "schema": "micro-poc/1",
                "status": "unavailable",
                "kind": kind,
                "error": "micro_poc_runtime_not_configured",
            }
            stats["micro_poc_unavailable"] += 1
            continue
        control = MicroPoCProver(runtime).prove(
            MicroProbe(kind=kind, payload=_L3_CONTROL_PAYLOAD[kind],
                       expectation="allowed"))
        evidence = control.as_dict()
        evidence["prover_status"] = str(evidence.get("status") or "")
        evidence["scope"] = "generic_guard_control_not_target"
        evidence["target_access"] = False
        if control.status == "confirmed":
            # The probe expectation matched: the generic sandbox accepted a
            # harmless value. This proves the probe ran, not that the target
            # lacks a guard. No rank bonus, no Skeptic skip.
            evidence["status"] = "control_accepted"
            rec["micro_poc_status"] = "control_accepted"
            stats["micro_poc_control_accepted"] += 1
        elif control.status == "refuted":
            # The generic sandbox rejected a harmless value; the control itself
            # is unusable. It is not evidence about the target's guard.
            evidence["status"] = "control_rejected"
            rec["micro_poc_status"] = "control_rejected"
            stats["micro_poc_control_rejected"] += 1
        else:
            rec["micro_poc_status"] = "unavailable"
            stats["micro_poc_unavailable"] += 1
        rec["micro_poc_evidence"] = evidence
        stats["micro_poc_runs"] += 1
        # Attack-shaped control: record whether the generic sandbox itself
        # rejects it. This is telemetry, not a target guard and not a verdict.
        attack_payload = {
            "path_traversal": "../../../../etc/passwd",
            "command_injection": "echo; id",
            "ssrf": "http://127.0.0.1:9/",
            "template_injection": "{{7*7}}",
            "insecure_deserialization": "!!python/object/apply:os.system",
        }[kind]
        attack = MicroPoCProver(runtime).prove(
            MicroProbe(kind=kind, payload=attack_payload, expectation="blocked"))
        rec["micro_poc_attack"] = attack.as_dict()
        if attack.status == "confirmed":
            stats["attack_blocked"] += 1
    return stats


def sink_kind_at(source_root: Path, rel_path: str, line: int) -> str:
    """Return the sink family (``memcpy``/``exec``/...) called on ``rel_path:line``.

    Read-only and precise: an empty string means the line carries no catalogued
    dangerous call, which is reported as a missing feature rather than 0 risk.
    """
    if line < 1 or not rel_path:
        return ""
    try:
        text = (Path(source_root) / rel_path).read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return ""
    lines = text.splitlines()
    if line > len(lines):
        return ""
    match = _SINK_CALL_RE.search(lines[line - 1])
    if not match:
        return ""
    sink = SINK_BY_NAME.get(match.group(1))
    return sink.kind if sink is not None else ""


def _line_carries_code(numbered_line: str) -> bool:
    """True when a ``code.read_lines`` entry is real code, not blank/comment.

    ``code.read_lines`` returns ``"<lineno>: <text>"``; the prefix is stripped
    before judging so a colon inside the source line cannot be mistaken for the
    separator.
    """
    text = numbered_line.split("\n", 1)[0]
    _, separator, body = text.partition(": ")
    if not separator:
        body = text
    body = body.strip()
    if not body:
        return False
    return not body.startswith(_COMMENT_PREFIXES)


def _parse_numbered_lines(content: str) -> list[tuple[int, str]]:
    """Split ``code.read_lines`` content into ``(lineno, text)`` pairs."""
    parsed: list[tuple[int, str]] = []
    for raw in str(content or "").splitlines():
        head, separator, body = raw.partition(": ")
        if not separator:
            continue
        try:
            number = int(head)
        except ValueError:
            continue
        parsed.append((number, body))
    return parsed


#: How far a reported line may be moved to reach real code. A model that
#: points at the comment above a function, or at the ``) => {`` line right
#: after it, is describing the right construct; discarding the finding for a
#: two-line offset threw away correct pairs (GHSA-HF68-49FM-59CQ).
LINE_SNAP_WINDOW = 2


def _snap_line_to_code(
    browser: Any, relpath: str, line: int, *, window: int = LINE_SNAP_WINDOW,
) -> int | None:
    """Snap ``line`` to the nearest code line within ``+-window`` lines.

    Returns the original line when it already carries code, the nearest
    code-bearing line otherwise, and ``None`` when the whole window is blank or
    comments. Ties prefer the line *below*: a comment or blank line usually
    annotates the statement that follows it, and a model that names the comment
    means that statement.
    """
    if line < 1:
        return None
    start = max(1, line - window)
    end = line + window
    read = browser.read_lines(relpath, start_line=start, end_line=end)
    if read.get("error"):
        return None
    if line > int(read.get("total_lines") or 0):
        return None
    best: tuple[tuple[int, int], int] | None = None
    for number, body in _parse_numbered_lines(str(read.get("content") or "")):
        if not _line_carries_code(f"{number}: {body}"):
            continue
        key = (abs(number - line), 0 if number > line else 1)
        if best is None or key < best[0]:
            best = (key, number)
    return None if best is None else best[1]


#: Security-op kinds that make a line the "real" sink (see code_browser).
_SINK_OP_KINDS = frozenset({"exec_cmd", "dynamic_load", "io_fs", "db_store", "network"})


def _enclosing_definition(
    symbols: list[dict[str, Any]], lineno: int,
) -> dict[str, Any] | None:
    """Innermost ``function``/``method``/``route`` symbol containing ``lineno``."""
    best: tuple[int, dict[str, Any]] | None = None
    for sym in symbols:
        if sym.get("kind") not in {"function", "method", "route"}:
            continue
        start = int(sym.get("start_line") or 0)
        end = max(start, int(sym.get("end_line") or 0))
        if start < 1 or not (start <= lineno <= end):
            continue
        span = end - start
        if best is None or span < best[0]:
            best = (span, sym)
    return best[1] if best is not None else None


def ast_anchor_companions(
    browser: Any,
    entry_symbols: list[dict[str, Any]],
    ep_f: str,
    ep_l: int,
    co_f: str,
    co_l: int,
    *,
    ops_cache: dict[tuple[str, str], list[dict[str, Any]]] | None = None,
    entry_gap: int = 5,
    max_companions: int = 2,
    sink_symbols: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Precise, bounded AST-aligned companions for one model pair.

    Two near-miss shapes account for most "right file, wrong line" misses:

    * ``entry_point`` lands mid-body of a handler instead of its declaration or
      route-registration line, and
    * ``critical_operation`` lands on a wrapper/logging/lookup line instead of
      the actual executing sink.

    The fix is not a blanket rewrite of the model's answer (that would destroy a
    pair that is already exact). Instead a *companion* is offered next to it:
    the same file pair re-anchored on the symbol's ``start_line`` for the entry,
    or on the nearest real security-op line inside the enclosing symbol for the
    sink. Companions are capped and only emitted when the offset is real, so the
    candidate count stays bounded.
    """
    companions: list[dict[str, Any]] = []
    if max_companions <= 0 or not ep_f or not co_f or ep_l < 1 or co_l < 1:
        return companions

    entry_sym = _enclosing_definition(entry_symbols, ep_l)
    if entry_sym is not None:
        start = int(entry_sym.get("start_line") or 0)
        name = str(entry_sym.get("name") or "")
        # A handler declared under a route decorator is anchored at the
        # registration line, which is what a route-level advisory points at.
        for sym in entry_symbols:
            if sym.get("kind") != "route":
                continue
            r_start = int(sym.get("start_line") or 0)
            r_end = max(r_start, int(sym.get("end_line") or 0))
            if r_start >= 1 and r_start <= ep_l <= r_end and 0 <= start - r_start <= 3:
                start = r_start
                name = f"{sym.get('name') or ''} -> {name}".strip(" ->")
                break
        if start >= 1 and abs(start - ep_l) > max(1, int(entry_gap)):
            companions.append({
                "tag": "ast_entry_anchor",
                "entry_file": ep_f,
                "entry_line": start,
                "sink_file": co_f,
                "sink_line": co_l,
                "symbol": name,
                "reason": f"entry {ep_l} is inside {name} body; "
                          f"declaration is {start}",
            })

    # Forward AST entry anchor (0 LLM tokens):
    # 1) Multi-line @decorator(...) -> decorated def / async def / method
    #    declaration within <=18 lines below (e.g. FastAPI / NestJS / Spring
    #    route decorators spanning 6-12 lines above the handler signature).
    # 2) Server factory declaration -> inner createServer(...) HTTP request
    #    callback within <=32 lines below (e.g. Node http.createServer webhook).
    if len(companions) < max_companions and hasattr(browser, "read_lines"):
        try:
            fwd = browser.read_lines(ep_f, start_line=ep_l, end_line=ep_l + 34)
        except Exception:
            fwd = {}
        if isinstance(fwd, dict) and not fwd.get("error"):
            fwd_lines = _parse_numbered_lines(str(fwd.get("content") or ""))
            first_text = (fwd_lines[0][1].strip() if fwd_lines else "")
            if first_text.startswith("@"):
                for ln, body in fwd_lines[1:]:
                    if ln - ep_l > 18:
                        break
                    s = body.strip()
                    if re.match(
                        r"^(?:async\s+def\s+|def\s+|(?:public|private|protected|export|async)\s+.*\()",
                        s,
                    ):
                        if ln - ep_l > max(1, int(entry_gap)):
                            companions.append({
                                "tag": "ast_entry_anchor",
                                "entry_file": ep_f,
                                "entry_line": ln,
                                "sink_file": co_f,
                                "sink_line": co_l,
                                "symbol": s[:60],
                                "reason": f"entry {ep_l} is on multi-line decorator; decorated handler starts at {ln}",
                            })
                        break
            elif (
                re.match(r"^(?:export\s+)?(?:async\s+)?(?:function\s+|const\s+\w+\s*=)", first_text)
                or (
                    entry_sym is not None
                    and re.search(r"(?:server|monitor|webhook|http|gateway)", ep_f, re.IGNORECASE)
                )
            ):
                sym_end = int((entry_sym or {}).get("end_line") or (ep_l + 60))
                max_fwd = min(ep_l + 60, max(ep_l + 32, sym_end))
                if max_fwd > ep_l + 34:
                    try:
                        fwd2 = browser.read_lines(ep_f, start_line=ep_l, end_line=max_fwd)
                        if isinstance(fwd2, dict) and not fwd2.get("error"):
                            fwd_lines = _parse_numbered_lines(str(fwd2.get("content") or ""))
                    except Exception:
                        pass
                for ln, body in fwd_lines[1:]:
                    if ln > max_fwd:
                        break
                    if re.search(r"\b(?:http\.|https\.)?createServer\s*\(", body):
                        if ln - ep_l > max(1, int(entry_gap)):
                            companions.append({
                                "tag": "ast_entry_anchor",
                                "entry_file": ep_f,
                                "entry_line": ln,
                                "sink_file": co_f,
                                "sink_line": co_l,
                                "symbol": "createServer",
                                "reason": f"entry {ep_l} is server factory; HTTP request callback starts at {ln}",
                            })
                        break

    sink_sym = _enclosing_definition(
        sink_symbols if sink_symbols is not None else entry_symbols, co_l,
    )
    sink_name = str((sink_sym or {}).get("name") or "").strip()
    if sink_name and len(companions) < max_companions:
        cache = ops_cache if ops_cache is not None else {}
        cache_key = (co_f, sink_name)
        if cache_key not in cache:
            ops: list[dict[str, Any]] = []
            try:
                payload = browser.inspect_function_ops(co_f, sink_name)
            except Exception:  # a missing browser capability is never fatal
                payload = {}
            for op in payload.get("ops") or []:
                if not isinstance(op, dict):
                    continue
                if str(op.get("op_kind") or "") not in _SINK_OP_KINDS:
                    continue
                try:
                    op_line = int(op.get("line") or 0)
                except (TypeError, ValueError):
                    continue
                if op_line >= 1:
                    ops.append({"line": op_line, "op_kind": str(op.get("op_kind"))})
            cache[cache_key] = ops
        sink_ops = cache.get(cache_key) or []
        if sink_ops and all(op["line"] != co_l for op in sink_ops):
            # Nearest real sink; ties prefer the later line, because a sink is
            # normally the last thing a function does.
            best_op = min(sink_ops, key=lambda op: (abs(op["line"] - co_l), -op["line"]))
            companions.append({
                "tag": "ast_sink_anchor",
                "entry_file": ep_f,
                "entry_line": ep_l,
                "sink_file": co_f,
                "sink_line": best_op["line"],
                "symbol": sink_name,
                "reason": (
                    f"sink {co_l} is not a {best_op['op_kind']} op; "
                    f"real op is {best_op['line']}"
                ),
            })
        elif not sink_ops and sink_sym is not None and hasattr(browser, "read_lines"):
            # State-persistence / auth-commit sink anchor (0 LLM tokens):
            # access-control / pairing / user-mutation functions often contain
            # no exec/sql/ssrf op, so the real security-critical sink is the
            # final state-persistence or privilege-commit call inside the
            # enclosing function body (e.g. persistState, writeJsonFile, save).
            s_start = int(sink_sym.get("start_line") or 0)
            s_end = min(
                int(sink_sym.get("end_line") or s_start),
                s_start + 90,
            )
            if s_start >= 1 and s_end > s_start:
                try:
                    s_read = browser.read_lines(co_f, start_line=s_start, end_line=s_end)
                except Exception:
                    s_read = {}
                if isinstance(s_read, dict) and not s_read.get("error"):
                    persist_re = re.compile(
                        r"\b(?:persistState|saveState|writeJson\w*|writeFile\w*|"
                        r"updateUser|setRole|grantPermission|setPassword|"
                        r"saveConfig|writeConfig|commit)\s*\(",
                    )
                    commit_lines = [
                        ln for ln, body in _parse_numbered_lines(str(s_read.get("content") or ""))
                        if persist_re.search(body)
                    ]
                    if commit_lines:
                        best_commit = commit_lines[-1]
                        if abs(best_commit - co_l) > max(1, int(entry_gap)):
                            companions.append({
                                "tag": "ast_sink_anchor",
                                "entry_file": ep_f,
                                "entry_line": ep_l,
                                "sink_file": co_f,
                                "sink_line": best_commit,
                                "symbol": sink_name,
                                "reason": (
                                    f"sink {co_l} is mid-body in {sink_name}; "
                                    f"state-commit sink is {best_commit}"
                                ),
                            })
    return companions[:max_companions]


def validate_pair_on_disk(
    browser: Any, ep_f: str, ep_l: int, co_f: str, co_l: int,
) -> tuple[int, int] | None:
    """Validate a model pair against the snapshot, snapping near-miss lines.

    Existence alone is too weak (a blank or comment line exists on disk but
    cannot be an entry point), yet a strict "the line must carry code" rule
    discarded correct pairs whose line was the comment above the construct or
    a bare bracket line: in the 2026-12-09 uncovered20 run this cut GHSA-HF68's
    validated pairs from 10 to 4. Real code within :data:`LINE_SNAP_WINDOW`
    lines therefore keeps the pair, and the returned lines are already snapped
    so the exported finding points at code. Returns ``None`` when either side
    has no code within the window.
    """
    if not ep_f or not co_f or ep_l < 1 or co_l < 1:
        return None
    ep_snapped = _snap_line_to_code(browser, ep_f, ep_l)
    if ep_snapped is None:
        return None
    co_snapped = _snap_line_to_code(browser, co_f, co_l)
    if co_snapped is None:
        return None
    return ep_snapped, co_snapped


def _route_slice_clues(
    source_root: Path,
    anomalies: list[dict[str, Any]],
    *,
    seed_hits: list[FileHit] | None = None,
    max_routes: int = 12,
    max_files: int = 40,
    max_points_per_file: int = 4,
) -> tuple[str, dict[str, Any]]:
    """Slice candidate JS/TS routes and render the ``sliced`` ones as clues.

    Three inputs used to make this silently produce nothing on real
    repositories; each is fixed here:

    * the sink list is now :func:`vulnagent.research.sink_catalog.js_ts_sink_patterns`
      (JS/TS callees), not the C/C++ libc catalog -- passing ``strcpy``/``memcpy``
      to a TypeScript slicer matched nothing;
    * a file is sliced at its real ``app.get`` / ``router.post`` / exported
      handler lines instead of always ``line=1`` (an ``import`` line, which has
      no enclosing handler), and one file may contribute several route points;
    * the route file's local ``import``/``require`` targets are parsed too, so
      ``route.ts -> controller.ts -> service.ts`` resolves through the slicer's
      existing one-hop helper support.

    Returns ``(clues, telemetry)``. The telemetry is always populated, so a zero
    result is observable instead of indistinguishable from "never attempted".
    Any failure yields empty clues and an explicit ``status``: absence of a
    slice is never dressed up as "no flows".
    """
    import hashlib

    from vulnagent.benchmark.route_slice_targets import (
        local_import_targets,
        route_points_for_text,
    )
    from vulnagent.benchmark.typescript_slicing import (
        render_route_slice_clues,
        slice_typescript_routes,
    )
    from vulnagent.research.sink_catalog import js_ts_sink_patterns

    telemetry: dict[str, Any] = {
        "status": "not_attempted",
        "slicer_status": "",
        "slicer_reason": "",
        "files_scanned": 0,
        "route_files": 0,
        "import_files": 0,
        "routes_checked": 0,
        "route_points_skipped": 0,
        "sliced_count": 0,
        "callgraph_only_count": 0,
        "unresolved_count": 0,
        "clues_injected_chars": 0,
        "sink_patterns": 0,
    }

    candidate_files: list[tuple[str, int]] = []
    for anomaly in anomalies:
        file_rel = str(anomaly.get("file") or "")
        if file_rel:
            candidate_files.append((file_rel, int(anomaly.get("line") or 0)))
    for hit in seed_hits or []:
        relpath = str(getattr(hit, "relpath", "") or "")
        if relpath:
            candidate_files.append((relpath, 0))

    imported: list[str] = []
    routes: list[tuple[str, int]] = []
    route_files: list[str] = []
    for relpath, anomaly_line in candidate_files:
        if not relpath or not relpath.lower().endswith(_JS_TS_SUFFIXES):
            continue
        if relpath in route_files:
            # A later hit may still carry a usable anomaly line for a file we
            # already sliced from its declarations.
            if anomaly_line >= 1 and (relpath, anomaly_line) not in routes:
                if len(routes) < max_routes:
                    routes.append((relpath, anomaly_line))
            continue
        try:
            text = (source_root / relpath).read_text(
                encoding="utf-8", errors="replace",
            )
        except OSError:
            continue
        route_files.append(relpath)
        points = route_points_for_text(
            text, anomaly_line=anomaly_line, limit=max_points_per_file,
        )
        if not points:
            telemetry["route_points_skipped"] += 1
        for line in points:
            if len(routes) >= max_routes:
                break
            routes.append((relpath, line))
        for target in local_import_targets(relpath, text, source_root):
            if target not in imported and target not in route_files:
                imported.append(target)
        if len(route_files) + len(imported) >= max_files:
            break

    telemetry["route_files"] = len(route_files)
    telemetry["import_files"] = len(imported)
    if not routes:
        telemetry["status"] = "no_route_declarations"
        # A Go/Python-only repository has no JS/TS routes but is still sliceable.
        multilang_clues, multilang_telemetry = _multilang_route_slice_clues(
            source_root,
            anomalies,
            seed_hits=seed_hits,
            max_routes=max_routes,
            max_files=max_files,
        )
        telemetry["multilang"] = multilang_telemetry
        telemetry["clues_injected_chars"] = len(multilang_clues)
        return multilang_clues, telemetry

    files: list[tuple[str, str]] = []
    for relpath in [*route_files, *imported][:max_files]:
        try:
            raw = (source_root / relpath).read_bytes()
        except OSError:
            continue
        files.append((relpath, hashlib.sha256(raw).hexdigest()))
    telemetry["files_scanned"] = len(files)
    if not files:
        telemetry["status"] = "source_unreadable"
        return "", telemetry

    sink_patterns = js_ts_sink_patterns()
    telemetry["sink_patterns"] = len(sink_patterns)
    try:
        result = slice_typescript_routes(
            source_root=source_root,
            files=files,
            routes=routes,
            sink_patterns=sink_patterns,
        )
    except Exception as exc:  # slicing is an optional clue, never a hard dependency
        telemetry["status"] = "error"
        telemetry["slicer_reason"] = type(exc).__name__
        return "", telemetry

    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    telemetry["slicer_status"] = str(result.get("status") or "")
    telemetry["slicer_reason"] = str(result.get("reason") or "")
    telemetry["routes_checked"] = int(summary.get("routes") or 0)
    telemetry["sliced_count"] = int(summary.get("sliced") or 0)
    telemetry["callgraph_only_count"] = int(summary.get("callgraph_only") or 0)
    telemetry["unresolved_count"] = int(summary.get("unresolved") or 0)
    telemetry["status"] = (
        "ok" if result.get("status") == "ok" else str(result.get("status") or "unavailable")
    )

    clues = render_route_slice_clues(result)
    telemetry["clues_injected_chars"] = len(clues)
    # Bounded, machine-readable view of the same ``sliced`` rows the clues
    # narrate. Fusion scores a candidate that lands on one of these pairs; the
    # prompt never claims anything this list does not contain.
    sliced_pairs: list[dict[str, Any]] = []
    for row in result.get("routes") or []:
        if len(sliced_pairs) >= 24:
            break
        if not isinstance(row, dict) or row.get("relation_status") != "sliced":
            continue
        for path in row.get("paths") or []:
            if len(sliced_pairs) >= 24:
                break
            if not isinstance(path, dict):
                continue
            sink_file = str(path.get("sink_file") or row.get("entry_file") or "")
            try:
                entry_line = int(row.get("entry_line") or 0)
                sink_line = int(path.get("sink_line") or 0)
            except (TypeError, ValueError):
                continue
            if not sink_file or entry_line < 1 or sink_line < 1:
                continue
            sliced_pairs.append({
                "entry_file": str(row.get("entry_file") or ""),
                "entry_line": entry_line,
                "sink_file": sink_file,
                "sink_line": sink_line,
                "callee": str(path.get("callee") or ""),
            })
    telemetry["sliced_pairs"] = sliced_pairs
    multilang_clues, multilang_telemetry = _multilang_route_slice_clues(
        source_root,
        anomalies,
        seed_hits=seed_hits,
        max_routes=max_routes,
        max_files=max_files,
    )
    telemetry["multilang"] = multilang_telemetry
    if multilang_clues:
        telemetry["clues_injected_chars"] += len(multilang_clues)
        return f"{clues}\n{multilang_clues}".strip(), telemetry
    return clues, telemetry


def _multilang_route_slice_clues(
    source_root: Path,
    anomalies: list[dict[str, Any]],
    *,
    seed_hits: list[FileHit] | None = None,
    max_routes: int = 12,
    max_files: int = 40,
) -> tuple[str, dict[str, Any]]:
    """Go/Python sibling of :func:`_route_slice_clues` (same honesty contract).

    Reported under ``route_slice_telemetry["multilang"]`` with per-language
    counters so a zero result stays distinguishable from "never attempted".
    """
    import hashlib

    from vulnagent.benchmark.multilang_route_slice import (
        go_route_points,
        python_route_points,
        render_multilang_route_clues,
        slice_multilang_routes,
    )

    telemetry: dict[str, Any] = {
        "status": "not_attempted",
        "route_files": 0,
        "routes_checked": 0,
        "sliced_count": 0,
        "callgraph_only_count": 0,
        "unresolved_count": 0,
        "languages": {"go": 0, "python": 0},
        "reason": "",
    }
    go_suffixes = (".go",)
    python_suffixes = (".py",)

    candidate_files: list[tuple[str, int]] = []
    for anomaly in anomalies:
        file_rel = str(anomaly.get("file") or "")
        if file_rel:
            candidate_files.append((file_rel, int(anomaly.get("line") or 0)))
    for hit in seed_hits or []:
        relpath = str(getattr(hit, "relpath", "") or "")
        if relpath:
            candidate_files.append((relpath, 0))

    routes: list[tuple[str, int]] = []
    route_files: list[str] = []
    files: list[tuple[str, str]] = []
    for relpath, anomaly_line in candidate_files:
        if len(routes) >= max_routes or len(route_files) >= max_files:
            break
        lowered = relpath.lower()
        if not lowered.endswith(go_suffixes + python_suffixes):
            continue
        if relpath in route_files:
            continue
        try:
            text = (source_root / relpath).read_text(encoding="utf-8", errors="replace")
            raw = (source_root / relpath).read_bytes()
        except OSError:
            continue
        route_files.append(relpath)
        files.append((relpath, hashlib.sha256(raw).hexdigest()))
        if lowered.endswith(go_suffixes):
            points = [line for line, _method, _handler in go_route_points(text)]
        else:
            points = [line for line, _method, _function in python_route_points(text)]
        for line in points[:4]:
            if len(routes) >= max_routes:
                break
            routes.append((relpath, line))

    telemetry["route_files"] = len(route_files)
    if not routes:
        telemetry["status"] = "no_route_declarations"
        return "", telemetry
    try:
        result = slice_multilang_routes(
            source_root=source_root, files=files, routes=routes,
        )
    except Exception as exc:  # slicing is an optional clue, never a hard dependency
        telemetry["status"] = "error"
        telemetry["reason"] = type(exc).__name__
        return "", telemetry

    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    telemetry["status"] = str(result.get("status") or "unavailable")
    telemetry["routes_checked"] = int(summary.get("routes") or 0)
    telemetry["sliced_count"] = int(summary.get("sliced") or 0)
    telemetry["callgraph_only_count"] = int(summary.get("callgraph_only") or 0)
    telemetry["unresolved_count"] = int(summary.get("unresolved") or 0)
    languages = summary.get("languages")
    if isinstance(languages, dict):
        telemetry["languages"] = {
            str(key): int(value) for key, value in languages.items()
        }
    telemetry["reason"] = str(result.get("reason") or "")
    return render_multilang_route_clues(result), telemetry


def _build_title_file_prebrief(
    title: str,
    browser: Any,
    seed_hits: list[FileHit] | None = None,
    *,
    max_files: int = 3,
    max_symbols_per_file: int = 25,
    max_chars: int = 1200,
) -> tuple[str, list[str]]:
    """Pre-load compact symbol outlines for production files explicitly named in ``title``.

    Strictly consumes only the public advisory title (via ``title_file_hints``)
    and admitted production files; test fixtures and denylisted paths are excluded.
    """
    from vulnagent.benchmark.course_vulngym_localize import title_file_hints
    from vulnagent.research.code_browser import is_example_path, is_test_path

    hints = title_file_hints(title)
    if not hints:
        return "", []
    score_by_file = {
        normalize_course_path(hit.relpath): int(hit.score)
        for hit in (seed_hits or [])
    }
    matched_ranked: list[tuple[int, int, int, str]] = []
    seen_files: set[str] = set()
    for raw_hint in hints[:6]:
        norm_hint = normalize_course_path(raw_hint)
        basename = PurePosixPath(norm_hint).name
        if not basename:
            continue
        has_dir_qualifier = "/" in norm_hint
        listing = browser.list_files(glob_pattern=f"**/{basename}", limit=80)
        prod_matches: list[str] = []
        for rel in (listing.get("files") or []):
            rel_norm = normalize_course_path(str(rel))
            if not rel_norm or rel_norm in seen_files:
                continue
            if is_test_path(rel_norm) or is_example_path(rel_norm):
                continue
            if has_dir_qualifier and not rel_norm.endswith(norm_hint):
                continue
            prod_matches.append(rel_norm)
        # Ambiguity guard: when a bare basename (e.g. routes.py, service.go) matches
        # >5 production files, disambiguate using seed_hits + distinctive title tokens
        # instead of blindly dropping every match.
        if not has_dir_qualifier and (
            len(prod_matches) > 5 or bool(listing.get("truncated"))
        ):
            import re as _re

            _generic_stop = {
                "missing", "bypass", "injection", "remote", "execution", "arbitrary",
                "unauthorized", "authentication", "authorization", "access", "control",
                "server", "client", "route", "routes", "service", "index", "handler",
                "vulnerability", "allows", "leading", "via", "and", "the", "for",
                "with", "from", "ghsa", "cve",
            }
            expanded_title = _re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", title)
            title_toks = [
                tok.lower()
                for tok in _re.findall(r"[A-Za-z][A-Za-z0-9_-]{3,}", expanded_title)
                if tok.lower() not in _generic_stop and not tok.lower().startswith(("cve-", "ghsa-"))
            ]
            disambiguated = [
                rel_norm
                for rel_norm in prod_matches
                if score_by_file.get(rel_norm, 0) > 0
                or any(tok in rel_norm.lower() for tok in title_toks)
            ]
            if not disambiguated:
                continue
            prod_matches = disambiguated[:8]
        for rel_norm in prod_matches:
            seen_files.add(rel_norm)
            exact_suffix = 0 if (norm_hint and rel_norm.endswith(norm_hint)) else 1
            matched_ranked.append((
                exact_suffix,
                -score_by_file.get(rel_norm, 0),
                rel_norm.count("/"),
                rel_norm,
            ))

    matched_ranked.sort()
    chosen_files = [item[3] for item in matched_ranked[:max_files]]
    if not chosen_files:
        return "", []

    lines_out: list[str] = ["TITLE-REFERENCED FILE OUTLINES:"]
    used_chars = len(lines_out[0])
    prebrief_files: list[str] = []
    for rel in chosen_files:
        outline = browser.get_outline(rel, max_symbols=max_symbols_per_file)
        if outline.get("error"):
            continue
        syms = outline.get("symbols") or []
        primary = [s for s in syms if s.get("kind") != "binding"] or syms
        sym_tokens: list[str] = []
        for s in primary[:max_symbols_per_file]:
            parent = str(s.get("parent_name") or "")
            name = f"{parent}.{s['name']}" if parent else str(s.get("name") or "")
            sym_tokens.append(f"{name}[{s['start_line']}-{s['end_line']}]")
        summary = (
            f"- {rel} ({outline.get('total_lines', 0)}L): "
            + (", ".join(sym_tokens) if sym_tokens else "(no extracted symbols)")
        )
        if used_chars + len(summary) + 1 > max_chars:
            remaining = max_chars - used_chars - 5
            if remaining <= 40:
                break
            summary = summary[:remaining] + "..."
        lines_out.append(summary)
        used_chars += len(summary) + 1
        prebrief_files.append(rel)

    if not prebrief_files:
        return "", []
    return "\n".join(lines_out), prebrief_files


def _merge_slice_first_seed_findings(
    validated: list[dict[str, Any]],
    seen: set[tuple[str, int, str, int]],
    public: dict[str, Any],
    source_root: Path,
    browser: Any,
    audit_bundle: dict[str, Any] | None,
    *,
    max_findings: int,
    telemetry: dict[str, Any] | None = None,
) -> int:
    """Disabled raw-seed merge: static packets never enter ranking un-reviewed.

    Packets are sent to :func:`review_audit_bundle_with_llm`; only structured
    model-reviewed, disk-validated findings are merged elsewhere.  This keeps a
    compatibility entry point that records zero raw additions for old callers.
    """
    if telemetry is not None:
        telemetry["packet_seed_raw_merge_disabled"] = True
        telemetry.setdefault("packet_seed_count", 0)
        telemetry.setdefault("packet_seed_added", 0)
    return 0


def _merge_reviewed_slice_findings(
    validated: list[dict[str, Any]],
    seen: set[tuple[str, int, str, int]],
    reviewed_findings: list[dict[str, Any]],
    *,
    max_findings: int,
) -> int:
    """Merge LLM-reviewed Slice-First findings preserving full guard context."""
    added = 0
    for item in reviewed_findings or []:
        if len(validated) >= max(0, int(max_findings)):
            break
        ep = item.get("entry_point") or {}
        co = item.get("critical_operation") or {}
        ep_file = normalize_course_path(str(ep.get("file") or ""))
        co_file = normalize_course_path(str(co.get("file") or ""))
        ep_line = int(ep.get("line") or 0)
        co_line = int(co.get("line") or 0)
        if not ep_file or not co_file or ep_line < 1 or co_line < 1:
            continue
        key = (ep_file, ep_line, co_file, co_line)
        if key in seen:
            continue
        seen.add(key)
        merged = dict(item)
        merged["entry_point"] = {"file": ep_file, "line": ep_line}
        merged["critical_operation"] = {"file": co_file, "line": co_line}
        merged["origin"] = str(
            merged.get("origin") or "interactive_code_browser:slice_first_reviewed")
        merged.setdefault("reviewed", True)
        validated.append(merged)
        added += 1
    return added


def _fallback_slice_first_seeds(
    validated: list[dict[str, Any]],
    seen: set[tuple[str, int, str, int]],
    public: dict[str, Any],
    source_root: Path,
    browser: Any,
    audit_bundle: dict[str, Any] | None,
    *,
    max_findings: int = 3,
) -> int:
    """Low-confidence fallback used ONLY when every LLM produced zero findings."""
    if validated or not isinstance(audit_bundle, dict):
        return 0
    from vulnagent.benchmark.vulngym.slice_first import packet_seed_candidates
    from vulnagent.research.code_browser import is_test_path

    seeds = packet_seed_candidates(audit_bundle, source_root, public)
    added = 0
    for seed in seeds:
        if len(validated) >= max(1, int(max_findings)):
            break
        ep = seed.get("entry_point") or {}
        co = seed.get("critical_operation") or {}
        ep_file = normalize_course_path(str(ep.get("file") or ""))
        co_file = normalize_course_path(str(co.get("file") or ""))
        if is_test_path(ep_file) or is_test_path(co_file):
            continue
        snapped = validate_pair_on_disk(
            browser, ep_file, int(ep.get("line") or 0), co_file, int(co.get("line") or 0))
        if snapped is None:
            continue
        ep_line, co_line = snapped
        key = (ep_file, ep_line, co_file, co_line)
        if key in seen:
            continue
        seen.add(key)
        validated.append({
            "repo_url": public.get("repo_url", ""),
            "commit": public.get("commit", ""),
            "origin": "interactive_code_browser:slice_first_fallback",
            "note": str(seed.get("note") or "low-confidence static packet")[:160],
            "entry_point": {"file": ep_file, "line": ep_line},
            "critical_operation": {"file": co_file, "line": co_line},
            "guard_context": str(seed.get("guard_context") or "")[:900],
            "l3_guard_context": str(seed.get("guard_context") or "")[:900],
            "confidence": 0.25,
            "fallback": True,
        })
        added += 1
    return added


_ROUTE_OR_DECL_LINE_RE = re.compile(
    r"""(?:\.(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|HandleFunc|Handle|all|route|api_route)\s*\(|"""
    r"""^\s*(?:@[\w.]+\.(?:get|post|put|delete|patch|route|api_route)\b|(?:async\s+)?def\s+|func\s+))""",
    re.IGNORECASE,
)


def _upgrade_degenerate_route_sinks(
    validated: list[dict[str, Any]],
    seen: set[tuple[str, int, str, int]],
    source_root: Path,
    browser: Any,
    program_graph: Any,
) -> int:
    """Resolve degenerate ``file:L -> file:L`` route findings to their real handler/op line.

    When an explorer or packet emits the exact same route-registration line as
    both ``entry_point`` and ``critical_operation`` (e.g. ``r.DELETE(..., s.DeleteHandler)``
    or an Express inline callback header), deterministically locate the handler
    symbol or sensitive operation line inside its body on disk and upgrade the
    ``critical_operation`` coordinate.
    """
    if not validated:
        return 0
    from vulnagent.research.auth_matrix_analyzer import locate_handler_critical_line

    upgraded = 0
    for item in validated:
        ep = item.get("entry_point") or {}
        co = item.get("critical_operation") or {}
        ep_f = normalize_course_path(str(ep.get("file") or ""))
        co_f = normalize_course_path(str(co.get("file") or ""))
        ep_l = int(ep.get("line") or 0)
        co_l = int(co.get("line") or 0)
        if not ep_f or ep_f != co_f or ep_l < 1 or ep_l != co_l:
            continue
        target_path = (source_root / ep_f).resolve()
        try:
            if not target_path.is_relative_to(source_root.resolve()) or not target_path.is_file():
                continue
            lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not (1 <= ep_l <= len(lines)):
            continue
        if not _ROUTE_OR_DECL_LINE_RE.search(lines[ep_l - 1]):
            continue
        new_f, new_l = locate_handler_critical_line(
            source_root, ep_f, ep_l, program_graph,
        )
        new_f = normalize_course_path(new_f)
        if not new_f or new_l < 1 or (new_f == ep_f and new_l == ep_l):
            continue
        snapped = validate_pair_on_disk(browser, ep_f, ep_l, new_f, new_l)
        if snapped is None:
            continue
        s_ep_l, s_co_l = snapped
        new_key = (ep_f, s_ep_l, new_f, s_co_l)
        if new_key in seen:
            continue
        seen.add(new_key)
        item["entry_point"] = {"file": ep_f, "line": s_ep_l}
        item["critical_operation"] = {"file": new_f, "line": s_co_l}
        upgraded += 1
    return upgraded


def _rank_interactive_findings_for_top_k(
    validated: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Promote diverse sinks and cross-file boundary lifts into Top-10 losslessly.

    Preserves every item in ``validated`` (zero loss to Recall@20/Recall@48)
    while preventing one over-represented sink line from monopolizing Top-5 /
    Top-10 and elevating ``verifier_lifted``, ``caller_backtrack_hop1/hop2``,
    and non-redundant enclosing anchors into the Top-10 window.
    """
    if len(validated) <= 5:
        return list(validated)

    def _sink_bucket(item: dict[str, Any]) -> tuple[str, int]:
        co = item.get("critical_operation") or {}
        return (str(co.get("file") or ""), int(co.get("line") or 0) // 10)

    primary_origins = {
        "interactive_code_browser",
        "interactive_code_browser:verifier",
        "interactive_code_browser:verifier_lifted",
        # LLM-reviewed Slice-First findings passed static call-chain + review
        # validation and are first-class primaries, never tail "other" items.
        "interactive_code_browser:slice_first_reviewed",
        # Dual-branch primaries: a pair a specialist actually answered with is
        # stronger evidence than any derived expansion of it, so it must never
        # sit behind graph/mitm or anchor variants.
        "interactive_code_browser:dual_consensus",
        "interactive_code_browser:bottom_up_sink",
        "interactive_code_browser:top_down_entry",
        "interactive_code_browser:single_explorer",
        "interactive_code_browser:ensemble_consensus",
        "interactive_code_browser:selective_deep_wave",
        "interactive_code_browser:workflow_trigger_sink",
    }
    backtrack_origins = {
        "interactive_code_browser:cross_wave_bridge",
        "interactive_code_browser:callee_forward_hop1",
        "interactive_code_browser:caller_backtrack_hop2",
        "interactive_code_browser:caller_backtrack_hop1",
        "interactive_code_browser:caller_backtrack",
    }
    anchor_origins = {
        "interactive_code_browser:enclosing_entry_anchor",
        "interactive_code_browser:enclosing_sink_anchor",
        "interactive_code_browser:enclosing_both_anchor",
        "interactive_code_browser:same_file_sink_entry",
        # AST-aligned anchors: same file pair with the off-by-a-few-lines
        # coordinate corrected, so they are as trustworthy as the enclosing set.
        "interactive_code_browser:ast_entry_anchor",
        "interactive_code_browser:ast_sink_anchor",
    }

    primary: list[int] = []
    packet: list[int] = []
    backtrack: list[int] = []
    anchors: list[int] = []
    other: list[int] = []
    packet_origins = {"interactive_code_browser:slice_first_packet"}
    for idx, item in enumerate(validated):
        org = str(item.get("origin") or "")
        if org in primary_origins:
            primary.append(idx)
        elif org in packet_origins:
            packet.append(idx)
        elif org in backtrack_origins:
            backtrack.append(idx)
        elif org in anchor_origins:
            anchors.append(idx)
        else:
            other.append(idx)

    # Prefer hop2 boundary callers, downward callee sinks, and cross-wave bridges ahead of hop1 within backtrack pool.
    backtrack.sort(key=lambda idx: (
        0 if (
            str(validated[idx].get("origin") or "").endswith("_hop2")
            or str(validated[idx].get("origin") or "").endswith(":cross_wave_bridge")
            or str(validated[idx].get("origin") or "").endswith(":callee_forward_hop1")
        ) else 1,
        idx,
    ))
    # Consensus-Preserving Stratified Primary Ordering:
    # - Tier 0: dual_consensus, ensemble_consensus, explorer+reviewed
    #   corroboration, and non-auth_gap reviewed slices/configs (e.g. exact
    #   value-propagated slice string.py:111 -> mustache.py:382).
    # - Tier 1: targeted interactive specialist branches (selective_deep_wave,
    #   bottom_up_sink, top_down_entry, verifier_lifted, single_explorer).
    # - Tier 2: standalone heuristic auth_gap reviewed packets (capped <=2
    #   Top-5 slots when Tier 0/1 findings exist so broad missing-auth packets
    #   never evict dual_consensus / specialist discoveries out of Top-5).
    def _is_standalone_auth_gap(item: dict[str, Any]) -> bool:
        org = str(item.get("origin") or "")
        pkt_kind = str(item.get("packet_kind") or "").strip().lower()
        return (
            org == "interactive_code_browser:slice_first_reviewed"
            and pkt_kind == "auth_gap"
        )

    def _primary_tier(item: dict[str, Any]) -> int:
        org = str(item.get("origin") or "")
        if _is_standalone_auth_gap(item):
            return 2
        if org in {
            "interactive_code_browser:dual_consensus",
            "interactive_code_browser:ensemble_consensus",
            "interactive_code_browser:slice_first_reviewed",
        } or item.get("reviewed") is True:
            return 0
        return 1

    tier0: list[int] = []
    tier1: list[int] = []
    tier2_auth_gap: list[int] = []
    for idx in primary:
        tier = _primary_tier(validated[idx])
        if tier == 0:
            tier0.append(idx)
        elif tier == 1:
            tier1.append(idx)
        else:
            tier2_auth_gap.append(idx)

    # Preserve input score order within each tier, preferring external boundary
    # entrypoints (routes/handlers/controllers/gateway/monitor/webhook) ahead of
    # internal service/helper files when both are Tier-0 consensus findings.
    _boundary_entry_re = re.compile(
        r"(?:^|/)(?:route|routes|router|routers|controller|controllers|"
        r"handler|handlers|endpoint|endpoints|api|views|server|gateway|rpc|"
        r"monitor|webhook|webhooks)(?:/|[._-])",
        re.IGNORECASE,
    )

    def _is_boundary_ep(idx: int) -> bool:
        ep_file = str((validated[idx].get("entry_point") or {}).get("file") or "")
        return bool(_boundary_entry_re.search(ep_file))

    tier0.sort(key=lambda idx: (
        0 if (
            str(validated[idx].get("origin") or "") in {
                "interactive_code_browser:dual_consensus",
                "interactive_code_browser:ensemble_consensus",
                "interactive_code_browser:slice_first_reviewed",
            }
            or validated[idx].get("reviewed") is True
        ) else 1,
        0 if _is_boundary_ep(idx) else 1,
        idx,
    ))
    def _is_degenerate_self(idx: int) -> bool:
        it = validated[idx]
        ep = it.get("entry_point") or {}
        co = it.get("critical_operation") or {}
        try:
            return (
                str(ep.get("file") or "") == str(co.get("file") or "")
                and abs(int(ep.get("line") or 0) - int(co.get("line") or 0)) <= 2
            )
        except (TypeError, ValueError):
            return False

    tier1.sort(key=lambda idx: (1 if _is_degenerate_self(idx) else 0, idx))
    primary = [*tier0, *tier1, *tier2_auth_gap]

    selected: list[int] = []
    used: set[int] = set()
    bucket_counts: dict[tuple[str, int], int] = {}
    pair_counts: dict[tuple[str, str], int] = {}

    def _file_pair(item: dict[str, Any]) -> tuple[str, str]:
        ep = item.get("entry_point") or {}
        co = item.get("critical_operation") or {}
        return (str(ep.get("file") or ""), str(co.get("file") or ""))

    def _try_pick(
        pool: list[int],
        *,
        max_take: int,
        limit: int = 10,
        max_per_bucket: int | None = None,
        max_per_pair: int | None = None,
        require_new_bucket: bool = False,
        require_new_pair: bool = False,
    ) -> int:
        taken = 0
        for idx in pool:
            if taken >= max_take or len(selected) >= limit:
                break
            if idx in used:
                continue
            item = validated[idx]
            b = _sink_bucket(item)
            pair = _file_pair(item)
            if require_new_bucket and bucket_counts.get(b, 0) > 0:
                continue
            if require_new_pair and pair_counts.get(pair, 0) > 0:
                continue
            if max_per_bucket is not None and bucket_counts.get(b, 0) >= max_per_bucket:
                continue
            if max_per_pair is not None and pair_counts.get(pair, 0) >= max_per_pair:
                continue
            selected.append(idx)
            used.add(idx)
            bucket_counts[b] = bucket_counts.get(b, 0) + 1
            pair_counts[pair] = pair_counts.get(pair, 0) + 1
            taken += 1
        return taken

    # Top-5: Consensus-Preserving Stratified Primary fill.
    # 1) Tier 0 (dual/ensemble consensus + reviewed data-flow slices/configs)
    # 2) Tier 1 (targeted interactive specialists)
    # 3) Tier 2 (standalone auth_gap reviewed packets, capped <=2 when Tier 0/1
    #    findings exist so generic auth-gap clusters cannot crowd out hits).
    tier01 = [*tier0, *tier1]
    consensus_file_pairs = {_file_pair(validated[idx]) for idx in tier0}
    _try_pick(
        tier0, max_take=5, limit=5, require_new_pair=True, require_new_bucket=True,
    )
    _try_pick(
        tier0, max_take=5, limit=5, max_per_pair=2, require_new_bucket=True,
    )
    # Multi-entrypoint Tier-0 consensus: when >=2 distinct entrypoints (e.g. an
    # external HTTP handler AND an internal service) both achieve consensus on
    # the same critical sink bucket, allow up to 2 consensus entrypoints into
    # Top-5 ahead of single-branch Tier-1 candidates.
    _try_pick(
        tier0, max_take=2, limit=5, require_new_pair=True, max_per_bucket=2,
    )
    # Tier-0.5 External Boundary -> Consensus Sink / Consensus Entry promotion:
    # when Tier-0 consensus pinned a critical sink via internal non-boundary
    # modules, allow 1 Top-5 slot for a Tier-1 or cross-wave/AST-anchored
    # external boundary handler (handler/routes/controller/gateway/monitor/
    # webhook) targeting that exact consensus sink (preferring Tier-1, then
    # AST-resolved entry anchors like createServer callbacks, then bridges).
    consensus_sink_buckets = {_sink_bucket(validated[i]) for i in tier0}
    if consensus_sink_buckets:
        tier1_boundary_to_consensus_sink = [
            idx for idx in tier1
            if _is_boundary_ep(idx)
            and _sink_bucket(validated[idx]) in consensus_sink_buckets
        ]
        picked_t05 = _try_pick(
            tier1_boundary_to_consensus_sink, max_take=1, limit=5,
            require_new_pair=True, max_per_bucket=3,
        )
        if picked_t05 == 0:
            derived_boundary_to_consensus_sink = [
                idx for idx in (
                    *[i for i in anchors if str(validated[i].get("origin") or "").endswith(":ast_entry_anchor")],
                    *backtrack,
                )
                if _is_boundary_ep(idx)
                and _file_pair(validated[idx])[0] != _file_pair(validated[idx])[1]
                and _sink_bucket(validated[idx]) in consensus_sink_buckets
            ]
            _try_pick(
                derived_boundary_to_consensus_sink, max_take=1, limit=5,
                require_new_pair=True, max_per_bucket=3,
            )
    # Consensus-file second-sink reservation: when Tier-0 consensus pins a file
    # pair (e.g. a consensus workflow or handler/sink file) with only 1 sink
    # bucket so far, reserve at most 1 Top-5 slot for the top distinct-sink
    # Tier-1 candidate in that exact consensus file pair before single-branch
    # peripheral files claim slots #2..#5.
    if consensus_file_pairs:
        tier1_in_consensus_pair = [
            idx for idx in tier1
            if _file_pair(validated[idx]) in consensus_file_pairs
        ]
        _try_pick(
            tier1_in_consensus_pair, max_take=1, limit=5,
            max_per_pair=2, require_new_bucket=True,
        )
    # Cross-file backtrack Top-5 reserve for pure internal-helper consensus:
    # if slots #0..#3 are all same-file internal helpers (none matching an
    # external boundary path) and a cross-file caller_backtrack exists, reserve
    # slot #4 so callers of an insecure utility (e.g. httpSecurity.ts) reach Top-5.
    cross_file_backtrack = [
        idx for idx in backtrack
        if _file_pair(validated[idx])[0] != _file_pair(validated[idx])[1]
    ]
    pre_t1_limit = 5
    if (
        cross_file_backtrack
        and len(selected) <= 4
        and all(
            _file_pair(validated[i])[0] == _file_pair(validated[i])[1]
            and not _is_boundary_ep(i)
            for i in selected
        )
    ):
        pre_t1_limit = 4
    _try_pick(
        tier1, max_take=pre_t1_limit, limit=pre_t1_limit,
        require_new_pair=True, require_new_bucket=True,
    )
    _try_pick(
        tier1, max_take=pre_t1_limit, limit=pre_t1_limit,
        max_per_pair=2, require_new_bucket=True,
    )
    _try_pick(
        tier01, max_take=pre_t1_limit, limit=pre_t1_limit, require_new_pair=True,
    )
    _try_pick(
        tier01, max_take=pre_t1_limit, limit=pre_t1_limit, max_per_pair=2,
    )
    # Single-file libraries share one (file, file) pair across all findings;
    # fill remaining Top-5 slots with distinct primary sink buckets before
    # falling back to derived anchors/backtrack or standalone auth_gap packets.
    _try_pick(
        tier01, max_take=pre_t1_limit, limit=pre_t1_limit, require_new_bucket=True,
    )
    if (
        pre_t1_limit == 4
        and len(selected) <= 4
        and cross_file_backtrack
        and all(
            _file_pair(validated[i])[0] == _file_pair(validated[i])[1]
            and not _is_boundary_ep(i)
            for i in selected
        )
    ):
        _try_pick(cross_file_backtrack, max_take=1, limit=5)
    auth_gap_cap = 2 if tier01 else 5
    _try_pick(
        tier2_auth_gap, max_take=auth_gap_cap, limit=5,
        require_new_pair=True, require_new_bucket=True,
    )
    _try_pick(
        tier2_auth_gap, max_take=max(0, auth_gap_cap - sum(1 for i in selected if i in tier2_auth_gap)),
        limit=5, max_per_pair=2, require_new_bucket=True,
    )
    # Only if primary findings do not fill Top-5, add backtrack callers and
    # enclosing anchors (never multiple anchor clones ahead of primaries).
    picked_backtrack = _try_pick(backtrack, max_take=2, limit=5)
    picked_anchors = _try_pick(anchors, max_take=2, limit=5)
    picked_packet = _try_pick(packet, max_take=2, limit=5)
    _try_pick(primary, max_take=5 - len(selected), limit=5)

    # Top-10: promote up to 2 cross-file backtrack callers and up to 2
    # enclosing-signature anchors, then deterministic packet seeds / diverse
    # primaries.  Reserved caps prevent one sink from monopolizing the tail.
    picked_backtrack += _try_pick(
        backtrack, max_take=max(0, 2 - picked_backtrack), limit=10)
    picked_anchors += _try_pick(
        anchors, max_take=max(0, 2 - picked_anchors), limit=10)
    primary_selected = sum(1 for idx in selected if idx in set(primary))
    _try_pick(
        packet,
        max_take=max(0, (4 if primary_selected < 2 else 2) - picked_packet),
        limit=10,
        require_new_bucket=True,
    )
    _try_pick(primary, max_take=10 - len(selected), limit=10, max_per_bucket=3)

    # Append all remaining candidates losslessly in original priority order.
    for pool in (primary, packet, backtrack, anchors, other):
        for idx in pool:
            if idx not in used:
                selected.append(idx)
                used.add(idx)

    return [validated[idx] for idx in selected]


_PHASE_TIMING_KEYS = (
    "audit_bundle",
    "pre_retrieval",
    "interactive_browse",
    "l3_trace",
    "neural_rerank",
    "skeptic",
    "listwise_adjudicator",
    "target_micro_exec",
)


def _new_phase_timings() -> dict[str, float]:
    """Stable phase-timing map persisted in every interactive trace."""

    return {key: 0.0 for key in _PHASE_TIMING_KEYS}


def _task_phase_scope(task_scope_prefix: str | None, suffix: str) -> Any:
    """Return a context manager binding chat calls to one task phase scope."""
    from contextlib import nullcontext

    if not task_scope_prefix:
        return nullcontext()
    from vulnagent.llm.call_context import task_spend_scopes

    return task_spend_scopes((f"task:{task_scope_prefix}:{suffix}",))


def _add_phase_timing(
    timings: dict[str, float], key: str, started_at: float,
) -> None:
    timings[key] = round(
        float(timings.get(key, 0.0)) + max(0.0, time.perf_counter() - started_at),
        3,
    )


def _run_l3_enrichment(
    records: list[dict[str, Any]],
    browser: Any,
    source_root: Path,
    *,
    category_text: str,
    enable_micro_probe: bool,
    program_graph: Any,
    phase_timings: dict[str, float],
) -> dict[str, Any]:
    """Shared zero-token deterministic L3 trace/middleware enrichment."""

    l3_started = time.perf_counter()
    telemetry = apply_deterministic_l3(
        records,
        browser,
        source_root,
        category_text=category_text,
        max_trace=10,
        max_probe=5,
        enable_micro_probe=bool(enable_micro_probe),
        program_graph=program_graph,
    )
    _add_phase_timing(phase_timings, "l3_trace", l3_started)
    return telemetry


def _skeptic_models(
    llm: Any | None,
    llm_secondary: Any | None,
    escalation_llm: Any | None,
) -> tuple[Any | None, Any | None]:
    """Pick the fast reviewer and the optional bounded escalation model."""

    pool = [
        item for item in (escalation_llm, llm, llm_secondary)
        if item is not None
    ]
    if not pool:
        return None, None

    def _name(item: Any) -> str:
        return str(getattr(item, "model", "") or "").lower()

    fast = next(
        (
            item for item in pool
            if "v4-flash" in _name(item) and "4.1" not in _name(item)
        ),
        None,
    )
    if fast is None:
        fast = llm if llm is not None else pool[0]
    strong = next(
        (item for item in pool if "4.1" in _name(item) and item is not fast),
        None,
    )
    if strong is None and escalation_llm is not None and escalation_llm is not fast:
        strong = escalation_llm
    if strong is fast:
        strong = None
    return fast, strong


def _skeptic_candidate_id(rec: dict[str, Any]) -> str:
    ep_f, ep_l, co_f, co_l = _candidate_key(rec)
    return f"{ep_f}:{ep_l}->{co_f}:{co_l}"


async def _run_skeptic_review(
    records: list[dict[str, Any]],
    browser: Any,
    *,
    llm: Any | None,
    llm_secondary: Any | None,
    escalation_llm: Any | None,
    enable_skeptic: bool,
    skeptic_top_k: int,
    task_scope_prefix: str | None,
    phase_timings: dict[str, float],
) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any], list[list[dict[str, Any]]]]:
    """Shared disk-verified Skeptic arbitration with independent scope.

    Demoted candidates move to the tail and are never deleted. The returned
    usage/attempt lists stay aligned one-to-one for run-level accounting.
    """

    skeptic_telemetry: dict[str, Any] = {"enabled": False, "reviewed": 0}
    skeptic_usages: list[Any] = []
    skeptic_attempt_records: list[list[dict[str, Any]]] = []
    skeptic_started = time.perf_counter()
    if enable_skeptic and records:
        from vulnagent.research.skeptic_verifier import (
            SkepticCandidate,
            SkepticVerifier,
            demote_verified_refutations,
        )

        skeptic_fast_llm, _skeptic_escalation_llm = _skeptic_models(
            llm, llm_secondary, escalation_llm)
        # Fast probe-free Skeptic stays purely on deepseek-v4-flash so a slow
        # deepseek-v4.1-flash escalation call never stacks inside the 120s cap
        # and leaves a cancelled/pending_reconciliation ledger entry.
        skeptic_escalation_llm = None
        skeptic_timeout = 120.0
        verifier = SkepticVerifier(
            llm=skeptic_fast_llm,
            escalation_llm=skeptic_escalation_llm,
            browser=browser,
            max_top=skeptic_top_k,
            max_contested=skeptic_top_k,
            max_tool_calls=max(10, int(skeptic_top_k)),
            max_output_tokens=1024,
            max_concurrency=2,
            prefetch_excerpt=True,
            reasoning_effort="off",
            enable_guard_probes=False,
            max_guard_probes=0,
            per_candidate_timeout_seconds=skeptic_timeout,
            total_timeout_seconds=max(
                240.0,
                skeptic_timeout * math.ceil(int(skeptic_top_k) / 2) + 30.0,
            ),
        )
        candidates: list[Any] = []
        for rec in records[:skeptic_top_k]:
            ep_f, ep_l, co_f, co_l = _candidate_key(rec)
            candidates.append(SkepticCandidate(
                candidate_id=_skeptic_candidate_id(rec),
                entry_file=ep_f,
                entry_line=ep_l,
                sink_file=co_f,
                sink_line=co_l,
                claim_brief=str(rec.get("note") or ""),
                runtime_status=str(rec.get("skeptic_runtime_status") or ""),
                runtime_evidence=(
                    dict(rec.get("micro_poc_evidence") or {})
                    if isinstance(rec.get("micro_poc_evidence"), dict)
                    else {}
                ),
                guard_context=str(rec.get("l3_guard_context") or ""),
            ))
        with _task_phase_scope(task_scope_prefix, "skeptic"):
            review = await verifier.review(candidates)
        for rec in records:
            verdict = review.verdicts.get(_skeptic_candidate_id(rec))
            if verdict is not None:
                rec["skeptic_verdict"] = verdict.as_dict()
        if review.demoted_ids:
            reordered, _ = demote_verified_refutations(
                records, review, id_of=_skeptic_candidate_id)
            records = list(reordered)
        skeptic_telemetry = review.telemetry
        skeptic_telemetry["model_routing"] = {
            "fast_model": str(getattr(skeptic_fast_llm, "model", "") or ""),
            "escalation_model": str(
                getattr(skeptic_escalation_llm, "model", "") or ""),
            "max_top": int(skeptic_top_k),
            "max_contested": int(skeptic_top_k),
            "max_guard_probes": int(verifier.max_guard_probes),
            "max_tool_calls": int(verifier.max_tool_calls),
            "max_output_tokens": int(verifier.max_output_tokens),
            "per_candidate_timeout_seconds": skeptic_timeout,
        }
        skeptic_usages = list(review.usage_records)
        skeptic_attempt_records = [
            list(item) for item in (
                getattr(review, "provider_attempt_records", None) or [])
        ]
        skeptic_telemetry["demotions"] = [
            {
                "candidate_id": verdict.candidate_id,
                "verdict": verdict.verdict,
                "refutation_kind": verdict.refutation_kind,
                "evidence_file": verdict.evidence_file,
                "evidence_line": verdict.evidence_line,
                "quote_verified": verdict.quote_verified,
                "reason": verdict.reason,
                "three_questions": dict(verdict.three_questions),
            }
            for verdict in review.verdicts.values()
            if verdict.demotable
        ]
    _add_phase_timing(phase_timings, "skeptic", skeptic_started)
    return records, skeptic_telemetry, skeptic_usages, skeptic_attempt_records


_DELEGATE_CALL_RE = re.compile(
    r"(?:(?:[A-Za-z_$][\w$]*\.)+)?([A-Za-z_$][\w$]{2,64})\s*\("
)
_DELEGATE_STOP_SYMBOLS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "throw", "await",
    "async", "function", "typeof", "sizeof", "new", "super", "require",
    "import", "export", "print", "println", "printf", "sprintf", "fprintf",
    "len", "str", "int", "float", "bool", "dict", "list", "set", "tuple",
    "range", "enumerate", "isinstance", "getattr", "setattr", "hasattr",
    "log", "info", "warn", "warning", "error", "debug", "trace", "assert",
    "stringify", "parse", "keys", "values", "entries", "push", "pop",
    "map", "filter", "reduce", "forEach", "slice", "split", "join", "trim",
    "replace", "match", "test", "includes", "indexOf", "startsWith",
    "endsWith", "toLowerCase", "toUpperCase", "toString", "valueOf",
    "Promise", "Array", "Object", "String", "Number", "Boolean", "Error",
    "TypeError", "ValueError", "RuntimeError", "format", "Sprintf", "Errorf",
    "New", "json", "send", "status", "end", "next",
})
_FORWARD_SINK_OP_PRIORITY = {
    "exec_cmd": 0,
    "dynamic_load": 1,
    "io_fs": 2,
    "db_store": 3,
    "network": 4,
    "auth_guard": 5,
}


_DIRECT_MULTI_LANG_SINKS = frozenset({
    *{str(s).split(".")[-1].lower() for s in JS_TS_SINKS},
    "exec", "execfile", "execfilesync", "execsync", "spawn", "spawnsync",
    "fork", "eval", "function", "popen", "system", "run", "call",
    "check_output", "check_call", "command", "commandcontext",
    "readfile", "readfilesync", "writefile", "writefilesync",
    "appendfile", "appendfilesync", "unlink", "unlinksync", "rmsync",
    "mkdirsync", "renamesync", "copyfilesync", "createwritestream",
    "createreadstream", "open", "extractall", "loads", "unsafe_load",
    "render", "from_string", "newrequest", "fetch", "urlopen",
})


def _extract_delegated_callee_symbol(line_text: str) -> str:
    """Return the first non-trivial delegated function/method call on a line."""
    text = str(line_text or "").strip()
    if not text or text.startswith(_COMMENT_PREFIXES):
        return ""
    if _SINK_CALL_RE.search(text):
        return ""
    for match in _DELEGATE_CALL_RE.finditer(text):
        full = match.group(0).rstrip("(").strip()
        short = match.group(1)
        if short in _DELEGATE_STOP_SYMBOLS or short.lower() in _DELEGATE_STOP_SYMBOLS:
            continue
        if short.lower() in _DIRECT_MULTI_LANG_SINKS:
            continue
        if len(short) < 4:
            continue
        return full
    return ""


async def _run_listwise_adjudication(
    validated: list[dict[str, Any]],
    browser: Any,
    *,
    public: dict[str, Any],
    llm: Any | None,
    llm_secondary: Any | None,
    escalation_llm: Any | None,
    enable_listwise_adjudicator: bool,
    task_scope_prefix: str | None,
    phase_timings: dict[str, float],
) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any], list[list[dict[str, Any]]]]:
    """Run single-shot evidence-grounded listwise adjudication (lossless)."""
    telemetry: dict[str, Any] = {
        "schema": "listwise-evidence-adjudicator/2",
        "enabled": bool(enable_listwise_adjudicator),
        "status": "disabled",
    }
    usages: list[Any] = []
    attempts: list[list[dict[str, Any]]] = []
    started = time.perf_counter()
    if enable_listwise_adjudicator and len(validated) > 1:
        from vulnagent.research.listwise_adjudicator import (
            ListwiseEvidenceAdjudicator,
        )

        fast_llm, _ = _skeptic_models(llm, llm_secondary, escalation_llm)
        if fast_llm is None:
            telemetry["status"] = "skipped_no_llm"
        else:
            title = str(public.get("vuln_title") or "")
            cat = " / ".join(
                part for part in (
                    str(public.get("vuln_category_l1") or "").strip(),
                    str(public.get("vuln_category_l2") or "").strip(),
                )
                if part
            )
            adjudicator = ListwiseEvidenceAdjudicator(
                llm=fast_llm,
                browser=browser,
                max_candidates=36,
                top_k=8,
                max_output_tokens=1024,
                timeout_seconds=90.0,
            )
            with _task_phase_scope(task_scope_prefix, "skeptic"):
                res = await adjudicator.adjudicate(
                    validated, title=title, category=cat,
                )
            validated = list(res.findings)
            telemetry = dict(res.telemetry)
            usages = list(res.usage_records)
            attempts = [list(a) for a in res.provider_attempt_records]
    elif enable_listwise_adjudicator:
        telemetry["status"] = "skipped_trivial"
    _add_phase_timing(phase_timings, "listwise_adjudicator", started)
    return validated, telemetry, usages, attempts


async def _run_dual_parallel_localization(
    public: dict[str, Any],
    source_root: Path,
    browser: Any,
    llm: Any,
    *,
    graph: Any,
    sibling_diff: dict[str, Any],
    injectable_anomalies: list[dict[str, Any]],
    prebrief_text: str,
    prebrief_files: list[str],
    seed_hits: list[FileHit] | None,
    max_findings: int,
    dual_max_turns: int,
    enable_symbol_tools: bool,
    enable_read_memory: bool,
    fuse_deterministic: bool,
    enable_guard_falsifier: bool = True,
    enable_frontier_exchange: bool = True,
    route_slice_clues: str = "",
    route_slice_telemetry: dict[str, Any] | None = None,
    audit_bundle: dict[str, Any] | None = None,
    slice_first_telemetry: dict[str, Any] | None = None,
    llm_secondary: Any | None = None,
    ensemble_passes: int = 1,
    enable_selective_second_wave: bool = False,
    selective_second_wave_max_turns: int = 6,
    reranker: Any | None = None,
    enable_skeptic: bool = False,
    skeptic_top_k: int = 6,
    enable_listwise_adjudicator: bool = True,
    neural_reranker: Any | None = None,
    semantic_telemetry: dict[str, Any] | None = None,
    enable_observation_compaction: bool = True,
    early_stop_zero_growth_turns: int = 0,
    enable_repo_atlas: bool = True,
    enable_subsystem_router: bool = False,
    enable_trace_calls_tool: bool = True,
    enable_micro_poc_tool: bool = True,
    enable_generic_micro_probe: bool = False,
    enable_target_micro_exec: bool = False,
    target_micro_exec_top_k: int = 8,
    escalation_llm: Any | None = None,
    enable_tiered_escalation: bool = False,
    phase_timings: dict[str, float] | None = None,
    reviewed_findings: list[dict[str, Any]] | None = None,
    reviewed_usage_records: list[Any] | None = None,
    reviewed_attempt_records: list[list[dict[str, Any]]] | None = None,
    task_scope_prefix: str | None = None,
    max_model_output_tokens: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Thin VulnGym adapter over the task-agnostic M4 MultiPerspectiveExplorer."""
    phase_timings = (
        dict(phase_timings) if phase_timings is not None else _new_phase_timings()
    )
    for _phase_key in _PHASE_TIMING_KEYS:
        phase_timings.setdefault(_phase_key, 0.0)
    from vulnagent.benchmark.course_vulngym_localize import (
        scan_hints_for_public,
        select_category_knowledge,
    )
    from vulnagent.research.code_browser import is_example_path, is_test_path
    from vulnagent.research.guard_falsifier import audit_candidate_guards
    from vulnagent.research.localization_critic import is_boundary_location
    from vulnagent.research.multi_perspective_explorer import (
        ExplorationRequest,
        MultiPerspectiveConfig,
        run_multi_perspective_exploration,
    )

    title = str(public.get("vuln_title") or "")
    cat_l1 = str(public.get("vuln_category_l1") or "")
    cat_l2 = str(public.get("vuln_category_l2") or "")
    knowledge = select_category_knowledge(public)
    sink_seed = tuple(f"{h.relpath} (score={h.score})" for h in (seed_hits or [])[:12])
    entry_seed = tuple(h.relpath for h in (seed_hits or []) if h.entry_surface)[:10]
    program_graph = (
        audit_bundle.get("program_graph") if isinstance(audit_bundle, dict) else None
    )
    if not enable_subsystem_router:
        subsystem_router_telemetry = {
            "schema": "monorepo-subsystem-router/1",
            "status": "disabled_by_config",
            "enabled": False,
            "source_file_count": 0,
            "top_subsystems": [],
            "branch_assignments": {"A": [], "B": []},
            "branch_hints": {},
            "model_tokens": 0,
        }
    elif program_graph is not None:
        from vulnagent.research.subsystem_router import MonorepoSubsystemRouter

        subsystem_router_telemetry = MonorepoSubsystemRouter(program_graph).summarize()
    else:
        subsystem_router_telemetry = {
            "schema": "monorepo-subsystem-router/1",
            "status": "program_graph_unavailable",
            "enabled": False,
            "source_file_count": 0,
            "top_subsystems": [],
            "branch_hints": {},
            "model_tokens": 0,
        }

    request = ExplorationRequest(
        source_root=source_root,
        objective_summary=title or "public vulnerability advisory",
        category_clues=f"{cat_l1} / {cat_l2}".strip(" /"),
        subsystem_tokens=tuple(scan_hints_for_public(public)[:12]),
        sink_clues=tuple(knowledge.file_hint[:8]),
        sink_seed_files=sink_seed,
        entry_seed_files=entry_seed,
        title_prebrief=prebrief_text,
        route_slice_clues=route_slice_clues,
        control_anomalies=tuple(injectable_anomalies),
        finish_schema_hint=(
            '{"findings":[{"entry_point":{"file":"repo/rel/path","line":42},'
            '"critical_operation":{"file":"repo/rel/path","line":87},'
            '"rationale":"<=160 chars"}]}'
        ),
        extra_rules=(
            "When finishing, return 6-10 ranked, distinct (entry_point, critical_operation) "
            "pairs covering cross-file (caller_entry -> sink), enclosing handler definitions, "
            "and sibling routes/handlers. Include a concise 'source -> missing_guard/branch -> sink' "
            "rationale for every finding."
        ),
        branch_hints=dict(subsystem_router_telemetry.get("branch_hints") or {}),
        base_fact_graph=graph,
    )
    browse_started = time.perf_counter()
    outcome = await run_multi_perspective_exploration(
        request,
        llm,
        config=MultiPerspectiveConfig(
            strategy="dual_parallel",
            max_turns_per_agent=max(2, int(dual_max_turns)),
            max_tool_calls_per_turn=4,
            max_tool_output_chars=3600,
            max_stalled_turns=2,
            max_output_tokens=(
                int(max_model_output_tokens)
                if max_model_output_tokens is not None else 2048),
            max_wall_seconds=540.0,
            branch_timeout_seconds=600.0,
            request_deadline_seconds=180.0,
            strict_turn_cap=True,
            enable_symbol_tools=enable_symbol_tools,
            enable_read_memory=enable_read_memory,
            enable_frontier_exchange=enable_frontier_exchange,
            ensemble_passes=max(1, int(ensemble_passes)),
            enable_selective_second_wave=bool(enable_selective_second_wave),
            selective_second_wave_max_turns=max(2, int(selective_second_wave_max_turns)),
            enable_observation_compaction=bool(enable_observation_compaction),
            early_stop_zero_growth_turns=max(0, int(early_stop_zero_growth_turns)),
            enable_repo_atlas=bool(enable_repo_atlas),
            enable_trace_calls_tool=bool(enable_trace_calls_tool),
            enable_micro_poc_tool=bool(enable_micro_poc_tool),
            enable_tiered_escalation=bool(enable_tiered_escalation),
        ),
        browser=browser,
        secondary_llm=llm_secondary,
        escalation_llm=escalation_llm,
    )
    _add_phase_timing(phase_timings, "interactive_browse", browse_started)

    symbols_cache: dict[str, list[dict[str, Any]]] = {}

    def _symbols_for(relpath: str) -> list[dict[str, Any]]:
        if relpath not in symbols_cache:
            try:
                raw_lines = (source_root / relpath).read_text(
                    encoding="utf-8", errors="replace",
                ).splitlines()
                symbols_cache[relpath] = extract_symbol_outline(
                    relpath, raw_lines, max_symbols=2000,
                )
            except OSError:
                symbols_cache[relpath] = []
        return symbols_cache[relpath]

    def _validate_pair_on_disk(
        ep_f: str, ep_l: int, co_f: str, co_l: int,
    ) -> tuple[int, int] | None:
        if is_test_path(ep_f) or is_test_path(co_f):
            return None
        return validate_pair_on_disk(browser, ep_f, ep_l, co_f, co_l)

    # 1. Validate raw pairs emitted by each specialist branch.
    candidates: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    branch_tag_map = {
        "bottom_up_sink": "A",
        "top_down_entry": "B",
        "single_explorer": "S",
        "bottom_up_sink#p2": "A2",
        "top_down_entry#p2": "B2",
        "single_explorer#p2": "S2",
        "selective_deep_wave": "W2",
    }
    branch_pairs: dict[str, list[tuple[str, int, str, int]]] = {
        "A": [], "B": [], "S": [], "A2": [], "B2": [], "S2": [], "W2": [],
    }
    #: Pairs kept only because the model's line was within ``LINE_SNAP_WINDOW``
    #: of real code. Reported so a silent shift can be audited, not guessed.
    line_snap_count = 0

    for branch in outcome.branches:
        tag = branch_tag_map.get(branch.agent_id, branch.agent_id)
        raw_findings = branch.final_answer.get("findings")
        if not isinstance(raw_findings, list):
            continue
        rank = 0
        for item in raw_findings:
            if rank >= 14 or not isinstance(item, dict):
                continue
            ep = item.get("entry_point")
            co = item.get("critical_operation")
            if not isinstance(ep, dict) or not isinstance(co, dict):
                continue
            ep_f = normalize_course_path(str(ep.get("file") or ""))
            co_f = normalize_course_path(str(co.get("file") or ""))
            try:
                ep_l = int(ep.get("line", 0))
                co_l = int(co.get("line", 0))
            except (TypeError, ValueError):
                continue
            snapped = _validate_pair_on_disk(ep_f, ep_l, co_f, co_l)
            if snapped is None:
                continue
            raw_ep_l, raw_co_l = ep_l, co_l
            snapped_ep_l, snapped_co_l = snapped
            if snapped_ep_l != ep_l or snapped_co_l != co_l:
                line_snap_count += 1
            ep_l, co_l = snapped_ep_l, snapped_co_l
            rank += 1
            key = (ep_f, ep_l, co_f, co_l)
            branch_pairs.setdefault(tag, []).append(key)
            rec = candidates.get(key)
            if rec is None:
                for ek, existing in candidates.items():
                    if (
                        ek[0] == ep_f
                        and ek[2] == co_f
                        and abs(ek[1] - ep_l) <= 2
                        and abs(ek[3] - co_l) <= 2
                    ):
                        rec = existing
                        break
            target_rec = rec
            if rec is None:
                target_rec = candidates[key] = {
                    "key": key,
                    "origin": (
                        f"interactive_code_browser:"
                        f"{branch.agent_id.split('#', 1)[0]}"),
                    "note": str(item.get("rationale") or "")[:160],
                    "sources": {tag},
                    "ranks": {tag: rank},
                    "graph_supported": False,
                    "is_primary": True,
                }
            else:
                rec["sources"].add(tag)
                rec["ranks"].setdefault(tag, rank)
                if not rec["note"] and item.get("rationale"):
                    rec["note"] = str(item.get("rationale") or "")[:160]
            # How far the model's line had to move to land on real code. Kept
            # per candidate because the reranker treats a large snap as a weaker
            # claim, and the trace has to prove that number was measured.
            snap_delta = int(
                abs(snapped_ep_l - raw_ep_l) + abs(snapped_co_l - raw_co_l))
            previous_snap = target_rec.get("snap_distance")
            if previous_snap is None or snap_delta > int(previous_snap):
                target_rec["snap_distance"] = snap_delta

    # 2. Graph-backed Meet-in-the-Middle pair synthesis (canonical calls edges only).
    mitm_file_pairs: set[tuple[str, str]] = set()
    graph_mitm_added = 0

    def _node_file_line(fid: str) -> tuple[str, int, int]:
        node = outcome.merged_graph.get(fid)
        if node is None:
            return "", 0, 0
        meta = node.metadata or {}
        rel = normalize_course_path(str(meta.get("file") or ""))
        s_line = int(meta.get("start_line") or meta.get("line") or 0)
        e_line = int(meta.get("end_line") or s_line)
        if not rel and fid.startswith("file:"):
            rel = normalize_course_path(fid[5:])
        return rel, s_line, e_line

    def _near_any(ep_f: str, ep_l: int, co_f: str, co_l: int) -> bool:
        for k in candidates:
            if k[0] == ep_f and k[2] == co_f and abs(k[1] - ep_l) <= 5 and abs(k[3] - co_l) <= 5:
                return True
        return False

    for path in outcome.meet_in_the_middle_paths:
        if len(path) < 2:
            continue
        src_f, src_l, _ = _node_file_line(path[0])
        dst_f, dst_s, dst_e = _node_file_line(path[-1])
        if not src_f or not dst_f:
            continue
        mitm_file_pairs.add((src_f, dst_f))
        if graph_mitm_added >= 4 or src_f == dst_f:
            continue
        if is_example_path(src_f) or is_example_path(dst_f):
            continue
        # Resolve src_line when path starts at a file:<rel> node from resolve_callee.
        if src_l < 1:
            for k in branch_pairs.get("B", []):
                if k[0] == src_f:
                    src_l = k[1]
                    break
        if src_l < 1:
            for row in outcome.merged_graph.layer2_summaries(limit=64):
                fid = str(row.get("fact_id") or "")
                if fid.startswith(f"entry:{src_f}:"):
                    src_l = int((row.get("metadata") or {}).get("start_line") or 0)
                    break
        # Align dst_line with any validated sink inside the target symbol range.
        best_co_l = dst_s
        for k in (*branch_pairs.get("A", []), *branch_pairs.get("B", [])):
            if k[2] == dst_f and (
                (dst_s >= 1 and dst_s <= k[3] <= max(dst_s, dst_e))
                or (dst_s >= 1 and abs(k[3] - dst_s) <= 15)
            ):
                best_co_l = k[3]
                break
        if src_l >= 1 and best_co_l >= 1 and not _near_any(src_f, src_l, dst_f, best_co_l):
            if _validate_pair_on_disk(src_f, src_l, dst_f, best_co_l):
                key = (src_f, src_l, dst_f, best_co_l)
                candidates[key] = {
                    "key": key,
                    "origin": "interactive_code_browser:graph_mitm",
                    "note": f"graph call chain {' -> '.join(path[:4])}"[:160],
                    "sources": {"A", "B"},
                    "ranks": {},
                    "graph_supported": True,
                    "is_primary": True,
                }
                graph_mitm_added += 1

    # 2b. LLM-reviewed Slice-First findings (disk-validated upstream) enter the
    # same candidate pool as explorer findings so composite ranking, rerank and
    # Skeptic review all apply to them.
    reviewed_added = 0
    for item in list(reviewed_findings or []):
        ep = item.get("entry_point") or {}
        co = item.get("critical_operation") or {}
        ep_f = normalize_course_path(str(ep.get("file") or ""))
        co_f = normalize_course_path(str(co.get("file") or ""))
        try:
            ep_l = int(ep.get("line") or 0)
            co_l = int(co.get("line") or 0)
        except (TypeError, ValueError):
            continue
        if not ep_f or not co_f or ep_l < 1 or co_l < 1:
            continue
        pair_key = (ep_f, ep_l, co_f, co_l)
        pkt_kind = str(item.get("packet_kind") or "").strip().lower()
        standalone_bonus = 1.5 if pkt_kind == "auth_gap" else 4.0
        existing = candidates.get(pair_key)
        if existing is None:
            existing = candidates[pair_key] = {
                "key": pair_key,
                "origin": str(
                    item.get("origin")
                    or "interactive_code_browser:slice_first_reviewed"),
                "note": str(item.get("note") or "")[:160],
                "sources": {"R"},
                "ranks": {},
                "graph_supported": True,
                "is_primary": True,
                "is_reviewed": True,
                "packet_kind": pkt_kind,
                "reviewed_bonus": standalone_bonus,
                "reviewed_finding": dict(item),
            }
            reviewed_added += 1
        else:
            existing["sources"].add("R")
            existing["is_reviewed"] = True
            existing["packet_kind"] = pkt_kind
            # Corroboration between an explorer branch and Slice-First review
            # receives the full bonus even for auth_gap packets.
            existing["reviewed_bonus"] = max(
                float(existing.get("reviewed_bonus") or 0.0), 4.0,
            )
            existing.setdefault("reviewed_finding", dict(item))
        if isinstance(slice_first_telemetry, dict):
            slice_first_telemetry["validated_after_reviewed"] = len(candidates)
    if isinstance(slice_first_telemetry, dict):
        slice_first_telemetry["reviewed_candidates_added"] = reviewed_added

    # 3. Transparent 5-component evidence scoring.
    guarded_files: set[str] = set()
    for g in outcome.merged_dead_ends.guarded_locations:
        loc = str(g.get("location") or "")
        if loc:
            guarded_files.add(normalize_course_path(loc.split(":", 1)[0]))

    pairs_a = [*branch_pairs.get("A", []), *branch_pairs.get("A2", [])]
    pairs_b = [*branch_pairs.get("B", []), *branch_pairs.get("B2", [])]
    pairs_w2 = list(branch_pairs.get("W2", []))

    # Cross-route fusion: only when a second wave ran, so a single-pass run keeps
    # byte-identical scoring. Clusters are keyed by physical location, and the
    # per-candidate info is folded into ``_score_record`` below.
    fusion_index: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    fusion_public: dict[str, Any] = {}
    has_second_wave = max(1, int(ensemble_passes)) >= 2 or bool(branch_pairs.get("W2"))
    if has_second_wave:
        from vulnagent.research.ensemble_fusion import (
            RouteCandidate,
            RouteRanking,
            fuse_rankings,
            fusion_telemetry,
        )

        sliced_pairs = list(
            (route_slice_telemetry or {}).get("sliced_pairs") or [])
        pass_by_tag = {"A": 1, "B": 1, "S": 1, "A2": 2, "B2": 2, "S2": 2, "W2": 2}
        model_by_tag = {
            "A": outcome.branch_by_id("bottom_up_sink"),
            "B": outcome.branch_by_id("top_down_entry"),
            "S": outcome.branch_by_id("single_explorer"),
            "A2": outcome.branch_by_id("bottom_up_sink#p2"),
            "B2": outcome.branch_by_id("top_down_entry#p2"),
            "S2": outcome.branch_by_id("single_explorer#p2"),
            "W2": outcome.branch_by_id("selective_deep_wave"),
        }
        rankings = []
        for tag in ("A", "B", "S", "A2", "B2", "S2", "W2"):
            pairs = branch_pairs.get(tag) or []
            if not pairs:
                continue
            branch_obj = model_by_tag.get(tag)
            rankings.append(RouteRanking(
                route=tag,
                pass_index=pass_by_tag[tag],
                model=str(getattr(branch_obj, "model", "") or ""),
                candidates=tuple(
                    RouteCandidate(
                        entry_file=k[0], entry_line=k[1],
                        sink_file=k[2], sink_line=k[3],
                        pass_index=pass_by_tag[tag],
                        model=str(getattr(branch_obj, "model", "") or ""),
                        relation_status=(
                            "sliced" if any(
                                p.get("entry_file") == k[0]
                                and p.get("sink_file") == k[2]
                                and abs(int(p.get("entry_line") or 0) - k[1]) <= 5
                                and abs(int(p.get("sink_line") or 0) - k[3]) <= 5
                                for p in sliced_pairs
                            ) else ""
                        ),
                    )
                    for k in pairs
                ),
            ))
        fused = fuse_rankings(rankings, max_findings=None)
        for item in fused:
            info = {
                "routes": item.routes,
                "passes": item.passes,
                "score": item.score,
                "components": item.components,
                "cross_pass": item.cross_pass,
                "sliced": item.relation_status == "sliced",
            }
            fusion_index[item.coordinates] = info
        # Also index each member's own coordinates so a candidate that lost the
        # "representative" vote still gets its cluster's provenance.
        for ranking in rankings:
            for candidate in ranking.candidates:
                key_c = candidate.coordinates()
                if key_c in fusion_index:
                    continue
                for item in fused:
                    if (
                        item.entry_file == candidate.entry_file
                        and item.sink_file == candidate.sink_file
                        and abs(item.entry_line - candidate.entry_line) <= 5
                        and abs(item.sink_line - candidate.sink_line) <= 5
                    ):
                        fusion_index[key_c] = fusion_index[item.coordinates]
                        break
        fusion_public = fusion_telemetry(rankings, fused)

    def _score_record(rec: dict[str, Any]) -> float:
        ep_f, ep_l, co_f, co_l = rec["key"]
        sources: set[str] = rec["sources"]
        is_bound = is_boundary_location(ep_f, ep_l, symbols=_symbols_for(ep_f))

        # (1) Dual-agent consensus (explicit A+B or Wave-2 bridged agreement > graph bridge > partial)
        consensus = 0.0
        if rec["origin"].endswith("graph_mitm"):
            consensus = 3.5
        elif ("A" in sources and "B" in sources) or (
            "W2" in sources and ("A" in sources or "B" in sources)
        ):
            consensus = 5.0
            if rec["origin"].startswith("interactive_code_browser:"):
                rec["origin"] = "interactive_code_browser:dual_consensus"
        elif (pairs_a and pairs_b) or (pairs_w2 and (pairs_a or pairs_b)):
            if "W2" in sources:
                peer_pool = [*pairs_a, *pairs_b]
            elif "A" in sources:
                peer_pool = [*pairs_b, *pairs_w2]
            else:
                peer_pool = [*pairs_a, *pairs_w2]
            full_match = any(
                p[0] == ep_f and p[2] == co_f
                and abs(p[1] - ep_l) <= 5 and abs(p[3] - co_l) <= 5
                for p in peer_pool
            )
            if full_match:
                consensus = 5.0
                rec["origin"] = "interactive_code_browser:dual_consensus"
            elif any(p[2] == co_f and abs(p[3] - co_l) <= 5 for p in peer_pool):
                consensus = 3.0 if is_bound else 2.0
            elif any(p[0] == ep_f and abs(p[1] - ep_l) <= 5 for p in peer_pool):
                consensus = 2.5
            elif any(p[0] == ep_f and p[2] == co_f for p in peer_pool):
                consensus = 1.5

        # (2) Canonical graph connectivity
        graph_bonus = 1.5 if (rec["graph_supported"] or (ep_f, co_f) in mitm_file_pairs) else 0.0

        # (3) Read-memory grounding
        ep_cov = outcome.merged_read_memory.is_line_covered(ep_f, ep_l, margin=5)
        co_cov = outcome.merged_read_memory.is_line_covered(co_f, co_l, margin=5)
        if ep_cov and co_cov:
            grounding = 2.0
        elif ep_cov or co_cov:
            grounding = 0.5
        else:
            grounding = -2.0
        rec["grounded"] = ep_cov or co_cov

        # (4) Structure & hygiene
        struct = 0.0
        if is_bound:
            struct += 1.2 if ep_f != co_f else 0.8
        if is_example_path(ep_f) or is_example_path(co_f):
            struct -= 4.0
        if ep_f in guarded_files or co_f in guarded_files:
            struct -= 1.5

        # (5) Reciprocal Rank Fusion
        rrf = sum(1.5 / (3.0 + float(r)) for r in rec["ranks"].values())
        if not rec["ranks"] and rec["graph_supported"]:
            rrf = 0.4

        # (6) Cross-route / cross-model fusion (only when a second wave ran).
        # Agreement between two different sampling regimes is stronger evidence
        # than two perspectives of one regime, so it is scored above the A+B
        # consensus above; a ``sliced`` static path adds deterministic weight.
        fusion_bonus = 0.0
        if fusion_index:
            info = fusion_index.get(rec["key"])
            if info is not None:
                rec["fusion"] = {
                    "routes": list(info["routes"]),
                    "passes": list(info["passes"]),
                    "score": info["score"],
                    "sliced": info["sliced"],
                }
                if info["cross_pass"]:
                    fusion_bonus += 2.0
                    rec["origin"] = "interactive_code_browser:ensemble_consensus"
                elif len(info["routes"]) > 1 and tuple(info["passes"]) == (2,):
                    fusion_bonus += 0.8
                if info["sliced"]:
                    fusion_bonus += 0.6
                fusion_bonus += min(
                    0.6, 50.0 * float(info["components"].get("rrf") or 0.0))

        reviewed_bonus = float(rec.get("reviewed_bonus") or 0.0)
        return round(
            consensus + graph_bonus + grounding + struct + rrf + fusion_bonus
            + reviewed_bonus, 4,
        )

    guard_falsifier_summary: dict[str, Any] = {
        "enabled": bool(enable_guard_falsifier),
        "unguarded": 0,
        "partially_guarded": 0,
        "strongly_guarded": 0,
        "guard_present_check_for_bypass": 0,
    }
    scored_primary: list[dict[str, Any]] = []
    for rec in candidates.values():
        base_score = _score_record(rec)
        if enable_guard_falsifier:
            ep_f, ep_l, co_f, co_l = rec["key"]
            audit = audit_candidate_guards(
                browser,
                ep_f,
                ep_l,
                co_f,
                co_l,
                objective_summary=request.objective_summary,
                category_clues=request.category_clues,
                graph=outcome.merged_graph,
            )
            base_score = round(base_score + audit.score_delta, 4)
            rec["guard_verdict"] = audit.verdict
            guard_falsifier_summary[audit.verdict] = (
                int(guard_falsifier_summary.get(audit.verdict, 0)) + 1
            )
            if audit.verdict == "strongly_guarded":
                outcome.merged_dead_ends.record_guarded(
                    f"{ep_f}:{ep_l}->{co_f}:{co_l}",
                    audit.summary,
                    turn=0,
                )
        rec["score"] = base_score
        fusion_info = fusion_index.get(rec["key"])
        if fusion_info is not None:
            rec["fusion"] = fusion_info
        if not rec.get("sink_category"):
            _, _, co_f_key, co_l_key = rec["key"]
            kind = sink_kind_at(source_root, co_f_key, co_l_key)
            if kind:
                rec["sink_category"] = kind
        scored_primary.append(rec)
    scored_primary.sort(key=lambda r: (-r["score"], r["key"]))

    # Learned rerank (Stage 3A). Only reorders existing candidates: the frozen
    # weights come from an offline GroupKFold model, and a candidate the model
    # cannot describe (missing features) keeps its heuristic position, because a
    # missing feature contributes z=0 rather than a bonus.
    rerank_telemetry: dict[str, Any] = {
        "enabled": reranker is not None,
        "version": getattr(reranker, "version", "") if reranker is not None else "",
        "reordered": 0,
        "checked": 0,
    }
    if reranker is not None and scored_primary:
        heuristic_order = {tuple(r["key"]): i for i, r in enumerate(scored_primary)}
        try:
            ordered = reranker.rank(scored_primary)
        except Exception as exc:  # noqa: BLE001 - a bad model must not break a run
            LOGGER.warning("reranker failed, keeping heuristic order: %s", exc)
            rerank_telemetry["error"] = f"{type(exc).__name__}: {exc}"
            ordered = scored_primary
        rerank_telemetry["checked"] = len(scored_primary)
        rerank_telemetry["reordered"] = sum(
            1 for i, rec in enumerate(ordered)
            if heuristic_order.get(tuple(rec["key"])) != i
        )
        scored_primary = list(ordered)

    # Source-card cross-encoder fusion (Stage 1, neural). Also reorders only:
    # the neural rank is fused with the heuristic rank through a fixed RRF, so
    # a reranker outage degrades to the previous order instead of breaking the
    # run, and no candidate is ever dropped or promoted into CONFIRMED.
    neural_telemetry: dict[str, Any] = {
        "enabled": neural_reranker is not None,
        "status": "not_run",
    }
    neural_started = time.perf_counter()
    if neural_reranker is not None and scored_primary:
        neural_query = " ".join(
            part for part in (title, cat_l1, cat_l2) if part
        ).strip()
        try:
            scored_primary, neural_telemetry = neural_reranker.rerank(
                scored_primary, neural_query)
        except Exception as exc:  # noqa: BLE001 - optional stage, never fatal
            LOGGER.warning("neural reranker failed, keeping order: %s", exc)
            neural_telemetry = {
                "enabled": True,
                "status": "error",
                "reason": type(exc).__name__,
            }
    _add_phase_timing(phase_timings, "neural_rerank", neural_started)

    # Deterministic L3 enrichment (zero LLM): every Top-10 candidate gets a real
    # call-chain trace and middleware extraction; the Top-5 subset that maps to
    # a probeable sink family runs a bounded harmless control in the real
    # MicroSandboxRuntime. The runtime is isolated from the target, so its
    # control is telemetry, never a vulnerability verdict or a rank change.
    l3_telemetry = _run_l3_enrichment(
        scored_primary,
        browser,
        source_root,
        category_text=f"{cat_l1} {cat_l2}",
        enable_micro_probe=bool(enable_generic_micro_probe),
        program_graph=(
            audit_bundle.get("program_graph")
            if isinstance(audit_bundle, dict) else None
        ),
        phase_timings=phase_timings,
    )
    if l3_telemetry.get("score_changed"):
        scored_primary.sort(key=lambda r: (-float(r["score"]), _candidate_key(r)))

    # Real target-code micro-execution (benign vs adversarial differential in
    # an isolated read-only copy of the target). Unlike the generic probe
    # above, this executes the target's own isolateable function and records
    # the adversarial marker reaching an intercepted sink. It defaults to the
    # fused Top-8 only, fails closed (runtime_unavailable/inconclusive add no
    # score), and carries its own telemetry counters.
    target_micro_exec_telemetry: dict[str, Any] = {
        "enabled": False,
        "target_micro_exec_attempted": 0,
        "target_confirmed": 0,
        "target_refuted": 0,
        "runtime_unavailable": 0,
        "inconclusive": 0,
        "score_changed": 0,
        "scope": "real_target_code_isolated_differential",
        "generic_micro_probe_used_for_ranking": False,
    }
    target_micro_started = time.perf_counter()
    if enable_target_micro_exec and scored_primary:
        from vulnagent.research.target_micro_exec import (
            run_target_micro_exec_batch,
        )

        try:
            _tmx_results, target_micro_exec_telemetry = (
                run_target_micro_exec_batch(
                    scored_primary[: max(0, int(target_micro_exec_top_k))],
                    source_root,
                    category_text=f"{cat_l1} {cat_l2}".strip(),
                    max_candidates=target_micro_exec_top_k,
                )
            )
            if target_micro_exec_telemetry.get("score_changed"):
                scored_primary.sort(
                    key=lambda r: (-float(r["score"]), r["key"]))
        except Exception as exc:  # noqa: BLE001 - optional stage, never fatal
            LOGGER.warning("target micro-exec failed, keeping order: %s", exc)
            target_micro_exec_telemetry.update({
                "enabled": True,
                "status": "error",
                "reason": type(exc).__name__,
            })
    _add_phase_timing(
        phase_timings, "target_micro_exec", target_micro_started)

    # Stage 3B: an adversarial reviewer may *propose* a refutation, but only a
    # quote Python re-reads on disk inside ``evidence_line ± 2`` is accepted.
    # Demoted candidates are moved to the tail, never deleted, so the decision
    # stays auditable in the trace.
    (
        scored_primary,
        skeptic_telemetry,
        skeptic_usages,
        _skeptic_attempt_records,
    ) = await _run_skeptic_review(
        scored_primary,
        browser,
        llm=llm,
        llm_secondary=llm_secondary,
        escalation_llm=escalation_llm,
        enable_skeptic=enable_skeptic,
        skeptic_top_k=skeptic_top_k,
        task_scope_prefix=task_scope_prefix,
        phase_timings=phase_timings,
    )

    # 4. Structural cross-wave/workflow bridges + enclosing anchors + hygienic 2-hop backtrack.
    derived: list[dict[str, Any]] = []
    enclosing_added = 0
    cross_wave_bridge_added = 0
    workflow_bridge_added = 0
    caller_backtrack_hop1_added = 0
    caller_backtrack_hop2_added = 0
    callee_forward_added = 0

    def _enclosing_start(relpath: str, lineno: int) -> int | None:
        best: tuple[int, int] | None = None
        for sym in _symbols_for(relpath):
            if sym.get("kind") not in {"function", "method", "route"}:
                continue
            s_line = int(sym.get("start_line") or 0)
            e_line = int(sym.get("end_line") or 0)
            if s_line >= 1 and s_line <= lineno <= max(s_line, e_line):
                span = max(0, e_line - s_line)
                if best is None or span < best[0]:
                    best = (span, s_line)
        return best[1] if best is not None else None

    def _outermost_enclosing_start(relpath: str, lineno: int) -> int | None:
        """Return the outermost enclosing top-level function/method/route line.

        For nested callbacks/closures inside an exported handler (e.g. an inner
        route/webhook callback inside ``export async function monitorProvider``),
        the innermost span points to the callback while the outermost span
        recovers the exported handler declaration.
        """
        best: tuple[int, int] | None = None
        for sym in _symbols_for(relpath):
            if sym.get("kind") not in {"function", "method", "route"}:
                continue
            s_line = int(sym.get("start_line") or 0)
            e_line = int(sym.get("end_line") or 0)
            if s_line >= 1 and s_line <= lineno <= max(s_line, e_line):
                span = max(0, e_line - s_line)
                if best is None or span > best[0]:
                    best = (span, s_line)
        return best[1] if best is not None else None

    def _enclosing_symbol_name(relpath: str, lineno: int) -> str | None:
        matched = find_enclosing_symbol(
            _symbols_for(relpath),
            lineno,
            kinds=("function", "method"),
            decorator_lookahead=5,
            skip_generic_names=True,
        )
        return str(matched.get("name") or "").strip() or None if matched else None

    top_prod_primary = [
        r for r in scored_primary
        if not (is_example_path(r["key"][0]) or is_example_path(r["key"][2]))
    ][:6]

    # 4a-i. Workflow trigger -> sink & step -> step chain pairing (0 LLM tokens):
    # (a) when a workflow file has multiple degenerate self-line findings
    #     (L1->L1 and L2->L2), synthesize the ordered (L1 -> L2) pair;
    # (b) when a workflow file has multiple trigger->step findings sharing the
    #     same workflow (e.g. trigger:3 -> checkout:81 and trigger:3 -> run:108),
    #     also synthesize the intra-workflow step-to-step chain (81 -> 108).
    wf_lines_by_file: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    wf_steps_by_file: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for rec in scored_primary[:16]:
        ep_f, ep_l, co_f, co_l = rec["key"]
        low_f = ep_f.lower()
        if (
            ep_f == co_f
            and ".github/workflows/" in low_f
            and (low_f.endswith(".yml") or low_f.endswith(".yaml"))
        ):
            if abs(ep_l - co_l) <= 2:
                wf_lines_by_file.setdefault(ep_f, []).append((ep_l, rec))
            elif ep_l < co_l and co_l >= 10:
                wf_steps_by_file.setdefault(ep_f, []).append((co_l, rec))
    for wf_file, items in wf_lines_by_file.items():
        if workflow_bridge_added >= 3:
            break
        items_sorted = sorted(items, key=lambda pair: pair[0])
        if len(items_sorted) < 2:
            continue
        trig_line, trig_rec = items_sorted[0]
        for sink_line, sink_rec in items_sorted[1:]:
            if workflow_bridge_added >= 3:
                break
            if sink_line - trig_line <= 5:
                continue
            key = (wf_file, trig_line, wf_file, sink_line)
            if key in candidates or _near_any(*key):
                continue
            rec = {
                "key": key,
                "origin": "interactive_code_browser:workflow_trigger_sink",
                "note": f"workflow trigger:{trig_line} -> step:{sink_line} ({sink_rec['note'][:90]})"[:160],
                "sources": set(trig_rec["sources"]) | set(sink_rec["sources"]),
                "ranks": {},
                "graph_supported": True,
                "is_primary": True,
                "grounded": bool(trig_rec.get("grounded") or sink_rec.get("grounded")),
                "score": round(max(float(trig_rec["score"]), float(sink_rec["score"])) + 0.5, 4),
            }
            candidates[key] = rec
            derived.append(rec)
            workflow_bridge_added += 1
    for wf_file, steps in wf_steps_by_file.items():
        if workflow_bridge_added >= 3:
            break
        # Deduplicate near-identical step lines (keep highest-scoring representative)
        dedup_steps: list[tuple[int, dict[str, Any]]] = []
        for s_line, s_rec in sorted(steps, key=lambda p: (p[0], -float(p[1]["score"]))):
            if not dedup_steps or abs(s_line - dedup_steps[-1][0]) > 5:
                dedup_steps.append((s_line, s_rec))
        if len(dedup_steps) < 2:
            continue
        step_a_line, step_a_rec = dedup_steps[0]
        for step_b_line, step_b_rec in dedup_steps[1:]:
            if workflow_bridge_added >= 3:
                break
            if step_b_line - step_a_line <= 5:
                continue
            key = (wf_file, step_a_line, wf_file, step_b_line)
            if key in candidates or _near_any(*key):
                continue
            rec = {
                "key": key,
                "origin": "interactive_code_browser:workflow_trigger_sink",
                "note": f"workflow step:{step_a_line} -> step:{step_b_line} ({step_b_rec['note'][:90]})"[:160],
                "sources": set(step_a_rec["sources"]) | set(step_b_rec["sources"]),
                "ranks": {},
                "graph_supported": True,
                "is_primary": True,
                "grounded": bool(step_a_rec.get("grounded") or step_b_rec.get("grounded")),
                "score": round(max(float(step_a_rec["score"]), float(step_b_rec["score"])) + 0.3, 4),
            }
            candidates[key] = rec
            derived.append(rec)
            workflow_bridge_added += 1

    # 4a-ii. Cross-wave entry -> sink transitive bridge (0 LLM tokens): if a top
    # primary links entry (ep_f:ep_l) into sink file co_f (either cross-file or
    # forward within the same monolithic module), and another primary identifies
    # a distinct sink line alt_co_l inside co_f, emit the bridged pair.
    sinks_by_file: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for rec in scored_primary[:16]:
        r_ep_f, r_ep_l, r_co_f, r_co_l = rec["key"]
        if is_example_path(r_co_f):
            continue
        if r_ep_f == r_co_f and abs(r_ep_l - r_co_l) <= 1:
            continue
        sinks_by_file.setdefault(r_co_f, []).append((r_co_l, rec))
    for base in top_prod_primary[:4]:
        if cross_wave_bridge_added >= 5:
            break
        ep_f, ep_l, co_f, co_l = base["key"]
        for alt_co_l, alt_rec in sinks_by_file.get(co_f, []):
            if cross_wave_bridge_added >= 5:
                break
            if abs(alt_co_l - co_l) <= 5:
                continue
            if ep_f == co_f and alt_co_l <= ep_l:
                continue
            key = (ep_f, ep_l, co_f, alt_co_l)
            if key in candidates or _near_any(*key):
                continue
            rec = {
                "key": key,
                "origin": "interactive_code_browser:cross_wave_bridge",
                "note": f"bridged entry {ep_f}:{ep_l} -> {co_f}:{alt_co_l}"[:160],
                "sources": set(base["sources"]) | set(alt_rec["sources"]),
                "ranks": {},
                "graph_supported": bool(base["graph_supported"] or alt_rec["graph_supported"]),
                "is_primary": False,
                "grounded": bool(base.get("grounded") and alt_rec.get("grounded")),
                "score": round(float(base["score"]) - 0.65, 4),
            }
            candidates[key] = rec
            derived.append(rec)
            cross_wave_bridge_added += 1

    # 4a-iii. Sibling-handler -> downstream-sink transitive closure (0 LLM tokens):
    # if a verified cross-file primary proves handler file H reaches downstream
    # sink S:sink_line, and another primary discovers sibling handler entrypoints
    # in the same file H whose local pair stopped at a service/helper call, emit
    # the transitive (H:sibling_line -> S:sink_line) edge.
    handler_file_sinks: dict[str, tuple[str, int, dict[str, Any]]] = {}
    for rec in scored_primary[:24]:
        h_ep_f, _, h_co_f, h_co_l = rec["key"]
        if (
            h_ep_f != h_co_f
            and not is_example_path(h_ep_f)
            and not is_example_path(h_co_f)
            and h_ep_f not in handler_file_sinks
        ):
            handler_file_sinks[h_ep_f] = (h_co_f, h_co_l, rec)
    sibling_bridge_added = 0
    for sib in scored_primary[:24]:
        if sibling_bridge_added >= 4:
            break
        s_ep_f, s_ep_l, s_co_f, _ = sib["key"]
        target_sink = handler_file_sinks.get(s_ep_f)
        if target_sink is None:
            continue
        dst_f, dst_l, edge_rec = target_sink
        if s_co_f == dst_f:
            continue
        key = (s_ep_f, s_ep_l, dst_f, dst_l)
        if key in candidates or _near_any(*key):
            continue
        rec = {
            "key": key,
            "origin": "interactive_code_browser:cross_wave_bridge",
            "note": f"sibling handler closure {s_ep_f}:{s_ep_l} -> {dst_f}:{dst_l}"[:160],
            "sources": set(sib["sources"]) | set(edge_rec["sources"]),
            "ranks": {},
            "graph_supported": bool(sib["graph_supported"] or edge_rec["graph_supported"]),
            "is_primary": False,
            "grounded": bool(sib.get("grounded") and edge_rec.get("grounded")),
            "score": round(max(float(sib["score"]), float(edge_rec["score"])) - 0.5, 4),
        }
        candidates[key] = rec
        derived.append(rec)
        cross_wave_bridge_added += 1
        sibling_bridge_added += 1

    # 4a-iv. Same-package external boundary -> consensus sink closure (0 LLM tokens):
    # if a consensus primary pins sink S:sink_line via an internal module, and
    # another primary discovers an external boundary entrypoint B:ep_l (e.g.
    # monitor/webhook/route/handler) in the exact same directory/package as S,
    # emit the transitive (B:ep_l -> S:sink_line) edge so downstream AST entry
    # anchoring can also resolve inner createServer(...) callbacks.
    _pkg_boundary_re = re.compile(
        r"(?:^|/)(?:route|routes|router|controller|handler|endpoint|api|server|gateway|monitor|webhook)(?:/|[._-])",
        re.IGNORECASE,
    )
    pkg_boundary_bridged: list[dict[str, Any]] = []
    consensus_sinks_for_pkg: list[dict[str, Any]] = [
        r for r in top_prod_primary[:3]
        if r.get("origin") in {
            "interactive_code_browser:dual_consensus",
            "interactive_code_browser:ensemble_consensus",
        }
        and not _pkg_boundary_re.search(r["key"][0])
    ]
    for c_rec in consensus_sinks_for_pkg:
        if len(pkg_boundary_bridged) >= 3:
            break
        _, _, s_f, s_l = c_rec["key"]
        s_dir = PurePosixPath(s_f).parent.as_posix()
        for b_rec in scored_primary[:16]:
            if len(pkg_boundary_bridged) >= 3:
                break
            b_ep_f, b_ep_l, _, _ = b_rec["key"]
            if (
                b_ep_f == s_f
                or is_example_path(b_ep_f)
                or not _pkg_boundary_re.search(b_ep_f)
                or PurePosixPath(b_ep_f).parent.as_posix() != s_dir
            ):
                continue
            key = (b_ep_f, b_ep_l, s_f, s_l)
            if key in candidates or _near_any(*key):
                continue
            rec = {
                "key": key,
                "origin": "interactive_code_browser:cross_wave_bridge",
                "note": f"same-package boundary closure {b_ep_f}:{b_ep_l} -> {s_f}:{s_l}"[:160],
                "sources": set(b_rec["sources"]) | set(c_rec["sources"]),
                "ranks": {},
                "graph_supported": bool(b_rec["graph_supported"] or c_rec["graph_supported"]),
                "is_primary": False,
                "grounded": bool(b_rec.get("grounded") and c_rec.get("grounded")),
                "score": round(max(float(b_rec["score"]), float(c_rec["score"])) - 0.4, 4),
            }
            candidates[key] = rec
            derived.append(rec)
            pkg_boundary_bridged.append(rec)
            cross_wave_bridge_added += 1

    for base in top_prod_primary[:5]:
        if enclosing_added >= 8:
            break
        ep_f, ep_l, co_f, co_l = base["key"]
        ep_def = _enclosing_start(ep_f, ep_l)
        ep_outer = _outermost_enclosing_start(ep_f, ep_l)
        co_def = _enclosing_start(co_f, co_l)
        companions: list[tuple[str, int, str, int, str]] = []
        if ep_outer is not None and abs(ep_outer - ep_l) > 5 and ep_outer != ep_def:
            companions.append((ep_f, ep_outer, co_f, co_l, "enclosing_entry_anchor"))
        if ep_def is not None and abs(ep_def - ep_l) > 5:
            companions.append((ep_f, ep_def, co_f, co_l, "enclosing_entry_anchor"))
        if co_def is not None and abs(co_def - co_l) > 5:
            companions.append((ep_f, ep_l, co_f, co_def, "enclosing_sink_anchor"))
        if co_def is not None and ep_f != co_f and abs(co_def - co_l) > 5:
            companions.append((co_f, co_def, co_f, co_l, "same_file_sink_entry"))
        if (
            ep_def is not None
            and co_def is not None
            and abs(ep_def - ep_l) > 5
            and abs(co_def - co_l) > 5
        ):
            companions.append((ep_f, ep_def, co_f, co_def, "enclosing_both_anchor"))
        for c_ep_f, c_ep_l, c_co_f, c_co_l, tag in companions:
            if enclosing_added >= 8:
                break
            if _near_any(c_ep_f, c_ep_l, c_co_f, c_co_l):
                continue
            key = (c_ep_f, c_ep_l, c_co_f, c_co_l)
            rec = {
                "key": key,
                "origin": f"interactive_code_browser:{tag}",
                "note": base["note"],
                "sources": set(base["sources"]),
                "ranks": {},
                "graph_supported": base["graph_supported"],
                "is_primary": False,
                "grounded": base.get("grounded", False),
                "score": round(base["score"] - 1.2, 4),
            }
            candidates[key] = rec
            derived.append(rec)
            enclosing_added += 1

    # 4b. AST-aligned companions: entry mid-body -> declaration, sink on a
    # wrapper line -> real security op. Bounded (<=2 per base, <=4 total) and
    # only emitted for a real offset, so a pair that is already exact is left
    # untouched and the candidate count stays controlled.
    ast_entry_anchor_added = 0
    ast_sink_anchor_added = 0
    _ast_ops_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
    ast_scan_pool = [
        *pkg_boundary_bridged,
        *(
            r for r in scored_primary[:14]
            if not (is_example_path(r["key"][0]) or is_example_path(r["key"][2]))
        ),
    ]
    for base in ast_scan_pool:
        if ast_entry_anchor_added + ast_sink_anchor_added >= 6:
            break
        ep_f, ep_l, co_f, co_l = base["key"]
        try:
            ast_companions = ast_anchor_companions(
                browser,
                _symbols_for(ep_f),
                ep_f,
                ep_l,
                co_f,
                co_l,
                ops_cache=_ast_ops_cache,
                sink_symbols=_symbols_for(co_f),
                max_companions=2,
            )
        except Exception:  # anchoring is an enhancement, never a hard failure
            ast_companions = []
        for comp in ast_companions:
            if ast_entry_anchor_added + ast_sink_anchor_added >= 6:
                break
            tag = comp["tag"]
            key = (comp["entry_file"], comp["entry_line"], comp["sink_file"], comp["sink_line"])
            if key in candidates or _near_any(*key):
                continue
            rec = {
                "key": key,
                "origin": f"interactive_code_browser:{tag}",
                "note": base["note"],
                "sources": set(base["sources"]),
                "ranks": {},
                "graph_supported": base["graph_supported"],
                "is_primary": False,
                "grounded": base.get("grounded", False),
                "score": round(
                    base["score"] - (0.35 if tag == "ast_entry_anchor" else 0.25), 4,
                ),
            }
            candidates[key] = rec
            derived.append(rec)
            if tag == "ast_entry_anchor":
                ast_entry_anchor_added += 1
            else:
                ast_sink_anchor_added += 1

    for base in top_prod_primary:
        if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 10:
            break
        ep_f, ep_l, co_f, co_l = base["key"]
        fn_name = _enclosing_symbol_name(ep_f, ep_l)
        if not fn_name:
            continue
        caller_info = browser.find_callers(
            fn_name,
            max_hits=16,
            prefer_dir=PurePosixPath(ep_f).parent.as_posix(),
            def_file=ep_f,
        )
        added_for_fn = 0
        seen_caller_buckets: set[tuple[str, int]] = set()
        hop1_non_boundary: list[tuple[str, int]] = []
        raw_callers = list(caller_info.get("callers") or [])

        def _caller_boundary_priority(call_obj: dict[str, Any]) -> tuple[int, str, int]:
            cf = normalize_course_path(str(call_obj.get("file") or ""))
            enc_o = call_obj.get("enclosing")
            cl = (
                int(enc_o["line"])
                if isinstance(enc_o, dict) and enc_o.get("line")
                else int(call_obj.get("line") or 0)
            )
            et = str(enc_o.get("text") or "") if isinstance(enc_o, dict) else ""
            is_b = bool(cf and cl >= 1 and is_boundary_location(cf, cl, symbols=_symbols_for(cf), line_text=et))
            return (0 if is_b else 1, cf, cl)

        raw_callers.sort(key=_caller_boundary_priority)
        for call in raw_callers:
            if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 10 or added_for_fn >= 4:
                break
            c_file = normalize_course_path(str(call.get("file") or ""))
            if not c_file or c_file == ep_f or is_test_path(c_file) or is_example_path(c_file):
                continue
            enc = call.get("enclosing")
            c_line = (
                int(enc["line"])
                if isinstance(enc, dict) and enc.get("line")
                else int(call.get("line") or 0)
            )
            if c_line < 1 or _near_any(c_file, c_line, co_f, co_l):
                continue
            c_bucket = (c_file, c_line // 15)
            if c_bucket in seen_caller_buckets:
                continue
            seen_caller_buckets.add(c_bucket)
            key = (c_file, c_line, co_f, co_l)
            rec = {
                "key": key,
                "origin": "interactive_code_browser:caller_backtrack_hop1",
                "note": f"hop1 caller of {fn_name} -> {base['note']}"[:160],
                "sources": set(base["sources"]),
                "ranks": {},
                "graph_supported": True,
                "is_primary": False,
                "grounded": base.get("grounded", False),
                "score": round(base["score"] - 0.9, 4),
            }
            candidates[key] = rec
            derived.append(rec)
            caller_backtrack_hop1_added += 1
            added_for_fn += 1
            # When the callsite sits inside a nested callback/closure, also emit
            # the outermost top-level exported/public enclosing handler line.
            outer_c_line = _outermost_enclosing_start(c_file, c_line)
            if (
                outer_c_line is not None
                and abs(outer_c_line - c_line) > 5
                and not _near_any(c_file, outer_c_line, co_f, co_l)
            ):
                outer_key = (c_file, outer_c_line, co_f, co_l)
                outer_rec = {
                    "key": outer_key,
                    "origin": "interactive_code_browser:caller_backtrack_hop1",
                    "note": f"hop1 outer handler of {fn_name} -> {base['note']}"[:160],
                    "sources": set(base["sources"]),
                    "ranks": {},
                    "graph_supported": True,
                    "is_primary": False,
                    "grounded": base.get("grounded", False),
                    "score": round(base["score"] - 0.85, 4),
                }
                candidates[outer_key] = outer_rec
                derived.append(outer_rec)
                caller_backtrack_hop1_added += 1
            enc_text = str(enc.get("text") or "") if isinstance(enc, dict) else ""
            if not is_boundary_location(c_file, c_line, symbols=_symbols_for(c_file), line_text=enc_text):
                hop1_non_boundary.append((c_file, c_line))

        for h1_file, h1_line in hop1_non_boundary:
            if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 10:
                break
            h1_fn = _enclosing_symbol_name(h1_file, h1_line)
            if not h1_fn or h1_fn == fn_name:
                continue
            hop2_info = browser.find_callers(
                h1_fn,
                max_hits=8,
                prefer_dir=PurePosixPath(h1_file).parent.as_posix(),
                def_file=h1_file,
            )
            for h2_call in (hop2_info.get("callers") or []):
                if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 10:
                    break
                h2_file = normalize_course_path(str(h2_call.get("file") or ""))
                if (
                    not h2_file
                    or h2_file in {ep_f, h1_file}
                    or is_test_path(h2_file)
                    or is_example_path(h2_file)
                ):
                    continue
                h2_enc = h2_call.get("enclosing")
                h2_line = (
                    int(h2_enc["line"])
                    if isinstance(h2_enc, dict) and h2_enc.get("line")
                    else int(h2_call.get("line") or 0)
                )
                h2_enc_text = str(h2_enc.get("text") or "") if isinstance(h2_enc, dict) else ""
                if h2_line < 1 or _near_any(h2_file, h2_line, co_f, co_l):
                    continue
                if not is_boundary_location(
                    h2_file, h2_line, symbols=_symbols_for(h2_file), line_text=h2_enc_text,
                ):
                    continue
                key = (h2_file, h2_line, co_f, co_l)
                rec = {
                    "key": key,
                    "origin": "interactive_code_browser:caller_backtrack_hop2",
                    "note": f"hop2 boundary caller of {h1_fn} -> {fn_name} -> {base['note']}"[:160],
                    "sources": set(base["sources"]),
                    "ranks": {},
                    "graph_supported": True,
                    "is_primary": False,
                    "grounded": base.get("grounded", False),
                    "score": round(base["score"] - 0.6, 4),
                }
                candidates[key] = rec
                derived.append(rec)
                caller_backtrack_hop2_added += 1
                break

    # 4c-downward. Symmetric 1-hop downward callee sink resolution (0 LLM tokens):
    # when a top primary stops at a service/helper delegation call instead of the
    # underlying dangerous operation, deterministically resolve the callee via
    # ``browser.resolve_callee`` and inspect its body via ``inspect_function_ops``
    # to pair ``(ep_f:ep_l)`` with the real cross-file sink line.
    if callable(getattr(browser, "resolve_callee", None)) and callable(
        getattr(browser, "inspect_function_ops", None)
    ):
        for base in top_prod_primary[:4]:
            if callee_forward_added >= 4:
                break
            ep_f, ep_l, co_f, co_l = base["key"]
            line_read = browser.read_lines(co_f, start_line=co_l, end_line=co_l)
            if not isinstance(line_read, dict) or line_read.get("error"):
                continue
            raw_content = str(line_read.get("content") or "")
            _, _, sink_code_line = raw_content.partition(": ")
            callee_sym = _extract_delegated_callee_symbol(sink_code_line)
            if not callee_sym:
                continue
            resolved = browser.resolve_callee(co_f, callee_sym, max_hits=3)
            for defn in (resolved.get("definitions") or []):
                if callee_forward_added >= 4:
                    break
                d_file = normalize_course_path(str(defn.get("file") or ""))
                d_sym = str(defn.get("symbol") or "").strip()
                if (
                    not d_file
                    or not d_sym
                    or d_file == co_f
                    or is_test_path(d_file)
                    or is_example_path(d_file)
                ):
                    continue
                ops_info = browser.inspect_function_ops(d_file, d_sym, max_ops=15)
                ops_list = [
                    op for op in (ops_info.get("ops") or [])
                    if isinstance(op, dict)
                    and str(op.get("op_kind") or "") in _FORWARD_SINK_OP_PRIORITY
                    and int(op.get("line") or 0) >= 1
                ]
                if not ops_list:
                    continue
                ops_list.sort(
                    key=lambda op: (
                        _FORWARD_SINK_OP_PRIORITY.get(str(op.get("op_kind") or ""), 99),
                        int(op.get("line") or 0),
                    )
                )
                best_op = ops_list[0]
                sink_line = int(best_op["line"])
                if _near_any(ep_f, ep_l, d_file, sink_line):
                    continue
                if _validate_pair_on_disk(ep_f, ep_l, d_file, sink_line) is None:
                    continue
                fwd_key = (ep_f, ep_l, d_file, sink_line)
                fwd_rec = {
                    "key": fwd_key,
                    "origin": "interactive_code_browser:callee_forward_hop1",
                    "note": (
                        f"downward callee {callee_sym} -> {d_file}:{sink_line} "
                        f"({best_op.get('op_kind', '')})"
                    )[:160],
                    "sources": set(base["sources"]),
                    "ranks": {},
                    "graph_supported": True,
                    "is_primary": False,
                    "grounded": base.get("grounded", False),
                    "score": round(float(base["score"]) - 0.55, 4),
                }
                candidates[fwd_key] = fwd_rec
                derived.append(fwd_rec)
                callee_forward_added += 1
                break

    # 5. Clean greedy diversity ranking (hard cap <= 32, production strictly ahead of examples).
    cap = min(32, max(1, int(max_findings)))
    all_recs = sorted(
        [*scored_primary, *derived],
        key=lambda r: (-r["score"], 0 if r["is_primary"] else 1, r["key"]),
    )
    prod_recs = [
        r for r in all_recs
        if not (is_example_path(r["key"][0]) or is_example_path(r["key"][2]))
    ]
    example_recs = [
        r for r in all_recs
        if is_example_path(r["key"][0]) or is_example_path(r["key"][2])
    ]

    selected_recs: list[dict[str, Any]] = []
    selected_keys: set[tuple[str, int, str, int]] = set()
    bucket_counts: dict[tuple[str, int], int] = {}

    def _sink_bucket(rec: dict[str, Any]) -> tuple[str, int]:
        return (rec["key"][2], rec["key"][3] // 10)

    def _try_add(rec: dict[str, Any], max_per_bucket: int) -> bool:
        if len(selected_recs) >= cap or rec["key"] in selected_keys:
            return False
        b = _sink_bucket(rec)
        if bucket_counts.get(b, 0) >= max_per_bucket:
            return False
        selected_recs.append(rec)
        selected_keys.add(rec["key"])
        bucket_counts[b] = bucket_counts.get(b, 0) + 1
        return True

    # Ensure Top-5 includes at least one grounded production pair from both A and B when available.
    top_a = next((r for r in prod_recs if "A" in r["sources"] and r.get("grounded")), None)
    top_b = next((r for r in prod_recs if "B" in r["sources"] and r.get("grounded")), None)
    for rec in prod_recs:
        if len(selected_recs) >= min(5, cap):
            break
        # Reserve slot 5 if one perspective hasn't appeared yet.
        if len(selected_recs) == 4 and cap >= 5:
            has_a = any("A" in r["sources"] for r in selected_recs)
            has_b = any("B" in r["sources"] for r in selected_recs)
            if not has_a and top_a is not None and _try_add(top_a, max_per_bucket=2):
                break
            if not has_b and top_b is not None and _try_add(top_b, max_per_bucket=2):
                break
        _try_add(rec, max_per_bucket=2)

    for rec in prod_recs:
        if len(selected_recs) >= cap:
            break
        _try_add(rec, max_per_bucket=4)

    for rec in (*prod_recs, *example_recs):
        if len(selected_recs) >= cap:
            break
        _try_add(rec, max_per_bucket=cap)

    validated: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    for rec in selected_recs:
        ep_f, ep_l, co_f, co_l = rec["key"]
        seen.add(rec["key"])
        validated.append({
            "repo_url": public.get("repo_url", ""),
            "commit": public.get("commit", ""),
            "origin": rec["origin"],
            "note": rec["note"],
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
        })
        if isinstance(rec.get("reviewed_finding"), dict):
            validated[-1].update({
                key: value for key, value in rec["reviewed_finding"].items()
                if key not in {"entry_point", "critical_operation", "origin"}
            })
        if rec.get("packet_kind") and "packet_kind" not in validated[-1]:
            validated[-1]["packet_kind"] = rec["packet_kind"]
        if isinstance(rec.get("skeptic_verdict"), dict):
            sv_label = str(rec["skeptic_verdict"].get("verdict") or "").strip().lower()
            if sv_label:
                validated[-1]["skeptic_verdict"] = sv_label

    # Static packets are never merged raw; only when the entire LLM run
    # produced zero findings may a <=3 low-confidence fallback survive.
    slice_first_telemetry_safe = isinstance(slice_first_telemetry, dict)
    if not validated and isinstance(audit_bundle, dict):
        fallback_added = _fallback_slice_first_seeds(
            validated, seen, public, source_root, browser, audit_bundle,
            max_findings=3)
        if slice_first_telemetry_safe:
            slice_first_telemetry["fallback_added"] = fallback_added
    if slice_first_telemetry_safe:
        slice_first_telemetry["validated_after_packet_seeds"] = len(validated)

    # Same lossless diversity rerank the single-explorer path already applies:
    # without it, derived expansions (graph/mitm, enclosing anchors, caller
    # backtracking) can occupy every Top-5 slot ahead of the pairs the branches
    # actually answered with.
    if len(validated) > 5:
        validated = _rank_interactive_findings_for_top_k(validated)

    # Single-shot evidence-grounded listwise adjudication over the diverse
    # candidate slate (lossless comparative reordering over real on-disk lines).
    # Preserve the exact pre-adjudication order for same-run counterfactual scoring.
    pre_adjudicator_findings = [dict(item) for item in validated]
    (
        validated,
        listwise_adjudicator_telemetry,
        adjudicator_usages,
        adjudicator_attempt_records,
    ) = await _run_listwise_adjudication(
        validated,
        browser,
        public=public,
        llm=llm,
        llm_secondary=llm_secondary,
        escalation_llm=escalation_llm,
        enable_listwise_adjudicator=enable_listwise_adjudicator,
        task_scope_prefix=task_scope_prefix,
        phase_timings=phase_timings,
    )

    fused_added = 0
    if fuse_deterministic and len(validated) < cap and seed_hits:
        from vulnagent.benchmark.course_vulngym_localize import synthesize_findings

        det_candidates = synthesize_findings(
            public, seed_hits, [], source_root, max_findings=cap,
        )
        for item in det_candidates:
            if len(validated) >= cap:
                break
            ep = item.get("entry_point") or {}
            co = item.get("critical_operation") or {}
            ep_f = normalize_course_path(str(ep.get("file") or ""))
            co_f = normalize_course_path(str(co.get("file") or ""))
            ep_l = int(ep.get("line") or 0)
            co_l = int(co.get("line") or 0)
            key = (ep_f, ep_l, co_f, co_l)
            if not ep_f or not co_f or ep_l < 1 or co_l < 1 or key in seen:
                continue
            seen.add(key)
            validated.append({
                **item,
                "origin": item.get("origin") or "deterministic_fused",
            })
            fused_added += 1

    caller_backtrack_added = caller_backtrack_hop1_added + caller_backtrack_hop2_added
    ok_branches = [b for b in outcome.branches if b.status == "ok"]
    stop_reason = (
        "finished"
        if any(b.stop_reason == "finished" for b in ok_branches)
        else (ok_branches[0].stop_reason if ok_branches else "degraded")
    )
    mp_public = outcome.to_public_dict()
    # Persist the exact feature vector the reranker saw. Without this the
    # training script can only rebuild 4 of 11 columns from findings.jsonl, and
    # six features arrive as zeros — a model trained on that learns nothing.
    from vulnagent.research.candidate_reranker import features_from_candidate

    rec_by_key = {rec["key"]: rec for rec in (*scored_primary, *derived)}
    candidate_features: list[dict[str, Any]] = []
    for item in validated:
        ep = item.get("entry_point") or {}
        co = item.get("critical_operation") or {}
        key = (
            normalize_course_path(str(ep.get("file") or "")),
            int(ep.get("line") or 0),
            normalize_course_path(str(co.get("file") or "")),
            int(co.get("line") or 0),
        )
        rec = rec_by_key.get(key) or {
            "key": key,
            "origin": str(item.get("origin") or ""),
        }
        feat = features_from_candidate(rec)
        candidate_features.append({
            "key": list(key),
            "origin": str(rec.get("origin") or ""),
            "heuristic_score": round(float(rec.get("score") or 0.0), 6),
            "features": dict(feat.values),
            "missing": list(feat.missing),
            "neural_rerank_score": rec.get("neural_rerank_score"),
            "neural_rank": rec.get("neural_rank"),
            "heuristic_rank": rec.get("heuristic_rank"),
            # Quoted on-disk context is the actual L3 evidence the Skeptic saw;
            # persist it so an offline audit can prove it was not synthesized.
            "l3_guard_context": str(rec.get("l3_guard_context") or "")[:650],
            "micro_poc_status": str(rec.get("micro_poc_status") or ""),
        })
    # Avoid duplicating top-level fact_graph/read_coverage/dead_ends inside decision_traces.
    mp_compact = {
        k: v for k, v in mp_public.items()
        if k not in {"fact_graph", "read_coverage", "dead_ends"}
    }
    trace_payload = {
        "schema": "interactive-agent-loop/1",
        "localization_strategy": "dual_parallel",
        "stop_reason": stop_reason,
        "turns_executed": sum(b.turns_executed for b in outcome.branches),
        "tool_calls_executed": sum(b.tool_calls_executed for b in outcome.branches),
        "telemetry": outcome.telemetry,
        "multi_perspective": mp_compact,
        "fact_graph": outcome.merged_graph.to_dict(),
        "read_coverage": outcome.merged_read_memory.to_dict(),
        "dead_ends": (
            outcome.merged_dead_ends.to_dict()
            if not outcome.merged_dead_ends.is_empty
            else {}
        ),
        "prebrief_files": prebrief_files,
        "endpoint_verifier": {"status": "disabled_in_dual_parallel"},
        "guard_falsifier_summary": guard_falsifier_summary,
        "sibling_route_anomalies_scanned": sibling_diff.get("anomaly_count", 0),
        "route_slice_telemetry": dict(route_slice_telemetry or {}),
        "slice_first_telemetry": dict(slice_first_telemetry or {}),
        "rerank_telemetry": rerank_telemetry,
        "neural_rerank_telemetry": neural_telemetry,
        "semantic_search_telemetry": dict(semantic_telemetry or {}),
        "candidate_features": candidate_features,
        "skeptic_telemetry": skeptic_telemetry,
        "listwise_adjudicator_telemetry": listwise_adjudicator_telemetry,
        "pre_adjudicator_findings": pre_adjudicator_findings,
        "subsystem_router": subsystem_router_telemetry,
        "l3_telemetry": l3_telemetry,
        "target_micro_exec_telemetry": target_micro_exec_telemetry,
        "selective_second_wave_telemetry": dict(
            outcome.telemetry.get("selective_second_wave") or {}
        ),
        "phase_timings_seconds": dict(phase_timings),
        "line_snap_count": line_snap_count,
        "validated_finding_count": len(validated),
        "graph_mitm_added": graph_mitm_added,
        "enclosing_anchor_added": enclosing_added,
        "ast_entry_anchor_added": ast_entry_anchor_added,
        "ast_sink_anchor_added": ast_sink_anchor_added,
        "caller_backtrack_added": caller_backtrack_added,
        "caller_backtrack_hop1_added": caller_backtrack_hop1_added,
        "caller_backtrack_hop2_added": caller_backtrack_hop2_added,
        "callee_forward_added": callee_forward_added,
        "fused_deterministic_count": fused_added,
        "llm_usage_records": [
            {
                "prompt_tokens": u.prompt_tokens,
                "completion_tokens": u.completion_tokens,
                "total_tokens": u.total_tokens,
                "cached_prompt_tokens": u.cached_prompt_tokens,
                "cost": u.cost,
                "currency": u.currency,
                "cost_is_estimate": u.cost_is_estimate,
            }
            for u in [
                *outcome.usage_records,
                *skeptic_usages,
                *adjudicator_usages,
                *(reviewed_usage_records or []),
            ]
        ],
        "provider_attempt_records": [
            *(
                outcome.provider_attempt_records
                if getattr(outcome, "provider_attempt_records", None)
                else [[] for _ in outcome.usage_records]
            ),
            *_skeptic_attempt_records,
            *adjudicator_attempt_records,
            *(
                reviewed_attempt_records
                if reviewed_attempt_records is not None
                else [[] for _ in (reviewed_usage_records or [])]
            ),
        ],
    }
    if has_second_wave:
        # Only a two-wave run has per-route provenance to disclose; a single-pass
        # trace stays exactly as it was before ensembles existed.
        trace_payload["ensemble"] = {
            "passes": 2,
            "secondary_model": str(
                getattr(llm_secondary, "model", "") or "") if llm_secondary else "",
            "fusion": fusion_public,
            "route_usage": (
                (outcome.telemetry.get("ensemble") or {}).get("routes") or []
            ),
            "pass_usage": (
                (outcome.telemetry.get("ensemble") or {}).get("pass_usage") or []
            ),
        }
    return validated, trace_payload


async def interactive_localize_with_code_browser(
    public: dict[str, Any],
    root: str | Path,
    llm: Any,
    *,
    max_turns: int = 4,
    max_findings: int = 12,
    seed_hits: list[FileHit] | None = None,
    fuse_deterministic: bool = False,
    enable_symbol_tools: bool = True,
    enable_read_memory: bool = True,
    enable_title_prebrief: bool = True,
    enable_verifier: bool = False,
    verifier_max_turns: int = 3,
    enable_observation_compaction: bool = True,
    early_stop_zero_growth_turns: int = 0,
    reranker: Any | None = None,
    localization_strategy: str = "single",
    dual_max_turns: int = 7,
    enable_guard_falsifier: bool = True,
    enable_frontier_exchange: bool = True,
    llm_secondary: Any | None = None,
    ensemble_passes: int = 1,
    enable_selective_second_wave: bool = False,
    selective_second_wave_max_turns: int = 6,
    enable_skeptic: bool = False,
    skeptic_top_k: int = 5,
    enable_listwise_adjudicator: bool = True,
    semantic_index: Any | None = None,
    neural_reranker: Any | None = None,
    audit_bundle: dict[str, Any] | None = None,
    audit_bundle_scan_seconds: float | None = None,
    task_scope_prefix: str | None = None,
    enable_slice_first_review: bool = True,
    enable_repo_atlas: bool = True,
    enable_subsystem_router: bool = False,
    enable_trace_calls_tool: bool = True,
    enable_micro_poc_tool: bool = True,
    enable_generic_micro_probe: bool = False,
    enable_target_micro_exec: bool = False,
    target_micro_exec_top_k: int = 8,
    escalation_llm: Any | None = None,
    enable_tiered_escalation: bool = False,
    max_output_tokens: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Multi-turn interactive localization using ``WorkspaceCodeBrowser``.

    Overcomes single-pass 9,000-char prompt visibility ceilings and targets
    missing-control vulnerabilities by:
    1. Running sibling-route guard diffing (``code.diff_sibling_routes``) upfront;
    2. Seeding a three-layer :class:`LayeredFactGraph` with public advisory
       metadata, top static file hints, and sibling-route anomalies;
    3. Driving :class:`InteractiveAgentLoop` so the model actively calls
       ``code.search_text``, ``code.find_callers``, ``code.read_lines``, and
       ``code.diff_sibling_routes`` across the whole repository;
    4. Validating every emitted ``(entry_point, critical_operation)`` pair
       against real files and line numbers on disk.
    """
    from vulnagent.agent_runtime.fact_graph import FactKind, FactNode, LayeredFactGraph
    from vulnagent.benchmark.course_vulngym_localize import scan_hints_for_public
    from vulnagent.agent_runtime.interactive_loop import (
        InteractiveAgentLoop,
        InteractiveLoopConfig,
    )
    from vulnagent.agent_runtime.working_memory import ReadCoverageMemory
    from vulnagent.research.code_browser import (
        WorkspaceCodeBrowser,
        is_example_path,
        is_test_path,
    )
    from vulnagent.research.localization_critic import (
        is_boundary_location,
        verify_and_rerank_candidates,
    )

    source_root = Path(root).resolve()
    phase_timings = _new_phase_timings()
    if isinstance(audit_bundle, dict):
        summary_for_timing = audit_bundle.get("summary")
        scan_seconds = (
            float(audit_bundle_scan_seconds)
            if audit_bundle_scan_seconds is not None
            else float((summary_for_timing or {}).get("scan_seconds") or 0.0)
            if isinstance(summary_for_timing, dict) else 0.0
        )
        phase_timings["audit_bundle"] = round(max(0.0, scan_seconds), 3)
    phase_started = time.perf_counter()
    browser = WorkspaceCodeBrowser(source_root)
    # The generic MicroSandboxRuntime probe is opt-in on the hot path: when
    # ``enable_generic_micro_probe`` is False neither the sandbox runtime nor
    # the ``code.prove_micro_poc`` tool is installed, even if the legacy
    # ``enable_micro_poc_tool`` switch is still True.
    effective_micro_probe = bool(
        enable_micro_poc_tool and enable_generic_micro_probe)
    if effective_micro_probe:
        from vulnagent.research.micro_sandbox_runtime import MicroSandboxRuntime

        browser.micro_poc_runtime = MicroSandboxRuntime()
    read_memory = ReadCoverageMemory()
    sibling_diff = browser.diff_sibling_routes(max_anomalies=15)

    graph = LayeredFactGraph()
    title = str(public.get("vuln_title") or "")
    cat_l1 = str(public.get("vuln_category_l1") or "")
    cat_l2 = str(public.get("vuln_category_l2") or "")
    graph.upsert_node(
        FactNode(
            fact_id="advisory:public",
            kind=FactKind.TARGET.value,
            title=title[:140] or "public advisory",
            summary=f"project={public.get('project', '')}; l1={cat_l1}; l2={cat_l2}",
            status="open",
            source_agent="vulngym_localizer",
        )
    )
    hints = {
        token.lower()
        for token in scan_hints_for_public(public)
        if len(token) >= 3
    }
    top_dirs = {
        PurePosixPath(hit.relpath).parent.as_posix().lower()
        for hit in (seed_hits or [])[:12]
    }
    slice_first_telemetry: dict[str, Any] = {
        "enabled": isinstance(audit_bundle, dict),
        "status": "disabled",
        "packet_seed_count": 0,
        "packet_brief_chars": 0,
    }
    packet_brief = ""
    prebrief_text = ""
    prebrief_files: list[str] = []
    # Title-prebrief files are computed before the Slice-First review so the
    # deterministic relevance filter can use them; the same result is later
    # injected into the explorer prompt without recomputing.
    if enable_title_prebrief and title:
        prebrief_text, prebrief_files = _build_title_file_prebrief(
            title, browser, seed_hits=seed_hits,
        )
    reviewed_findings: list[dict[str, Any]] = []
    reviewed_usage_records: list[Any] = []
    reviewed_attempt_records: list[list[dict[str, Any]]] = []
    audit_has_packets = False
    if isinstance(audit_bundle, dict):
        from vulnagent.benchmark.vulngym.slice_first import (
            format_packet_brief,
            review_audit_bundle_with_llm,
        )

        summary = audit_bundle.get("summary") or {}
        full_brief = format_packet_brief(audit_bundle)
        packet_brief = format_packet_brief(audit_bundle, max_chars=1200)
        packet_total = sum(
            len(audit_bundle.get(key) or [])
            for key in ("auth_gaps", "slices", "configs"))
        audit_has_packets = packet_total > 0
        slice_first_telemetry.update({
            "status": "ready",
            "schema": str(audit_bundle.get("schema") or ""),
            "auth_gap_packets": len(audit_bundle.get("auth_gaps") or []),
            "slice_packets": len(audit_bundle.get("slices") or []),
            "config_packets": len(audit_bundle.get("configs") or []),
            "packet_seed_count": packet_total,
            "packet_brief_chars": len(full_brief),
            "packet_brief_compact_chars": len(packet_brief),
            "packet_brief_truncated": False,
            "summary": {
                "routes": int(summary.get("routes") or 0),
                "public_apis": int(summary.get("public_apis") or 0),
                "symbols": int(summary.get("symbols") or 0),
                "auth_gaps": int(summary.get("auth_gaps") or 0),
                "slices": int(summary.get("slices") or 0),
                "configs": int(summary.get("configs") or 0),
            },
        })
        # Title-prebrief files were computed above (before Slice-First review).
        if enable_slice_first_review and llm is not None and audit_has_packets:
            with _task_phase_scope(task_scope_prefix, "explore"):
                reviewed_findings, review_telemetry, reviewed_usage_records = (
                    await review_audit_bundle_with_llm(
                        audit_bundle, source_root, llm, public,
                        prebrief_files=prebrief_files,
                        attempt_records=reviewed_attempt_records,
                    )
                )
            slice_first_telemetry["review"] = review_telemetry
            slice_first_telemetry["packet_seed_added"] = int(
                review_telemetry.get("findings") or 0)
            slice_first_telemetry["packet_seed_reviewed"] = int(
                review_telemetry.get("packets_selected") or 0)
        for idx, gap in enumerate(list(audit_bundle.get("auth_gaps") or [])[:10]):
            route = gap.get("route") or {}
            graph.upsert_node(
                FactNode(
                    fact_id=f"slice_first:auth_gap:{idx}",
                    kind=FactKind.CONTROL_GAP.value,
                    title=(
                        f"{route.get('file')}:{route.get('line')} "
                        f"{gap.get('cwe_guess')} {route.get('method')} {route.get('path')}"
                    ),
                    summary=str(gap.get("reason") or "")[:220],
                    status="observed",
                    source_agent="auth_matrix_analyzer",
                    metadata={
                        "file": route.get("file", ""),
                        "line": route.get("line", 0),
                        "handler_line": gap.get("handler_line", 0),
                        "missing_auth": bool(gap.get("missing_auth")),
                        "missing_ownership": bool(gap.get("missing_ownership")),
                    },
                )
            )
            graph.add_edge(f"slice_first:auth_gap:{idx}", "advisory:public", "derived_from")
        for idx, packet in enumerate(list(audit_bundle.get("slices") or [])[:10]):
            graph.upsert_node(
                FactNode(
                    fact_id=f"slice_first:slice:{idx}",
                    kind=FactKind.CODE_LOCATION.value,
                    title=(
                        f"{packet.get('entry_file')}:{packet.get('entry_line')} -> "
                        f"{packet.get('sink_symbol')} @ {packet.get('sink_file')}:"
                        f"{packet.get('sink_line')}"
                    ),
                    summary=(
                        f"{packet.get('cwe_guess')} unguarded={packet.get('unguarded')} "
                        f"hops={packet.get('hop_count')}"
                    ),
                    status="observed",
                    source_agent="repo_slice_engine",
                    metadata={
                        "entry_file": packet.get("entry_file", ""),
                        "entry_line": packet.get("entry_line", 0),
                        "sink_file": packet.get("sink_file", ""),
                        "sink_line": packet.get("sink_line", 0),
                    },
                )
            )
            graph.add_edge(f"slice_first:slice:{idx}", "advisory:public", "derived_from")

    def _anomaly_relevance(anomaly: dict[str, Any]) -> int:
        haystack = " ".join([
            str(anomaly.get("file") or ""),
            str(anomaly.get("route_path") or ""),
            str(anomaly.get("snippet") or ""),
        ]).lower()
        score = 2 if any(token in haystack for token in hints) else 0
        parent = PurePosixPath(str(anomaly.get("file") or "")).parent.as_posix().lower()
        if parent in top_dirs:
            score += 1
        return score

    ranked_anomalies = sorted(
        (sibling_diff.get("anomalies") or []),
        key=lambda item: (
            -_anomaly_relevance(item),
            str(item.get("file") or ""),
            int(item.get("line") or 0),
        ),
    )
    route_slice_clues, route_slice_telemetry = _route_slice_clues(
        source_root, ranked_anomalies, seed_hits=seed_hits,
    )
    if packet_brief:
        route_slice_clues = "\n".join(part for part in (route_slice_clues, packet_brief) if part)
    injectable_anomalies: list[dict[str, Any]] = []
    for anomaly in ranked_anomalies:
        if len(injectable_anomalies) >= 3:
            break
        # Require positive relevance even for auth advisories so zero-relevance
        # unrelated routes (e.g. mock servers or sibling subsystems) never
        # pollute Turn 1 FactGraph.
        if _anomaly_relevance(anomaly) > 0:
            injectable_anomalies.append(anomaly)
    if isinstance(audit_bundle, dict) and localization_strategy != "dual_parallel":
        for gap in list(audit_bundle.get("auth_gaps") or [])[:8]:
            route = gap.get("route") or {}
            missing = []
            if gap.get("missing_auth"):
                missing.append("auth")
            if gap.get("missing_ownership"):
                missing.append("ownership")
            ref = (gap.get("sibling_reference") or {}).get("route") or {}
            injectable_anomalies.append({
                "file": str(route.get("file") or ""),
                "line": int(route.get("line") or 0),
                "method": str(route.get("method") or ""),
                "route_path": str(route.get("path") or ""),
                "missing_guards": missing or ["auth"],
                "peer_count": int(gap.get("sibling_count") or 0),
                "protected_sibling_examples": [
                    f"{ref.get('method', '')} {ref.get('path', '')}".strip()
                ] if ref else [],
                "snippet": str(gap.get("endpoint_snippet") or "")[:200],
                "source": "auth_matrix_analyzer",
            })
    if localization_strategy != "dual_parallel":
        for idx, anomaly in enumerate(injectable_anomalies):
            graph.upsert_node(
                FactNode(
                    fact_id=f"control_gap:{idx}",
                    kind=FactKind.CONTROL_GAP.value,
                    title=(
                        f"{anomaly['file']}:{anomaly['line']} "
                        f"missing {','.join(anomaly['missing_guards'])}"
                    ),
                    summary=(
                        f"{anomaly['method']} {anomaly['route_path']} lacks "
                        f"{anomaly['missing_guards']} seen on {anomaly['peer_count']} "
                        f"siblings ({anomaly['protected_sibling_examples'][:2]})"
                    ),
                    status="observed",
                    source_agent="code_browser",
                    metadata={
                        "file": anomaly["file"],
                        "line": anomaly["line"],
                        "missing_guards": anomaly["missing_guards"],
                    },
                )
            )
            graph.add_edge(f"control_gap:{idx}", "advisory:public", "derived_from")

    hint_summary_lines = [
        f"Public advisory: {title}",
        f"Category: {cat_l1} / {cat_l2}",
        f"Tokens: {', '.join(scan_hints_for_public(public)[:12])}",
    ]
    if seed_hits:
        top_files = [f"{h.relpath} (score={h.score})" for h in seed_hits[:12]]
        hint_summary_lines.append("Top static file hints: " + "; ".join(top_files))
    if sibling_diff.get("anomalies"):
        hint_summary_lines.append(
            f"Sibling-route control anomalies detected: {sibling_diff['anomaly_count']} "
            "(already indexed in Layer-1 Fact Graph as control_gap:*)"
        )
    if prebrief_text:
        hint_summary_lines.append(prebrief_text)
    # Dense semantic prebrief: two public-advisory queries (entry handler, then
    # dangerous sink) turned into function-level anchors. This is an *additive*
    # clue — it never replaces title/route slices, and it is skipped entirely
    # when the index is unavailable.
    semantic_telemetry: dict[str, Any] = {
        "enabled": semantic_index is not None,
        "status": "not_configured",
    }
    if semantic_index is not None:
        browser.semantic_index = semantic_index
        try:
            sem_text, sem_files, sem_meta = await asyncio.to_thread(
                semantic_index.prebrief, public)
        except Exception as exc:  # noqa: BLE001 - clue is optional
            sem_text, sem_files = "", []
            sem_meta = {"status": "error", "reason": type(exc).__name__}
        semantic_telemetry = sem_meta
        if sem_text:
            hint_summary_lines.append(sem_text)
            for rel in sem_files:
                if rel not in prebrief_files:
                    prebrief_files.append(rel)
    # High-priority preset clue for the dual/single explorers: only routes whose
    # value propagation to a sink was actually sliced. Empty when the slicer is
    # unavailable, so the prompt never claims a data-flow fact it lacks.
    if route_slice_clues:
        hint_summary_lines.append(route_slice_clues)

    if localization_strategy == "dual_parallel":
        _add_phase_timing(phase_timings, "pre_retrieval", phase_started)
        return await _run_dual_parallel_localization(
            public=public,
            source_root=source_root,
            browser=browser,
            llm=llm,
            graph=graph,
            sibling_diff=sibling_diff,
            injectable_anomalies=injectable_anomalies,
            prebrief_text=prebrief_text,
            prebrief_files=prebrief_files,
            route_slice_clues=route_slice_clues,
            route_slice_telemetry=route_slice_telemetry,
            seed_hits=seed_hits,
            max_findings=max_findings,
            dual_max_turns=max(2, int(dual_max_turns)),
            enable_symbol_tools=enable_symbol_tools,
            enable_read_memory=enable_read_memory,
            fuse_deterministic=fuse_deterministic,
            enable_guard_falsifier=enable_guard_falsifier,
            enable_frontier_exchange=enable_frontier_exchange,
            llm_secondary=llm_secondary,
            ensemble_passes=ensemble_passes,
            enable_selective_second_wave=enable_selective_second_wave,
            selective_second_wave_max_turns=selective_second_wave_max_turns,
            reranker=reranker,
            enable_skeptic=enable_skeptic,
            skeptic_top_k=skeptic_top_k,
            enable_listwise_adjudicator=enable_listwise_adjudicator,
            neural_reranker=neural_reranker,
            semantic_telemetry=semantic_telemetry,
            enable_observation_compaction=enable_observation_compaction,
            early_stop_zero_growth_turns=early_stop_zero_growth_turns,
            enable_repo_atlas=enable_repo_atlas,
            enable_subsystem_router=enable_subsystem_router,
            enable_trace_calls_tool=enable_trace_calls_tool,
            enable_micro_poc_tool=effective_micro_probe,
            enable_generic_micro_probe=enable_generic_micro_probe,
            enable_target_micro_exec=enable_target_micro_exec,
            target_micro_exec_top_k=target_micro_exec_top_k,
            escalation_llm=escalation_llm,
            enable_tiered_escalation=enable_tiered_escalation,
            phase_timings=phase_timings,
            audit_bundle=audit_bundle,
            slice_first_telemetry=slice_first_telemetry,
            reviewed_findings=reviewed_findings,
            reviewed_usage_records=reviewed_usage_records,
            reviewed_attempt_records=reviewed_attempt_records,
            task_scope_prefix=task_scope_prefix,
            max_model_output_tokens=(
                min(4096, max(1024, int(max_output_tokens)))
                if max_output_tokens is not None and int(max_output_tokens) > 0
                else (2048 if audit_has_packets else 2560)
            ),
        )

    _add_phase_timing(phase_timings, "pre_retrieval", phase_started)
    _bundle_summary = (
        audit_bundle.get("summary")
        if isinstance(audit_bundle, dict) and isinstance(audit_bundle.get("summary"), dict)
        else {}
    )
    _repo_symbols = int(_bundle_summary.get("symbols") or 0)
    _repo_routes = int(_bundle_summary.get("routes") or 0)
    effective_single_turns = max(1, int(max_turns))
    adaptive_depth_expanded = False
    if (
        enable_slice_first_review
        and isinstance(audit_bundle, dict)
        and effective_single_turns <= 4
        and (_repo_symbols >= 3000 or _repo_routes >= 30 or not reviewed_findings)
    ):
        effective_single_turns = 7
        adaptive_depth_expanded = True
    if isinstance(slice_first_telemetry, dict):
        slice_first_telemetry["adaptive_depth_expanded"] = adaptive_depth_expanded
        slice_first_telemetry["effective_single_turns"] = effective_single_turns
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(
            include_symbol_tools=enable_symbol_tools,
            include_semantic=semantic_index is not None,
            enable_trace_calls=enable_trace_calls_tool,
            enable_micro_poc=effective_micro_probe,
            enable_repo_map=enable_repo_atlas,
        ),
        tool_descriptions=browser.tool_descriptions(
            include_symbol_tools=enable_symbol_tools,
            include_semantic=semantic_index is not None,
            enable_trace_calls=enable_trace_calls_tool,
            enable_micro_poc=effective_micro_probe,
            enable_repo_map=enable_repo_atlas,
        ),
        tool_schemas=browser.tool_schemas(
            include_symbol_tools=enable_symbol_tools,
            include_semantic=semantic_index is not None,
            enable_trace_calls=enable_trace_calls_tool,
            enable_micro_poc=effective_micro_probe,
            enable_repo_map=enable_repo_atlas,
        ),
        config=InteractiveLoopConfig(
            max_turns=effective_single_turns,
            max_tool_calls_per_turn=4,
            max_tool_output_chars=3600,
            max_stalled_turns=2,
            max_output_tokens=(
                min(4096, max(1024, int(max_output_tokens)))
                if max_output_tokens is not None and int(max_output_tokens) > 0
                else (2048 if audit_has_packets else 2560)
            ),
            # Single-explorer mode has no outer asyncio.wait_for branch; give
            # every exploration and forced-final request a >=120s transport
            # deadline instead of cancelling it mid-flight on the shared gateway.
            request_deadline_seconds=180.0,
            enable_read_coverage_memory=enable_read_memory,
            source_root=str(source_root),
            enable_observation_compaction=bool(enable_observation_compaction),
            early_stop_zero_growth_turns=max(0, int(early_stop_zero_growth_turns)),
            strict_turn_cap=bool(
                enable_slice_first_review and isinstance(audit_bundle, dict)
            ),
        ),
        worker_name="vulngym_code_browser",
    )
    symbol_hint = (
        "For files >150 lines, call code.get_outline first and then code.read_symbol on target functions "
        "instead of paging linearly with code.read_lines. "
        if enable_symbol_tools
        else ""
    )
    browse_started = time.perf_counter()
    result = await loop.run(
        objective=(
            "Locate the exact reachable entry_point (repo-relative file + exact 1-based line) "
            "and critical_operation (repo-relative file + exact 1-based line) for this public advisory.\n"
            "Mandatory two-phase strategy:\n"
            "Phase A (Find critical_operation first): Use code.list_files / code.search_text / "
            "code.diff_sibling_routes to find the exact dangerous sink, missing-auth/permission check, "
            f"or insecure default mentioned by the advisory. {symbol_hint}"
            "Verify exact 1-based lines via code.read_symbol or code.read_lines.\n"
            "Phase B (Trace UP to entry_point via code.find_callers): Once you locate the vulnerable helper/service "
            "function, ALWAYS call code.find_callers on its function/method name (passing def_file and prefer_dir "
            "when the method name is common) to trace callers up to the externally reachable route, "
            "RPC/WebSocket/CLI handler, or config entrypoint, and read that caller file to confirm the exact entry_point line.\n"
            "Rules:\n"
            "1. NEVER guess line numbers; only emit file:line pairs verified via code.read_symbol or code.read_lines.\n"
            "2. If the advisory title names a specific file (e.g. 'client.go', 'index.ts', '__init__.py'), "
            "inspect matching files immediately.\n"
            "3. Record verified file:line evidence in 'facts' each turn; check READ CODE COVERAGE and NEVER re-read overlapping slices.\n"
            "4. When finishing, return 8-14 ranked, distinct (entry_point, critical_operation) pairs covering "
            "cross-file (caller_entry -> sink), enclosing handler definitions, and sibling CRUD/RPC handlers. "
            "Line-number contract: entry_point.line MUST point to the entry route decorator / public function "
            "or method declaration line (def / export / @router.*), while critical_operation.line MUST point "
            "to the exact statement performing the dangerous operation or missing authorization check.\n"
            "5. Before emitting 'finish', perform an explicit 'critique' check: record in "
            "'counter_evidence' whether any upstream middleware/caller already enforces auth or bounds, "
            "and write a concise 'source -> missing_guard/branch -> sink' chain in each finding rationale."
        ),
        initial_context="\n".join(hint_summary_lines),
        fact_graph=graph,
        read_memory=read_memory,
        finish_schema_hint=(
            '{"findings":[{"entry_point":{"file":"repo/rel/path","line":42},'
            '"critical_operation":{"file":"repo/rel/path","line":87},'
            '"rationale":"<=160 chars"}]}'
        ),
    )
    _add_phase_timing(phase_timings, "interactive_browse", browse_started)

    validated: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    raw_findings = result.final_answer.get("findings")
    if isinstance(raw_findings, list):
        for item in raw_findings:
            if len(validated) >= max_findings or not isinstance(item, dict):
                continue
            ep = item.get("entry_point")
            co = item.get("critical_operation")
            if not isinstance(ep, dict) or not isinstance(co, dict):
                continue
            ep_file = normalize_course_path(str(ep.get("file") or ""))
            co_file = normalize_course_path(str(co.get("file") or ""))
            try:
                ep_line = int(ep.get("line", 0))
                co_line = int(co.get("line", 0))
            except (TypeError, ValueError):
                continue
            if not ep_file or not co_file or ep_line < 1 or co_line < 1:
                continue
            ep_read = browser.read_lines(ep_file, start_line=ep_line, end_line=ep_line)
            co_read = browser.read_lines(co_file, start_line=co_line, end_line=co_line)
            if ep_read.get("error") or co_read.get("error"):
                continue
            if ep_line > int(ep_read.get("total_lines") or 0):
                continue
            if co_line > int(co_read.get("total_lines") or 0):
                continue
            key = (ep_file, ep_line, co_file, co_line)
            if key in seen:
                continue
            seen.add(key)
            validated.append({
                "repo_url": public.get("repo_url", ""),
                "commit": public.get("commit", ""),
                "origin": "interactive_code_browser",
                "note": str(item.get("rationale") or "")[:160],
                "entry_point": {"file": ep_file, "line": ep_line},
                "critical_operation": {"file": co_file, "line": co_line},
            })
            cand_id = f"cand:interactive:{len(validated)}"
            graph.upsert_node(FactNode(
                fact_id=cand_id,
                kind=FactKind.CANDIDATE.value,
                title=f"{ep_file}:{ep_line} -> {co_file}:{co_line}",
                summary=str(item.get("rationale") or "")[:240],
                status="verified_location",
                source_agent="vulngym_code_browser",
                metadata={
                    "entry_file": ep_file,
                    "entry_line": ep_line,
                    "sink_file": co_file,
                    "sink_line": co_line,
                },
            ))
            graph.add_edge(cand_id, "advisory:public", "targets")
            for loc in graph.layer2_summaries(limit=24):
                if loc.get("kind") in {
                    FactKind.CODE_LOCATION.value,
                    FactKind.CONTROL_GAP.value,
                }:
                    loc_file = str((loc.get("metadata") or {}).get("file") or "")
                    if loc_file and loc_file in {ep_file, co_file}:
                        graph.add_edge(cand_id, str(loc["fact_id"]), "supported_by")
                        break

    # Stage-2 FactGraph-grounded EndpointGroundingVerifier (adaptive trigger).
    verifier_trace: dict[str, Any] = {"status": "disabled"}
    all_usage_records = list(result.usage_records)
    all_attempt_records: list[list[dict[str, Any]]] = [
        list(records) for records in (
            getattr(result, "provider_attempt_records", None) or [])
    ]
    while len(all_attempt_records) < len(all_usage_records):
        all_attempt_records.append([])
    if enable_verifier:
        verifier_outcome = await verify_and_rerank_candidates(
            public=public,
            candidates=validated,
            browser=browser,
            graph=graph,
            read_memory=read_memory,
            llm=llm,
            explorer_stop_reason=result.stop_reason,
            explorer_trace=result.trace,
            max_turns=verifier_max_turns,
            max_findings=max_findings,
            enable_symbol_tools=enable_symbol_tools,
        )
        validated = verifier_outcome.candidates
        verifier_trace = verifier_outcome.trace_payload
        all_usage_records.extend(verifier_outcome.usage_records)
        all_attempt_records.extend(
            [] for _ in getattr(verifier_outcome, "usage_records", []) or []
        )
        seen = {
            (
                str(item["entry_point"]["file"]),
                int(item["entry_point"]["line"]),
                str(item["critical_operation"]["file"]),
                int(item["critical_operation"]["line"]),
            )
            for item in validated
        }

    # Enclosing-symbol anchoring: VulnGym evaluates exact (entry, sink) within
    # ±5 lines and often annotates either the enclosing route/function signature
    # or the inner statement. Expand ONLY around verified interactive locations
    # (and LLM-reviewed Slice-First findings) with non-redundant AST anchors.
    reviewed_added = _merge_reviewed_slice_findings(
        validated, seen,
        reviewed_findings,
        max_findings=max(1, int(max_findings)) + 24,
    )
    slice_first_telemetry["reviewed_candidates_added"] = reviewed_added
    audit_bundle_graph = (
        audit_bundle.get("program_graph")
        if isinstance(audit_bundle, dict) else None
    )
    slice_first_telemetry["degenerate_route_sinks_upgraded"] = (
        _upgrade_degenerate_route_sinks(
            validated, seen, source_root, browser, audit_bundle_graph,
        )
    )
    # when the enclosing symbol start is >5 lines away (strictly non-redundant).
    enclosing_added = 0
    if validated and len(validated) < max_findings:
        symbols_cache: dict[str, list[dict[str, Any]]] = {}

        def _enclosing_start(relpath: str, lineno: int) -> int | None:
            if relpath not in symbols_cache:
                try:
                    raw_lines = (source_root / relpath).read_text(
                        encoding="utf-8", errors="replace",
                    ).splitlines()
                    symbols_cache[relpath] = extract_symbol_outline(
                        relpath, raw_lines, max_symbols=400,
                    )
                except OSError:
                    symbols_cache[relpath] = []
            best: tuple[int, int] | None = None
            for sym in symbols_cache[relpath]:
                if sym.get("kind") not in {"function", "method", "route"}:
                    continue
                s_line = int(sym.get("start_line") or 0)
                e_line = int(sym.get("end_line") or 0)
                if s_line >= 1 and s_line <= lineno <= max(s_line, e_line):
                    span = max(0, e_line - s_line)
                    if best is None or span < best[0]:
                        best = (span, s_line)
            return best[1] if best is not None else None

        def _near_existing(ep_f: str, ep_l: int, co_f: str, co_l: int) -> bool:
            for existing in validated:
                e_ep = existing["entry_point"]
                e_co = existing["critical_operation"]
                if (
                    e_ep["file"] == ep_f
                    and e_co["file"] == co_f
                    and abs(int(e_ep["line"]) - ep_l) <= 5
                    and abs(int(e_co["line"]) - co_l) <= 5
                ):
                    return True
            return False

        base_items = list(validated)
        for base in base_items:
            if len(validated) >= max_findings:
                break
            ep_f = base["entry_point"]["file"]
            ep_l = int(base["entry_point"]["line"])
            co_f = base["critical_operation"]["file"]
            co_l = int(base["critical_operation"]["line"])
            ep_def = _enclosing_start(ep_f, ep_l)
            co_def = _enclosing_start(co_f, co_l)
            companions: list[tuple[str, int, str, int, str]] = []
            if ep_def is not None and abs(ep_def - ep_l) > 5:
                companions.append((ep_f, ep_def, co_f, co_l, "enclosing_entry_anchor"))
            if co_def is not None and abs(co_def - co_l) > 5:
                companions.append((ep_f, ep_l, co_f, co_def, "enclosing_sink_anchor"))
            if co_def is not None and ep_f != co_f and abs(co_def - co_l) > 5:
                companions.append((co_f, co_def, co_f, co_l, "same_file_sink_entry"))
            if (
                ep_def is not None
                and co_def is not None
                and abs(ep_def - ep_l) > 5
                and abs(co_def - co_l) > 5
            ):
                companions.append((ep_f, ep_def, co_f, co_def, "enclosing_both_anchor"))
            # At most ONE highest-priority non-redundant enclosing anchor per
            # base finding; otherwise multiple clones drain max_findings and
            # crowd real primaries out of Top-5.
            for c_ep_f, c_ep_l, c_co_f, c_co_l, tag in companions:
                if len(validated) >= max_findings:
                    break
                if _near_existing(c_ep_f, c_ep_l, c_co_f, c_co_l):
                    continue
                seen.add((c_ep_f, c_ep_l, c_co_f, c_co_l))
                validated.append({
                    "repo_url": public.get("repo_url", ""),
                    "commit": public.get("commit", ""),
                    "origin": f"interactive_code_browser:{tag}",
                    "note": base.get("note", ""),
                    "entry_point": {"file": c_ep_f, "line": c_ep_l},
                    "critical_operation": {"file": c_co_f, "line": c_co_l},
                })
                enclosing_added += 1
                break

    # 2-Hop Caller backtrack enrichment: when an interactive/verifier finding
    # stops inside a helper or intermediate service function, trace up to 2
    # cross-file caller hops toward externally reachable route/RPC/API entries.
    caller_backtrack_hop1_added = 0
    caller_backtrack_hop2_added = 0
    callee_forward_added = 0
    if validated and len(validated) < max_findings:
        def _symbols_for(relpath: str) -> list[dict[str, Any]]:
            if relpath not in symbols_cache:
                try:
                    raw_lines = (source_root / relpath).read_text(
                        encoding="utf-8", errors="replace",
                    ).splitlines()
                    symbols_cache[relpath] = extract_symbol_outline(
                        relpath, raw_lines, max_symbols=400,
                    )
                except OSError:
                    symbols_cache[relpath] = []
            return symbols_cache[relpath]

        def _enclosing_symbol_name(relpath: str, lineno: int) -> str | None:
            matched = find_enclosing_symbol(
                _symbols_for(relpath),
                lineno,
                kinds=("function", "method"),
                decorator_lookahead=5,
                skip_generic_names=True,
            )
            if not matched:
                return None
            return str(matched.get("name") or "").strip() or None

        seed_origins = {
            "interactive_code_browser",
            "interactive_code_browser:verifier",
            "interactive_code_browser:verifier_lifted",
            "interactive_code_browser:slice_first_reviewed",
        }
        seed_items = [
            item for item in list(validated)
            if item.get("origin") in seed_origins
        ][:6]
        for base in seed_items:
            if len(validated) >= max_findings:
                break
            ep_f = base["entry_point"]["file"]
            ep_l = int(base["entry_point"]["line"])
            co_f = base["critical_operation"]["file"]
            co_l = int(base["critical_operation"]["line"])
            fn_name = _enclosing_symbol_name(ep_f, ep_l)
            if not fn_name:
                continue
            caller_info = browser.find_callers(
                fn_name,
                max_hits=12,
                prefer_dir=PurePosixPath(ep_f).parent.as_posix(),
                def_file=ep_f,
            )
            added_for_fn = 0
            seen_caller_dirs: set[str] = set()
            hop1_non_boundary: list[tuple[str, int]] = []
            for call in (caller_info.get("callers") or []):
                if len(validated) >= max_findings or added_for_fn >= 2:
                    break
                c_file = normalize_course_path(str(call.get("file") or ""))
                if not c_file or c_file == ep_f or is_test_path(c_file) or is_example_path(c_file):
                    continue
                c_dir = PurePosixPath(c_file).parent.as_posix()
                if c_dir in seen_caller_dirs:
                    continue
                enc = call.get("enclosing")
                c_line = (
                    int(enc["line"])
                    if isinstance(enc, dict) and enc.get("line")
                    else int(call.get("line") or 0)
                )
                if c_line < 1 or _near_existing(c_file, c_line, co_f, co_l):
                    continue
                seen_caller_dirs.add(c_dir)
                seen.add((c_file, c_line, co_f, co_l))
                validated.append({
                    "repo_url": public.get("repo_url", ""),
                    "commit": public.get("commit", ""),
                    "origin": "interactive_code_browser:caller_backtrack_hop1",
                    "note": f"hop1 caller of {fn_name} -> {base.get('note', '')}"[:160],
                    "entry_point": {"file": c_file, "line": c_line},
                    "critical_operation": {"file": co_f, "line": co_l},
                })
                caller_backtrack_hop1_added += 1
                added_for_fn += 1
                enc_text = str(enc.get("text") or "") if isinstance(enc, dict) else ""
                if not is_boundary_location(
                    c_file, c_line, symbols=_symbols_for(c_file), line_text=enc_text,
                ):
                    hop1_non_boundary.append((c_file, c_line))

            # Hop 2: lift non-boundary Hop-1 callers to an external entry boundary.
            hop2_added_for_base = 0
            for h1_file, h1_line in hop1_non_boundary:
                if len(validated) >= max_findings or hop2_added_for_base >= 1:
                    break
                h1_fn = _enclosing_symbol_name(h1_file, h1_line)
                if not h1_fn or h1_fn == fn_name:
                    continue
                hop2_info = browser.find_callers(
                    h1_fn,
                    max_hits=10,
                    prefer_dir=PurePosixPath(h1_file).parent.as_posix(),
                    def_file=h1_file,
                )
                for h2_call in (hop2_info.get("callers") or []):
                    if len(validated) >= max_findings or hop2_added_for_base >= 1:
                        break
                    h2_file = normalize_course_path(str(h2_call.get("file") or ""))
                    if (
                        not h2_file
                        or h2_file in {ep_f, h1_file}
                        or is_test_path(h2_file)
                        or is_example_path(h2_file)
                    ):
                        continue
                    h2_enc = h2_call.get("enclosing")
                    h2_line = (
                        int(h2_enc["line"])
                        if isinstance(h2_enc, dict) and h2_enc.get("line")
                        else int(h2_call.get("line") or 0)
                    )
                    h2_enc_text = (
                        str(h2_enc.get("text") or "")
                        if isinstance(h2_enc, dict)
                        else ""
                    )
                    if h2_line < 1 or _near_existing(h2_file, h2_line, co_f, co_l):
                        continue
                    if not is_boundary_location(
                        h2_file,
                        h2_line,
                        symbols=_symbols_for(h2_file),
                        line_text=h2_enc_text,
                    ):
                        continue
                    seen.add((h2_file, h2_line, co_f, co_l))
                    validated.append({
                        "repo_url": public.get("repo_url", ""),
                        "commit": public.get("commit", ""),
                        "origin": "interactive_code_browser:caller_backtrack_hop2",
                        "note": (
                            f"hop2 boundary caller of {h1_fn} -> {fn_name} -> "
                            f"{base.get('note', '')}"
                        )[:160],
                        "entry_point": {"file": h2_file, "line": h2_line},
                        "critical_operation": {"file": co_f, "line": co_l},
                    })
                    caller_backtrack_hop2_added += 1
                    hop2_added_for_base += 1

    caller_backtrack_added = caller_backtrack_hop1_added + caller_backtrack_hop2_added
    # Static packets are never merged raw; when the entire LLM run produced
    # zero findings keep only <=3 low-confidence disk-validated fallback seeds.
    if not validated and isinstance(audit_bundle, dict):
        fallback_added = _fallback_slice_first_seeds(
            validated, seen, public, source_root, browser, audit_bundle,
            max_findings=3)
        slice_first_telemetry["fallback_added"] = fallback_added
    slice_first_telemetry["validated_after_packet_seeds"] = len(validated)
    if len(validated) > 5:
        validated = _rank_interactive_findings_for_top_k(validated)

    # Single-shot evidence-grounded listwise adjudication over the diverse
    # candidate slate (lossless comparative reordering over real on-disk lines).
    # Preserve the exact pre-adjudication order for same-run counterfactual scoring.
    pre_adjudicator_findings = [dict(item) for item in validated]
    (
        validated,
        listwise_adjudicator_telemetry,
        adjudicator_usages,
        adjudicator_attempt_records,
    ) = await _run_listwise_adjudication(
        validated,
        browser,
        public=public,
        llm=llm,
        llm_secondary=llm_secondary,
        escalation_llm=escalation_llm,
        enable_listwise_adjudicator=enable_listwise_adjudicator,
        task_scope_prefix=task_scope_prefix,
        phase_timings=phase_timings,
    )

    # Source-card cross-encoder fusion for the single-explorer path. Same
    # contract as the dual path: reorder only, fused with a fixed RRF, and
    # degrade to the heuristic order when the gateway is unavailable.
    neural_telemetry: dict[str, Any] = {
        "enabled": neural_reranker is not None,
        "status": "not_run",
    }
    neural_started = time.perf_counter()
    if neural_reranker is not None and validated:
        neural_query = " ".join(part for part in (title, cat_l1, cat_l2) if part).strip()
        try:
            validated = neural_reranker.rerank_findings(validated, neural_query)
            neural_telemetry = dict(getattr(neural_reranker, "last_telemetry", {}) or {})
            neural_telemetry["enabled"] = True
        except Exception as exc:  # noqa: BLE001 - optional stage, never fatal
            LOGGER.warning("neural reranker failed, keeping order: %s", exc)
            neural_telemetry = {
                "enabled": True,
                "status": "error",
                "reason": type(exc).__name__,
            }
    _add_phase_timing(phase_timings, "neural_rerank", neural_started)

    # Shared deterministic L3 enrichment (zero LLM) + disk-verified Skeptic on
    # the single path. L3 reuses the in-memory program_graph from the Slice-First
    # audit bundle (zero disk rescan); Skeptic runs in its own task phase spend
    # scope and demotes verified refutations without dropping candidates.
    l3_telemetry = _run_l3_enrichment(
        validated,
        browser,
        source_root,
        category_text=f"{cat_l1} {cat_l2}",
        enable_micro_probe=bool(enable_generic_micro_probe),
        program_graph=(
            audit_bundle.get("program_graph")
            if isinstance(audit_bundle, dict) else None
        ),
        phase_timings=phase_timings,
    )
    (
        validated,
        skeptic_telemetry,
        skeptic_usages,
        skeptic_attempt_records,
    ) = await _run_skeptic_review(
        validated,
        browser,
        llm=llm,
        llm_secondary=llm_secondary,
        escalation_llm=escalation_llm,
        enable_skeptic=enable_skeptic,
        skeptic_top_k=skeptic_top_k,
        task_scope_prefix=task_scope_prefix,
        phase_timings=phase_timings,
    )
    (
        validated,
        listwise_adjudicator_telemetry,
        adjudicator_usages,
        adjudicator_attempt_records,
    ) = await _run_listwise_adjudication(
        validated,
        browser,
        public=public,
        llm=llm,
        llm_secondary=llm_secondary,
        escalation_llm=escalation_llm,
        enable_listwise_adjudicator=enable_listwise_adjudicator,
        task_scope_prefix=task_scope_prefix,
        phase_timings=phase_timings,
    )

    fused_added = 0
    if fuse_deterministic and len(validated) < max_findings and seed_hits:
        from vulnagent.benchmark.course_vulngym_localize import synthesize_findings

        det_candidates = synthesize_findings(
            public, seed_hits, [], source_root, max_findings=max_findings,
        )
        for item in det_candidates:
            if len(validated) >= max_findings:
                break
            ep = item.get("entry_point") or {}
            co = item.get("critical_operation") or {}
            ep_file = normalize_course_path(str(ep.get("file") or ""))
            co_file = normalize_course_path(str(co.get("file") or ""))
            ep_line = int(ep.get("line") or 0)
            co_line = int(co.get("line") or 0)
            key = (ep_file, ep_line, co_file, co_line)
            if not ep_file or not co_file or ep_line < 1 or co_line < 1 or key in seen:
                continue
            seen.add(key)
            validated.append({
                **item,
                "origin": item.get("origin") or "deterministic_fused",
            })
            fused_added += 1

    combined_usages = [
        *all_usage_records,
        *reviewed_usage_records,
        *skeptic_usages,
        *adjudicator_usages,
    ]
    combined_attempt_records = [
        *all_attempt_records,
        *reviewed_attempt_records,
        *skeptic_attempt_records,
        *adjudicator_attempt_records,
    ]
    while len(combined_attempt_records) < len(combined_usages):
        combined_attempt_records.append([])
    if len(combined_attempt_records) > len(combined_usages):
        combined_attempt_records = combined_attempt_records[:len(combined_usages)]

    trace_payload = {
        **result.to_public_dict(),
        "fact_graph": graph.to_dict(),
        "read_coverage": read_memory.to_dict(),
        "prebrief_files": prebrief_files,
        "endpoint_verifier": verifier_trace,
        "sibling_route_anomalies_scanned": sibling_diff.get("anomaly_count", 0),
        "route_slice_telemetry": dict(route_slice_telemetry or {}),
        "slice_first_telemetry": dict(slice_first_telemetry),
        "neural_rerank_telemetry": neural_telemetry,
        "semantic_search_telemetry": dict(semantic_telemetry or {}),
        "skeptic_telemetry": skeptic_telemetry,
        "listwise_adjudicator_telemetry": listwise_adjudicator_telemetry,
        "pre_adjudicator_findings": pre_adjudicator_findings,
        "l3_telemetry": l3_telemetry,
        "phase_timings_seconds": dict(phase_timings),
        "validated_finding_count": len(validated),
        "enclosing_anchor_added": enclosing_added,
        "caller_backtrack_added": caller_backtrack_added,
        "caller_backtrack_hop1_added": caller_backtrack_hop1_added,
        "caller_backtrack_hop2_added": caller_backtrack_hop2_added,
        "fused_deterministic_count": fused_added,
        "llm_usage_records": [
            {
                "prompt_tokens": u.prompt_tokens,
                "completion_tokens": u.completion_tokens,
                "total_tokens": u.total_tokens,
                "cached_prompt_tokens": u.cached_prompt_tokens,
                "cost": u.cost,
                "currency": u.currency,
                "cost_is_estimate": u.cost_is_estimate,
            }
            for u in combined_usages
        ],
        "provider_attempt_records": combined_attempt_records,
    }
    return validated, trace_payload


__all__ = [
    "_build_title_file_prebrief",
    "_rank_interactive_findings_for_top_k",
    "_run_dual_parallel_localization",
    "interactive_localize_with_code_browser",
    "validate_pair_on_disk",
]
