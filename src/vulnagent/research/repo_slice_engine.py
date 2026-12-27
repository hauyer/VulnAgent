"""Bounded inter-procedural sink slicing for HTTP and public library APIs.

``InterprocSliceEngine`` consumes :class:`MultiLangProgramGraph` and extracts
1-3 hop call paths from external entry points (HTTP/RPC routes and exported
library APIs) to dangerous sinks.  Each ``SlicePacket`` carries the path,
source snippets with file SHA-256 provenance, deterministic guard annotations
and a CWE guess.  No model calls, no PC guessing and no execution happen here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Iterable

from vulnagent.research.program_graph import (
    CallEdge,
    MultiLangProgramGraph,
    PublicAPI,
    RouteSpec,
    SourceSnippet,
    SymbolNode,
    build_program_graph,
    extract_query_priority_terms,
)

__all__ = [
    "InterprocSliceEngine",
    "SlicePacket",
    "SliceReport",
    "slice_repository",
]

_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_SNIPPET_CHARS = 1400
_MAX_HOPS_DEFAULT = 3
_MAX_PACKETS = 500

_SINK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("command", re.compile(
        r"(?:^|[.:])(?:execSync|execFileSync|execFile|spawnSync|spawn|exec|"
        r"popen|system|shell_exec|passthru|proc_open|Runtime\.getRuntime|"
        r"ProcessBuilder|subprocess\.(?:run|call|check_call|check_output|Popen))\b",
        re.IGNORECASE,
    )),
    ("deserialization", re.compile(
        r"(?:^|[.:])(?:pickle\.loads?|cPickle\.loads?|yaml\.load|marshal\.loads?|"
        r"jsonpickle\.decode|unserialize|node-serialize|ObjectInputStream|"
        r"readObject)\b",
        re.IGNORECASE,
    )),
    ("path", re.compile(
        r"(?:^|[.:])(?:open|openat|fopen|freopen|readFile|readFileSync|"
        r"writeFile|writeFileSync|createReadStream|createWriteStream|"
        r"send_file|sendFile|sendfile|zipfile\.ZipFile|tarfile\.open|"
        r"extractall|extract|unlink|remove|rename|copyfile|Path)\b",
        re.IGNORECASE,
    )),
    ("network", re.compile(
        r"(?:^|[.:])(?:requests\.(?:get|post|put|delete|patch|request|head)|"
        r"httpx\.(?:get|post|put|delete|patch|request)|urllib\.request|"
        r"urlopen|fetch|axios(?:\.(?:get|post|put|delete|request))?|"
        r"http\.(?:Get|Post|Do)|curl|wget)\b",
        re.IGNORECASE,
    )),
    ("sql", re.compile(
        r"(?:^|[.:])(?:cursor\.execute|cursor\.executemany|execute|executemany|"
        r"raw|query|knex\.raw|sequelize\.query|db\.exec)\b",
        re.IGNORECASE,
    )),
    ("template", re.compile(
        r"(?:^|[.:])(?:render_template_string|render_template|renderTemplate|"
        r"render\w*|compile_template|mustache\w*|jinja\w*|format_map|getattr|"
        r"eval|new\s+Function|vm\.runIn|innerHTML|"
        r"dangerouslySetInnerHTML|document\.write)\b",
        re.IGNORECASE,
    )),
    # Constructor names are case-sensitive: a lowercase ``template.split``
    # variable call is not a template engine sink, while ``Template(...)`` and
    # ``Environment(...)`` constructors are.
    ("template", re.compile(
        r"(?:^|[.:])(?:Template|Environment)(?![\w.])",
    )),
)

_CWE_BY_KIND = {
    "command": "CWE-78",
    "path": "CWE-22",
    "network": "CWE-918",
    "sql": "CWE-89",
    "deserialization": "CWE-502",
    "template": "CWE-1336",
}

_SEVERITY = {
    "command": 10.0,
    "deserialization": 9.0,
    "path": 8.0,
    "network": 8.0,
    "sql": 8.0,
    "template": 7.0,
}

_GUARD_RULES: dict[str, tuple[str, ...]] = {
    "command": (
        r"shlex\.(?:quote|split)", r"shell\s*=\s*False", r"allowed_?commands",
        r"allowlist", r"whitelist", r"escapeShell", r"sanitize",
    ),
    "path": (
        r"\.resolve\s*\(", r"\.startsWith\s*\(", r"is_relative_to\s*\(",
        r"realpath\s*\(", r"abspath\s*\(", r"secure_filename", r"allowlist",
        r"whitelist", r"basename\s*\(", r"validate_?path",
    ),
    "network": (
        r"allowlist", r"whitelist", r"allowed_?hosts", r"is_private",
        r"urlparse", r"new\s+URL\s*\(", r"validate_?url", r"hostname\s*===?",
    ),
    "sql": (
        r"parameterized", r"bindParam", r"params\s*=", r"\.execute\([^,]+,\s*\[",
        r"\.execute\([^,]+,\s*\(", r"placeholder", r"prepared",
    ),
    "deserialization": (
        r"safe_load", r"safeLoad", r"literal_eval", r"allowlist", r"whitelist",
        r"validate_?schema", r"JSON\.parse",
    ),
    "template": (
        r"autoescape\s*=\s*True", r"sandbox", r"bleach\.clean", r"escape\s*\(",
        r"DOMPurify", r"sanitize",
    ),
}

_COMPILED_GUARDS = {
    kind: tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)
    for kind, patterns in _GUARD_RULES.items()
}


@dataclass(frozen=True, slots=True)
class SlicePacket:
    """A bounded call path from a public/web entry to a dangerous sink."""

    packet_id: str
    entry_kind: str
    entry_label: str
    entry_node: str
    entry_file: str
    entry_line: int
    sink_kind: str
    sink_symbol: str
    sink_file: str
    sink_line: int
    call_path: tuple[str, ...]
    hop_count: int
    cwe_guess: str
    guards: tuple[dict[str, Any], ...]
    unguarded: bool
    score: float
    snippets: tuple[dict[str, Any], ...] = ()
    route: dict[str, Any] | None = None
    public_api: dict[str, Any] | None = None
    edges: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "entry_kind": self.entry_kind,
            "entry_label": self.entry_label,
            "entry_node": self.entry_node,
            "entry_file": self.entry_file,
            "entry_line": self.entry_line,
            "sink_kind": self.sink_kind,
            "sink_symbol": self.sink_symbol,
            "sink_file": self.sink_file,
            "sink_line": self.sink_line,
            "call_path": list(self.call_path),
            "hop_count": self.hop_count,
            "cwe_guess": self.cwe_guess,
            "guards": list(self.guards),
            "unguarded": self.unguarded,
            "score": self.score,
            "snippets": list(self.snippets),
            "route": self.route,
            "public_api": self.public_api,
            "edges": list(self.edges),
        }


@dataclass(frozen=True, slots=True)
class SliceReport:
    """Deterministic slicing report for one repository snapshot."""

    root: str
    packets: tuple[SlicePacket, ...] = ()
    entries_scanned: int = 0
    external_sinks_seen: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "packet_count": len(self.packets),
            "entries_scanned": self.entries_scanned,
            "external_sinks_seen": self.external_sinks_seen,
            "packets": [packet.as_dict() for packet in self.packets],
        }


def _read_source(root: Path, rel: str) -> str:
    path = (root / rel).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return ""
    try:
        return path.read_bytes()[:_MAX_SOURCE_BYTES].decode("utf-8", errors="replace")
    except OSError:
        return ""


def _snippet_from_text(
    root: Path,
    rel: str,
    start_line: int,
    end_line: int,
    cache: dict[str, tuple[str, str]],
) -> dict[str, Any] | None:
    if rel not in cache:
        path = (root / rel).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            return None
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        text = raw.decode("utf-8", errors="replace")
        cache[rel] = (text, hashlib.sha256(raw).hexdigest())
    text, digest = cache[rel]
    lines = text.splitlines()
    start = max(1, int(start_line or 1))
    end = max(start, int(end_line or start))
    body = "\n".join(lines[start - 1:end])
    truncated = False
    if len(body) > _MAX_SNIPPET_CHARS:
        body = body[:_MAX_SNIPPET_CHARS]
        truncated = True
    return {
        "file": rel,
        "start_line": start,
        "end_line": end,
        "sha256": digest,
        "text": body,
        "truncated": truncated,
    }


def _classify_sink(name: str) -> str | None:
    text = str(name or "")
    for kind, pattern in _SINK_RULES:
        if pattern.search(text):
            return kind
    return None


def _line_for_position(text: str, position: int, start_line: int) -> int:
    return start_line + text.count("\n", 0, max(0, position))


class InterprocSliceEngine:
    """Walk bounded call paths from entry points to external sinks."""

    def __init__(
        self,
        graph: MultiLangProgramGraph,
        *,
        max_hops: int = _MAX_HOPS_DEFAULT,
        query_text: str = "",
    ) -> None:
        self.graph = graph
        self.root = Path(graph.root).resolve()
        self.max_hops = max(1, int(max_hops))
        self.query_text = str(query_text or getattr(graph, "query_text", "") or "")
        self._query_terms = extract_query_priority_terms(self.query_text, max_terms=20)
        self._text_cache: dict[str, tuple[str, str]] = {}

    def _entries(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        seen_route_handlers: set[str] = set()
        for route in sorted(
            self.graph.extract_routes(),
            key=lambda item: (item.file, item.line, item.path, item.method, item.handler),
        ):
            node = self.graph.get_symbol(route.handler_id)
            if node is None or node.kind == "external":
                continue
            entries.append({
                "kind": "route",
                "node_id": node.id,
                "label": f"{route.method} {route.path}",
                "file": route.file,
                "line": route.line,
                "route": route.as_dict(),
                "public_api": None,
            })
            seen_route_handlers.add(node.id)
        for api in sorted(
            self.graph.extract_public_apis(),
            key=lambda item: (item.file, item.line, item.qualname, item.name),
        ):
            node = self.graph.get_symbol(api.node_id)
            if node is None or node.kind == "external" or node.id in seen_route_handlers:
                continue
            if node.kind not in {"function", "method"}:
                continue
            entries.append({
                "kind": "public_api",
                "node_id": node.id,
                "label": f"{api.qualname} ({api.file}:{api.line})",
                "file": api.file,
                "line": api.line,
                "route": None,
                "public_api": api.as_dict(),
            })
        return entries

    def _paths_to_sinks(self, entry_id: str) -> list[tuple[list[str], str, str, int]]:
        """Return deterministic shortest paths to reachable external sinks."""
        found: dict[str, tuple[list[str], str, str, int]] = {}
        queue: list[tuple[str, list[str]]] = [(entry_id, [entry_id])]
        seen_depth: dict[str, int] = {entry_id: 0}
        while queue:
            current, path = queue.pop(0)
            depth = len(path) - 1
            if depth >= self.max_hops:
                continue
            for successor in sorted(str(item) for item in self.graph.graph.successors(current)):
                next_depth = depth + 1
                if next_depth > self.max_hops:
                    continue
                node = self.graph.get_symbol(successor)
                if node is None:
                    continue
                if node.kind == "external":
                    raw_name = node.name or node.id.removeprefix("external:")
                    kind = _classify_sink(raw_name) or _classify_sink(node.id)
                    if kind is not None and successor not in found:
                        edge = self.graph.graph.get_edge_data(current, successor) or {}
                        caller = self.graph.get_symbol(current)
                        found[successor] = (
                            path + [successor],
                            kind,
                            caller.file if caller is not None else "",
                            int(edge.get("line", 0) or 0),
                        )
                    continue
                if next_depth < self.max_hops:
                    prior = seen_depth.get(successor)
                    if prior is None or next_depth < prior:
                        seen_depth[successor] = next_depth
                        queue.append((successor, path + [successor]))
        return [found[key] for key in sorted(found)]

    def _guards(
        self,
        snippets: list[dict[str, Any]],
        sink_kind: str,
    ) -> list[dict[str, Any]]:
        guards: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()
        for pattern in _COMPILED_GUARDS.get(sink_kind, ()):
            for snippet in snippets:
                text = str(snippet.get("text") or "")
                base_line = int(snippet.get("start_line") or 1)
                for match in pattern.finditer(text):
                    line = _line_for_position(text, match.start(), base_line)
                    key = (str(snippet.get("file") or ""), line, match.group(0))
                    if key in seen:
                        continue
                    seen.add(key)
                    guards.append({
                        "kind": sink_kind,
                        "pattern": match.group(0),
                        "file": snippet.get("file", ""),
                        "line": line,
                        "source_sha256": snippet.get("sha256", ""),
                    })
                    if len(guards) >= 12:
                        return guards
        return guards

    def _packet_for_path(
        self,
        entry: dict[str, Any],
        path: list[str],
        sink_kind: str,
        sink_file: str,
        sink_line: int,
        *,
        sink_symbol: str,
        edges: list[dict[str, Any]],
    ) -> SlicePacket | None:
        nodes: list[SymbolNode] = []
        snippets: list[dict[str, Any]] = []
        for node_id in path:
            node = self.graph.get_symbol(node_id)
            if node is None:
                continue
            nodes.append(node)
            if node.kind == "external":
                continue
            snippet = _snippet_from_text(
                self.root,
                node.file,
                node.start_line,
                node.end_line,
                self._text_cache,
            )
            if snippet is not None:
                snippets.append(snippet)
        guards = self._guards(snippets, sink_kind)
        unguarded = not guards
        hop_count = max(0, len(path) - 1)
        score = _SEVERITY.get(sink_kind, 5.0)
        if unguarded:
            score += 2.5
        if entry["kind"] == "route":
            score += 2.0
        else:
            score += 1.0
        # Template renders in a template-rendering module are material sinks,
        # not incidental ``getattr`` utility calls elsewhere; keep them above
        # generic file-I/O slices in the bounded Top-N budget.
        sink_file_low = str(sink_file or "").lower()
        if sink_kind == "template" and any(
            token in sink_file_low
            for token in ("mustache", "/template", "template/", "jinja", "render")
        ):
            score += 3.0
        # Lightweight taint-vs-constant sink discriminator: penalize sinks whose
        # call line passes only string literals, reward untrusted variable flows.
        if sink_file and sink_line > 0:
            cached_src = self._text_cache.get(sink_file)
            if cached_src is not None:
                s_lines = cached_src[0].splitlines()
                if 1 <= sink_line <= len(s_lines):
                    call_line = s_lines[sink_line - 1]
                    open_p = call_line.find("(")
                    if open_p >= 0:
                        args_part = call_line[open_p + 1 :]
                        stripped = re.sub(r"""(['"`])(?:\\.|(?!\1).)*\1""", "", args_part)
                        if not re.search(r"[A-Za-z_$][A-Za-z0-9_$]*", stripped):
                            score -= 3.5
                        elif re.search(
                            r"\b(?:req|request|params|args|input|cmd|command|url|path|file|query|body|ctx|data|payload|target)\b",
                            stripped,
                            re.IGNORECASE,
                        ):
                            score += 2.0
        # Advisory-relevance boost when public query_text is supplied so top_n
        # surfaces relevant slices instead of generic utility I/O.
        if self._query_terms:
            blob = " ".join([
                str(entry.get("file") or ""),
                str(entry.get("label") or ""),
                str(sink_file or ""),
                str(sink_symbol or ""),
                " ".join(path[:6]),
            ]).lower()
            q_hits = sum(1 for term in self._query_terms if len(term) >= 4 and term in blob)
            if q_hits:
                score += min(6.0, q_hits * 1.8)
        score += max(0.0, 0.6 * (self.max_hops - hop_count))
        entry_label = str(entry["label"])
        seed = "|".join([
            entry_label,
            sink_kind,
            sink_symbol,
            "->".join(path),
            str(sink_line),
        ])
        packet_id = "slice-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
        entry_node = nodes[0] if nodes else None
        return SlicePacket(
            packet_id=packet_id,
            entry_kind=str(entry["kind"]),
            entry_label=entry_label,
            entry_node=str(entry["node_id"]),
            entry_file=str(entry.get("file") or ""),
            entry_line=int(entry.get("line") or 0),
            sink_kind=sink_kind,
            sink_symbol=sink_symbol,
            sink_file=sink_file,
            sink_line=sink_line,
            call_path=tuple(path),
            hop_count=hop_count,
            cwe_guess=_CWE_BY_KIND.get(sink_kind, ""),
            guards=tuple(guards),
            unguarded=unguarded,
            score=round(score, 4),
            snippets=tuple(snippets),
            route=entry.get("route"),
            public_api=entry.get("public_api"),
            edges=tuple(edges),
            )

    def analyze(self, *, top_n: int | None = None) -> SliceReport:
        entries = self._entries()
        packets: list[SlicePacket] = []
        seen_ids: set[str] = set()
        external_sinks: set[str] = set()
        for entry in entries:
            paths = self._paths_to_sinks(str(entry["node_id"]))
            for path, sink_kind, sink_file, sink_line in paths:
                sink_node = self.graph.get_symbol(path[-1])
                if sink_node is None:
                    continue
                sink_symbol = sink_node.name or sink_node.id.removeprefix("external:")
                external_sinks.add(sink_symbol)
                edges: list[dict[str, Any]] = []
                for left, right in zip(path, path[1:]):
                    attrs = self.graph.graph.get_edge_data(left, right) or {}
                    edges.append({
                        "caller": left,
                        "callee": right,
                        "line": int(attrs.get("line", 0) or 0),
                        "resolved": bool(attrs.get("resolved", False)),
                    })
                packet = self._packet_for_path(
                    entry,
                    path,
                    sink_kind,
                    sink_file,
                    sink_line,
                    sink_symbol=sink_symbol,
                    edges=edges,
                )
                if packet is None or packet.packet_id in seen_ids:
                    continue
                seen_ids.add(packet.packet_id)
                packets.append(packet)
        packets.sort(
            key=lambda item: (
                -item.score,
                item.entry_kind,
                item.entry_label,
                item.sink_kind,
                item.sink_symbol,
                item.sink_line,
                item.call_path,
            )
        )
        if top_n is not None:
            packets = packets[: max(0, int(top_n))]
        return SliceReport(
            root=str(self.root),
            packets=tuple(packets[:_MAX_PACKETS]),
            entries_scanned=len(entries),
            external_sinks_seen=len(external_sinks),
        )

    def find_slice_packets(self, *, top_n: int | None = None) -> list[SlicePacket]:
        return list(self.analyze(top_n=top_n).packets)


def slice_repository(
    root: str | Path,
    *,
    graph: MultiLangProgramGraph | None = None,
    max_hops: int = _MAX_HOPS_DEFAULT,
    top_n: int | None = None,
    query_text: str = "",
) -> SliceReport:
    """Convenience wrapper used by benchmark adapters."""

    resolved = graph if graph is not None else build_program_graph(root, query_text=query_text)
    return InterprocSliceEngine(resolved, max_hops=max_hops, query_text=query_text).analyze(top_n=top_n)