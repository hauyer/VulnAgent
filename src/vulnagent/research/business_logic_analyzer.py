"""Reverse inter-procedural business-logic & authorization slice analyzer (0 LLM tokens).

Classic injection slicers (``exec``/``sql``/``open``/``fetch``) miss the majority
of modern server/agent vulnerabilities — authorization bypasses, privilege/scope
escalations, allowlist/policy fail-open bugs, trust-boundary violations, and
handler dispatch flaws.

``BusinessLogicSliceAnalyzer`` operates purely on :class:`MultiLangProgramGraph`
and public advisory prose (never reads ground-truth labels or answers):

1. Locates candidate critical-operation symbols via IDF-weighted public-literal
   and security-decision predicate scoring across indexed production code.
2. Pinpoints the highest-signal decision/operation line inside each candidate
   symbol (rather than stopping at the function declaration line).
3. Walks reverse inter-procedural call edges (1..4 hops up) to connect each
   critical operation back to its real public entry points / route / RPC handlers
   (plus 0-hop entry-is-sink packets for self-contained exported handlers).
4. Checks lightweight parameter-to-decision taint flow so untrusted-input flows
   rank above constant-only utilities.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
import hashlib
import math
from pathlib import Path
import re
from typing import Any, Sequence

from vulnagent.research.program_graph import (
    _SECURITY_SHORT_ACRONYMS,
    MultiLangProgramGraph,
    SymbolNode,
    extract_content_anchor_literals,
    extract_query_priority_terms,
)

__all__ = [
    "BusinessLogicPacket",
    "BusinessLogicReport",
    "BusinessLogicSliceAnalyzer",
    "analyze_business_logic",
]

_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_SNIPPET_CHARS = 1400
_MAX_PACKETS = 80

_STRICT_SECURITY_OP_RE = re.compile(
    r"\b(?:allow|deny|forbid|reject|permit|auth|authenticate|authorize|scope|scopes|"
    r"role|roles|admin|owner|policy|guard|verify|validate|approve|approval|"
    r"grant|revoke|escalat|trust|trusted|proxy|forward|dispatch|invoke|exec|"
    r"spawn|sandbox|session|token|secret|header|origin|profile|profiles|platform|"
    r"device|family|wrapper|carrier|safe|filter|bypass|fail|open|block|restrict|"
    r"visible|visibility|parent|sibling|sender|caller|paired|pairing|reconcil|"
    r"allowlist|allowfrom|whitelist|blacklist|reset|elevat|privilege|permission)\b",
    re.IGNORECASE,
)
_CONTROL_PREDICATE_RE = re.compile(
    r"\bif\s*\(|\belse\s+if\b|===|!==|==|!=|\?\?|\|\||&&|\bthrow\b|"
    r"\breturn\s+(?:true|false|null|undefined|!|\{)",
    re.IGNORECASE,
)
_FAILOPEN_OPERATOR_RE = re.compile(
    r"\?\?|\|\||!\s*[A-Za-z_]|===|!==|\.(?:includes|startsWith|endsWith|has|match|test|some|every)\s*\(",
)
_AUTH_DECISION_ASSIGN_RE = re.compile(
    r"\b(?:isAuthorized\w*|isAllowed\w*|allowed|authorized|permitted|canAccess|hasAccess|"
    r"hasPermission|hasScope|shouldAllow|allowAll|allowFrom|matched\w*Allow\w*)\s*=",
    re.IGNORECASE,
)
_DECISION_LINE_RE = _STRICT_SECURITY_OP_RE
_NOISE_LINE_RE = re.compile(
    r"^\s*(?://|/\*|\*|\*/|#|import\b|export\s+type\b|type\s+\w+\s*=|interface\s+\w+|"
    r"console\.|logger\.|log\.|debug\(|trace\(|\}|\)\s*;?\s*$)",
    re.IGNORECASE,
)
_METADATA_LINE_RE = re.compile(
    r"""^\s*(?:name|label|title|description|summary|version|schema|parameters)\s*:\s*(?:['"`]|Type\.|z\.)""",
    re.IGNORECASE,
)
_EXEC_SECURITY_CALL_RE = re.compile(
    r"\b(?:await\s+[A-Za-z_$][\w$.]*\s*\(|cache_?key|audience\s*=|jwt|issuer|"
    r"replace\s*\(|encodeURI|quote\s*\(|urljoin\s*\(|os\._exit\s*\(|sys\.exit\s*\(|"
    r"subprocess\.|denied\w*|allow\w*|guard\w*|pairing\w*|publicKey|"
    r"resolve\w*Auth|verify\w*|check\w*|approval\w*|dispatch\w*\s*\(|"
    r"reject\w*\s*\(|require\w*\s*\(|"
    r"readFile\w*|writeFile\w*|unlink\w*|rename\w*|realpath\w*|symlink\w*|"
    r"execFile\w*|spawn\w*|eval\s*\(|Function\s*\(|runInNewContext|createScript|"
    r"fetch\s*\(|axios\.|http\.request|https\.request|redirect\w*|webhook\w*|"
    r"timingSafeEqual|createHmac|decode\w*|sign\w*|query\s*\(|render\s*\(|compile\s*\()",
    re.IGNORECASE,
)
_SECURITY_BINDING_KWARG_RE = re.compile(
    r"\b(?:audience|issuer|signing_key|secret_key|allow_origins|allowed_hosts|"
    r"verify_signature|verify_ssl|check_hostname)\s*=",
    re.IGNORECASE,
)
_PRIMARY_DISPATCH_RE = re.compile(
    r"\b(?:dispatcher\.dispatch|withTimeout)\s*\(|\.[A-Za-z_$]*dispatch\s*\(",
    re.IGNORECASE,
)
_ERROR_RECOVERY_RE = re.compile(
    r"\b(?:TimeoutError|AbortError|is\w*TimeoutError)\b",
    re.IGNORECASE,
)
_DATA_PRODUCER_FILE_RE = re.compile(
    r"(?:^|/)(?:[^/]*(?:store|storage|config|cache|settings|schema|repo|loader|database|db)[^/]*)\.[a-z]+$",
    re.IGNORECASE,
)
_UTIL_WRAPPER_FILE_RE = re.compile(r"(?:^|/|[-_.])(?:util|utils|helper|helpers)(?:[-_.]|$)", re.IGNORECASE)
_SECURITY_HELPER_FILE_RE = re.compile(
    r"(?:security|policy|auth|guard|sanitiz|validat|crypto|csrf|ssrf|acl)",
    re.IGNORECASE,
)
_HIGH_SEV_EXEC_RE = re.compile(
    r"\b(?:os\._exit\s*\(|sys\.exit\s*\(|subprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|"
    r"execFile(?:Sync)?\s*\(|spawn(?:Sync)?\s*\(|eval\s*\(|runInNewContext\s*\(|createScript\s*\()",
    re.IGNORECASE,
)
_TAINT_ASSIGN_RE = re.compile(
    r"^\s*(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]{1,32})\s*(?::?=)\s*(.+)$"
)
_TAINT_DESTRUCT_RE = re.compile(
    r"^\s*(?:const|let|var)\s*\{([^}]{1,160})\}\s*=\s*(.+)$"
)
_DOCSTRING_TRIPLE_RE = re.compile(r'^\s*(?:r|f|u|b|fr|rf)?(?:"""|\'\'\')')
_KEEP_HIGH_DF_TERMS = frozenset({
    "cache", "path", "url", "param", "params", "encode", "quote", "key",
    "jwt", "auth", "token", "scope", "scopes", "role", "admin", "proxy",
    "allow", "allowlist", "approve", "approval", "pairing", "sandbox",
    "session", "template", "node", "browser", "command", "commands",
    "profile", "profiles", "device", "platform", "origin", "header",
    "redirect", "verify", "sign", "reset", "reconnect", "connect", "bypass",
})
_PARAM_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]{1,32})\b")
_PARAM_STOPWORDS = frozenset({
    "async", "function", "const", "let", "var", "def", "func", "public", "private",
    "protected", "static", "readonly", "export", "default", "return", "void",
    "string", "number", "boolean", "any", "unknown", "never", "null", "undefined",
    "true", "false", "object", "array", "record", "promise", "partial", "required",
    "self", "cls", "this", "type", "interface", "class", "extends", "implements",
    "int", "str", "bool", "float", "dict", "list", "tuple", "set", "none", "optional",
    "error", "context", "string", "byte", "bytes",
})
_UNTRUSTED_HINT_RE = re.compile(
    r"\b(?:req|request|ctx|context|params|param|args|arg|input|payload|body|"
    r"query|headers|header|msg|message|event|frame|cmd|command|action|profile|"
    r"scope|scopes|sender|from|user|caller|client|node|device|session|token|"
    r"url|path|target|host|origin|data|opts|options|cfg|config)\b",
    re.IGNORECASE,
)
_ENTRY_NAME_RE = re.compile(
    r"^(?:handle|dispatch|process|execute|run|resolve|serve|create|build|"
    r"authorize|authenticate|check|verify|validate|evaluate|invoke|on|do|"
    r"parse|route|mount|register|apply|reconcile|send|reset|post|"
    r"put|delete|update)[A-Z_]",
)
_HANDLER_FILE_RE = re.compile(
    r"(?:handler|webhook|route|router|server|gateway|middleware|auth|command|action|"
    r"tool|proxy|session|approval|policy|dispatch|controller|endpoint|api|ws|rpc|mcp)",
    re.IGNORECASE,
)
_GUARD_SIGNAL_RE = re.compile(
    r"\b(?:requireScope|requireAuth|assertScope|verifyToken|verifySignature|"
    r"isAllowed|checkPermission|hasScope|hasRole|authorize|allowlist|whitelist|"
    r"timingSafeEqual|validatePath|isSafe|canonicalize|realpath|startsWith)\b",
    re.IGNORECASE,
)
_METHOD_CALL_RE = re.compile(r"\.([A-Za-z_$][A-Za-z0-9_$]{5,48})\s*\(")
_COMMON_STDLIB_METHODS = frozenset({
    "forEach", "filter", "reduce", "splice", "concat", "includes", "startsWith",
    "endsWith", "indexOf", "lastIndexOf", "replace", "replaceAll", "toString",
    "valueOf", "toLowerCase", "toUpperCase", "trimStart", "trimEnd", "charAt",
    "charCodeAt", "substring", "localeCompare", "hasOwnProperty", "stringify",
    "entries", "values", "append", "delete", "remove", "create", "update",
    "select", "insert", "resolve", "reject", "finally", "dispatchEvent",
    "addEventListener", "removeEventListener", "setHeader", "getHeader",
    "status", "json", "format", "debug", "error", "trace", "assert",
    "encode", "decode", "assign", "freeze", "defineProperty",
})


def _same_subsystem_prefix(file_a: str, file_b: str) -> bool:
    """Return True when two files belong to the same non-trivial subsystem (e.g. ``extensions/voice-call/*``)."""
    pa = [p for p in str(file_a or "").replace("\\", "/").split("/") if p]
    pb = [p for p in str(file_b or "").replace("\\", "/").split("/") if p]
    if len(pa) < 3 or len(pb) < 3:
        return False
    return pa[0] == pb[0] and pa[1] == pb[1]


@dataclass(frozen=True, slots=True)
class BusinessLogicPacket:
    """One reverse-sliced business-logic/authz candidate with line-level provenance."""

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
    taint_proven: bool
    tainted_vars: tuple[str, ...]
    matched_literals: tuple[str, ...]
    guards: tuple[dict[str, Any], ...]
    unguarded: bool
    score: float
    snippets: tuple[dict[str, Any], ...] = ()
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
            "taint_proven": self.taint_proven,
            "tainted_vars": list(self.tainted_vars),
            "matched_literals": list(self.matched_literals),
            "guards": list(self.guards),
            "unguarded": self.unguarded,
            "score": self.score,
            "snippets": list(self.snippets),
            "edges": list(self.edges),
        }


@dataclass(frozen=True, slots=True)
class BusinessLogicReport:
    """Deterministic business-logic slicing output for one repository snapshot."""

    root: str
    packets: tuple[BusinessLogicPacket, ...] = ()
    symbols_scored: int = 0
    critical_candidates: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "packet_count": len(self.packets),
            "symbols_scored": self.symbols_scored,
            "critical_candidates": self.critical_candidates,
            "packets": [p.as_dict() for p in self.packets],
        }


def _expand_identifier_variants(lit: str, kind: str) -> list[tuple[str, str]]:
    """Expand camelCase / dotted / compound identifiers into kebab/snake/singular variants."""
    raw = str(lit or "").strip()
    if not raw or kind == "filename":
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = {raw.lower()}

    def _add(val: str, vkind: str) -> None:
        low = val.lower().strip("-_.")
        if len(low) >= 5 and low not in seen:
            seen.add(low)
            out.append((low, vkind))

    if kind == "dotted" and "." in raw:
        segs = [s for s in raw.split(".") if s]
        if len(segs) >= 2:
            # Right-hand member (e.g. `nodeHost.browserProxy` -> `browserproxy`)
            _add(segs[-1], "member")
            # Left-hand receiver (e.g. `commands.allowFrom` -> `commands`)
            if len(segs[0]) >= 6:
                _add(segs[0], "member")

    # Split camelCase + separators into atomic words.
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", raw)
    parts = [p.lower() for p in re.split(r"[^A-Za-z0-9]+", spaced) if len(p) >= 2]
    if len(parts) >= 2:
        kebab = "-".join(parts)
        snake = "_".join(parts)
        _add(kebab, "variant")
        _add(snake, "variant")
        # Singularize trailing plural word (`safeBins` -> `safe-bin`, `allowProfiles` -> `allow-profile`)
        last = parts[-1]
        if len(last) >= 4 and last.endswith("s") and not last.endswith(("ss", "us", "is")):
            sing_parts = [*parts[:-1], last[:-1]]
            _add("-".join(sing_parts), "variant")
            _add("_".join(sing_parts), "variant")
            _add("".join(sing_parts), "variant")
    return out


def _guess_cwe(query_text: str) -> str:
    low = str(query_text or "").lower()
    if any(k in low for k in ("privilege", "escalat", "特权", "提权", "admin", "scope")):
        return "CWE-269"
    if any(k in low for k in ("missing auth", "unauthenticated", "认证绕过", "授权缺失")):
        return "CWE-862"
    if any(k in low for k in ("auth", "allowlist", "allowfrom", "policy", "bypass", "越权", "授权", "审批")):
        return "CWE-863"
    if any(k in low for k in ("spoof", "origin", "signature", "integrity", "来源", "签名")):
        return "CWE-345"
    if any(k in low for k in ("exec", "rce", "command", "sandbox", "shell", "safebins")):
        return "CWE-78"
    if any(k in low for k in ("path", "traversal", "symlink", "file")):
        return "CWE-22"
    if any(k in low for k in ("ssrf", "proxy", "redirect", "url")):
        return "CWE-918"
    return "CWE-863"


def _extract_param_names(signature: str, body_head: str = "") -> tuple[str, ...]:
    """Extract formal parameter names from JS/TS/Python/Go/C function headers."""
    text = str(signature or "")
    if "(" not in text and body_head:
        text = body_head.splitlines()[0] if body_head else ""
    open_p = text.find("(")
    if open_p < 0:
        return ()
    close_p = text.find(")", open_p + 1)
    inner = text[open_p + 1 : close_p] if close_p > open_p else text[open_p + 1 :]
    # Strip TS/Python type annotations after `:` while keeping destructured names.
    names: list[str] = []
    seen: set[str] = set()
    for chunk in re.split(r"[,{}]", inner):
        cleaned = chunk.strip()
        if not cleaned:
            continue
        # Remove default value `= ...`
        cleaned = cleaned.split("=", 1)[0].strip()
        # Take identifier before `:` unless it looks like `{ key: alias }`
        head = cleaned.split(":", 1)[0].strip().lstrip(".*&")
        m = _PARAM_IDENT_RE.search(head)
        if not m:
            continue
        ident = m.group(1)
        if ident.lower() in _PARAM_STOPWORDS or len(ident) < 2:
            continue
        if ident not in seen:
            seen.add(ident)
            names.append(ident)
        if len(names) >= 12:
            break
    return tuple(names)


class BusinessLogicSliceAnalyzer:
    """Reverse inter-procedural slicer for business-logic & authz vulnerabilities."""

    def __init__(
        self,
        graph: MultiLangProgramGraph,
        *,
        query_text: str = "",
        max_hops: int = 4,
    ) -> None:
        self.graph = graph
        self.root = Path(graph.root).resolve()
        self.query_text = str(query_text or getattr(graph, "query_text", "") or "")
        self.max_hops = max(1, min(int(max_hops), 6))
        self._file_cache: dict[str, tuple[str, list[str], str]] = {}

    def _load_file(self, rel: str) -> tuple[str, list[str], str]:
        cached = self._file_cache.get(rel)
        if cached is not None:
            return cached
        path = (self.root / rel).resolve()
        if not path.is_relative_to(self.root) or not path.is_file():
            entry = ("", [], "")
            self._file_cache[rel] = entry
            return entry
        try:
            raw = path.read_bytes()[:_MAX_SOURCE_BYTES]
        except OSError:
            entry = ("", [], "")
            self._file_cache[rel] = entry
            return entry
        text = raw.decode("utf-8", errors="replace")
        entry = (text, text.splitlines(), hashlib.sha256(raw).hexdigest())
        self._file_cache[rel] = entry
        return entry

    def _snippet(self, rel: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        _text, lines, digest = self._load_file(rel)
        if not lines:
            return None
        s = max(1, int(start_line or 1))
        e = max(s, min(len(lines), int(end_line or s)))
        body = "\n".join(lines[s - 1 : e])
        truncated = False
        if len(body) > _MAX_SNIPPET_CHARS:
            body = body[:_MAX_SNIPPET_CHARS]
            truncated = True
        return {
            "file": rel,
            "start_line": s,
            "end_line": e,
            "sha256": digest,
            "text": body,
            "truncated": truncated,
        }

    def _pinpoint_critical_lines(
        self,
        sym: SymbolNode,
        lines: list[str],
        lit_weights: Sequence[tuple[str, float, str]],
        *,
        max_points: int = 3,
    ) -> list[tuple[int, float, list[str]]]:
        """Pinpoint up to ``max_points`` non-adjacent tainted decision/operation lines inside ``sym``."""
        start = max(1, int(sym.start_line or 1))
        end = min(len(lines), max(start, int(sym.end_line or start)))
        if start > len(lines):
            return [(start, 0.0, [])]

        body_low = [lines[ln - 1].lower() for ln in range(start, end + 1)]
        n = len(body_low)
        # Identify multi-line signature header & leading Python docstring lines
        # so parameter type annotations / doc prose never outrank real body code.
        sig_end_offset = 0
        if n >= 4:
            first_raw = lines[start - 1]
            if re.match(
                r"^\s*(?:export\s+(?:default\s+)?)?(?:(?:public|private|protected|static|async|override)\s+)*"
                r"(?:def|function|func)\b|^\s*(?:(?:public|private|protected|static|async)\s+)*[A-Za-z_$][\w$]*\s*\(",
                first_raw,
            ):
                paren_bal = first_raw.count("(") - first_raw.count(")")
                cur = 0
                while paren_bal > 0 and cur + 1 < min(n, 60):
                    cur += 1
                    rline = lines[start + cur - 1]
                    paren_bal += rline.count("(") - rline.count(")")
                sig_end_offset = cur
                # Also skip leading triple-quoted Python docstring immediately after signature.
                doc_idx = sig_end_offset + 1
                while doc_idx < min(n, sig_end_offset + 5) and not lines[start + doc_idx - 1].strip():
                    doc_idx += 1
                if doc_idx < n and _DOCSTRING_TRIPLE_RE.match(lines[start + doc_idx - 1]):
                    delim = '"""' if '"""' in lines[start + doc_idx - 1] else "'''"
                    if lines[start + doc_idx - 1].count(delim) >= 2:
                        sig_end_offset = doc_idx
                    else:
                        doc_idx += 1
                        while doc_idx < min(n, sig_end_offset + 120):
                            if delim in lines[start + doc_idx - 1]:
                                sig_end_offset = doc_idx
                                break
                            doc_idx += 1

        # Intra-procedural lightweight taint propagation seeded from formal params
        # and common untrusted input carriers so actual data-consuming statements
        # outrank boilerplate setup lines inside large handlers.
        head_blob = "\n".join(lines[start - 1 : min(end, start + max(3, sig_end_offset + 1))])
        tainted_vars: set[str] = {
            p.lower() for p in _extract_param_names(sym.signature, head_blob) if len(p) >= 2
        }
        for um in _UNTRUSTED_HINT_RE.finditer(head_blob):
            tainted_vars.add(um.group(0).lower())

        ranked: list[tuple[float, int, list[str]]] = []
        raw_stem = Path(sym.file).stem.lower()
        self_file_stems = {
            raw_stem,
            raw_stem.replace("_", "-"),
            raw_stem.replace("-", "_"),
            re.sub(r"[^a-z0-9]+", "", raw_stem),
        } - {"", "index", "main", "server", "app", "utils", "config"}

        for offset in range(n):
            ln = start + offset
            # A critical operation / policy check is inside the function body,
            # never on the signature header or leading docstring lines.
            if n >= 4 and offset <= sig_end_offset:
                continue
            raw_line = lines[ln - 1]
            if not raw_line.strip() or _NOISE_LINE_RE.match(raw_line):
                continue
            low = body_low[offset]
            # Propagate intra-procedural taint through local assignments & destructuring.
            line_uses_taint = False
            if tainted_vars:
                line_tokens = {tok.lower() for tok in _PARAM_IDENT_RE.findall(raw_line)}
                if line_tokens & tainted_vars:
                    line_uses_taint = True
                if len(tainted_vars) < 40:
                    dm = _TAINT_DESTRUCT_RE.match(raw_line)
                    if dm:
                        rhs_toks = {tok.lower() for tok in _PARAM_IDENT_RE.findall(dm.group(2))}
                        if rhs_toks & tainted_vars:
                            for seg in dm.group(1).split(","):
                                lhs_part = seg.split("=", 1)[0].strip()
                                lhs_name = lhs_part.split(":")[-1].strip()
                                if len(lhs_name) >= 2 and lhs_name.lower() not in _PARAM_STOPWORDS:
                                    tainted_vars.add(lhs_name.lower())
                    else:
                        am = _TAINT_ASSIGN_RE.match(raw_line)
                        if am:
                            lhs_name = am.group(1).lower()
                            rhs_toks = {tok.lower() for tok in _PARAM_IDENT_RE.findall(am.group(2))}
                            if (
                                lhs_name not in _PARAM_STOPWORDS
                                and (rhs_toks & tainted_vars or bool(_UNTRUSTED_HINT_RE.search(am.group(2))))
                            ):
                                tainted_vars.add(lhs_name)

            score = 0.0
            hits: list[str] = []
            exact_lit_score = 0.0
            for lit_low, weight, kind in lit_weights:
                if kind == "filename":
                    continue
                if lit_low in low:
                    mult = (
                        3.6 if kind == "route_path"
                        else (
                            3.4 if kind in {"dotted", "compound", "camel"}
                            else (2.4 if kind in {"member", "variant"} else 1.4)
                        )
                    )
                    stem_scale = 0.15 if lit_low in self_file_stems else 1.0
                    exact_lit_score += weight * mult * stem_scale
                    hits.append(lit_low)
            score += exact_lit_score
            # Immediate +-1 line neighborhood captures the guard/assignment right next to a literal.
            ctx_lo = max(0, offset - 1)
            ctx_hi = min(n, offset + 2)
            ctx_blob = " ".join(body_low[ctx_lo:ctx_hi])
            for lit_low, weight, kind in lit_weights:
                if kind == "filename":
                    continue
                if lit_low not in hits and lit_low in ctx_blob:
                    stem_scale = 0.15 if lit_low in self_file_stems else 1.0
                    score += weight * 0.55 * stem_scale
            dec_hits = len(_STRICT_SECURITY_OP_RE.findall(raw_line))
            if dec_hits:
                score += min(3.2, dec_hits * 0.9)
            has_ctrl = bool(_CONTROL_PREDICATE_RE.search(raw_line))
            if has_ctrl:
                score += 1.4
                if exact_lit_score > 0:
                    # Strong synergy when a control/guard predicate directly inspects a query literal.
                    score += 2.8
            if _FAILOPEN_OPERATOR_RE.search(raw_line):
                score += 1.8 if exact_lit_score > 0 else 0.7
            if _AUTH_DECISION_ASSIGN_RE.search(raw_line):
                score += 6.0
            sb_m = _SECURITY_BINDING_KWARG_RE.search(raw_line)
            if sb_m:
                score += 22.0 if exact_lit_score > 0 else 12.0
            has_exec_call = bool(_EXEC_SECURITY_CALL_RE.search(raw_line))
            if has_exec_call:
                score += 2.6
                if _HIGH_SEV_EXEC_RE.search(raw_line):
                    score += 16.5
                if (dec_hits or line_uses_taint) and re.search(
                    r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", raw_line
                ):
                    score += 3.5
            if _PRIMARY_DISPATCH_RE.search(raw_line):
                # Multi-line dispatch calls (`dispatcher.dispatch({\n method, path, query, body`)
                # pass tainted arguments on the next 1..5 lines.
                disp_tainted = line_uses_taint
                if not disp_tainted and tainted_vars:
                    arg_win = "\n".join(lines[ln : min(end, ln + 6)])
                    arg_toks = {tok.lower() for tok in _PARAM_IDENT_RE.findall(arg_win)}
                    if arg_toks & tainted_vars:
                        disp_tainted = True
                if disp_tainted or has_exec_call or dec_hits:
                    score += 18.0 if disp_tainted else 8.5
            if _ERROR_RECOVERY_RE.search(raw_line):
                score -= 6.0
            elif offset >= 3:
                prev_catch_win = "\n".join(lines[max(start - 1, ln - 7) : ln - 1])
                if re.search(r"\bcatch\s*\(", prev_catch_win) and _ERROR_RECOVERY_RE.search(prev_catch_win):
                    score -= 10.0
            if line_uses_taint:
                if has_exec_call or has_ctrl or dec_hits:
                    score += 2.2
                if exact_lit_score > 0:
                    score += 1.5
            if _METADATA_LINE_RE.match(raw_line):
                # Pure object-schema metadata (`name: "foo"`, `label: "Foo"`) is not an operation.
                score -= 9.0
            # Mildly penalize opening 1-2 line prologue guards/config loads in large
            # functions so they don't consume a critical-line slot needed by the
            # core security decision or async side-effect deeper in the body.
            if n >= 45 and offset <= 2 and not re.search(r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", raw_line):
                score -= 4.5
            # Multi-line `if (` / `const ... =` predicate alignment: if the line immediately
            # above opens a branch or assignment whose condition contains a high-signal literal,
            # boost the branch head / predicate line so Prettier-wrapped guards stay sharp.
            if offset > 0 and re.match(r"^\s*(?:&&|\|\||\?\?|\?|:)", raw_line):
                prev_raw = lines[ln - 2] if ln >= 2 else ""
                if re.search(r"\bif\s*\(|\breturn\b|=\s*$", prev_raw):
                    score += 0.8
            ranked.append((score, ln, hits))

        if not ranked:
            return [(start, 0.0, [])]
        ranked.sort(key=lambda item: (-item[0], item[1]))
        picked: list[tuple[int, float, list[str]]] = []
        # Keep `cap` aligned with `max_points` (3) so the reserved async `await`
        # side-effect slot is always within the top-3 emitted points (never
        # silently dropped at slot #4 by `per_sym_co >= 3`).
        cap = max_points if n >= 28 else (2 if n >= 14 else 1)
        min_sep = max(5, min(14, n // 15)) if n >= 90 else 4
        # For async/multi-step handlers (`n >= 40`), reserve the final slot for the
        # highest-scoring `await <call>(...)` side-effect / dispatch statement when
        # none of the earlier guard picks already lands near an `await` call.
        await_cand: tuple[int, float, list[str]] | None = None
        if n >= 40:
            fallback_await: tuple[int, float, list[str]] | None = None
            for sc, ln, hits in ranked:
                if re.search(r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", lines[ln - 1]):
                    # Prefer a primary-path `await` over one inside a `catch (err)`
                    # timeout/error-recovery block.
                    prev_win = "\n".join(lines[max(start - 1, ln - 8) : ln - 1])
                    in_catch_recovery = bool(
                        re.search(r"\bcatch\s*\(", prev_win)
                        and _ERROR_RECOVERY_RE.search(prev_win)
                    )
                    if not in_catch_recovery:
                        await_cand = (ln, sc, hits)
                        break
                    if fallback_await is None:
                        fallback_await = (ln, sc, hits)
            if await_cand is None:
                await_cand = fallback_await
        primary_cap = cap - 1 if (await_cand is not None and cap >= 3) else cap
        for sc, ln, hits in ranked:
            if any(abs(ln - prev_ln) < min_sep for prev_ln, _psc, _ in picked):
                continue
            picked.append((ln, sc, hits))
            if len(picked) >= primary_cap:
                break
        if await_cand is not None and len(picked) < cap:
            aln, asc, ahits = await_cand
            if all(abs(aln - prev_ln) >= 4 for prev_ln, _psc, _ in picked):
                picked.append((aln, asc, ahits))
            else:
                for sc, ln, hits in ranked:
                    if any(abs(ln - prev_ln) < min_sep for prev_ln, _psc, _ in picked):
                        continue
                    picked.append((ln, sc, hits))
                    if len(picked) >= cap:
                        break
        return picked or [(start, 0.0, [])]

    def _check_taint(
        self,
        entry_sym: SymbolNode,
        sink_sym: SymbolNode,
        sink_line: int,
        path_nodes: Sequence[SymbolNode],
    ) -> tuple[bool, tuple[str, ...]]:
        """Lightweight parameter-to-decision taint flow check along the slice."""
        _etext, elines, _ = self._load_file(entry_sym.file)
        e_head = "\n".join(elines[max(0, entry_sym.start_line - 1) : entry_sym.start_line + 2])
        params = _extract_param_names(entry_sym.signature, e_head)

        _stext, slines, _ = self._load_file(sink_sym.file)
        win_lo = max(0, sink_line - 4)
        win_hi = min(len(slines), sink_line + 3)
        sink_win = "\n".join(slines[win_lo:win_hi])
        sink_low = sink_win.lower()

        matched: list[str] = []
        for p in params:
            if re.search(rf"\b{re.escape(p)}\b", sink_win):
                matched.append(p)
        if not matched:
            # Check intermediate functions or common untrusted request/context carriers.
            for m in _UNTRUSTED_HINT_RE.finditer(sink_win):
                tok = m.group(0)
                if tok not in matched:
                    matched.append(tok)
                if len(matched) >= 6:
                    break
        # Verify the sink window is not purely hardcoded string literals.
        has_var_flow = bool(matched) and bool(
            re.search(r"[A-Za-z_][A-Za-z0-9_]*\s*(?:\.|\[|\(|===|!==|==|!=|\?)", sink_low)
        )
        return has_var_flow, tuple(matched[:6])

    def analyze(self, *, top_n: int | None = 20) -> BusinessLogicReport:
        literals = extract_content_anchor_literals(self.query_text, max_literals=24)
        priority_terms = extract_query_priority_terms(self.query_text, max_terms=20)
        if not literals and not priority_terms:
            return BusinessLogicReport(root=str(self.root))

        # 1. Load indexed files and compute exact IDF across indexed files.
        indexed_files = list(self.graph.files_indexed)
        if not indexed_files:
            return BusinessLogicReport(root=str(self.root))

        lit_specs: list[tuple[str, str]] = []
        seen_l: set[str] = set()
        for lit, kind in literals:
            low = lit.lower()
            if low not in seen_l:
                seen_l.add(low)
                lit_specs.append((low, kind))
            for vlow, vkind in _expand_identifier_variants(lit, kind):
                if vlow not in seen_l:
                    seen_l.add(vlow)
                    lit_specs.append((vlow, vkind))
        for term in priority_terms:
            low = term.lower()
            if (len(low) >= 4 or low in _SECURITY_SHORT_ACRONYMS) and low not in seen_l:
                seen_l.add(low)
                lit_specs.append((low, "term"))

        doc_freq: dict[str, int] = {}
        file_low_cache: dict[str, str] = {}
        for rel in indexed_files:
            text, _lines, _sha = self._load_file(rel)
            if not text:
                continue
            tlow = text.lower()
            file_low_cache[rel] = tlow
            rlow = rel.lower()
            for low, _kind in lit_specs:
                if low in tlow or low in rlow:
                    doc_freq[low] = doc_freq.get(low, 0) + 1

        n_docs = max(1, len(file_low_cache))
        kind_mult = {
            "filename": 7.5,
            "route_path": 6.5,
            "dotted": 5.8,
            "compound": 4.4,
            "camel": 4.0,
            "variant": 3.2,
            "member": 2.6,
            "term": 1.6,
        }
        lit_weights: list[tuple[str, float, str]] = []
        filename_lits: list[str] = []
        for low, kind in lit_specs:
            df = doc_freq.get(low, 0)
            if kind == "filename":
                filename_lits.append(low)
            if df == 0 and kind != "filename":
                continue
            if kind == "term" and low not in _KEEP_HIGH_DF_TERMS and df > max(40, int(n_docs * 0.28)):
                continue
            idf = math.log((n_docs + 1.0) / (df + 1.0)) + 0.3
            rarity = 1.6 if (kind in {"route_path", "dotted", "compound", "camel", "variant"} and df <= 25) else 1.0
            lit_weights.append((low, kind_mult.get(kind, 1.5) * idf * rarity, kind))

        if not lit_weights:
            return BusinessLogicReport(root=str(self.root))
        # Always sort by descending IDF weight so top-K slices in entry scoring
        # prioritize exact routes, dotted RPC names, and rare identifiers.
        lit_weights.sort(key=lambda item: (-item[1], item[0]))

        # 2. Score every callable symbol in the graph as a potential critical operation.
        all_callables = [
            sym
            for sym in self.graph.symbols()
            if sym.kind in {"function", "method", "route"} and sym.file and sym.language != "external"
        ]
        # Pre-filter files and compute per-file query relevance so reverse-import
        # bridging ranks importers by query/handler relevance rather than alphabetically.
        active_files: set[str] = set()
        file_query_score: dict[str, float] = {}
        for rel, tlow in file_low_cache.items():
            rlow = rel.lower()
            fscore = 0.0
            for fn in filename_lits:
                if rlow.endswith("/" + fn) or rlow == fn:
                    fscore += 18.0
            for low, weight, _k in lit_weights:
                if low in rlow:
                    fscore += weight * 1.4
                elif low in tlow:
                    fscore += weight * 0.7
            if fscore > 0:
                if _HANDLER_FILE_RE.search(rel):
                    fscore += 2.5
                active_files.add(rel)
                file_query_score[rel] = fscore

        scored_co: list[tuple[float, SymbolNode, int, list[str]]] = []
        file_active_syms: dict[str, int] = {}
        sym_base_scores: dict[str, float] = {}
        sym_matched_lits: dict[str, list[str]] = {}
        sym_best_crit: dict[str, tuple[int, float, list[str]]] = {}
        symbols_scored = 0
        for sym in all_callables:
            if sym.file not in active_files:
                continue
            _text, lines, _sha = self._load_file(sym.file)
            if not lines:
                continue
            symbols_scored += 1
            s = max(1, int(sym.start_line or 1))
            e = min(len(lines), max(s, int(sym.end_line or s)))
            body = "\n".join(lines[s - 1 : e])
            body_low = body.lower()
            name_low = f"{sym.file} {sym.qualname}".lower()
            rel_low = sym.file.lower()

            sym_score = 0.0
            matched: list[str] = []
            for fn in filename_lits:
                if rel_low.endswith("/" + fn) or rel_low == fn:
                    sym_score += 18.0
                    matched.append(fn)
            for low, weight, kind in lit_weights:
                in_name = low in name_low
                in_body = low in body_low
                if in_name or in_body:
                    mult = 1.8 if in_name else 1.0
                    sym_score += weight * mult
                    matched.append(low)
            if sym_score <= 0:
                continue
            file_active_syms[sym.file] = file_active_syms.get(sym.file, 0) + 1
            # Security-decision density bonus across the full symbol (capped so huge files don't dominate).
            dec_count = len(_STRICT_SECURITY_OP_RE.findall(body[:24000]))
            sym_score += min(6.0, dec_count * 0.45)
            if _HANDLER_FILE_RE.search(sym.file):
                sym_score += 2.2
            # Reward distinct query literals matched (multi-concept intersection).
            distinct_hits = len(set(matched))
            if distinct_hits >= 2:
                sym_score += min(10.0, (distinct_hits - 1) * 3.0)

            sym_base_scores[sym.id] = sym_score
            sym_matched_lits[sym.id] = list(dict.fromkeys(matched))[:8]
            crit_points = self._pinpoint_critical_lines(sym, lines, lit_weights, max_points=3)
            if crit_points:
                sym_best_crit[sym.id] = crit_points[0]
            for idx_pt, (crit_line, line_score, line_lits) in enumerate(crit_points):
                all_matched = list(dict.fromkeys([*line_lits, *matched]))[:8]
                # Blend symbol-level score with local statement-level relevance so
                # the actual vulnerable function & tainted sink line outranks
                # incidental keyword matches in bloated sibling helpers.
                combined = sym_score + min(14.0, max(0.0, line_score) * 0.55) - idx_pt * 0.35
                scored_co.append((combined, sym, crit_line, all_matched))

        scored_co.sort(key=lambda item: (-item[0], item[1].file, item[1].start_line, item[1].id))
        # Two-pass selection prevents single-symbol starvation in large files
        # while preserving 3rd spatially-separated decision points:
        # Pass 1: <=2 points per symbol, <=6 per file (guarantees distinct functions enter).
        # Pass 2: admit 3rd point for top-scoring symbols up to <=8 per file / <=112 total.
        top_co: list[tuple[float, SymbolNode, int, list[str]]] = []
        per_file_co: dict[str, int] = {}
        per_sym_co: dict[str, int] = {}
        seen_co_loc: set[tuple[str, int]] = set()
        deferred_co: list[tuple[float, SymbolNode, int, list[str]]] = []
        for item in scored_co:
            sym = item[1]
            f = sym.file
            loc_key = (f, item[2])
            if loc_key in seen_co_loc:
                continue
            if per_sym_co.get(sym.id, 0) >= 2:
                if per_sym_co.get(sym.id, 0) < 3:
                    deferred_co.append(item)
                continue
            if per_file_co.get(f, 0) >= 6:
                continue
            seen_co_loc.add(loc_key)
            per_sym_co[sym.id] = per_sym_co.get(sym.id, 0) + 1
            per_file_co[f] = per_file_co.get(f, 0) + 1
            top_co.append(item)
            if len(top_co) >= 92:
                break
        top_sym_per_file: dict[str, str] = {}
        for item in scored_co:
            if item[1].file not in top_sym_per_file:
                top_sym_per_file[item[1].file] = item[1].id
        for item in deferred_co:
            if len(top_co) >= 108:
                break
            sym = item[1]
            f = sym.file
            loc_key = (f, item[2])
            if loc_key in seen_co_loc:
                continue
            if per_sym_co.get(sym.id, 0) >= 3 or per_file_co.get(f, 0) >= 8:
                continue
            # Keep Pass-2 3rd points full-weight in compact files (<=3 active symbols)
            # and keep the primary async handler's reserved `await` side-effect point
            # gentle-penalty so smaller parsing helpers don't evict it.
            _ftxt, flines, _fsha = self._load_file(f)
            pt_line = flines[item[2] - 1] if 1 <= item[2] <= len(flines) else ""
            sym_span = max(0, int(sym.end_line or sym.start_line or 1) - int(sym.start_line or 1))
            is_primary_await = (
                top_sym_per_file.get(f) == sym.id
                and sym_span >= 40
                and bool(re.search(r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", pt_line))
            )
            if file_active_syms.get(f, 0) <= 3 or is_primary_await:
                penalty = 0.0
            else:
                penalty = 5.5
            seen_co_loc.add(loc_key)
            per_sym_co[sym.id] = per_sym_co.get(sym.id, 0) + 1
            per_file_co[f] = per_file_co.get(f, 0) + 1
            top_co.append((item[0] - penalty, sym, item[2], item[3]))
        if not top_co:
            return BusinessLogicReport(root=str(self.root), symbols_scored=symbols_scored)

        # 3. Build bidirectional call indexes + bidirectional module-import indexes.
        rev_edges: dict[str, list[tuple[str, int]]] = {}
        fwd_edges: dict[str, list[tuple[str, int]]] = {}
        for u, v, attrs in self.graph.graph.edges(data=True):
            if not attrs.get("resolved"):
                continue
            su, sv = str(u), str(v)
            if su == sv or sv.startswith("external:"):
                continue
            ln_e = int(attrs.get("line", 0) or 0)
            rev_edges.setdefault(sv, []).append((su, ln_e))
            fwd_edges.setdefault(su, []).append((sv, ln_e))
        for vals in rev_edges.values():
            vals.sort()
        for vals in fwd_edges.values():
            vals.sort()

        rev_file_imports: dict[str, list[str]] = {}
        fwd_file_imports: dict[str, list[str]] = {}
        imports_map = getattr(self.graph, "_imports", {}) or {}
        resolve_mod = getattr(self.graph, "_resolve_module_file", None)
        resolve_go_pkg = getattr(self.graph, "_resolve_go_package_files", None)

        def _imp_rank_key(caller_f: str) -> tuple[float, int, str]:
            return (
                -file_query_score.get(caller_f, 0.0),
                0 if _HANDLER_FILE_RE.search(caller_f) else 1,
                caller_f,
            )

        if callable(resolve_mod) and imports_map:
            for caller_file, bindings in imports_map.items():
                seen_targets: set[str] = set()
                is_go = caller_file.endswith(".go")
                for b in bindings:
                    mod = getattr(b, "module", "") or ""
                    if not mod:
                        continue
                    if is_go and callable(resolve_go_pkg):
                        targets = list(resolve_go_pkg(mod))[:12]
                    else:
                        tf = resolve_mod(caller_file, mod)
                        targets = [tf] if tf else []
                    for target_file in targets:
                        if target_file and target_file != caller_file and target_file not in seen_targets:
                            seen_targets.add(target_file)
                            rev_file_imports.setdefault(target_file, []).append(caller_file)
                            fwd_file_imports.setdefault(caller_file, []).append(target_file)
            # Also trace 1-hop re-export barrels (`export ... from './sub'` in TS/JS or
            # `__init__.py` in Python) so callers importing through barrel files link to the sink.
            reexport_re = re.compile(
                r"""(?:export\s+(?:\*|\{[^}]+\})\s+from\s+['"]([^'"]+)['"]|from\s+(\.[A-Za-z0-9_.]*)\s+import\s+)"""
            )
            for barrel_file in indexed_files:
                btext, _blines, _bsha = self._load_file(barrel_file)
                if not btext or ("from " not in btext and "export " not in btext):
                    continue
                for rm in reexport_re.finditer(btext[:32000]):
                    mod = rm.group(1) or rm.group(2) or ""
                    if not mod:
                        continue
                    target_file = resolve_mod(barrel_file, mod)
                    if target_file and target_file != barrel_file:
                        cur = rev_file_imports.setdefault(target_file, [])
                        if barrel_file not in cur:
                            cur.append(barrel_file)
                        fcur = fwd_file_imports.setdefault(barrel_file, [])
                        if target_file not in fcur:
                            fcur.append(target_file)
            # Rank reverse & forward importers by query + handler relevance (never alphabetically).
            for vals in rev_file_imports.values():
                vals.sort(key=_imp_rank_key)
            for vals in fwd_file_imports.values():
                vals.sort(key=_imp_rank_key)
            # Build 2-hop reverse module-import index (sink <- barrel/controller/helper <- route/entry).
            rev_file_imports_2hop: dict[str, list[str]] = {}
            for sink_f, direct_callers in rev_file_imports.items():
                hop2: list[str] = []
                seen2: set[str] = {sink_f, *direct_callers}
                for mid_f in direct_callers[:24]:
                    for outer_f in rev_file_imports.get(mid_f, ())[:16]:
                        if outer_f not in seen2:
                            seen2.add(outer_f)
                            hop2.append(outer_f)
                if hop2:
                    hop2.sort(key=_imp_rank_key)
                    rev_file_imports_2hop[sink_f] = hop2
        else:
            rev_file_imports_2hop = {}

        callables_by_file: dict[str, list[SymbolNode]] = {}
        for sym in all_callables:
            callables_by_file.setdefault(sym.file, []).append(sym)
        for vals in callables_by_file.values():
            vals.sort(key=lambda s: (s.start_line, s.id))

        route_handler_ids = {r.handler_id for r in self.graph.routes if r.handler_id}
        route_by_handler_id: dict[str, list[Any]] = {}
        routes_by_file: dict[str, list[Any]] = {}
        for rspec in self.graph.routes:
            if rspec.handler_id:
                route_by_handler_id.setdefault(rspec.handler_id, []).append(rspec)
            if rspec.file:
                routes_by_file.setdefault(rspec.file, []).append(rspec)
        public_api_ids = {a.node_id for a in self.graph.public_apis if a.node_id}
        cwe_guess = _guess_cwe(self.query_text)

        # Helper to score how strong a symbol is as an external/subsystem entry point.
        def _entry_rank_bonus(node: SymbolNode, hops: int) -> tuple[float, str]:
            bonus = 0.0
            ekind = "caller"
            if node.id in route_handler_ids or node.kind == "route":
                bonus += 6.5
                ekind = "route"
            elif node.id in public_api_ids or node.exported:
                bonus += 4.2
                ekind = "public_api"
            if _ENTRY_NAME_RE.match(node.name):
                bonus += 2.5
            if _HANDLER_FILE_RE.search(node.file):
                bonus += 2.0
            is_root_ep = not rev_edges.get(node.id)
            if is_root_ep:
                bonus += 4.0 if (
                    node.id in route_handler_ids
                    or node.id in public_api_ids
                    or node.exported
                    or not node.name.startswith("_")
                ) else 1.5
            file_stem = Path(node.file).stem.lower()
            if len(file_stem) >= 5 and node.name.lower() == file_stem:
                bonus += 4.5
            # Query-term match on entry file/name/signature + bounded file-level query
            # relevance so exact RPC/route handlers (e.g. `device.pair.approve`, `/hooks/agent`)
            # decisively outrank sibling handlers in the same router file.
            nlow = f"{node.file} {node.qualname} {node.signature}".lower()
            exact_ep_bonus = 0.0
            for low, weight, kind in lit_weights[:16]:
                if low in nlow:
                    bonus += min(4.5, weight * 0.48)
                    if (
                        kind in {"dotted", "route_path", "compound"}
                        and len(low) >= 5
                        and (low in node.name.lower() or low in node.signature.lower())
                    ):
                        exact_ep_bonus = max(exact_ep_bonus, 11.0)
            bonus += exact_ep_bonus
            f_q = file_query_score.get(node.file, 0.0)
            if f_q > 0:
                bonus += min(6.0, f_q * 0.18)
            # Prefer crisp 1-2 hop cross-file or intra-file entry->sink chains over 4-hop noise.
            bonus += max(0.0, 2.0 - 0.45 * hops)
            return bonus, ekind

        packets: list[BusinessLogicPacket] = []
        seen_pair_keys: set[tuple[str, int, str, int]] = set()
        route_promo_counts: dict[tuple[str, str], int] = {}
        route_only_sink_counts: dict[str, int] = {}

        def _emit_packet(
            *,
            entry_sym: SymbolNode,
            resolved_entry_line: int,
            co_sym: SymbolNode,
            crit_line: int,
            fwd_path: list[str],
            ekind: str,
            raw_score: float,
            matched_lits: Sequence[str],
            entry_file_override: str = "",
            entry_node_override: str = "",
            entry_label_override: str = "",
        ) -> bool:
            ef = entry_file_override or entry_sym.file
            pair_key = (ef, resolved_entry_line, co_sym.file, crit_line)
            if pair_key in seen_pair_keys:
                return False
            seen_pair_keys.add(pair_key)

            path_nodes = [
                n for nid in fwd_path if (n := self.graph.get_symbol(nid)) is not None
            ]
            taint_proven, tainted_vars = self._check_taint(
                entry_sym, co_sym, crit_line, path_nodes
            )
            final_score = raw_score + (2.5 if taint_proven else -1.0)

            snippets: list[dict[str, Any]] = []
            guards: list[dict[str, Any]] = []
            for pnode in path_nodes[:4]:
                sn = self._snippet(pnode.file, pnode.start_line, min(pnode.end_line, pnode.start_line + 45))
                if sn is not None:
                    snippets.append(sn)
                    for gm in _GUARD_SIGNAL_RE.finditer(sn["text"]):
                        guards.append({
                            "kind": "business_logic",
                            "pattern": gm.group(0),
                            "file": pnode.file,
                            "line": pnode.start_line + sn["text"].count("\n", 0, gm.start()),
                            "source_sha256": sn["sha256"],
                        })
                        if len(guards) >= 6:
                            break
            edges_out: list[dict[str, Any]] = []
            for left, right in zip(fwd_path, fwd_path[1:]):
                attrs = self.graph.graph.get_edge_data(left, right) or {}
                edges_out.append({
                    "caller": left,
                    "callee": right,
                    "line": int(attrs.get("line", 0) or 0),
                    "resolved": bool(attrs.get("resolved", False)),
                })
            enode = entry_node_override or entry_sym.id
            elabel = entry_label_override or f"{entry_sym.qualname} ({ef}:{resolved_entry_line})"
            seed_str = f"bl|{enode}|{resolved_entry_line}|{co_sym.id}|{crit_line}|{'->'.join(fwd_path)}"
            pid = "logic-" + hashlib.sha256(seed_str.encode("utf-8")).hexdigest()[:16]
            packets.append(BusinessLogicPacket(
                packet_id=pid,
                entry_kind=ekind,
                entry_label=elabel,
                entry_node=enode,
                entry_file=ef,
                entry_line=resolved_entry_line,
                sink_kind="business_logic",
                sink_symbol=co_sym.qualname,
                sink_file=co_sym.file,
                sink_line=crit_line,
                call_path=tuple(fwd_path),
                hop_count=max(0, len(fwd_path) - 1),
                cwe_guess=cwe_guess,
                taint_proven=taint_proven,
                tainted_vars=tainted_vars,
                matched_literals=tuple(matched_lits),
                guards=tuple(guards),
                unguarded=not guards,
                score=round(final_score, 4),
                snippets=tuple(snippets),
                edges=tuple(edges_out),
            ))
            return True

        def _best_route_in_file(route_file: str, co_sym: SymbolNode) -> Any | None:
            rlist = routes_by_file.get(route_file) or []
            if not rlist:
                return None
            co_low = co_sym.name.lower()
            best_r = None
            best_sc = -1.0
            for rspec in rlist:
                rtxt = f"{rspec.method} {rspec.path} {rspec.handler}".lower()
                sc = 0.0
                if len(co_low) >= 4 and co_low in rtxt:
                    sc += 15.0
                for low, w, _k in lit_weights[:14]:
                    if low in rtxt:
                        sc += min(8.0, w * 0.65)
                if sc > best_sc:
                    best_sc = sc
                    best_r = rspec
            return best_r if best_sc > 0 else rlist[0]

        for co_idx, (co_score, co_sym, crit_line, matched_lits) in enumerate(top_co):
            # BFS upward from co_sym to collect entry points up to max_hops.
            candidates: list[tuple[float, str, SymbolNode, list[str]]] = []

            # Always consider 0-hop self-contained packet if co_sym is exported/route/handler
            # OR sits inside a large handler/security-surface file (e.g. websocket message switches).
            co_span = max(0, int(co_sym.end_line or co_sym.start_line or 1) - int(co_sym.start_line or 1))
            if (
                co_sym.id in route_handler_ids
                or co_sym.id in public_api_ids
                or co_sym.exported
                or co_sym.kind == "route"
                or _ENTRY_NAME_RE.match(co_sym.name)
                or (_HANDLER_FILE_RE.search(co_sym.file) and co_span >= 40)
            ):
                eb, ek = _entry_rank_bonus(co_sym, 0)
                candidates.append((co_score + eb, ek, co_sym, [co_sym.id]))
            # Also pair same-file exported/enclosing handler OR inner route/action handler
            # spanning ``crit_line`` (e.g. `socket.on("message", ...)` or `execute: async =>`
            # nested inside an outer factory/attach wrapper).
            inner_route: SymbolNode | None = None
            inner_span = 10**9
            for sf_sym in callables_by_file.get(co_sym.file, ()):
                if sf_sym.id == co_sym.id:
                    continue
                sf_start = int(sf_sym.start_line or 0)
                sf_end = int(sf_sym.end_line or 0)
                if sf_sym.kind == "route" and sf_start <= crit_line <= sf_end:
                    sp = sf_end - sf_start
                    if sp < inner_span:
                        inner_span = sp
                        inner_route = sf_sym
                if sf_start <= int(co_sym.start_line or 0) <= sf_end and sf_sym.id not in {c[2].id for c in candidates}:
                    eb, ek = _entry_rank_bonus(sf_sym, 1)
                    candidates.append((co_score + eb + 1.5, ek, sf_sym, [sf_sym.id, co_sym.id]))
            if inner_route is not None and inner_route.id not in {c[2].id for c in candidates}:
                eb, ek = _entry_rank_bonus(inner_route, 0)
                candidates.append((co_score + eb + 5.5, ek, inner_route, [inner_route.id]))

            queue: deque[tuple[str, list[str]]] = deque([(co_sym.id, [co_sym.id])])
            visited: set[str] = {co_sym.id}
            while queue:
                curr, rev_path = queue.popleft()
                hops = len(rev_path) - 1
                if hops >= self.max_hops:
                    continue
                for caller_id, _call_line in rev_edges.get(curr, ())[:24]:
                    if caller_id in visited:
                        continue
                    visited.add(caller_id)
                    caller_sym = self.graph.get_symbol(caller_id)
                    if caller_sym is None or caller_sym.kind == "external":
                        continue
                    fwd_path = list(reversed([*rev_path, caller_id]))
                    eb, ek = _entry_rank_bonus(caller_sym, hops + 1)
                    # Cross-file entry -> critical_operation chain gets a strong structural bonus.
                    # Direct 1-hop same-directory callers (e.g. `utils.ts -> httpSecurity.ts`)
                    # get a small locality boost over distant multi-hop leaf wrappers.
                    cross_bonus = 3.0 if caller_sym.file != co_sym.file else 1.2
                    if (
                        caller_sym.file != co_sym.file
                        and hops == 0
                        and Path(caller_sym.file).parent == Path(co_sym.file).parent
                    ):
                        cross_bonus += 2.2
                    candidates.append((co_score + eb + cross_bonus, ek, caller_sym, fwd_path))
                    if hops + 1 < self.max_hops and len(visited) < 80:
                        queue.append((caller_id, [*rev_path, caller_id]))

            # Always check relevance-ranked 1-hop + 2-hop reverse module importers
            # (not gated on `cross_direct < 3`), bridging DI/callback/controller/Go
            # cross-package edges even when utility helpers already have >=3 callers.
            co_exported_names = {
                s.name for s in callables_by_file.get(co_sym.file, ())
                if s.exported and len(s.name) >= 4
            }
            if len(co_sym.name) >= 4:
                co_exported_names.add(co_sym.name)
            if co_sym.parent_name and len(co_sym.parent_name) >= 4:
                co_exported_names.add(co_sym.parent_name)
            imp_candidates = [
                *((f, 1) for f in rev_file_imports.get(co_sym.file, ())[:12]),
                *((f, 2) for f in rev_file_imports_2hop.get(co_sym.file, ())[:8]),
            ]
            seen_cand_ids = {c[2].id for c in candidates}
            imp_ref_lines: dict[str, int] = {}
            for imp_file, imp_hops in imp_candidates:
                imp_fscore = file_query_score.get(imp_file, 0.0)
                if imp_hops == 2 and imp_fscore <= 0 and not _HANDLER_FILE_RE.search(imp_file):
                    continue
                imp_text, imp_lines, _ = self._load_file(imp_file)
                if not imp_lines:
                    continue
                best_imp: tuple[float, SymbolNode, int] | None = None
                for isym in callables_by_file.get(imp_file, ()):
                    if isym.id in visited or isym.id in seen_cand_ids:
                        continue
                    s0 = max(1, int(isym.start_line or 1))
                    e0 = min(len(imp_lines), max(s0, int(isym.end_line or s0)))
                    ibody = "\n".join(imp_lines[s0 - 1 : e0])
                    direct_call = bool(
                        len(co_sym.name) >= 4
                        and re.search(rf"\b{re.escape(co_sym.name)}\s*\(", ibody)
                    )
                    direct_ref = direct_call or (co_sym.name in ibody if len(co_sym.name) >= 4 else False)
                    any_ref = direct_ref or any(nm in ibody for nm in co_exported_names)
                    # Allow route/handler entrypoints in high-relevance 2-hop controller/route files
                    # (e.g. `account.route.ts -> account.controller.ts -> account.service.ts`).
                    route_bridge = (
                        imp_hops == 2
                        and (isym.id in route_handler_ids or isym.kind == "route" or isym.exported)
                        and imp_fscore >= 6.0
                    )
                    if not (any_ref or route_bridge):
                        continue
                    ref_ln = 0
                    if direct_call:
                        cm = re.search(rf"\b{re.escape(co_sym.name)}\s*\(", ibody)
                        if cm:
                            ref_ln = s0 + ibody.count("\n", 0, cm.start())
                    elif direct_ref:
                        pos = ibody.find(co_sym.name)
                        if pos >= 0:
                            ref_ln = s0 + ibody.count("\n", 0, pos)
                    elif any_ref:
                        for nm in sorted(co_exported_names):
                            pos = ibody.find(nm)
                            if pos >= 0:
                                ref_ln = s0 + ibody.count("\n", 0, pos)
                                break
                    eb, ek = _entry_rank_bonus(isym, imp_hops)
                    isc = (
                        eb
                        + (2.8 if direct_call else (1.8 if direct_ref else (1.0 if any_ref else 0.4)))
                        - (0.5 if imp_hops == 2 else 0.0)
                    )
                    if best_imp is None or isc > best_imp[0]:
                        best_imp = (isc, isym, ref_ln)
                if best_imp is not None:
                    isc, isym, ref_ln = best_imp
                    seen_cand_ids.add(isym.id)
                    if ref_ln > 0:
                        imp_ref_lines[isym.id] = ref_ln
                    ek = "route" if (isym.id in route_handler_ids or isym.kind == "route") else "import_caller"
                    candidates.append((co_score + isc + 0.5, ek, isym, [isym.id, co_sym.id]))
                    # Walk up to 2 hops inside `imp_file` to promote a public/root entrypoint
                    # that delegates to the matched internal helper (e.g. FastAPI dependency
                    # `user_api_key_auth` -> `_user_api_key_auth_builder` -> `handle_jwt`).
                    up_q: deque[tuple[str, list[str]]] = deque([(isym.id, [isym.id])])
                    up_seen: set[str] = {isym.id}
                    while up_q:
                        ucur, upath = up_q.popleft()
                        if len(upath) >= 3:
                            continue
                        for up_id, _uln in rev_edges.get(ucur, ())[:12]:
                            if up_id in up_seen:
                                continue
                            up_seen.add(up_id)
                            up_sym = self.graph.get_symbol(up_id)
                            if up_sym is None or up_sym.file != imp_file:
                                continue
                            full_up = list(reversed([*upath, up_id])) + [co_sym.id]
                            if up_id not in seen_cand_ids and not up_sym.name.startswith("_"):
                                seen_cand_ids.add(up_id)
                                ueb, uek = _entry_rank_bonus(up_sym, imp_hops + len(upath))
                                candidates.append((co_score + ueb + 3.5, uek, up_sym, full_up))
                            up_q.append((up_id, [*upath, up_id]))
                    # Also check the primary module-named public entrypoint in `imp_file`
                    # when `isym` is an internal helper (starts with `_` or has callers).
                    imp_stem = Path(imp_file).stem.lower()
                    if len(imp_stem) >= 5 and (isym.name.startswith("_") or rev_edges.get(isym.id)):
                        for m_sym in callables_by_file.get(imp_file, ()):
                            if m_sym.id not in seen_cand_ids and m_sym.name.lower() == imp_stem:
                                seen_cand_ids.add(m_sym.id)
                                meb, mek = _entry_rank_bonus(m_sym, imp_hops)
                                candidates.append((co_score + meb + 4.5, mek, m_sym, [m_sym.id, co_sym.id]))
                                break

            candidates.sort(key=lambda item: (-item[0], len(item[3]), item[2].file, item[2].start_line))
            # Preserve BOTH cross-file entrypoints AND strong same-file handlers so
            # monolithic handler files (e.g. websocket/HTTP routers) are never crowded out.
            ordered_cands: list[tuple[float, str, SymbolNode, list[str]]] = []
            if candidates:
                first = candidates[0]
                ordered_cands.append(first)
                first_is_cross = first[2].file != co_sym.file
                diverse_second = next(
                    (
                        c for c in candidates[1:]
                        if (c[2].file != co_sym.file) != first_is_cross
                        or c[2].file != first[2].file
                    ),
                    None,
                )
                if diverse_second is not None:
                    ordered_cands.append(diverse_second)
                same_file_fallback = next(
                    (
                        c for c in candidates[1:]
                        if c is not diverse_second
                        and c[2].file == co_sym.file
                        and first_is_cross
                        and (diverse_second is None or diverse_second[2].file != co_sym.file)
                    ),
                    None,
                )
                if same_file_fallback is not None:
                    ordered_cands.append(same_file_fallback)
                for c in candidates[1:]:
                    if c is not diverse_second and c is not same_file_fallback:
                        ordered_cands.append(c)

            emit_limit = (
                3
                if (
                    (co_span >= 80 and any(c[2].file == co_sym.file for c in ordered_cands))
                    or (co_idx < 12 and any(c[2].file != co_sym.file for c in ordered_cands))
                )
                else 2
            )
            emitted_for_co = 0
            for raw_score, ekind, entry_sym, fwd_path in ordered_cands:
                # Refine entry_line to the call-site ONLY inside large monolithic
                # handlers (`span >= 120`, e.g. websocket message switches) so small
                # route/server functions keep their clean declaration entry line.
                resolved_entry_line = int(entry_sym.start_line or 1)
                span = max(0, int(entry_sym.end_line or resolved_entry_line) - resolved_entry_line)
                if len(fwd_path) >= 2:
                    first_edge = self.graph.graph.get_edge_data(fwd_path[0], fwd_path[1]) or {}
                    edge_ln = int(first_edge.get("line", 0) or 0) or int(imp_ref_lines.get(entry_sym.id, 0) or 0)
                    if (
                        span >= 120
                        and edge_ln > resolved_entry_line
                        and edge_ln <= int(entry_sym.end_line or edge_ln)
                        and edge_ln - resolved_entry_line >= 30
                    ):
                        resolved_entry_line = edge_ln
                elif span >= 200 and entry_sym.file == co_sym.file:
                    # Inside a massive monolithic HTTP/command dispatcher (e.g. 400+ line
                    # `server-http.ts`), if the advisory names an explicit `/route/path`
                    # that appears inside `entry_sym` before `crit_line`, pin entry_line
                    # to that route branch check rather than the top of the 500-line function.
                    route_lits = [low for low, _w, k in lit_weights[:10] if k == "route_path"]
                    if route_lits:
                        _et, elines_ep, _ = self._load_file(entry_sym.file)
                        s_ep = max(1, resolved_entry_line)
                        e_ep = min(len(elines_ep), max(s_ep, min(crit_line, int(entry_sym.end_line or crit_line))))
                        for ln_ep in range(s_ep, e_ep + 1):
                            llow = elines_ep[ln_ep - 1].lower()
                            if any(rl in llow for rl in route_lits):
                                if ln_ep - resolved_entry_line >= 15:
                                    resolved_entry_line = ln_ep
                                break

                if not _emit_packet(
                    entry_sym=entry_sym,
                    resolved_entry_line=resolved_entry_line,
                    co_sym=co_sym,
                    crit_line=crit_line,
                    fwd_path=fwd_path,
                    ekind=ekind,
                    raw_score=raw_score,
                    matched_lits=matched_lits,
                ):
                    continue
                # Stage 3a: Cross-file route-registration promotion. When an Express/
                # Fastify/FastAPI/Gin route in another file (`account.route.ts`) binds
                # `entry_sym` (`account.controller.ts:resetPassword`), promote the exact
                # route registration line as a dedicated external entry point.
                ext_routes = [
                    r for r in route_by_handler_id.get(entry_sym.id, ())
                    if r.file and r.file != entry_sym.file
                ]
                if ext_routes:
                    best_r = max(
                        ext_routes,
                        key=lambda r: sum(
                            w for low, w, _k in lit_weights[:12]
                            if low in f"{r.path} {r.handler}".lower()
                        ),
                    )
                    rpk = (best_r.file, co_sym.file)
                    if route_promo_counts.get(rpk, 0) < 2:
                        if _emit_packet(
                            entry_sym=entry_sym,
                            resolved_entry_line=int(best_r.line or 1),
                            co_sym=co_sym,
                            crit_line=crit_line,
                            fwd_path=fwd_path,
                            ekind="route",
                            raw_score=raw_score + 2.5,
                            matched_lits=matched_lits,
                            entry_file_override=best_r.file,
                            entry_node_override=f"{best_r.file}:{best_r.method} {best_r.path}@{best_r.line}",
                            entry_label_override=f"{best_r.method} {best_r.path} ({best_r.file}:{best_r.line})",
                        ):
                            route_promo_counts[rpk] = route_promo_counts.get(rpk, 0) + 1
                emitted_for_co += 1
                if emitted_for_co >= emit_limit:
                    break

            # Also bridge route-only files (e.g. Express `account.route.ts` with 0 inline
            # functions) that import `co_sym.file` in 1-2 hops. For 2-hop imports, require
            # route-text affinity (`co_sym.name` or a query literal in the route path/handler)
            # and cap unverified route-only bridges per sink file so shared package barrels
            # never flood a utility sink with unrelated routes.
            for imp_file, imp_hops in imp_candidates[:10]:
                if callables_by_file.get(imp_file) or not routes_by_file.get(imp_file):
                    continue
                if route_only_sink_counts.get(co_sym.file, 0) >= 2:
                    continue
                rpk = (imp_file, co_sym.file)
                if route_promo_counts.get(rpk, 0) >= 2:
                    continue
                best_r = _best_route_in_file(imp_file, co_sym)
                if best_r is None:
                    continue
                rtxt = f"{best_r.path} {best_r.handler}".lower()
                route_matches_query = (
                    (len(co_sym.name) >= 4 and co_sym.name.lower() in rtxt)
                    or any(low in rtxt for low, _w, _k in lit_weights[:10])
                )
                if imp_hops >= 2 and not route_matches_query:
                    continue
                if imp_hops == 1 and file_query_score.get(imp_file, 0.0) <= 0 and not route_matches_query:
                    continue
                if _emit_packet(
                    entry_sym=co_sym,
                    resolved_entry_line=int(best_r.line or 1),
                    co_sym=co_sym,
                    crit_line=crit_line,
                    fwd_path=[co_sym.id],
                    ekind="route",
                    raw_score=co_score + 4.5 - 1.5 * imp_hops + (2.0 if route_matches_query else 0.0),
                    matched_lits=matched_lits,
                    entry_file_override=best_r.file,
                    entry_node_override=f"{best_r.file}:{best_r.method} {best_r.path}@{best_r.line}",
                    entry_label_override=f"{best_r.method} {best_r.path} ({best_r.file}:{best_r.line})",
                ):
                    route_promo_counts[rpk] = route_promo_counts.get(rpk, 0) + 1
                    route_only_sink_counts[co_sym.file] = route_only_sink_counts.get(co_sym.file, 0) + 1

        # Stage 3b: Forward-from-Top-Entrypoint slicing (1..2 hop forward calls).
        # Backward-only slicing misses cases where the entry/handler file ranks high
        # on the advisory query while its direct cross-file security/policy callee
        # (e.g. `webhook-handler.ts -> security.ts`, `message-handler.ts ->
        # node-connect-reconcile.ts`, `utils.ts -> httpSecurity.ts`) was cut off
        # from `top_co` by higher-frequency sibling files elsewhere in the monorepo.
        ep_pool_scored: list[tuple[float, SymbolNode]] = []
        for sym in all_callables:
            if sym.file not in active_files:
                continue
            if not (
                sym.id in route_handler_ids
                or sym.id in public_api_ids
                or sym.exported
                or sym.kind == "route"
                or _ENTRY_NAME_RE.match(sym.name)
                or _HANDLER_FILE_RE.search(sym.file)
            ):
                continue
            eb, _ek = _entry_rank_bonus(sym, 0)
            ep_sc = sym_base_scores.get(sym.id, 0.0) + eb + min(10.0, file_query_score.get(sym.file, 0.0) * 0.25)
            if ep_sc > 0:
                ep_pool_scored.append((ep_sc, sym))
        ep_pool_scored.sort(key=lambda item: (-item[0], item[1].file, item[1].start_line, item[1].id))
        top_ep_syms: list[tuple[float, SymbolNode]] = []
        ep_per_file: dict[str, int] = {}
        for ep_sc, esym in ep_pool_scored:
            if ep_per_file.get(esym.file, 0) >= 2:
                continue
            ep_per_file[esym.file] = ep_per_file.get(esym.file, 0) + 1
            top_ep_syms.append((ep_sc, esym))
            if len(top_ep_syms) >= 24:
                break
        # Also guarantee that monolithic route/handler dispatchers (`span >= 200`)
        # from files already appearing in Stage 3 high-scoring packets participate
        # in Stage 3b forward slicing so their direct security callees are never missed.
        existing_ep_ids = {esym.id for _sc, esym in top_ep_syms}
        stage3_handler_scores: dict[str, float] = {}
        for pkt in packets:
            if _HANDLER_FILE_RE.search(pkt.entry_file) and pkt.score > stage3_handler_scores.get(pkt.entry_file, 0.0):
                stage3_handler_scores[pkt.entry_file] = pkt.score
        for hf, hsc in sorted(stage3_handler_scores.items(), key=lambda it: (-it[1], it[0]))[:10]:
            mono_cands = [
                s for s in callables_by_file.get(hf, ())
                if max(0, int(s.end_line or s.start_line or 1) - int(s.start_line or 1)) >= 200
                and s.id not in existing_ep_ids
                and (s.exported or s.kind == "route" or s.id in route_handler_ids)
            ]
            if mono_cands:
                best_m = max(mono_cands, key=lambda s: (int(s.kind == "route"), int(s.exported), int(s.end_line or 0) - int(s.start_line or 0)))
                existing_ep_ids.add(best_m.id)
                top_ep_syms.append((hsc, best_m))

        for ep_sc, ep_sym in top_ep_syms:
            # For large monolithic dispatchers (`span >= 120`, e.g. WebSocket/HTTP
            # message switches) that enter `top_ep_syms`, ensure at least one
            # self-contained decision packet is emitted when backward `top_co`
            # did not already cover `ep_sym` directly.
            ep_span_self = max(0, int(ep_sym.end_line or ep_sym.start_line or 1) - int(ep_sym.start_line or 1))
            if ep_span_self >= 120 and ep_sym.id not in per_sym_co:
                _et_s, elines_s, _ = self._load_file(ep_sym.file)
                if elines_s:
                    cached_s = sym_best_crit.get(ep_sym.id)
                    if cached_s is not None:
                        cln_s, lsc_s, llits_s = cached_s
                    else:
                        self_pts = self._pinpoint_critical_lines(ep_sym, elines_s, lit_weights, max_points=2)
                        cln_s, lsc_s, llits_s = self_pts[0] if self_pts else (int(ep_sym.start_line or 1), 0.0, [])
                    _emit_packet(
                        entry_sym=ep_sym,
                        resolved_entry_line=int(ep_sym.start_line or 1),
                        co_sym=ep_sym,
                        crit_line=cln_s,
                        fwd_path=[ep_sym.id],
                        ekind="route" if (ep_sym.id in route_handler_ids or ep_sym.kind == "route") else "forward_entry",
                        raw_score=ep_sc * 0.90 + min(12.0, max(0.0, lsc_s) * 0.55),
                        matched_lits=list(dict.fromkeys([*llits_s, *sym_matched_lits.get(ep_sym.id, ())]))[:8],
                    )
            fq: deque[tuple[str, list[str]]] = deque([(ep_sym.id, [ep_sym.id])])
            fseen: set[str] = {ep_sym.id}
            fwd_cands: list[tuple[float, SymbolNode, int, list[str], list[str]]] = []
            while fq:
                cur_id, fpath = fq.popleft()
                hops = len(fpath) - 1
                if hops >= 2:
                    continue
                for callee_id, _cln in fwd_edges.get(cur_id, ()):
                    if callee_id in fseen:
                        continue
                    fseen.add(callee_id)
                    if len(fseen) > 140:
                        break
                    callee_sym = self.graph.get_symbol(callee_id)
                    if callee_sym is None or callee_sym.kind not in {"function", "method", "route"} or callee_sym.language == "external":
                        continue
                    next_path = [*fpath, callee_id]
                    if callee_sym.file != ep_sym.file:
                        _ct, clines, _csha = self._load_file(callee_sym.file)
                        if clines:
                            cs = max(1, int(callee_sym.start_line or 1))
                            ce = min(len(clines), max(cs, int(callee_sym.end_line or cs)))
                            cbody = "\n".join(clines[cs - 1 : ce])
                            sec_hits = len(_STRICT_SECURITY_OP_RE.findall(cbody[:16000]))
                            cbase = sym_base_scores.get(callee_sym.id, 0.0)
                            if cbase > 0 or sec_hits >= 2 or _HANDLER_FILE_RE.search(callee_sym.file):
                                cached_pt = sym_best_crit.get(callee_sym.id)
                                if cached_pt is not None:
                                    c_pts = [cached_pt]
                                else:
                                    c_pts = self._pinpoint_critical_lines(callee_sym, clines, lit_weights, max_points=2)
                                for idx_c, (cln_pt, lsc_pt, llits_pt) in enumerate(c_pts[:2]):
                                    m_lits = list(dict.fromkeys([
                                        *llits_pt,
                                        *sym_matched_lits.get(callee_sym.id, ()),
                                        *sym_matched_lits.get(ep_sym.id, ()),
                                    ]))[:8]
                                    callee_ident_low = f"{callee_sym.file} {callee_sym.name}".lower()
                                    callee_q_hits = sum(
                                        1 for pt in priority_terms[:16]
                                        if len(pt) >= 4 and pt in callee_ident_low
                                    )
                                    ep_is_mono_disp = (
                                        max(0, int(ep_sym.end_line or ep_sym.start_line or 1) - int(ep_sym.start_line or 1)) >= 200
                                    )
                                    callee_q_bonus = min(10.0, callee_q_hits * 3.0) if ep_is_mono_disp else 0.0
                                    sc_fwd = (
                                        max(ep_sc * 0.85, cbase + 0.35 * ep_sc)
                                        + min(5.0, sec_hits * 0.5)
                                        + callee_q_bonus
                                        + min(14.0, max(0.0, lsc_pt) * 0.55)
                                        + (3.5 if hops == 0 else 1.5)
                                        - idx_c * 0.4
                                    )
                                    fwd_cands.append((sc_fwd, callee_sym, cln_pt, next_path, m_lits))
                    if hops + 1 < 2 and len(fseen) < 96:
                        fq.append((callee_id, next_path))
            fwd_cands.sort(key=lambda item: (-item[0], len(item[3]), item[1].file, item[2]))
            emitted_fwd = 0
            ep_span_cap = max(0, int(ep_sym.end_line or ep_sym.start_line or 1) - int(ep_sym.start_line or 1))
            fwd_emit_cap = 5 if ep_span_cap >= 200 else 2
            seen_fwd_files: set[str] = set()
            for sc_fwd, callee_sym, cln_pt, next_path, m_lits in fwd_cands:
                if callee_sym.file in seen_fwd_files:
                    continue
                resolved_ep_ln = int(ep_sym.start_line or 1)
                ep_span = max(0, int(ep_sym.end_line or resolved_ep_ln) - resolved_ep_ln)
                if len(next_path) >= 2 and ep_span >= 120:
                    fe = self.graph.graph.get_edge_data(next_path[0], next_path[1]) or {}
                    eln = int(fe.get("line", 0) or 0)
                    if resolved_ep_ln + 30 <= eln <= int(ep_sym.end_line or eln):
                        resolved_ep_ln = eln
                if _emit_packet(
                    entry_sym=ep_sym,
                    resolved_entry_line=resolved_ep_ln,
                    co_sym=callee_sym,
                    crit_line=cln_pt,
                    fwd_path=next_path,
                    ekind="route" if (ep_sym.id in route_handler_ids or ep_sym.kind == "route") else "forward_entry",
                    raw_score=sc_fwd,
                    matched_lits=m_lits,
                ):
                    seen_fwd_files.add(callee_sym.file)
                    emitted_fwd += 1
                    if emitted_fwd >= fwd_emit_cap:
                        break

        # Stage 3c: Bidirectional Meet-in-the-Middle & CHA Polymorphic Bridge.
        # Among the highest-scoring active files, bridge unpaired (ep_file, co_file)
        # tuples that are connected by:
        #   (1) a 1..4 hop interprocedural call path in `fwd_edges`,
        #   (2) a 1..3 hop module/workspace/Go-package import path in `fwd_file_imports`, or
        #   (3) same-subsystem CHA polymorphic method dispatch (`ep_file` calls
        #       `.methodName(` where `co_file` defines `methodName`).
        file_best_pkt_score: dict[str, float] = {}
        file_best_ep_sym: dict[str, tuple[float, SymbolNode]] = {}
        file_best_co_sym: dict[str, tuple[float, SymbolNode, int, list[str]]] = {}
        existing_file_pairs: set[tuple[str, str]] = set()
        for pkt in packets:
            existing_file_pairs.add((pkt.entry_file, pkt.sink_file))
            if pkt.score > file_best_pkt_score.get(pkt.entry_file, -1.0):
                file_best_pkt_score[pkt.entry_file] = pkt.score
            if pkt.score > file_best_pkt_score.get(pkt.sink_file, -1.0):
                file_best_pkt_score[pkt.sink_file] = pkt.score
            enode = self.graph.get_symbol(pkt.entry_node)
            if enode is not None and pkt.score > file_best_ep_sym.get(enode.file, (-1.0, enode))[0]:
                file_best_ep_sym[enode.file] = (pkt.score, enode)
        for comb_sc, csym, cln, mlits in top_co:
            if comb_sc > file_best_co_sym.get(csym.file, (-1.0, csym, cln, mlits))[0]:
                file_best_co_sym[csym.file] = (comb_sc, csym, cln, mlits)
        for ep_sc, esym in ep_pool_scored[:60]:
            if ep_sc > file_best_ep_sym.get(esym.file, (-1.0, esym))[0]:
                file_best_ep_sym[esym.file] = (ep_sc, esym)

        # Include route-only active files (e.g. Express `account.route.ts`) in the candidate pool.
        active_file_rank: list[tuple[float, str]] = []
        cand_file_set = set(file_best_pkt_score) | set(file_best_co_sym) | {
            rf for rf in routes_by_file if file_query_score.get(rf, 0.0) > 0
        }
        for rel_f in cand_file_set:
            fsc = max(file_best_pkt_score.get(rel_f, 0.0), file_query_score.get(rel_f, 0.0) * 1.35)
            if fsc > 0:
                active_file_rank.append((fsc, rel_f))
        active_file_rank.sort(key=lambda item: (-item[0], item[1]))
        top_bridge_files = [rf for _sc, rf in active_file_rank[:28]]

        def _is_barrel_file(rel_path: str) -> bool:
            stem = Path(rel_path).stem.lower()
            return stem in {"index", "__init__", "mod"}

        def _bfs_file_imp(src_f: str, dst_f: str, max_h: int = 3) -> int:
            # Barrel-transparent 0-1 BFS: traversing an `index.ts`/`__init__.py`
            # re-export barrel does not add a semantic layer hop (up to 4 raw edges).
            q_f: deque[tuple[str, int, int]] = deque([(src_f, 0, 0)])
            best_cost: dict[str, int] = {src_f: 0}
            while q_f:
                cf, sem_h, raw_h = q_f.popleft()
                if sem_h > max_h or raw_h >= 4:
                    continue
                for nf in fwd_file_imports.get(cf, ())[:28]:
                    step_cost = 0 if (_is_barrel_file(nf) and nf != dst_f) else 1
                    nxt_sem = sem_h + step_cost
                    if nf == dst_f:
                        return max(1, nxt_sem)
                    if nxt_sem <= max_h and nxt_sem < best_cost.get(nf, 99) and len(best_cost) < 120:
                        best_cost[nf] = nxt_sem
                        if step_cost == 0:
                            q_f.appendleft((nf, nxt_sem, raw_h + 1))
                        else:
                            q_f.append((nf, nxt_sem, raw_h + 1))
            return -1

        def _bfs_sym_fwd(ep_ids: Sequence[str], co_id_set: set[str], max_h: int = 4) -> list[str] | None:
            q_s: deque[tuple[str, list[str]]] = deque([(eid, [eid]) for eid in ep_ids[:24]])
            seen_s: set[str] = set(ep_ids[:24])
            max_seen = 480 if max_h >= 5 else 360
            while q_s:
                cid, cpath = q_s.popleft()
                if len(cpath) - 1 >= max_h:
                    continue
                for nid, _ln in fwd_edges.get(cid, ()):
                    if nid in co_id_set:
                        return [*cpath, nid]
                    if nid not in seen_s and len(seen_s) < max_seen:
                        seen_s.add(nid)
                        q_s.append((nid, [*cpath, nid]))
            return None

        # Monolithic handler self-loop preservation: if a top-ranked handler/route file
        # contains a large monolithic dispatcher (`span >= 200`, e.g. WebSocket/HTTP
        # message switch) whose self-loop is absent or severely under-scored relative
        # to its cross-file packets, emit one self-contained decision packet so
        # internal auth/state-machine bugs are never crowded out of top_n.
        best_self_score: dict[str, float] = {}
        for pkt in packets:
            if pkt.entry_file == pkt.sink_file and pkt.score > best_self_score.get(pkt.entry_file, 0.0):
                best_self_score[pkt.entry_file] = pkt.score
        for mono_f in top_bridge_files[:28]:
            if not _HANDLER_FILE_RE.search(mono_f):
                continue
            mono_best_sc = file_best_pkt_score.get(mono_f, 0.0)
            if mono_best_sc <= 0 or best_self_score.get(mono_f, 0.0) >= mono_best_sc * 0.88:
                continue
            mono_syms = [
                s for s in callables_by_file.get(mono_f, ())
                if max(0, int(s.end_line or s.start_line or 1) - int(s.start_line or 1)) >= 200
                and (s.id in route_handler_ids or s.kind == "route" or s.exported)
            ]
            if not mono_syms:
                continue
            mono_sym = max(
                mono_syms,
                key=lambda s: (
                    1 if (s.kind == "route" or s.id in route_handler_ids) else 0,
                    sym_base_scores.get(s.id, 0.0),
                    int(s.end_line or 0) - int(s.start_line or 0),
                ),
            )
            _mt, mlines, _msha = self._load_file(mono_f)
            if not mlines:
                continue
            cached_m = sym_best_crit.get(mono_sym.id)
            if cached_m is not None:
                m_cln, _m_lsc, m_lits = cached_m
            else:
                m_pts = self._pinpoint_critical_lines(mono_sym, mlines, lit_weights, max_points=2)
                m_cln, _m_lsc, m_lits = m_pts[0] if m_pts else (int(mono_sym.start_line or 1), 0.0, [])
            target_sc = round(max(0.0, mono_best_sc - 0.5), 4)
            emitted_mono = _emit_packet(
                entry_sym=mono_sym,
                resolved_entry_line=int(mono_sym.start_line or 1),
                co_sym=mono_sym,
                crit_line=m_cln,
                fwd_path=[mono_sym.id],
                ekind="route" if (mono_sym.id in route_handler_ids or mono_sym.kind == "route") else "public_api",
                raw_score=target_sc,
                matched_lits=list(dict.fromkeys([*m_lits, *sym_matched_lits.get(mono_sym.id, ())]))[:8],
            )
            if emitted_mono:
                existing_file_pairs.add((mono_f, mono_f))
            else:
                # If the same (mono_f, mono_ln, mono_f, m_cln) was already emitted
                # at a lower backward score, lift that packet's score directly.
                best_idx = -1
                best_ex_sc = -1.0
                for pi, epkt in enumerate(packets):
                    if epkt.entry_file == mono_f and epkt.sink_file == mono_f and epkt.score > best_ex_sc:
                        best_ex_sc = epkt.score
                        best_idx = pi
                if best_idx >= 0 and packets[best_idx].score < target_sc:
                    packets[best_idx] = replace(packets[best_idx], score=target_sc)

        bridge_emitted = 0
        mitm_import_emitted = 0
        top_sink_bridge_set = set(top_bridge_files[:6])
        bridge_cands: list[tuple[int, float, str, str, SymbolNode | None, int, SymbolNode, int, list[str], str, Any | None]] = []
        for ep_f in top_bridge_files[:28]:
            ep_has_routes_only = (not callables_by_file.get(ep_f)) and bool(routes_by_file.get(ep_f))
            ep_entry = file_best_ep_sym.get(ep_f)
            if ep_entry is None and not ep_has_routes_only:
                continue
            ep_low = ep_f.lower()
            ep_is_surface = bool(_HANDLER_FILE_RE.search(ep_f) or "/cli/" in ep_low)
            ep_surface_bonus = (
                4.0
                if any(seg in ep_low for seg in ("/cli/", "/routes/", "/controllers/", "/handlers/", "/gateway/", "/server/"))
                else 0.0
            )
            ep_ids_in_f = [
                s.id for s in sorted(
                    callables_by_file.get(ep_f, ()),
                    key=lambda sym: (-sym_base_scores.get(sym.id, 0.0), sym.start_line),
                )[:24]
            ]
            ep_text_f, ep_lines_f, _ = self._load_file(ep_f)
            ep_called_methods: set[str] = set()
            if ep_text_f and _HANDLER_FILE_RE.search(ep_f):
                ep_called_methods = {
                    m.group(1) for m in _METHOD_CALL_RE.finditer(ep_text_f[:40000])
                    if m.group(1) not in _COMMON_STDLIB_METHODS
                }
            for co_f in top_bridge_files[:20]:
                if ep_f == co_f or (ep_f, co_f) in existing_file_pairs:
                    continue
                co_entry = file_best_co_sym.get(co_f)
                if co_entry is None:
                    continue
                co_comb_sc, co_sym_b, co_ln_b, _co_lits_b = co_entry
                co_syms_f = callables_by_file.get(co_f, ())
                co_id_set = {s.id for s in co_syms_f}

                sym_max_h = 5 if (ep_is_surface and co_f in top_sink_bridge_set) else 4
                sym_path = _bfs_sym_fwd(ep_ids_in_f, co_id_set, max_h=sym_max_h) if ep_ids_in_f and co_id_set else None
                if sym_path is not None:
                    ep_node = self.graph.get_symbol(sym_path[0])
                    co_node = self.graph.get_symbol(sym_path[-1]) or co_sym_b
                    if ep_node is not None:
                        c_pt = sym_best_crit.get(co_node.id)
                        use_cln = c_pt[0] if c_pt is not None else co_ln_b
                        sc_b = (
                            0.50 * file_best_pkt_score.get(ep_f, file_query_score.get(ep_f, 0.0))
                            + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                            + 12.0 + ep_surface_bonus - 0.6 * (len(sym_path) - 1)
                        )
                        bridge_cands.append((0, sc_b, ep_f, co_f, ep_node, int(ep_node.start_line or 1), co_node, use_cln, sym_path, "mitm_call", None))
                        continue

                # Bridge 2: Same-subsystem CHA polymorphic method dispatch (`ep_f` invokes
                # `.methodName(` matching a method/function defined on `co_f`). Evaluated
                # BEFORE generic import bridges so OOP interface dispatch is never starved.
                if (
                    ep_called_methods
                    and ep_entry is not None
                    and _same_subsystem_prefix(ep_f, co_f)
                ):
                    matched_co: SymbolNode | None = None
                    if co_sym_b.name in ep_called_methods:
                        matched_co = co_sym_b
                    else:
                        for cs_cand in sorted(
                            co_syms_f,
                            key=lambda s: (-sym_base_scores.get(s.id, 0.0), s.start_line),
                        ):
                            if cs_cand.name in ep_called_methods:
                                matched_co = cs_cand
                                break
                    if matched_co is not None:
                        caller_ep = ep_entry[1]
                        call_re_m = re.compile(rf"\.{re.escape(matched_co.name)}\s*\(")
                        for es_cand in callables_by_file.get(ep_f, ()):
                            es0 = max(1, int(es_cand.start_line or 1))
                            ee0 = min(len(ep_lines_f), max(es0, int(es_cand.end_line or es0)))
                            if call_re_m.search("\n".join(ep_lines_f[es0 - 1 : ee0])):
                                caller_ep = es_cand
                                break
                        c_pt = sym_best_crit.get(matched_co.id)
                        use_cln = c_pt[0] if c_pt is not None else co_ln_b
                        sc_b = (
                            0.50 * file_best_pkt_score.get(ep_f, file_query_score.get(ep_f, 0.0))
                            + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                            + 11.0
                        )
                        bridge_cands.append((0, sc_b, ep_f, co_f, caller_ep, int(caller_ep.start_line or 1), matched_co, use_cln, [caller_ep.id, matched_co.id], "cha_dispatch", None))
                        continue

                imp_h = _bfs_file_imp(ep_f, co_f, max_h=3)
                if imp_h > 0:
                    if ep_has_routes_only:
                        br = _best_route_in_file(ep_f, co_sym_b)
                        if br is not None:
                            rtxt_b = f"{br.path} {br.handler}".lower()
                            rmatch_b = (
                                (len(co_sym_b.name) >= 4 and co_sym_b.name.lower() in rtxt_b)
                                or any(low in rtxt_b for low, _w, _k in lit_weights[:10])
                            )
                            if imp_h >= 2 and not rmatch_b:
                                continue
                            sc_b = (
                                max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                                - 1.5 - 0.5 * imp_h + (3.0 if rmatch_b else 0.0)
                            )
                            bridge_cands.append((1, sc_b, ep_f, co_f, None, int(br.line or 1), co_sym_b, co_ln_b, [co_sym_b.id], "route", br))
                            continue
                    elif ep_entry is not None and (
                        imp_h <= 2 or (imp_h == 3 and ep_is_surface and co_f in top_sink_bridge_set)
                    ):
                        ep_node = ep_entry[1]
                        sc_b = (
                            0.46 * file_best_pkt_score.get(ep_f, file_query_score.get(ep_f, 0.0))
                            + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                            + 2.0 + ep_surface_bonus - 0.7 * imp_h
                        )
                        bridge_cands.append((1, sc_b, ep_f, co_f, ep_node, int(ep_node.start_line or 1), co_sym_b, co_ln_b, [ep_node.id, co_sym_b.id], "mitm_import", None))
                        continue

        bridge_cands.sort(key=lambda item: (item[0], -item[1], item[2], item[3]))
        emitted_mitm_call_edges: list[tuple[str, str, SymbolNode, int, float]] = []
        for _pri, sc_b, ep_f, co_f, ep_node, ep_ln, co_node, co_ln, bpath, bkind, br_spec in bridge_cands:
            if (ep_f, co_f) in existing_file_pairs:
                continue
            if bkind == "mitm_import" and mitm_import_emitted >= 4:
                continue
            if br_spec is not None and route_only_sink_counts.get(co_f, 0) >= 2:
                continue
            b_lits = list(dict.fromkeys([
                *sym_matched_lits.get(co_node.id, ()),
                *(sym_matched_lits.get(ep_node.id, ()) if ep_node is not None else ()),
            ]))[:8]
            if br_spec is not None:
                ok = _emit_packet(
                    entry_sym=co_node,
                    resolved_entry_line=ep_ln,
                    co_sym=co_node,
                    crit_line=co_ln,
                    fwd_path=bpath,
                    ekind="route",
                    raw_score=sc_b,
                    matched_lits=b_lits,
                    entry_file_override=br_spec.file,
                    entry_node_override=f"{br_spec.file}:{br_spec.method} {br_spec.path}@{br_spec.line}",
                    entry_label_override=f"{br_spec.method} {br_spec.path} ({br_spec.file}:{br_spec.line})",
                )
                if ok:
                    route_only_sink_counts[co_f] = route_only_sink_counts.get(co_f, 0) + 1
            elif ep_node is not None:
                ok = _emit_packet(
                    entry_sym=ep_node,
                    resolved_entry_line=ep_ln,
                    co_sym=co_node,
                    crit_line=co_ln,
                    fwd_path=bpath,
                    ekind=bkind,
                    raw_score=sc_b,
                    matched_lits=b_lits,
                )
            else:
                ok = False
            if ok:
                existing_file_pairs.add((ep_f, co_f))
                if bkind == "mitm_call" and ep_node is not None:
                    emitted_mitm_call_edges.append((ep_f, co_f, ep_node, ep_ln, sc_b))
                if bkind == "mitm_import":
                    mitm_import_emitted += 1
                bridge_emitted += 1
                if bridge_emitted >= 8:
                    break

        # Transitive Clean-Architecture / DI layer composition: if Stage 3c proved
        # `A -> B` (`mitm_call`) from an external handler/controller/CLI surface `A`,
        # and `B` imports a top-5 sink file `C` within 2 module hops (e.g. Go
        # `handler -> service -> client` across an interface package), emit `A -> C`.
        transitive_emitted = 0
        for ep_f, mid_f, ep_node, ep_ln, sc_ab in emitted_mitm_call_edges:
            if transitive_emitted >= 3:
                break
            ep_low_t = ep_f.lower()
            if not (
                _HANDLER_FILE_RE.search(ep_f)
                or any(seg in ep_low_t for seg in ("/cli/", "/handler/", "/controller/", "/routes/"))
            ):
                continue
            for co_f in top_bridge_files[:5]:
                if co_f in {ep_f, mid_f} or (ep_f, co_f) in existing_file_pairs:
                    continue
                co_entry_t = file_best_co_sym.get(co_f)
                if co_entry_t is None:
                    continue
                if _bfs_file_imp(mid_f, co_f, max_h=2) <= 0:
                    continue
                co_comb_t, co_sym_t, co_ln_t, _co_lits_t = co_entry_t
                sc_t = max(
                    0.46 * max(file_best_pkt_score.get(ep_f, 0.0), file_query_score.get(ep_f, 0.0), sc_ab)
                    + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_t)
                    + 4.0,
                    max(file_best_pkt_score.get(co_f, 0.0), co_comb_t) - 1.5,
                )
                t_lits = list(dict.fromkeys([
                    *sym_matched_lits.get(co_sym_t.id, ()),
                    *sym_matched_lits.get(ep_node.id, ()),
                ]))[:8]
                if _emit_packet(
                    entry_sym=ep_node,
                    resolved_entry_line=ep_ln,
                    co_sym=co_sym_t,
                    crit_line=co_ln_t,
                    fwd_path=[ep_node.id, co_sym_t.id],
                    ekind="mitm_transitive",
                    raw_score=sc_t,
                    matched_lits=t_lits,
                ):
                    existing_file_pairs.add((ep_f, co_f))
                    transitive_emitted += 1
                    break

        # Same-package direct exported caller preservation for Top-5 security-helper
        # modules (e.g. `packages/components/src/utils.ts:crawl -> httpSecurity.ts:secureFetch`),
        # ensuring co-located package entrypoints are not starved by distant callers.
        same_pkg_emitted = 0
        for co_f in top_bridge_files[:5]:
            if same_pkg_emitted >= 2:
                break
            if not _SECURITY_HELPER_FILE_RE.search(co_f):
                continue
            co_parent = str(Path(co_f).parent).replace("\\", "/")
            if any(
                ep_x != co_f and str(Path(ep_x).parent).replace("\\", "/") == co_parent
                for ep_x, sf_x in existing_file_pairs
                if sf_x == co_f
            ):
                continue
            co_syms_f = callables_by_file.get(co_f, ())
            co_entry_sp = file_best_co_sym.get(co_f)
            if not co_syms_f or co_entry_sp is None:
                continue
            co_comb_sp, _co_sym_sp, _co_ln_sp, _ = co_entry_sp
            direct_same_pkg: list[tuple[int, float, float, SymbolNode, SymbolNode, int]] = []
            for cs_sp in co_syms_f:
                for caller_id, _cln in rev_edges.get(cs_sp.id, ()):
                    caller_sym = self.graph.get_symbol(caller_id)
                    if (
                        caller_sym is None
                        or caller_sym.file == co_f
                        or caller_sym.language == "external"
                        or caller_sym.kind not in {"function", "method", "route"}
                        or (caller_sym.file, co_f) in existing_file_pairs
                    ):
                        continue
                    if str(Path(caller_sym.file).parent).replace("\\", "/") != co_parent:
                        continue
                    if not (caller_sym.exported or caller_sym.id in public_api_ids or _ENTRY_NAME_RE.match(caller_sym.name)):
                        continue
                    c_pt = sym_best_crit.get(cs_sp.id)
                    use_cln = c_pt[0] if c_pt is not None else int(cs_sp.start_line or 1)
                    rank_sc = (
                        sym_base_scores.get(cs_sp.id, 0.0)
                        + sym_base_scores.get(caller_sym.id, 0.0) * 0.5
                        + (3.0 if caller_sym.exported else 0.0)
                    )
                    direct_same_pkg.append((
                        1 if _HANDLER_FILE_RE.search(caller_sym.file) else 0,
                        file_query_score.get(caller_sym.file, 0.0),
                        rank_sc,
                        caller_sym,
                        cs_sp,
                        use_cln,
                    ))
            if not direct_same_pkg:
                continue
            direct_same_pkg.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3].file, item[3].start_line, item[4].start_line))
            _ih, _fq, _rsc, best_caller, best_callee, best_cln = direct_same_pkg[0]
            sp_sc = max(file_best_pkt_score.get(co_f, 0.0), co_comb_sp) - 3.0
            sp_lits = list(dict.fromkeys([
                *sym_matched_lits.get(best_callee.id, ()),
                *sym_matched_lits.get(best_caller.id, ()),
            ]))[:8]
            if _emit_packet(
                entry_sym=best_caller,
                resolved_entry_line=int(best_caller.start_line or 1),
                co_sym=best_callee,
                crit_line=best_cln,
                fwd_path=[best_caller.id, best_callee.id],
                ekind="same_pkg_caller",
                raw_score=sp_sc,
                matched_lits=sp_lits,
            ):
                existing_file_pairs.add((best_caller.file, co_f))
                same_pkg_emitted += 1

        # PDG Data-Producer Reverse Call-Dependence Bridge: for the top-ranked
        # handler/gateway files `dst_f`, walk up to 3 forward call hops to find
        # query-relevant data-store/config-loader files `src_f` (`dst -> ... -> src`)
        # whose persistent/config state flows into `dst_f`; emit `(src_f -> dst_f)`.
        data_prod_emitted = 0
        for dst_f in top_bridge_files[:5]:
            if data_prod_emitted >= 2:
                break
            if (
                dst_f not in file_best_pkt_score
                or not _HANDLER_FILE_RE.search(dst_f)
                or _DATA_PRODUCER_FILE_RE.search(dst_f)
            ):
                continue
            dst_entry = file_best_co_sym.get(dst_f)
            if dst_entry is None:
                continue
            dst_ids = [
                s.id for s in sorted(
                    callables_by_file.get(dst_f, ()),
                    key=lambda sym: (-sym_base_scores.get(sym.id, 0.0), sym.start_line),
                )[:48]
            ]
            if not dst_ids:
                continue
            # Single bounded 3-hop forward BFS from `dst_f` to locate reachable
            # query-relevant data-producer files.
            q_dp: deque[tuple[str, list[str]]] = deque([(eid, [eid]) for eid in dst_ids])
            seen_dp: set[str] = set(dst_ids)
            best_dp_by_file: dict[str, tuple[float, SymbolNode, list[str]]] = {}
            while q_dp:
                cid, cpath = q_dp.popleft()
                if len(cpath) - 1 >= 3:
                    continue
                for nid, _ln in fwd_edges.get(cid, ()):
                    if nid in seen_dp:
                        continue
                    seen_dp.add(nid)
                    if len(seen_dp) > 520:
                        break
                    nsym = self.graph.get_symbol(nid)
                    if nsym is None or nsym.language == "external" or nsym.kind not in {"function", "method", "route"}:
                        continue
                    npath = [*cpath, nid]
                    nf = nsym.file
                    if (
                        nf != dst_f
                        and (nf, dst_f) not in existing_file_pairs
                        and _DATA_PRODUCER_FILE_RE.search(nf)
                        and not _UTIL_WRAPPER_FILE_RE.search(nf)
                    ):
                        fq_sc = max(file_best_pkt_score.get(nf, 0.0), file_query_score.get(nf, 0.0) * 1.5)
                        if fq_sc > 0:
                            cand_rank = fq_sc + sym_base_scores.get(nid, 0.0) - 2.0 * (len(npath) - 1)
                            prev = best_dp_by_file.get(nf)
                            if prev is None or cand_rank > prev[0]:
                                best_dp_by_file[nf] = (cand_rank, nsym, npath)
                    if len(npath) - 1 < 3:
                        q_dp.append((nid, npath))
            if not best_dp_by_file:
                continue
            ranked_dp = sorted(best_dp_by_file.items(), key=lambda it: (-it[1][0], it[0]))
            src_f, (_cr, src_node, rev_call_path) = ranked_dp[0]
            dst_comb, dst_sym_best, dst_ln_best, _ = dst_entry
            dp_sc = max(
                0.48 * max(file_best_pkt_score.get(src_f, 0.0), file_query_score.get(src_f, 0.0) * 1.5)
                + 0.50 * max(file_best_pkt_score[dst_f], dst_comb)
                + 2.0,
                file_best_pkt_score[dst_f] - 4.0,
            )
            dp_lits = list(dict.fromkeys([
                *sym_matched_lits.get(src_node.id, ()),
                *sym_matched_lits.get(dst_sym_best.id, ()),
            ]))[:8]
            if _emit_packet(
                entry_sym=src_node,
                resolved_entry_line=int(src_node.start_line or 1),
                co_sym=dst_sym_best,
                crit_line=dst_ln_best,
                fwd_path=list(reversed(rev_call_path)),
                ekind="data_producer_call",
                raw_score=dp_sc,
                matched_lits=dp_lits,
            ):
                existing_file_pairs.add((src_f, dst_f))
                data_prod_emitted += 1

        packets.sort(
            key=lambda p: (
                -p.score,
                p.hop_count,
                p.entry_file,
                p.entry_line,
                p.sink_file,
                p.sink_line,
            )
        )
        # Keep strict subsystem diversity (<=4 per same-file pair so multi-function
        # monolithic handlers keep sibling functions intact, <=3 per cross-file pair,
        # and <=7 per sink_file with at most 4 self-loops so cross-file pairs always
        # retain dedicated slots).
        # When a file contains 2+ co-equal same-file handlers (second distinct
        # symbol scores >=75% of the top symbol), cap each symbol at 2 same-file
        # slots so one handler cannot monopolize 3 of 4 file slots and starve its sibling.
        same_file_sym_best: dict[str, dict[tuple[str, str], float]] = {}
        for pkt in packets:
            if pkt.entry_file == pkt.sink_file and pkt.hop_count == 0:
                spk_i = (pkt.entry_node, pkt.sink_symbol)
                fmap = same_file_sym_best.setdefault(pkt.sink_file, {})
                if pkt.score > fmap.get(spk_i, -1.0):
                    fmap[spk_i] = pkt.score
        multi_handler_files: set[str] = set()
        for sf_k, fmap in same_file_sym_best.items():
            if len(fmap) >= 2:
                top_two = sorted(fmap.values(), reverse=True)[:2]
                if top_two[0] > 0 and top_two[1] >= top_two[0] * 0.75:
                    multi_handler_files.add(sf_k)

        diverse: list[BusinessLogicPacket] = []
        sink_file_counts: dict[str, int] = {}
        same_file_sink_counts: dict[str, int] = {}
        same_file_sink_locs: set[tuple[str, int]] = set()
        pair_counts: dict[tuple[str, str], int] = {}
        sym_pair_counts: dict[tuple[str, str], int] = {}
        overflow: list[BusinessLogicPacket] = []
        for pkt in packets:
            pk = (pkt.entry_file, pkt.sink_file)
            is_same_file = pkt.entry_file == pkt.sink_file
            spk = (pkt.entry_node, pkt.sink_symbol)
            spk_cap = (
                2
                if (pkt.hop_count == 0 and is_same_file and pkt.sink_file in multi_handler_files)
                else (3 if (pkt.hop_count == 0 and is_same_file) else 2)
            )
            pair_cap = 4 if is_same_file else 3
            sf_loc = (pkt.sink_file, pkt.sink_line)
            if (
                sink_file_counts.get(pkt.sink_file, 0) < 10
                and (not is_same_file or same_file_sink_counts.get(pkt.sink_file, 0) < 4)
                and (not is_same_file or sf_loc not in same_file_sink_locs)
                and pair_counts.get(pk, 0) < pair_cap
                and sym_pair_counts.get(spk, 0) < spk_cap
            ):
                sink_file_counts[pkt.sink_file] = sink_file_counts.get(pkt.sink_file, 0) + 1
                if is_same_file:
                    same_file_sink_counts[pkt.sink_file] = same_file_sink_counts.get(pkt.sink_file, 0) + 1
                    same_file_sink_locs.add(sf_loc)
                pair_counts[pk] = pair_counts.get(pk, 0) + 1
                sym_pair_counts[spk] = sym_pair_counts.get(spk, 0) + 1
                diverse.append(pkt)
            else:
                overflow.append(pkt)
        packets = diverse + overflow
        if top_n is not None:
            packets = packets[: max(0, int(top_n))]
        return BusinessLogicReport(
            root=str(self.root),
            packets=tuple(packets[:_MAX_PACKETS]),
            symbols_scored=symbols_scored,
            critical_candidates=len(top_co),
        )


def analyze_business_logic(
    root: str | Path,
    *,
    graph: MultiLangProgramGraph | None = None,
    query_text: str = "",
    max_hops: int = 4,
    top_n: int | None = 28,
) -> BusinessLogicReport:
    """Convenience wrapper matching ``slice_repository`` and ``analyze_auth_matrix``."""
    from vulnagent.research.program_graph import build_program_graph

    resolved = (
        graph
        if graph is not None
        else build_program_graph(root, prioritize_core=True, query_text=query_text)
    )
    return BusinessLogicSliceAnalyzer(
        resolved, query_text=query_text, max_hops=max_hops
    ).analyze(top_n=top_n)
