"""Shared data models, compiled patterns, file cache, and pure helpers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any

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
_UTIL_WRAPPER_FILE_RE = re.compile(
    r"(?:^|/|[-_.])(?:util|utils|helper|helpers)(?:[-_.]|$)",
    re.IGNORECASE,
)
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
    """Return True when two files belong to the same non-trivial subsystem."""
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


class SourceFileCache:
    """Bounded read-only source file cache rooted at one repository snapshot."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._cache: dict[str, tuple[str, list[str], str]] = {}

    def load_file(self, rel: str) -> tuple[str, list[str], str]:
        cached = self._cache.get(rel)
        if cached is not None:
            return cached
        path = (self.root / rel).resolve()
        if not path.is_relative_to(self.root) or not path.is_file():
            entry = ("", [], "")
            self._cache[rel] = entry
            return entry
        try:
            raw = path.read_bytes()[:_MAX_SOURCE_BYTES]
        except OSError:
            entry = ("", [], "")
            self._cache[rel] = entry
            return entry
        text = raw.decode("utf-8", errors="replace")
        entry = (text, text.splitlines(), hashlib.sha256(raw).hexdigest())
        self._cache[rel] = entry
        return entry

    def snippet(self, rel: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        _text, lines, digest = self.load_file(rel)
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
            _add(segs[-1], "member")
            if len(segs[0]) >= 6:
                _add(segs[0], "member")

    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", raw)
    parts = [p.lower() for p in re.split(r"[^A-Za-z0-9]+", spaced) if len(p) >= 2]
    if len(parts) >= 2:
        _add("-".join(parts), "variant")
        _add("_".join(parts), "variant")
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
    names: list[str] = []
    seen: set[str] = set()
    for chunk in re.split(r"[,{}]", inner):
        cleaned = chunk.strip()
        if not cleaned:
            continue
        cleaned = cleaned.split("=", 1)[0].strip()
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
