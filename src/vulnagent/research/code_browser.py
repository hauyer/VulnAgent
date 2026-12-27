"""Sandboxed interactive source-code browser and sibling-route control differ.

Provides bounded, read-only workspace inspection primitives that agents can invoke
repeatedly inside an :class:`InteractiveAgentLoop` without blowing context
windows or escaping the admitted source tree:

- ``list_files``: bounded relative path discovery;
- ``search_text``: fast literal/regex search across the whole repository
  (removes fixed 9,000-char single-pass visibility ceilings);
- ``read_lines``: exact line-numbered slice with file SHA-256 provenance;
- ``find_callers``: cross-file callsite and definition lookup for one symbol;
- ``diff_sibling_routes``: compares route/endpoint declarations in the same
  file/directory to surface endpoints missing auth/ownership/guard controls
  present on >=50% of sibling routes (targets missing-control vulnerabilities).

Security & integrity:
- Fail-closed path containment under ``source_root`` (blocks ``..``, absolute
  escapes, and symlinks leaving ``source_root``).
- Denylists benchmark answer/ground-truth and secret paths (``answers``,
  ``ground_truth``, ``.env``).
"""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .symbol_outline import (
    _language_for,
    _mask_source_lines,
    extract_symbol_spans,
    find_enclosing_symbol,
)
from vulnagent.research.call_graph import trace_call_chain
from vulnagent.research.micro_poc_prover import MicroPoCProver, MicroProbe
from vulnagent.research.repo_atlas import build_repo_atlas

_SOURCE_EXTENSIONS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue",
    ".go", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".java", ".rs", ".php",
    ".rb", ".json", ".yaml", ".yml",
})
_SKIP_DIRS = frozenset({
    ".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv",
    "vendor", "third_party", "target", "bin", "obj", ".next", "coverage",
    "answers",
})
_DENYLIST_SEGMENTS = frozenset({
    "answers", "ground_truth", ".env",
})
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_READ_SPAN = 220

_CLI_ENTRY_RE = re.compile(
    r"(?:@(?:click|typer|cli|app)\.(?:command|group)\b"
    r"|\.add_parser\s*\(\s*['\"](?P<py_cmd>[^'\"]{1,60})['\"]"
    r"|cobra\.Command\s*\{[^}]*Use\s*:\s*['\"](?P<go_cmd>[^'\"]{1,60})['\"]"
    r"|\.command\s*\(\s*['\"](?P<js_cmd>[^'\"]{1,60})['\"])",
    re.IGNORECASE,
)
_PUBLIC_ENTRY_STEMS = frozenset({
    "__init__", "api", "index", "main", "cli", "client", "server", "app", "mod",
    "entry", "entrypoint", "public", "facade",
})
_IMPORT_SPEC_PY_FROM_RE = re.compile(
    r"^\s*from\s+(?P<mod>[A-Za-z0-9_.]+)\s+import\s+(?P<names>.+)$"
)
_IMPORT_SPEC_PY_IMP_RE = re.compile(
    r"^\s*import\s+(?P<mods>[A-Za-z0-9_.,\s]+?)(?:\s+as\s+\w+)?$"
)
_IMPORT_SPEC_JS_RE = re.compile(
    r"""(?:from\s+['"](?P<es>[^'"]+)['"]|require\s*\(\s*['"](?P<cjs>[^'"]+)['"]\s*\))"""
)
_IMPORT_SPEC_GO_RE = re.compile(r'^\s*(?:\w+\s+)?"(?P<pkg>[^"]+)"')
_IMPORT_SPEC_C_RE = re.compile(r'^\s*#\s*include\s*"(?P<hdr>[^"]+)"')

_OP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("exec_cmd", re.compile(
        r"\b(?:subprocess\.[A-Za-z_]\w*|os\.system|os\.popen|exec\.Command(?:Context)?|"
        r"child_process|execSync|execFile|spawn(?:Sync)?|StartProcess|syscall\.Exec|"
        r"eval|exec)\s*\(",
        re.IGNORECASE,
    )),
    ("dynamic_load", re.compile(
        r"\b(?:importlib\.[A-Za-z_]\w*|import_module|__import__|load_module|"
        r"pickle\.loads?|yaml\.(?:unsafe_)?load|marshal\.loads?|new\s+Function|require)\s*\(",
        re.IGNORECASE,
    )),
    ("io_fs", re.compile(
        r"(?:\bopen\s*\(|\bos\.path\.join\s*\(|\bshutil\.(?:move|copy|copyfile|unpack_archive|rmtree)\s*\(|"
        r"\btarfile\.|\bzipfile\.|\bZipFile\s*\(|\bos\.(?:remove|rename|unlink|chmod|symlink|link)\s*\(|"
        r"\b(?:writeFile|writeFileSync|createWriteStream|os\.WriteFile|os\.OpenFile)\b|"
        r"\.(?:write|write_bytes|write_text|extract|extractall|unlink)\s*\()",
        re.IGNORECASE,
    )),
    ("db_store", re.compile(
        r"(?:\b(?:session|db|conn|tx)\.(?:scalar|execute|query|add|commit|delete|merge|flush)\s*\(|"
        r"\b(?:run_in_threadpool|to_thread)\s*\(|"
        r"\.(?:save|insert|upsert|update|delete|remove|execute|query|commit)\s*\(|"
        r"\b(?:save|write|update|delete|insert|upsert|store|persist|overwrite)_[a-z0-9_]+\s*\()",
        re.IGNORECASE,
    )),
    ("network", re.compile(
        r"(?:\brequests\.(?:get|post|put|delete|patch|head|request)\s*\(|"
        r"\b(?:httpx|urllib|urlopen|aiohttp)\b|\bfetch\s*\(|\bhttp\.NewRequest\b|"
        r"\bclient\.Do\s*\(|\b(?:Navigate|page\.goto|Page\.goto)\s*\()",
        re.IGNORECASE,
    )),
)
_OP_NON_EXEC_RE = re.compile(
    r"^\s*(?:(?:log|logger|logging|console|structlog)\.[A-Za-z_]+\s*\(|"
    r"print\s*\(|(?:import|from|export\s+type|type|interface|def|async\s+def|class|func)\b)",
    re.IGNORECASE,
)
_OP_GENERIC_CALL_RE = re.compile(
    r"\b(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)?[A-Za-z_$][\w$]{2,}\s*\("
)
_OP_CALL_CONTROL_STOP = frozenset({
    "if", "for", "while", "switch", "catch", "return", "isinstance", "len",
    "str", "int", "float", "bool", "dict", "list", "set", "tuple", "range",
    "enumerate", "zip", "super", "type", "hasattr", "ValueError", "TypeError",
    "RuntimeError", "KeyError", "HTTPException",
})

_TOOL_PROFILES: dict[str, frozenset[str]] = {
    "all": frozenset({
        "code.list_files",
        "code.search_text",
        "code.read_lines",
        "code.find_callers",
        "code.diff_sibling_routes",
        "code.get_outline",
        "code.read_symbol",
        "code.list_entrypoints",
        "code.resolve_callee",
        "code.inspect_function_ops",
        "code.semantic_search",
        "code.repo_map",
        "code.trace_calls",
        "code.prove_micro_poc",
    }),
    "bottom_up": frozenset({
        "code.list_files",
        "code.search_text",
        "code.read_lines",
        "code.get_outline",
        "code.read_symbol",
        "code.find_callers",
        "code.inspect_function_ops",
        "code.semantic_search",
        "code.trace_calls",
        "code.repo_map",
        "code.prove_micro_poc",
    }),
    "top_down": frozenset({
        "code.list_files",
        "code.search_text",
        "code.read_lines",
        "code.get_outline",
        "code.read_symbol",
        "code.list_entrypoints",
        "code.diff_sibling_routes",
        "code.resolve_callee",
        "code.semantic_search",
        "code.trace_calls",
        "code.repo_map",
        "code.prove_micro_poc",
    }),
}

_ROUTE_DECL_RE = re.compile(
    r"(?:"
    r"\b(?:app|router|server|api|fastify|hono|r|mux|bp|blueprint|\w+_router)\s*\.\s*"
    r"(?P<js_method>get|post|put|delete|patch|all|head|options|route|api_route|HandleFunc|Handle)\s*\(\s*['\"`](?P<js_path>[^'\"`]{0,160})"
    r"|@(?P<dec_method>Get|Post|Put|Delete|Patch|All|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?['\"`]?(?P<dec_path>[^'\"`)\n]{0,160})"
    r"|@\w+\.(?P<py_method>route|get|post|put|delete|patch|api_route)\s*\(\s*['\"](?P<py_path>[^'\"]{0,160})"
    r"|\b(?:\w+\s*\.\s*)?(?P<rpc_method>registerHandler|registerTool|registerCommand|"
    r"registerMethod|addTool|defineTool|onMethod|handleMethod)\s*\(\s*"
    r"(?:['\"`](?P<rpc_path>[^'\"`]{1,160}))?"
    r")",
    re.IGNORECASE,
)

# Production-only caller tracing: unit/integration test fixtures generate a lot
# of ``.test.``/``.spec.`` noise that drowns out the routes that actually ship.
_TEST_PATH_MARKERS = (
    ".test.", ".spec.", "/test/", "/tests/", "/__tests__/",
    "/fixtures/", "/mocks/", "/mock/", "mock_", "/scripts/", "/e2e/", ".stories.",
)
_TEST_DIR_SEGMENTS = frozenset({
    "test", "tests", "__tests__", "testing", "fixtures", "mocks", "mock",
    "scripts", "e2e", "cypress", "storybook",
})
_EXAMPLE_DIR_SEGMENTS = frozenset({
    "examples", "example", "demos", "demo", "samples", "sample",
    "benchmarks", "benchmark", "docs", "doc", "tutorials", "tutorial",
})
_TEST_FILENAME_RE = re.compile(
    r"(?:^test_.*|^mock_.*|^conftest\.py$|"
    r".*(?:\.test|\.spec|_test|_spec|\.stories)\.[^./]+$)",
    re.IGNORECASE,
)


def is_test_path(relpath: str) -> bool:
    """Return True if ``relpath`` is a test, fixture, mock, or helper script path."""
    norm = _strip_leading_dot_slash(relpath).lower()
    if not norm:
        return False
    parts = PurePosixPath(norm).parts
    if any(seg in _TEST_DIR_SEGMENTS for seg in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    if _TEST_FILENAME_RE.match(name):
        return True
    low = f"/{norm}"
    return any(marker in low for marker in _TEST_PATH_MARKERS)


def is_example_path(relpath: str) -> bool:
    """Return True if ``relpath`` lives under an examples/demos/docs tree."""
    norm = _strip_leading_dot_slash(relpath).lower()
    if not norm:
        return False
    parts = PurePosixPath(norm).parts
    return any(seg in _EXAMPLE_DIR_SEGMENTS for seg in parts[:-1])
_ENCLOSING_HEADER_RE = re.compile(
    r"^\s*(?:"
    r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(?P<js_fn>[A-Za-z_$]\w*)"
    r"|(?:export\s+)?(?:const|let|var)\s+(?P<js_var>[A-Za-z_$]\w*)\s*=\s*(?:async\s*)?\("
    r"|(?:public|private|protected|static|async|override|readonly)\s+(?:async\s+)?(?P<cls_m>[A-Za-z_$]\w*)\s*\("
    r"|(?:async\s+)?def\s+(?P<py_fn>[A-Za-z_]\w*)\s*\("
    r"|func\s+(?:\([^)]*\)\s*)?(?P<go_fn>[A-Za-z_]\w*)\s*\("
    r"|(?:app|router|server|api|fastify|hono)\s*\.\s*(?:get|post|put|delete|patch|all|route)\s*\("
    r"|@\w+\.(?:route|get|post|put|delete|patch|api_route)\s*\("
    r")"
)

# Some platforms dispatch through object method tables or ``switch`` cases
# instead of ``app.get(...)``. These secondary patterns only run for files whose
# names look like dispatchers, so config files are not scanned as routes.
_DISPATCH_FILE_RE = re.compile(
    r"handler|dispatch|rpc|gateway|tool|command|method|action|controller|server",
    re.IGNORECASE,
)
_DISPATCH_ENTRY_RE = re.compile(
    r"^\s*(?:"
    r"['\"](?P<map_key>[a-z][a-z0-9_.:/-]{2,64})['\"]\s*:\s*(?:async\s*)?(?:\(|function\b)"
    r"|case\s+['\"](?P<case_key>[a-z][a-z0-9_.:/-]{2,64})['\"]\s*:"
    r")",
    re.IGNORECASE,
)


def _nearest_enclosing_header(
    lines: list[str],
    lineno: int,
    *,
    symbols: list[Any] | None = None,
) -> dict[str, Any] | None:
    """Return the nearest enclosing function/method/route header for ``lineno`` (1-based).

    Prefers structured ``symbol_outline`` span lookup (accurate even >160 lines
    into a long handler and across TS/Java class methods), falling back to a
    160-line regex scan when symbols are unavailable.
    """
    if not lines:
        return None
    if symbols:
        matched = find_enclosing_symbol(
            symbols,
            lineno,
            kinds=("function", "method", "route"),
            decorator_lookahead=5,
        )
        if matched is not None:
            hdr_line = int(matched.get("start_line") or 0)
            if 1 <= hdr_line <= len(lines):
                return {
                    "line": hdr_line,
                    "name": str(matched.get("name") or ""),
                    "kind": str(matched.get("kind") or ""),
                    "text": lines[hdr_line - 1].strip()[:140],
                }
    index = min(len(lines), max(1, int(lineno))) - 1
    lowest = max(0, index - 160)
    for idx in range(index, lowest - 1, -1):
        if _ENCLOSING_HEADER_RE.search(lines[idx]):
            return {"line": idx + 1, "text": lines[idx].strip()[:140]}
    return None


_GUARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("auth_middleware", re.compile(
        r"\b(?:authenticate|requireAuth|isAuthenticated|ensureAuth|authMiddleware|"
        r"verifyToken|verifyJwt|jwtAuth|passport\.authenticate|login_required|"
        r"AuthGuard|UseGuards|HTTPBearer|JWTBearer\w*|BearerDep|OAuth2|Security\(|"
        r"checkApiKey|validateAPIKey|"
        r"get_verified_user|get_current_user|get_active_user|CurrentActiveUser|"
        r"CurrentUser|verify_token|verify_auth|check_auth|"
        r"Depends\([^)]*(?:auth|user|token|session|key|bearer))",
        re.IGNORECASE,
    )),
    ("authz_permission", re.compile(
        r"\b(?:authorize|requireAdmin|require_admin|requireRole|require_role|"
        r"checkPermission|check_permission|hasPermission|has_permission|"
        r"hasScope|isAllowed|checkAccess|canAccess|Roles\(|PermissionGuard|"
        r"GlobalScope|ProjectScope|ResourceScope|allowlist|isWhitelisted|"
        r"assertAuthorized|requireScope|checkPolicy|enforcePolicy|requireOperator|verifyScope|"
        r"get_admin_user|Depends\([^)]*(?:admin|perm|role|scope))",
        re.IGNORECASE,
    )),
    ("ownership_tenant", re.compile(
        r"\b(?:checkOwner|isOwner|ownerId|organizationId|tenantId|workspaceId|"
        r"projectId|userId\s*===|req\.user\.id|current_user\.id|user\.id|belongsTo)",
        re.IGNORECASE,
    )),
    ("input_validation", re.compile(
        r"\b(?:validate|sanitize|ZodSchema|Joi\.|class-validator|IsString|"
        r"checkPath|isContainedWithin|checkDenyList|isDeniedIP|safeUrl|csrf|"
        r"isAllowedPath|resolveSafePath|validateCommand|assertSafePath|verifySignature|checkOrigin)",
        re.IGNORECASE,
    )),
)


@dataclass(frozen=True, slots=True)
class RouteGuardRecord:
    """One discovered HTTP/API route and the controls observed around it."""

    file: str
    line: int
    method: str
    route_path: str
    guards: tuple[str, ...]
    snippet: str


def _strip_leading_dot_slash(value: str) -> str:
    """Normalize slashes and strip leading ``./`` prefixes without eating dotfiles."""
    text = str(value or "").replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _matches_glob_or_prefix(rel: str, pattern: str) -> bool:
    """Match ``rel`` against a glob, ``**/`` pattern, exact path, or directory prefix."""
    pat = _strip_leading_dot_slash(pattern).lower()
    if not pat or pat == "*":
        return True
    rel_low = rel.lower()
    name_low = PurePosixPath(rel_low).name
    has_wildcard = any(ch in pat for ch in ("*", "?", "["))
    if not has_wildcard:
        trimmed = pat.rstrip("/")
        return (
            rel_low == trimmed
            or rel_low.startswith(trimmed + "/")
            or name_low == trimmed
        )
    candidates = [pat]
    if pat.startswith("**/"):
        candidates.append(pat[3:])
    return any(
        fnmatch.fnmatch(rel_low, cand) or fnmatch.fnmatch(name_low, cand)
        for cand in candidates
    )


class WorkspaceCodeBrowser:
    """Bounded, read-only code browser pinned to one admitted source root."""

    def __init__(
        self,
        source_root: str | Path,
        *,
        max_files: int = 50_000,
        extra_denylist: tuple[str, ...] = (),
    ) -> None:
        self.root = Path(source_root).resolve()
        if not self.root.is_dir():
            raise ValueError(f"source_root is not an existing directory: {self.root}")
        self.max_files = max(1, int(max_files))
        self._denylist = _DENYLIST_SEGMENTS | frozenset(
            item.strip().lower() for item in extra_denylist if item.strip()
        )
        self._all_files_cache: tuple[tuple[str, Path], ...] | None = None
        self._route_mount_tree: dict[str, Any] | None = None
        self._entrypoints_all_cache: tuple[int, tuple[dict[str, Any], ...]] | None = None
        self._index_lock = threading.RLock()
        # Optional dense index (duck-typed, injected by the caller). Kept out of
        # the constructor so every existing browser construction stays valid and
        # the semantic tool only exists when somebody actually wired it.
        self.semantic_index: Any | None = None
        # Optional no-network sandbox runtime for micro-PoC guard probes. The
        # tool is only mounted when this is present; a browser alone cannot
        # execute a target.
        self.micro_poc_runtime: Any | None = None
        self._repo_atlas_cache: dict[str, Any] | None = None

    def warm_file_index(self) -> tuple[tuple[str, Path], ...]:
        """Populate and freeze the repository file index for concurrent readers."""
        if self._all_files_cache is None:
            with self._index_lock:
                if self._all_files_cache is None:
                    self._all_files_cache = tuple(self._walk_files(self.root))
        return self._all_files_cache

    def get_route_mount_tree(self) -> dict[str, Any]:
        """Return cached parent-router mount prefixes and inherited auth guards."""
        if self._route_mount_tree is None:
            indexed = self.warm_file_index()
            with self._index_lock:
                if self._route_mount_tree is None:
                    from vulnagent.research.ast_index import build_route_mount_tree

                    prod_files = [
                        (rel, p) for rel, p in indexed
                        if not is_test_path(rel) and not is_example_path(rel)
                    ]
                    self._route_mount_tree = build_route_mount_tree(
                        prod_files, _detect_guards,
                    )
        return self._route_mount_tree

    def _is_denied_relpath(self, relpath: str) -> bool:
        parts = [part.lower() for part in PurePosixPath(relpath).parts]
        for part in parts:
            if part in self._denylist or part.startswith(".env."):
                return True
        return False

    def _resolve_safe_file(self, relpath: str) -> Path:
        normalized = _strip_leading_dot_slash(relpath)
        rel = PurePosixPath(normalized)
        if (
            not normalized
            or rel.is_absolute()
            or any(part in {"", ".", ".."} for part in rel.parts)
            or ":" in rel.parts[0]
            or self._is_denied_relpath(normalized)
        ):
            raise ValueError(f"unsafe or denylisted path: {relpath!r}")
        candidate = self.root
        for part in rel.parts:
            candidate = candidate / part
            if candidate.is_symlink():
                raise ValueError(f"symlink path refused: {relpath!r}")
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(self.root) or not resolved.is_file():
            raise ValueError(f"path escapes source_root or is not a file: {relpath!r}")
        return resolved

    def _walk_files(self, start: Path) -> list[tuple[str, Path]]:
        # Two-bucket indexing: production source code is ALWAYS prioritized ahead of
        # tests, examples, and non-workflow JSON files so giant monorepos (15k+ files)
        # never truncate production modules like `packages/nodes-base/nodes/Xml/...`.
        prod_code: list[tuple[str, Path]] = []
        secondary: list[tuple[str, Path]] = []
        for current, dirnames, filenames in os.walk(start, topdown=True, followlinks=False):
            current_path = Path(current)
            dirnames[:] = sorted(
                name for name in dirnames
                if name.lower() not in _SKIP_DIRS
                and name.lower() not in self._denylist
                and not (current_path / name).is_symlink()
            )
            for name in sorted(filenames):
                if len(prod_code) >= self.max_files:
                    return prod_code
                path = current_path / name
                if path.is_symlink() or not path.is_file():
                    continue
                suffix = path.suffix.lower()
                if suffix not in _SOURCE_EXTENSIONS:
                    continue
                rel = path.relative_to(self.root).as_posix()
                if self._is_denied_relpath(rel):
                    continue
                try:
                    if path.stat().st_size > _MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                is_sec = (
                    is_test_path(rel)
                    or is_example_path(rel)
                    or (suffix == ".json" and not rel.lower().startswith(".github/"))
                )
                if is_sec:
                    if len(secondary) < self.max_files:
                        secondary.append((rel, path))
                else:
                    prod_code.append((rel, path))
        remaining = max(0, self.max_files - len(prod_code))
        return prod_code + secondary[:remaining]

    def _iter_source_files(self, directory: str = "") -> list[tuple[str, Path]]:
        norm = str(directory or "").replace("\\", "/").strip("/")
        if norm in {"", "."}:
            return list(self.warm_file_index())
        rel = PurePosixPath(norm)
        if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
            raise ValueError(f"unsafe directory: {directory!r}")
        candidate = (self.root / Path(*rel.parts)).resolve()
        if not candidate.is_relative_to(self.root) or not candidate.is_dir():
            return []
        if self._all_files_cache is not None and len(self._all_files_cache) < self.max_files:
            prefix = f"{norm}/"
            return [
                item for item in self._all_files_cache
                if item[0].startswith(prefix)
            ]
        return self._walk_files(candidate)

    def list_files(
        self,
        *,
        glob_pattern: str = "*",
        directory: str = "",
        limit: int = 60,
    ) -> dict[str, Any]:
        """Return bounded repository-relative files matching ``glob_pattern``."""
        cap = max(1, min(int(limit), 200))
        pattern = (glob_pattern or "*").replace("\\", "/")
        matched: list[str] = []
        total_seen = 0
        for rel, _path in self._iter_source_files(directory=directory):
            total_seen += 1
            if _matches_glob_or_prefix(rel, pattern):
                matched.append(rel)
        return {
            "tool": "code.list_files",
            "directory": directory or ".",
            "glob": pattern,
            "total_scanned": total_seen,
            "total_matched": len(matched),
            "truncated": len(matched) > cap,
            "files": matched[:cap],
        }

    def search_text(
        self,
        query: str,
        *,
        glob_pattern: str = "",
        max_hits: int = 30,
        regex: bool = False,
        case_sensitive: bool = False,
        include_tests: bool = False,
    ) -> dict[str, Any]:
        """Search all admitted source files for a literal or bounded regex.

        Test/fixture paths are skipped unless ``include_tests`` is set or no
        production file matches, so ``.test.ts`` noise cannot fill ``max_hits``.
        """
        if not isinstance(query, str) or not query.strip():
            return {"tool": "code.search_text", "error": "query must be non-empty", "hits": []}
        cap = max(1, min(int(max_hits), 80))
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            matcher = re.compile(query if regex else re.escape(query), flags)
        except re.error as exc:
            return {"tool": "code.search_text", "error": f"invalid regex: {exc}", "hits": []}

        def _scan(allow_tests: bool) -> tuple[list[dict[str, Any]], int, bool]:
            hits: list[dict[str, Any]] = []
            files_matched = 0
            for rel, path in self._iter_source_files():
                if not allow_tests and is_test_path(rel):
                    continue
                if glob_pattern and not _matches_glob_or_prefix(rel, glob_pattern):
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if not matcher.search(text):
                    continue
                files_matched += 1
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if matcher.search(line):
                        hits.append({
                            "file": rel,
                            "line": lineno,
                            "text": line.strip()[:220],
                        })
                        if len(hits) >= cap:
                            return hits, files_matched, True
            return hits, files_matched, False

        hits, files_matched, truncated = _scan(include_tests)
        if not hits and not include_tests:
            hits, files_matched, truncated = _scan(True)
        # Safe regex fallback: models frequently pass alternation queries like
        # "execFile|spawn|execSync" without setting regex=True.
        regex_fallback_used = False
        if (
            not hits
            and not regex
            and len(query) <= 120
            and any(tok in query for tok in ("|", ".*", r"\s", r"\b", "["))
        ):
            try:
                matcher = re.compile(query, flags)
            except re.error:
                matcher = None
            if matcher is not None:
                hits, files_matched, truncated = _scan(include_tests)
                if not hits and not include_tests:
                    hits, files_matched, truncated = _scan(True)
                regex_fallback_used = bool(hits)
        payload: dict[str, Any] = {
            "tool": "code.search_text",
            "query": query,
            "files_matched": files_matched,
            "truncated": truncated,
            "hits": hits,
        }
        if regex_fallback_used:
            payload["regex_fallback"] = True
        return payload

    def read_lines(
        self,
        relpath: str,
        *,
        start_line: int = 1,
        end_line: int = 120,
    ) -> dict[str, Any]:
        """Read a bounded, line-numbered slice with SHA-256 provenance."""
        try:
            path = self._resolve_safe_file(relpath)
            raw = path.read_bytes()
        except (OSError, ValueError) as exc:
            return {
                "tool": "code.read_lines",
                "file": relpath,
                "error": str(exc),
                "content": "",
            }
        if len(raw) > _MAX_FILE_BYTES:
            return {
                "tool": "code.read_lines",
                "file": relpath,
                "error": "file exceeds size cap",
                "content": "",
            }
        sha256 = hashlib.sha256(raw).hexdigest()
        lines = raw.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        start = max(1, int(start_line))
        if total == 0 or start > total:
            return {
                "tool": "code.read_lines",
                "file": path.relative_to(self.root).as_posix(),
                "sha256": sha256,
                "total_lines": total,
                "start_line": start,
                "end_line": total,
                "truncated": False,
                "eof": True,
                "remaining_lines": 0,
                "note": f"Reached EOF (file has {total} lines); inspect another file or finish.",
                "content": "",
            }
        requested_end = max(start, int(end_line))
        end = min(total, start + _MAX_READ_SPAN - 1, requested_end)
        numbered = "\n".join(
            f"{idx}: {lines[idx - 1][:260]}"
            for idx in range(start, end + 1)
        )
        return {
            "tool": "code.read_lines",
            "file": path.relative_to(self.root).as_posix(),
            "sha256": sha256,
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "truncated": end < min(total, requested_end),
            "eof": end >= total,
            "remaining_lines": max(0, total - end),
            "content": numbered,
        }

    def get_outline(
        self,
        relpath: str,
        *,
        max_symbols: int = 120,
        kind_filter: str = "",
        name_filter: str = "",
        start_line: int = 1,
    ) -> dict[str, Any]:
        """Return a bounded symbol table (classes, functions, methods, routes).

        Includes both structured ``symbols`` (for Python callers) and a 4x
        denser ``outline_text`` representation (used by ``as_async_tools`` so
        large 1,500-2,800 line files fit completely within prompt budgets).
        """
        try:
            path = self._resolve_safe_file(relpath)
            raw_bytes = path.read_bytes()
        except (OSError, ValueError) as exc:
            return {
                "tool": "code.get_outline",
                "file": relpath,
                "error": str(exc),
                "symbols": [],
                "outline_text": "",
            }
        if len(raw_bytes) > _MAX_FILE_BYTES:
            return {
                "tool": "code.get_outline",
                "file": relpath,
                "error": "file exceeds size cap",
                "symbols": [],
                "outline_text": "",
            }
        rel = path.relative_to(self.root).as_posix()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        language = _language_for(rel)
        cap = max(1, min(int(max_symbols), 200))
        spans = extract_symbol_spans(rel, lines, max_symbols=max(cap + 40, 300))
        kind_clean = str(kind_filter or "").strip().lower()
        if kind_clean:
            spans = [item for item in spans if item.kind == kind_clean]
        name_clean = str(name_filter or "").strip().lower()
        if name_clean:
            spans = [
                item for item in spans
                if name_clean in item.name.lower() or name_clean in item.parent_name.lower()
            ]
        min_line = max(1, int(start_line or 1))
        if min_line > 1:
            spans = [item for item in spans if item.end_line >= min_line]
        kept = spans[:cap]
        compact_rows: list[str] = []
        for item in kept:
            qname = f"{item.parent_name}.{item.name}" if item.parent_name else item.name
            dec_tag = f" dec=L{item.decorator_start_line}" if item.decorator_start_line else ""
            compact_rows.append(
                f"L{item.start_line}-{item.end_line} {item.kind[:3]} {qname}{dec_tag}"
            )
        return {
            "tool": "code.get_outline",
            "file": rel,
            "sha256": sha256,
            "language": language,
            "total_lines": total,
            "symbol_count": len(spans),
            "truncated": len(spans) > cap,
            "outline_text": "\n".join(compact_rows),
            "symbols": [item.to_dict() for item in kept],
        }

    def read_symbol(
        self,
        relpath: str,
        symbol: str,
        *,
        occurrence: int = 1,
        max_lines: int = 160,
    ) -> dict[str, Any]:
        """Read one named symbol (including preceding decorators) with line numbers.

        Supports ``funcName`` or ``ClassName.methodName``. When multiple symbols
        share the same name in one file, returns the requested ``occurrence``
        (1-based) plus a compact ``other_matches`` index for disambiguation.
        """
        cleaned = str(symbol or "").strip()
        if not cleaned:
            return {
                "tool": "code.read_symbol",
                "file": relpath,
                "symbol": cleaned,
                "error": "symbol must be non-empty",
            }
        try:
            path = self._resolve_safe_file(relpath)
            raw_bytes = path.read_bytes()
        except (OSError, ValueError) as exc:
            return {
                "tool": "code.read_symbol",
                "file": relpath,
                "symbol": cleaned,
                "error": str(exc),
            }
        if len(raw_bytes) > _MAX_FILE_BYTES:
            return {
                "tool": "code.read_symbol",
                "file": relpath,
                "symbol": cleaned,
                "error": "file exceeds size cap",
            }
        rel = path.relative_to(self.root).as_posix()
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        spans = extract_symbol_spans(rel, lines, max_symbols=2000)
        if not spans:
            return {
                "tool": "code.read_symbol",
                "file": rel,
                "symbol": cleaned,
                "total_lines": total,
                "error": (
                    f"no symbols extracted for {rel} "
                    f"(language={_language_for(rel)}); use code.read_lines instead"
                ),
            }

        def _qual(span: Any) -> str:
            return f"{span.parent_name}.{span.name}" if span.parent_name else span.name

        if "." in cleaned:
            matches = [s for s in spans if _qual(s) == cleaned]
            if not matches:
                lowered = cleaned.lower()
                matches = [s for s in spans if _qual(s).lower() == lowered]
        else:
            matches = [s for s in spans if s.name == cleaned and s.kind != "binding"]
            if not matches:
                matches = [s for s in spans if s.name == cleaned]
            if not matches:
                lowered = cleaned.lower()
                matches = [s for s in spans if s.name.lower() == lowered]

        if not matches:
            available = [
                _qual(s) for s in spans if s.kind != "binding"
            ][:20]
            return {
                "tool": "code.read_symbol",
                "file": rel,
                "symbol": cleaned,
                "total_lines": total,
                "error": f"symbol {cleaned!r} not found in {rel}",
                "available_symbols": available,
            }

        occ_idx = max(0, min(int(occurrence) - 1, len(matches) - 1))
        chosen = matches[occ_idx]
        start = chosen.effective_start_line
        span_cap = max(1, min(int(max_lines), _MAX_READ_SPAN))
        end = min(total, chosen.end_line, start + span_cap - 1)
        payload = self.read_lines(rel, start_line=start, end_line=end)
        payload["tool"] = "code.read_symbol"
        payload["symbol"] = chosen.name
        payload["symbol_kind"] = chosen.kind
        payload["symbol_start_line"] = chosen.start_line
        payload["symbol_end_line"] = chosen.end_line
        if chosen.end_line - chosen.start_line >= 45:
            sec_ops = self._extract_high_security_ops(
                lines,
                rel,
                chosen.start_line,
                min(chosen.end_line, len(lines), chosen.start_line + 300),
                max_ops=8,
            )
            if sec_ops:
                payload["symbol_security_ops"] = [
                    f"L{op['line']} [{op['op_kind']}] {op['code'][:110]}"
                    for op in sec_ops
                ]
        if chosen.parent_name:
            payload["parent_name"] = chosen.parent_name
        if chosen.decorator_start_line is not None:
            payload["decorator_start_line"] = chosen.decorator_start_line
        payload["match_count"] = len(matches)
        if len(matches) > 1:
            payload["other_matches"] = [
                {
                    "occurrence": idx + 1,
                    "name": _qual(item),
                    "kind": item.kind,
                    "start_line": item.start_line,
                    "end_line": item.end_line,
                }
                for idx, item in enumerate(matches[:8])
            ]
        return payload

    def find_callers(
        self,
        symbol: str,
        *,
        max_hits: int = 30,
        prefer_dir: str = "",
        def_file: str = "",
    ) -> dict[str, Any]:
        """Locate definitions and cross-file call sites for ``symbol``.

        Uses two-phase directory-bucketed collection so ``prefer_dir`` and
        ``def_file`` import-matching callers are never crowded out by
        alphabetically earlier unrelated packages before ranking.
        """
        cleaned = str(symbol or "").strip()
        if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.]{1,120}", cleaned):
            return {
                "tool": "code.find_callers",
                "symbol": cleaned,
                "error": "symbol must be an identifier",
                "definitions": [],
                "callers": [],
            }
        short = cleaned.rsplit(".", 1)[-1]
        call_re = re.compile(rf"\b{re.escape(short)}\s*\(")
        def_re = re.compile(
            rf"(?:def|function|func|class|async\s+function|async\s+def)\s+{re.escape(short)}\b"
            rf"|(?:const|let|var)\s+{re.escape(short)}\s*="
            rf"|^\s*(?:public|private|protected|static|async|\s)*{re.escape(short)}\s*\("
        )
        cap = max(1, min(int(max_hits), 60))
        scan_cap = max(cap * 10, 240)
        def_cap = 24

        def_rel = _strip_leading_dot_slash(str(def_file or "").replace("\\", "/"))
        prefix = _strip_leading_dot_slash(str(prefer_dir or "").replace("\\", "/")).rstrip("/")
        if not prefix and def_rel:
            parent_pos = PurePosixPath(def_rel).parent.as_posix()
            prefix = "" if parent_pos in {"", "."} else parent_pos
        top_pkg = prefix.split("/", 1)[0] if prefix else ""

        def _dir_bucket(rel: str) -> tuple[int, str]:
            if def_rel and rel == def_rel:
                return (0, rel)
            if prefix and (rel == prefix or rel.startswith(prefix + "/")):
                return (1, rel)
            if top_pkg and (rel == top_pkg or rel.startswith(top_pkg + "/")):
                return (2, rel)
            return (3, rel)

        candidate_files = [
            (rel, path)
            for rel, path in self._iter_source_files()
            if not is_test_path(rel)
        ]
        if prefix or def_rel:
            candidate_files.sort(key=lambda pair: _dir_bucket(pair[0]))

        definitions: list[dict[str, Any]] = []
        callers: list[dict[str, Any]] = []
        scan_truncated = False
        for rel, path in candidate_files:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if short not in text:
                continue
            file_lines = text.splitlines()
            file_spans: list[Any] | None = None
            for lineno, line in enumerate(file_lines, start=1):
                if short not in line:
                    continue
                stripped = line.strip()
                if stripped.startswith(("import ", "from ", "//", "#", "*")):
                    continue
                if def_re.search(line):
                    if len(definitions) < def_cap:
                        definitions.append({"file": rel, "line": lineno, "text": stripped[:200]})
                elif call_re.search(line):
                    if len(callers) < scan_cap:
                        if file_spans is None:
                            file_spans = extract_symbol_spans(rel, file_lines, max_symbols=2000)
                        callers.append({
                            "file": rel,
                            "line": lineno,
                            "text": stripped[:200],
                            "enclosing": _nearest_enclosing_header(
                                file_lines, lineno, symbols=file_spans,
                            ),
                        })
                    else:
                        scan_truncated = True
            if len(callers) >= scan_cap and len(definitions) >= def_cap:
                scan_truncated = True
                break

        def_names: set[str] = set()
        def_sources = [str(item.get("file") or "") for item in definitions]
        if def_rel:
            def_sources.insert(0, def_rel)
        for src_rel in def_sources:
            p = PurePosixPath(src_rel)
            if p.name:
                def_names.add(p.name)
            if len(p.stem) >= 3 and p.stem not in {"__init__", "index", "mod", "main"}:
                def_names.add(p.stem)
            elif len(p.parent.name) >= 3:
                def_names.add(p.parent.name)

        import_cache: dict[str, int] = {}

        def _imports_definition(rel: str) -> int:
            if not def_names:
                return 0
            if rel in import_cache:
                return import_cache[rel]
            found = 0
            try:
                text = (self.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            in_go_import = False
            for raw_line in text.splitlines()[:100]:
                stripped = raw_line.strip()
                if stripped.startswith("import ("):
                    in_go_import = True
                    continue
                if in_go_import:
                    if stripped.startswith(")"):
                        in_go_import = False
                        continue
                    if any(name in stripped for name in def_names):
                        found = 1
                        break
                    continue
                if not (
                    stripped.startswith(("import ", "from ", "export "))
                    or "require(" in stripped
                    or " from " in stripped
                ):
                    continue
                if any(name and name in stripped for name in def_names):
                    found = 1
                    break
            import_cache[rel] = found
            return found

        def _is_route_enclosing(call: dict[str, Any]) -> int:
            enc = call.get("enclosing")
            if not isinstance(enc, dict):
                return 0
            txt = str(enc.get("text") or "")
            return 1 if _ROUTE_DECL_RE.search(txt) else 0

        callers.sort(key=lambda call: (
            1 if is_example_path(str(call.get("file") or "")) else 0,
            -_imports_definition(str(call.get("file") or "")),
            0 if (
                prefix
                and (
                    str(call.get("file") or "") == prefix
                    or str(call.get("file") or "").startswith(prefix + "/")
                )
            ) else 1,
            0 if (
                top_pkg
                and (
                    str(call.get("file") or "") == top_pkg
                    or str(call.get("file") or "").startswith(top_pkg + "/")
                )
            ) else 1,
            -_is_route_enclosing(call),
            str(call.get("file") or ""),
            int(call.get("line") or 0),
        ))
        if def_rel:
            definitions.sort(key=lambda item: (
                0 if str(item.get("file") or "") == def_rel else 1,
                str(item.get("file") or ""),
                int(item.get("line") or 0),
            ))

        result: dict[str, Any] = {
            "tool": "code.find_callers",
            "symbol": cleaned,
            "definitions": definitions[:12],
            "callers": callers[:cap],
            "total_callers_scanned": len(callers),
        }
        if scan_truncated and not prefix and not def_rel:
            result["truncated_by_broad_symbol"] = True
            result["hint"] = (
                "Scan cap reached on a broad symbol name; pass prefer_dir or "
                "def_file to prioritize callers in the target subsystem."
            )
        return result

    def diff_sibling_routes(
        self,
        *,
        directory: str = "",
        max_anomalies: int = 20,
    ) -> dict[str, Any]:
        """Compare sibling routes in each file/dir to expose missing controls.

        For every group of >=2 sibling routes (same file first, then same
        directory), any guard family observed on >=50% of siblings (and at
        least 2 siblings) is treated as the expected peer baseline. Routes
        lacking one or more baseline controls are returned as structured
        missing-control anomalies for follow-up inspection.
        """
        records: list[RouteGuardRecord] = []
        files = self._iter_source_files(directory=directory)
        if len(files) > 1500 and directory == "":
            route_fragment = re.compile(
                r"route|router|controller|handler|api|endpoint|server|view|"
                r"rpc|gateway|tool|command|dispatch|method|plugin|channel|extension",
                re.IGNORECASE,
            )
            filtered = [
                (rel, path) for rel, path in files
                if route_fragment.search(rel)
            ]
            if filtered:
                files = filtered
        mount_tree = self.get_route_mount_tree()
        for rel, path in files:
            if any(marker in f"/{rel.lower()}" for marker in _TEST_PATH_MARKERS):
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            file_level_guards = _detect_router_level_guards(lines)
            mount_info = mount_tree.get(rel)
            if mount_info is not None and mount_info.inherited_guards:
                file_level_guards = file_level_guards | set(mount_info.inherited_guards)
            route_positions: list[tuple[int, re.Match[str]]] = []
            for idx, line in enumerate(lines, start=1):
                match = _ROUTE_DECL_RE.search(line)
                if match:
                    route_positions.append((idx, match))
            dispatch_mode = False
            if not route_positions and _DISPATCH_FILE_RE.search(rel):
                for idx, line in enumerate(lines, start=1):
                    match = _DISPATCH_ENTRY_RE.search(line)
                    if match:
                        route_positions.append((idx, match))
                dispatch_mode = bool(route_positions)
            for pos_i, (idx, match) in enumerate(route_positions):
                if dispatch_mode:
                    map_key = match.group("map_key")
                    case_key = match.group("case_key")
                    method = "HANDLER_MAP" if map_key else "SWITCH_CASE"
                    route_path = (map_key or case_key or "").strip()
                else:
                    method = (
                        match.group("js_method")
                        or match.group("dec_method")
                        or match.group("py_method")
                        or match.group("rpc_method")
                        or "ROUTE"
                    ).upper()
                    route_path = (
                        match.group("js_path")
                        or match.group("dec_path")
                        or match.group("py_path")
                        or match.group("rpc_path")
                        or ""
                    ).strip()
                # Walk upward ONLY through contiguous decorators/comments belonging
                # to this route so sibling routes above never bleed guards into it.
                dec_start = idx - 1
                while dec_start > 0:
                    prev = lines[dec_start - 1].strip()
                    if prev.startswith("@") or not prev:
                        dec_start -= 1
                    else:
                        break
                next_route_line = (
                    route_positions[pos_i + 1][0]
                    if pos_i + 1 < len(route_positions)
                    else len(lines) + 1
                )
                # Bound downward span before the next sibling route declaration.
                span_end = min(len(lines), idx + 18, next_route_line - 1)
                window = "\n".join(lines[dec_start:span_end])
                local_guards = _detect_guards(window)
                guards = tuple(sorted(local_guards | file_level_guards))
                records.append(
                    RouteGuardRecord(
                        file=rel,
                        line=idx,
                        method=method,
                        route_path=route_path,
                        guards=guards,
                        snippet=lines[idx - 1].strip()[:180],
                    )
                )

        # Group by file first (tightest peer group), fallback to parent directory.
        by_group: dict[str, list[RouteGuardRecord]] = {}
        for rec in records:
            key = rec.file
            by_group.setdefault(key, []).append(rec)
        dir_groups: dict[str, list[RouteGuardRecord]] = {}
        for rec in records:
            parent = PurePosixPath(rec.file).parent.as_posix()
            dir_groups.setdefault(parent, []).append(rec)

        anomalies: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, int]] = set()
        for scope_kind, groups in (("file", by_group), ("directory", dir_groups)):
            for group_name, peers in sorted(groups.items()):
                if len(peers) < 3:
                    continue
                guard_counts: dict[str, int] = {}
                for peer in peers:
                    for g in peer.guards:
                        guard_counts[g] = guard_counts.get(g, 0) + 1
                baseline = sorted(
                    g for g, cnt in guard_counts.items()
                    if cnt >= 2 and (cnt / len(peers)) >= 0.5
                )
                if not baseline:
                    continue
                for peer in peers:
                    missing = [g for g in baseline if g not in peer.guards]
                    if not missing:
                        continue
                    key = (peer.file, peer.line)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    protected_examples = [
                        f"{p.file}:{p.line} ({p.method} {p.route_path})"
                        for p in peers
                        if all(g in p.guards for g in missing)
                    ][:3]
                    anomalies.append({
                        "file": peer.file,
                        "line": peer.line,
                        "method": peer.method,
                        "route_path": peer.route_path,
                        "observed_guards": list(peer.guards),
                        "missing_guards": missing,
                        "peer_scope": scope_kind,
                        "peer_group": group_name,
                        "peer_count": len(peers),
                        "protected_sibling_examples": protected_examples,
                        "snippet": peer.snippet,
                    })

        anomalies.sort(
            key=lambda item: (
                -len(item["missing_guards"]),
                -int(item["peer_count"]),
                item["file"],
                int(item["line"]),
            )
        )
        cap = max(1, min(int(max_anomalies), 60))
        return {
            "tool": "code.diff_sibling_routes",
            "routes_scanned": len(records),
            "anomaly_count": len(anomalies),
            "truncated": len(anomalies) > cap,
            "anomalies": anomalies[:cap],
        }

    def _scan_entrypoints_uncached(
        self,
        *,
        directory: str,
        norm_kind: str,
    ) -> tuple[int, list[dict[str, Any]]]:
        entries: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()
        files_scanned = 0

        def _add_entry(
            rel: str, lineno: int, entry_kind: str, name: str, snippet: str,
        ) -> None:
            key = (rel, int(lineno), entry_kind)
            if key in seen:
                return
            seen.add(key)
            entries.append({
                "file": rel,
                "line": int(lineno),
                "kind": entry_kind,
                "name": name[:80],
                "snippet": snippet.strip()[:140],
            })

        iter_files = self._iter_source_files(directory=directory)
        mount_tree = self.get_route_mount_tree() if norm_kind in {"all", "route"} else {}

        for rel, path in iter_files:
            if is_test_path(rel) or is_example_path(rel):
                continue
            files_scanned += 1
            rel_low = rel.lower()
            is_workflow_file = (
                rel_low.startswith(".github/")
                and rel_low.endswith((".yml", ".yaml"))
            )
            if is_workflow_file:
                if norm_kind not in {"all", "workflow"}:
                    continue
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for span in extract_symbol_spans(rel, lines, max_symbols=60):
                    if span.name in {"on", "runs"} or span.kind == "route":
                        snip = lines[span.start_line - 1] if 1 <= span.start_line <= len(lines) else span.name
                        _add_entry(rel, span.start_line, "workflow", span.name, snip)
                continue

            # Data/config files (.json/.yaml/.yml outside .github/) never declare code routes/CLI/exports.
            if rel_low.endswith((".json", ".yaml", ".yml")):
                continue

            p = PurePosixPath(rel)
            want_export = (
                norm_kind in {"all", "export"}
                and p.stem.lower() in _PUBLIC_ENTRY_STEMS
                and len(p.parts) <= 4
            )
            is_dispatcher = bool(_DISPATCH_FILE_RE.search(rel))
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            has_route = (
                norm_kind in {"all", "route"}
                and (is_dispatcher or bool(_ROUTE_DECL_RE.search(text)))
            )
            has_cli = norm_kind in {"all", "cli"} and bool(_CLI_ENTRY_RE.search(text))
            if not (has_route or has_cli or want_export):
                continue
            lines = text.splitlines()

            if has_route:
                for lineno, line in enumerate(lines, start=1):
                    m = _ROUTE_DECL_RE.search(line)
                    if m:
                        method = (
                            m.group("js_method")
                            or m.group("dec_method")
                            or m.group("py_method")
                            or m.group("rpc_method")
                            or "route"
                        ).upper()
                        rpath = (
                            m.group("js_path")
                            or m.group("dec_path")
                            or m.group("py_path")
                            or m.group("rpc_path")
                            or "/"
                        ).strip()
                        mount_info = mount_tree.get(rel)
                        eff_path = rpath
                        guard_tag = ""
                        if mount_info is not None:
                            if mount_info.prefixes and not rpath.startswith(mount_info.prefixes[0]):
                                pfx = mount_info.prefixes[0].rstrip("/")
                                eff_path = f"{pfx}/{rpath.lstrip('/')}" if rpath != "/" else (pfx or "/")
                            if mount_info.inherited_guards:
                                guard_tag = f" [mounted_guards={','.join(mount_info.inherited_guards)}]"
                        _add_entry(rel, lineno, "route", f"{method} {eff_path}{guard_tag}", line)
                    elif is_dispatcher:
                        dm = _DISPATCH_ENTRY_RE.match(line)
                        if dm:
                            rkey = (dm.group("map_key") or dm.group("case_key") or "").strip()
                            if rkey:
                                _add_entry(rel, lineno, "route", f"RPC {rkey}", line)

            if has_cli:
                for lineno, line in enumerate(lines, start=1):
                    cm = _CLI_ENTRY_RE.search(line)
                    if cm:
                        cname = (
                            cm.group("py_cmd")
                            or cm.group("go_cmd")
                            or cm.group("js_cmd")
                            or "command"
                        )
                        _add_entry(rel, lineno, "cli", str(cname), line)

            if want_export:
                exported_added = 0
                for span in extract_symbol_spans(rel, lines, max_symbols=80):
                    if exported_added >= 8:
                        break
                    if span.kind not in {"function", "class"} or not span.exported:
                        continue
                    if span.name.startswith("_"):
                        continue
                    snip = lines[span.start_line - 1] if 1 <= span.start_line <= len(lines) else span.name
                    _add_entry(rel, span.start_line, "export", span.name, snip)
                    exported_added += 1

        kind_priority = {"route": 0, "workflow": 1, "cli": 2, "export": 3}
        entries.sort(
            key=lambda e: (
                kind_priority.get(e["kind"], 9),
                e["file"].count("/"),
                e["file"],
                e["line"],
            )
        )
        return files_scanned, entries

    def list_entrypoints(
        self,
        *,
        directory: str = "",
        kind: str = "all",
        query: str = "",
        limit: int = 40,
    ) -> dict[str, Any]:
        """Enumerate external attack-surface entrypoints (routes, CLI, exports, workflows).

        Caches the full-repository scan per browser instance so repeated calls
        from ThreatSurface, EntryPreview, and LLM tool invocations run in <1ms.
        """
        norm_kind = str(kind or "all").strip().lower()
        if norm_kind not in {"all", "route", "cli", "export", "workflow"}:
            norm_kind = "all"
        q_low = str(query or "").strip().lower()
        cap = max(1, min(int(limit), 80))
        norm_dir = str(directory or "").strip().strip("/")
        if norm_dir == ".":
            norm_dir = ""

        if not norm_dir:
            if self._entrypoints_all_cache is None:
                # Populate repo-wide entrypoints cache once (thread-safe).
                with self._index_lock:
                    if self._entrypoints_all_cache is None:
                        try:
                            scanned, all_entries = self._scan_entrypoints_uncached(
                                directory="", norm_kind="all",
                            )
                        except ValueError as exc:
                            return {"tool": "code.list_entrypoints", "error": str(exc), "entries": []}
                        self._entrypoints_all_cache = (scanned, tuple(all_entries))
            files_scanned, raw_entries = self._entrypoints_all_cache
            entries = [
                e for e in raw_entries
                if (norm_kind == "all" or e["kind"] == norm_kind)
                and (not q_low or q_low in f"{e['file']} {e['name']} {e['snippet']}".lower())
            ]
        else:
            try:
                files_scanned, scanned_entries = self._scan_entrypoints_uncached(
                    directory=norm_dir, norm_kind=norm_kind,
                )
            except ValueError as exc:
                return {"tool": "code.list_entrypoints", "error": str(exc), "entries": []}
            entries = [
                e for e in scanned_entries
                if not q_low or q_low in f"{e['file']} {e['name']} {e['snippet']}".lower()
            ]

        kept = entries[:cap]
        entries_text = "\n".join(
            f"{e['file']}:{e['line']} [{e['kind']}] {e['name']} | {e['snippet'][:90]}"
            for e in kept
        )
        return {
            "tool": "code.list_entrypoints",
            "directory": directory or ".",
            "kind": norm_kind,
            "query": query,
            "files_scanned": files_scanned,
            "total_matched": len(entries),
            "truncated": len(entries) > cap,
            "entries": kept,
            "entries_text": entries_text,
        }

    def _extract_import_targets(
        self,
        caller_rel: str,
        lines: list[str],
        indexed_rels: set[str],
    ) -> list[tuple[str, set[str]]]:
        """Resolve local imported files and explicitly imported symbol names."""
        lang = _language_for(caller_rel)
        caller_dir = PurePosixPath(caller_rel).parent
        targets: dict[str, set[str]] = {}

        def _register_candidate_mod(mod_path: str, names: set[str]) -> None:
            clean = mod_path.strip().replace("\\", "/")
            if not clean:
                return
            suffixes = (
                ".py", "/__init__.py", ".ts", ".tsx", ".js", ".jsx",
                "/index.ts", "/index.tsx", "/index.js", ".go", ".c", ".h", ".hpp",
                ".java", ".rs", ".rb", ".php",
            )
            candidates: list[str] = []
            if clean.startswith("."):
                # Relative path resolution (JS/TS ./foo, ../bar or Python .foo)
                base_dir = caller_dir
                if lang == "python" and "/" not in clean:
                    dots = len(clean) - len(clean.lstrip("."))
                    rem = clean[dots:].replace(".", "/")
                    for _ in range(max(0, dots - 1)):
                        base_dir = base_dir.parent
                    joined = (base_dir / rem).as_posix() if rem else base_dir.as_posix()
                else:
                    parts = list(base_dir.parts)
                    for seg in clean.split("/"):
                        if seg in {"", "."}:
                            continue
                        if seg == "..":
                            if parts:
                                parts.pop()
                        else:
                            parts.append(seg)
                    joined = "/".join(parts)
                candidates.append(joined)
            else:
                slash_mod = clean.replace(".", "/") if lang == "python" else clean
                candidates.append(slash_mod)
                if lang == "c" and caller_dir.as_posix() not in {"", "."}:
                    candidates.append((caller_dir / clean).as_posix())
                # Also match under common source roots (src/, backend/, packages/*/)
                for rel in indexed_rels:
                    if rel == slash_mod or rel.endswith(f"/{slash_mod}") or any(
                        rel == f"{slash_mod}{suf}" or rel.endswith(f"/{slash_mod}{suf}")
                        for suf in (".py", "/__init__.py", ".ts", ".js", "/index.ts", ".h", ".hpp", ".go")
                    ):
                        targets.setdefault(rel, set()).update(names)

            for base in candidates:
                norm = _strip_leading_dot_slash(base)
                if not norm:
                    continue
                if norm in indexed_rels:
                    targets.setdefault(norm, set()).update(names)
                    continue
                for suf in suffixes:
                    probe = f"{norm}{suf}"
                    if probe in indexed_rels:
                        targets.setdefault(probe, set()).update(names)
                        break

        in_go_block = False
        for raw in lines[:160]:
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", "//", "/*")):
                if lang == "c":
                    cm = _IMPORT_SPEC_C_RE.match(raw)
                    if cm:
                        _register_candidate_mod(cm.group("hdr"), set())
                continue
            if lang == "python":
                fm = _IMPORT_SPEC_PY_FROM_RE.match(raw)
                if fm:
                    mod = fm.group("mod")
                    raw_names = fm.group("names").strip("() ")
                    names = {
                        part.split(" as ")[0].strip()
                        for part in raw_names.split(",")
                        if part.strip()
                    }
                    _register_candidate_mod(mod, names)
                    continue
                im = _IMPORT_SPEC_PY_IMP_RE.match(raw)
                if im:
                    for mod in im.group("mods").split(","):
                        m_clean = mod.strip()
                        if m_clean:
                            _register_candidate_mod(m_clean, set())
                    continue
            elif lang == "ts":
                for jm in _IMPORT_SPEC_JS_RE.finditer(raw):
                    spec = jm.group("es") or jm.group("cjs") or ""
                    if spec.startswith("."):
                        _register_candidate_mod(spec, set())
            elif lang == "go":
                if stripped.startswith("import ("):
                    in_go_block = True
                    continue
                if in_go_block and stripped.startswith(")"):
                    in_go_block = False
                    continue
                if in_go_block or stripped.startswith("import "):
                    gm = _IMPORT_SPEC_GO_RE.match(stripped.removeprefix("import "))
                    if gm:
                        pkg = gm.group("pkg")
                        tail = pkg.rsplit("/", 1)[-1]
                        for rel in indexed_rels:
                            if rel.endswith(".go") and PurePosixPath(rel).parent.name == tail:
                                targets.setdefault(rel, set())

        return list(targets.items())

    def resolve_callee(
        self,
        relpath: str,
        symbol: str,
        *,
        caller_symbol: str = "",
        max_hits: int = 6,
    ) -> dict[str, Any]:
        """Resolve where callee ``symbol`` called from ``relpath`` is defined.

        Resolution priority (fast, import-accurate):
        1. Same file (``relpath``)
        2. Directly imported modules resolved from ``relpath``'s import header
        3. Same directory / same top-level package
        4. Repository-wide production fallback (tests excluded, examples demoted)
        """
        raw_sym = str(symbol or "").strip()
        if not raw_sym or not re.fullmatch(r"[A-Za-z_$.][\w$.:-]{0,120}", raw_sym):
            return {
                "tool": "code.resolve_callee",
                "caller_file": relpath,
                "symbol": raw_sym,
                "error": "symbol must be a valid identifier or Class.method",
                "definitions": [],
            }
        try:
            caller_path = self._resolve_safe_file(relpath)
        except ValueError as exc:
            return {
                "tool": "code.resolve_callee",
                "caller_file": relpath,
                "symbol": raw_sym,
                "error": str(exc),
                "definitions": [],
            }

        caller_rel = caller_path.relative_to(self.root).as_posix()
        cap = max(1, min(int(max_hits), 15))
        if "." in raw_sym:
            qualifier, short = raw_sym.rsplit(".", 1)
            qualifier = qualifier.rsplit(".", 1)[-1]
        elif "::" in raw_sym:
            qualifier, short = raw_sym.rsplit("::", 1)
        else:
            qualifier, short = "", raw_sym

        try:
            caller_lines = caller_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            caller_lines = []

        # Auto-resolve enclosing caller symbol for function-level FactGraph edges.
        resolved_caller_sym = str(caller_symbol or "").strip()
        resolved_caller_line = 0
        if not resolved_caller_sym and caller_lines:
            if caller_rel.endswith(".py"):
                from vulnagent.research.ast_index import find_python_call_enclosing_symbol

                py_caller = find_python_call_enclosing_symbol(caller_lines, raw_sym)
                if py_caller is not None:
                    resolved_caller_sym, resolved_caller_line = py_caller
            if not resolved_caller_sym:
                call_pat = re.compile(rf"\b{re.escape(short)}\s*\(")
                caller_spans = extract_symbol_spans(caller_rel, caller_lines, max_symbols=300)
                for lineno, line_txt in enumerate(caller_lines, start=1):
                    if not call_pat.search(line_txt):
                        continue
                    best_span = None
                    for sp in caller_spans:
                        if sp.kind in {"function", "method"} and sp.start_line <= lineno <= sp.end_line:
                            if best_span is None or (sp.end_line - sp.start_line) < (best_span.end_line - best_span.start_line):
                                best_span = sp
                    if best_span is not None:
                        resolved_caller_sym = (
                            f"{best_span.parent_name}.{best_span.name}"
                            if best_span.parent_name
                            else best_span.name
                        )
                        resolved_caller_line = best_span.start_line
                        break
        elif resolved_caller_sym and caller_lines:
            for sp in extract_symbol_spans(caller_rel, caller_lines, max_symbols=300):
                full_n = f"{sp.parent_name}.{sp.name}" if sp.parent_name else sp.name
                if sp.kind in {"function", "method"} and (sp.name == resolved_caller_sym or full_n == resolved_caller_sym):
                    resolved_caller_line = sp.start_line
                    break

        defs: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()

        def _scan_file(rel: str, path: Path, via: str) -> None:
            if len(defs) >= cap:
                return
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return
            if short not in text:
                return
            lines = text.splitlines()
            for span in extract_symbol_spans(rel, lines, max_symbols=400):
                if len(defs) >= cap:
                    break
                if span.kind == "binding" or span.name != short:
                    continue
                if qualifier and span.parent_name and span.parent_name.lower() != qualifier.lower():
                    # Keep qualifier match prioritized; skip mismatched class methods.
                    continue
                key = (rel, span.start_line, span.name)
                if key in seen:
                    continue
                seen.add(key)
                sig = lines[span.start_line - 1].strip()[:140] if 1 <= span.start_line <= len(lines) else ""
                defs.append({
                    "file": rel,
                    "symbol": f"{span.parent_name}.{span.name}" if span.parent_name else span.name,
                    "kind": span.kind,
                    "start_line": span.start_line,
                    "end_line": span.end_line,
                    "via": via,
                    "signature": sig,
                })

        # Tier 0: same file
        _scan_file(caller_rel, caller_path, "same_file")

        indexed = self.warm_file_index()
        path_by_rel = {rel: p for rel, p in indexed}
        indexed_rels = set(path_by_rel.keys())

        # Tier 1: direct imports from caller_rel
        if len(defs) < cap:
            imported_targets = self._extract_import_targets(caller_rel, caller_lines, indexed_rels)
            # Prioritize modules that explicitly imported ``short`` or ``qualifier``.
            imported_targets.sort(
                key=lambda pair: (
                    0 if (short in pair[1] or (qualifier and qualifier in pair[1])) else 1,
                    pair[0],
                )
            )
            for target_rel, _names in imported_targets:
                if len(defs) >= cap:
                    break
                if target_rel != caller_rel and target_rel in path_by_rel:
                    _scan_file(target_rel, path_by_rel[target_rel], "import")

        # Tier 2: same directory / same top-level package
        if len(defs) < cap:
            caller_dir = PurePosixPath(caller_rel).parent.as_posix()
            top_pkg = caller_rel.split("/", 1)[0] if "/" in caller_rel else ""
            nearby = [
                (rel, p) for rel, p in indexed
                if rel != caller_rel
                and not is_test_path(rel)
                and (
                    (caller_dir not in {"", "."} and rel.startswith(caller_dir + "/"))
                    or (top_pkg and rel.startswith(top_pkg + "/"))
                )
            ]
            nearby.sort(key=lambda pair: (
                1 if is_example_path(pair[0]) else 0,
                0 if (caller_dir not in {"", "."} and pair[0].startswith(caller_dir + "/")) else 1,
                pair[0],
            ))
            for rel, p in nearby[:250]:
                if len(defs) >= cap:
                    break
                _scan_file(rel, p, "same_package")

        # Tier 3: repo-wide fallback (only when Tiers 0-2 found nothing)
        if not defs:
            others = [
                (rel, p) for rel, p in indexed
                if rel != caller_rel and not is_test_path(rel)
            ]
            others.sort(key=lambda pair: (1 if is_example_path(pair[0]) else 0, pair[0]))
            for rel, p in others[:300]:
                if len(defs) >= cap:
                    break
                _scan_file(rel, p, "repo_scan")

        source_tier = defs[0]["via"] if defs else "not_found"
        return {
            "tool": "code.resolve_callee",
            "caller_file": caller_rel,
            "caller_symbol": resolved_caller_sym,
            "caller_line": resolved_caller_line,
            "symbol": raw_sym,
            "resolution_source": source_tier,
            "definitions": defs,
        }

    def _extract_high_security_ops(
        self,
        lines: list[str],
        norm_rel: str,
        s_line: int,
        e_line: int,
        *,
        max_ops: int = 8,
    ) -> list[dict[str, Any]]:
        """Extract high-priority security operations across ``s_line..e_line``."""
        lang = _language_for(norm_rel)
        _masked, comments = _mask_source_lines(lines, lang)
        high_ops: list[dict[str, Any]] = []
        for lineno in range(max(1, s_line + 1), min(len(lines), e_line) + 1):
            if lineno in comments:
                continue
            raw_line = lines[lineno - 1]
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", '"""', "'''")):
                continue
            if _OP_NON_EXEC_RE.match(raw_line):
                continue
            matched_kind = ""
            for op_kind, pat in _OP_PATTERNS:
                if pat.search(raw_line):
                    matched_kind = op_kind
                    break
            if matched_kind:
                high_ops.append({
                    "line": lineno,
                    "op_kind": matched_kind,
                    "code": stripped[:140],
                })
        # When more than max_ops exist in a very long function, keep both early
        # and late ops so tail sinks (e.g. insert/commit/exec) are never dropped.
        if len(high_ops) > max_ops:
            half = max_ops // 2
            high_ops = high_ops[:half] + high_ops[-(max_ops - half):]
        return high_ops

    def inspect_function_ops(
        self,
        relpath: str,
        symbol: str,
        *,
        occurrence: int = 1,
        max_ops: int = 25,
    ) -> dict[str, Any]:
        """List security-relevant operations, guards, and calls inside one symbol.

        Returns exact 1-based line numbers classified by operation kind
        (``exec_cmd``, ``dynamic_load``, ``io_fs``, ``db_store``, ``network``,
        ``auth_guard``, ``input_validation``, ``call``) while skipping comments,
        docstrings, and logs.
        """
        sym_query = str(symbol or "").strip()
        if not sym_query:
            return {"tool": "code.inspect_function_ops", "error": "symbol must be non-empty", "ops": []}
        try:
            target = self._resolve_safe_file(relpath)
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except (ValueError, OSError) as exc:
            return {"tool": "code.inspect_function_ops", "error": str(exc), "ops": []}

        norm_rel = target.relative_to(self.root).as_posix()
        spans = extract_symbol_spans(norm_rel, lines, max_symbols=2000)
        q_low = sym_query.lower()
        matches = [
            s for s in spans
            if s.name.lower() == q_low
            or (s.parent_name and f"{s.parent_name}.{s.name}".lower() == q_low)
        ]
        if not matches:
            matches = [
                s for s in spans
                if q_low in s.name.lower()
                or (s.parent_name and q_low in f"{s.parent_name}.{s.name}".lower())
            ]
        if not matches:
            return {
                "tool": "code.inspect_function_ops",
                "file": norm_rel,
                "symbol": sym_query,
                "error": f"symbol {sym_query!r} not found in {norm_rel}",
                "ops": [],
            }
        idx = max(0, min(int(occurrence) - 1, len(matches) - 1))
        chosen = matches[idx]
        s_line = chosen.start_line
        e_line = min(chosen.end_line, len(lines), s_line + 300)
        lang = _language_for(norm_rel)
        _masked, comments = _mask_source_lines(lines, lang)

        cap = max(1, min(int(max_ops), 40))
        high_ops: list[dict[str, Any]] = []
        generic_calls: list[dict[str, Any]] = []

        for lineno in range(s_line + 1, e_line + 1):
            if lineno in comments:
                continue
            raw_line = lines[lineno - 1]
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", '"""', "'''")):
                continue
            if _OP_NON_EXEC_RE.match(raw_line):
                continue

            matched_kind = ""
            for op_kind, pat in _OP_PATTERNS:
                if pat.search(raw_line):
                    matched_kind = op_kind
                    break
            if not matched_kind:
                g_kinds = _detect_guards(raw_line)
                if g_kinds & {"auth_middleware", "authz_permission", "ownership_tenant"}:
                    matched_kind = "auth_guard"
                elif "input_validation" in g_kinds:
                    matched_kind = "input_validation"

            if matched_kind:
                high_ops.append({
                    "line": lineno,
                    "op_kind": matched_kind,
                    "code": stripped[:140],
                })
                continue

            cm = _OP_GENERIC_CALL_RE.search(raw_line)
            if cm:
                callee_tok = cm.group(0).rstrip("(").strip().split(".")[-1].split()[-1]
                if callee_tok not in _OP_CALL_CONTROL_STOP:
                    generic_calls.append({
                        "line": lineno,
                        "op_kind": "call",
                        "code": stripped[:140],
                    })

        # Keep all security-relevant ops first, then fill remaining slots with calls,
        # finally sorting chronologically by line number for readability.
        chosen_ops = high_ops[:cap]
        if len(chosen_ops) < cap:
            chosen_ops.extend(generic_calls[: cap - len(chosen_ops)])
        chosen_ops.sort(key=lambda item: item["line"])

        full_name = f"{chosen.parent_name}.{chosen.name}" if chosen.parent_name else chosen.name
        ops_text = "\n".join(
            f"L{op['line']} [{op['op_kind']}] {op['code']}" for op in chosen_ops
        )
        return {
            "tool": "code.inspect_function_ops",
            "file": norm_rel,
            "symbol": full_name,
            "start_line": s_line,
            "end_line": chosen.end_line,
            "ops_count": len(chosen_ops),
            "ops": chosen_ops,
            "ops_text": ops_text,
        }

    @staticmethod
    def tool_descriptions(
        *,
        include_symbol_tools: bool = True,
        profile: str = "all",
        include_semantic: bool = False,
        enable_trace_calls: bool = True,
        enable_micro_poc: bool = True,
        enable_repo_map: bool = True,
    ) -> dict[str, str]:
        """Exact argument-schema descriptions for InteractiveAgentLoop prompts."""
        allowed = _TOOL_PROFILES.get(profile, _TOOL_PROFILES["all"])
        if not enable_trace_calls:
            allowed = allowed - {"code.trace_calls"}
        if not enable_micro_poc:
            allowed = allowed - {"code.prove_micro_poc"}
        if not enable_repo_map:
            allowed = allowed - {"code.repo_map"}
        descriptions = {
            "code.list_files": (
                "List admitted source files. Args: "
                '{"glob_pattern":"*","directory":"","limit":60}'
            ),
            "code.search_text": (
                "Search literal/regex across whole repo. Args: "
                '{"query":"text","glob_pattern":"","regex":false,"case_sensitive":false,"include_tests":false,"max_hits":30}'
            ),
            "code.read_lines": (
                "Read exact 1-based line-numbered slice with SHA-256. Args: "
                '{"relpath":"path/to/file","start_line":1,"end_line":80}'
            ),
            "code.find_callers": (
                "Find definitions and cross-file call sites for a symbol. Pass prefer_dir or def_file for common method names. Args: "
                '{"symbol":"funcName","max_hits":30,"prefer_dir":"packages/subsystem","def_file":"path/to/def.py"}'
            ),
            "code.diff_sibling_routes": (
                "Compare sibling routes to surface missing auth/permission guards. Args: "
                '{"directory":"","max_anomalies":20}'
            ),
            "code.list_entrypoints": (
                "Enumerate external entrypoints (routes, CLI, public exports, workflow triggers). Args: "
                '{"directory":"","kind":"all|route|cli|export|workflow","query":"","limit":40}'
            ),
            # Dense retrieval beats guessing grep tokens: describe a *behaviour*
            # ("upload handler that writes user path to disk") and jump to the
            # function that implements it.
            "code.semantic_search": (
                "Semantic (bge-m3 + bge-reranker-v2-m3) search over production functions; "
                "use it when you know WHAT the code does but not WHAT it is named. Args: "
                '{"query":"natural language description of the code behaviour","top_k":10}'
            ),
            "code.repo_map": (
                "Zero-LLM package atlas: package roots, manifests, entrypoints, middleware and sink counts. Args: "
                '{"query":"optional subsystem hint","max_packages":12}'
            ),
            "code.trace_calls": (
                "Trace caller/callee chains across Python and JS/TS functions. Args: "
                '{"symbol":"funcName","direction":"down|up","max_hops":4,"max_paths":12}'
            ),
            "code.prove_micro_poc": (
                "Run one harmless guard probe in the injected no-network sandbox; only an observed guard_blocked boolean counts. Args: "
                '{"kind":"path_traversal|command_injection|ssrf|template_injection|insecure_deserialization","payload":"probe","expectation":"blocked|allowed"}'
            ),
        }
        if include_symbol_tools:
            descriptions["code.get_outline"] = (
                "List compact symbol ranges in one file (use before paging large files; optional name_filter/start_line). Args: "
                '{"relpath":"path/to/file","max_symbols":120,"kind_filter":"","name_filter":"","start_line":1}'
            )
            descriptions["code.read_symbol"] = (
                "Read a named function/method/class (with preceding decorators) by name or Class.method. Args: "
                '{"relpath":"path/to/file","symbol":"funcName","occurrence":1,"max_lines":160}'
            )
            descriptions["code.resolve_callee"] = (
                "Resolve where a callee symbol called inside relpath is defined (import-aware downward jump). Args: "
                '{"relpath":"path/to/caller","symbol":"calleeName","caller_symbol":"optionalCallerFn","max_hits":6}'
            )
            descriptions["code.inspect_function_ops"] = (
                "List security-relevant operations, I/O/DB/exec sinks, and guards inside one function with exact 1-based lines. Args: "
                '{"relpath":"path/to/file","symbol":"funcName","occurrence":1,"max_ops":25}'
            )
        return {
            k: v for k, v in descriptions.items()
            if k in allowed and (include_semantic or k != "code.semantic_search")
        }

    @staticmethod
    def tool_schemas(
        *,
        include_symbol_tools: bool = True,
        profile: str = "all",
        include_semantic: bool = False,
        enable_trace_calls: bool = True,
        enable_micro_poc: bool = True,
        enable_repo_map: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """OpenAI-compatible JSON schemas for native tool calling."""
        allowed = _TOOL_PROFILES.get(profile, _TOOL_PROFILES["all"])
        if not enable_trace_calls:
            allowed = allowed - {"code.trace_calls"}
        if not enable_micro_poc:
            allowed = allowed - {"code.prove_micro_poc"}
        if not enable_repo_map:
            allowed = allowed - {"code.repo_map"}
        schemas: dict[str, dict[str, Any]] = {
            "code.list_files": {
                "type": "object",
                "properties": {
                    "glob_pattern": {"type": "string", "description": "Glob pattern such as '**/*.py' or '*'"},
                    "directory": {"type": "string", "description": "Optional repo-relative subdirectory"},
                    "limit": {"type": "integer", "description": "Max files returned (default 60)"},
                },
            },
            "code.search_text": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Literal or regex text to search"},
                    "glob_pattern": {"type": "string", "description": "Optional glob filter"},
                    "regex": {"type": "boolean", "description": "Interpret query as regex"},
                    "case_sensitive": {"type": "boolean"},
                    "include_tests": {"type": "boolean"},
                    "max_hits": {"type": "integer"},
                },
                "required": ["query"],
            },
            "code.read_lines": {
                "type": "object",
                "properties": {
                    "relpath": {"type": "string", "description": "Repo-relative file path"},
                    "start_line": {"type": "integer", "description": "1-based start line"},
                    "end_line": {"type": "integer", "description": "1-based inclusive end line"},
                },
                "required": ["relpath", "start_line", "end_line"],
            },
            "code.find_callers": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "Function or method name"},
                    "max_hits": {"type": "integer"},
                    "prefer_dir": {"type": "string", "description": "Preferred subsystem directory"},
                    "def_file": {"type": "string", "description": "File defining the symbol"},
                },
                "required": ["symbol"],
            },
            "code.diff_sibling_routes": {
                "type": "object",
                "properties": {
                    "directory": {"type": "string", "description": "Optional subdirectory to scope route diffing"},
                    "max_anomalies": {"type": "integer"},
                },
            },
            "code.list_entrypoints": {
                "type": "object",
                "properties": {
                    "directory": {"type": "string"},
                    "kind": {"type": "string", "enum": ["all", "route", "cli", "export", "workflow"]},
                    "query": {"type": "string", "description": "Optional substring filter"},
                    "limit": {"type": "integer"},
                },
            },
            "code.semantic_search": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Behavioural description of the code you need",
                    },
                    "top_k": {"type": "integer", "description": "Max anchors (default 10)"},
                },
                "required": ["query"],
            },
            "code.repo_map": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Optional subsystem hint"},
                    "max_packages": {"type": "integer"},
                },
            },
            "code.trace_calls": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "Function or method name"},
                    "direction": {"type": "string", "enum": ["down", "up"]},
                    "max_hops": {"type": "integer"},
                    "max_paths": {"type": "integer"},
                },
                "required": ["symbol"],
            },
            "code.prove_micro_poc": {
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": [
                            "path_traversal", "command_injection", "ssrf",
                            "template_injection", "insecure_deserialization",
                        ],
                    },
                    "payload": {"type": "string"},
                    "expectation": {"type": "string", "enum": ["blocked", "allowed"]},
                },
                "required": ["kind", "payload", "expectation"],
            },
        }
        if include_symbol_tools:
            schemas["code.get_outline"] = {
                "type": "object",
                "properties": {
                    "relpath": {"type": "string", "description": "Repo-relative file path"},
                    "max_symbols": {"type": "integer"},
                    "kind_filter": {"type": "string"},
                    "name_filter": {"type": "string"},
                    "start_line": {"type": "integer"},
                },
                "required": ["relpath"],
            }
            schemas["code.read_symbol"] = {
                "type": "object",
                "properties": {
                    "relpath": {"type": "string", "description": "Repo-relative file path"},
                    "symbol": {"type": "string", "description": "Symbol name or Class.method"},
                    "occurrence": {"type": "integer"},
                    "max_lines": {"type": "integer"},
                },
                "required": ["relpath", "symbol"],
            }
            schemas["code.resolve_callee"] = {
                "type": "object",
                "properties": {
                    "relpath": {"type": "string", "description": "Caller repo-relative file path"},
                    "symbol": {"type": "string", "description": "Callee symbol name"},
                    "caller_symbol": {"type": "string", "description": "Optional enclosing caller function name"},
                    "max_hits": {"type": "integer"},
                },
                "required": ["relpath", "symbol"],
            }
            schemas["code.inspect_function_ops"] = {
                "type": "object",
                "properties": {
                    "relpath": {"type": "string", "description": "Repo-relative file path"},
                    "symbol": {"type": "string", "description": "Function or method name"},
                    "occurrence": {"type": "integer"},
                    "max_ops": {"type": "integer"},
                },
                "required": ["relpath", "symbol"],
            }
        return {
            k: v for k, v in schemas.items()
            if k in allowed and (include_semantic or k != "code.semantic_search")
        }

    def as_async_tools(
        self,
        *,
        include_symbol_tools: bool = True,
        profile: str = "all",
        include_semantic: bool = False,
        enable_trace_calls: bool = True,
        enable_micro_poc: bool = True,
        enable_repo_map: bool = True,
    ) -> dict[str, Any]:
        """Expose bounded async tool adapters ready for ``InteractiveAgentLoop``.

        Accepts common LLM argument aliases (e.g. ``glob``/``pattern``,
        ``file``/``path``, ``start``/``end``) while keeping strict path containment.
        ``profile`` supports ``"all"``, ``"bottom_up"``, and ``"top_down"``.
        """
        allowed = _TOOL_PROFILES.get(profile, _TOOL_PROFILES["all"])
        if not enable_trace_calls:
            allowed = allowed - {"code.trace_calls"}
        if not enable_micro_poc:
            allowed = allowed - {"code.prove_micro_poc"}
        if not enable_repo_map:
            allowed = allowed - {"code.repo_map"}

        async def _list_files(**kwargs: Any) -> dict[str, Any]:
            glob_pattern = str(
                kwargs.get("glob_pattern")
                or kwargs.get("glob")
                or kwargs.get("pattern")
                or "*"
            )
            directory = str(
                kwargs.get("directory")
                or kwargs.get("dir")
                or kwargs.get("path")
                or ""
            )
            limit = int(kwargs.get("limit") or kwargs.get("max_results") or 60)
            return await asyncio.to_thread(
                self.list_files,
                glob_pattern=glob_pattern,
                directory=directory,
                limit=limit,
            )

        async def _search_text(**kwargs: Any) -> dict[str, Any]:
            query = str(
                kwargs.get("query")
                or kwargs.get("pattern")
                or kwargs.get("text")
                or kwargs.get("term")
                or ""
            )
            glob_pattern = str(
                kwargs.get("glob_pattern")
                or kwargs.get("glob")
                or kwargs.get("file_glob")
                or kwargs.get("directory")
                or kwargs.get("dir")
                or kwargs.get("path")
                or ""
            )
            max_hits = int(
                kwargs.get("max_hits")
                or kwargs.get("limit")
                or kwargs.get("max_results")
                or 30
            )
            regex = bool(kwargs.get("regex", False))
            if "case_sensitive" in kwargs:
                case_sensitive = bool(kwargs["case_sensitive"])
            elif "ignore_case" in kwargs:
                case_sensitive = not bool(kwargs["ignore_case"])
            elif "case_insensitive" in kwargs:
                case_sensitive = not bool(kwargs["case_insensitive"])
            else:
                case_sensitive = False
            return await asyncio.to_thread(
                self.search_text,
                query,
                glob_pattern=glob_pattern,
                max_hits=max_hits,
                regex=regex,
                case_sensitive=case_sensitive,
                include_tests=bool(kwargs.get("include_tests", False)),
            )

        async def _read_lines(**kwargs: Any) -> dict[str, Any]:
            relpath = str(
                kwargs.get("relpath")
                or kwargs.get("file")
                or kwargs.get("path")
                or ""
            )
            start_line = int(
                kwargs.get("start_line")
                or kwargs.get("start")
                or kwargs.get("from_line")
                or 1
            )
            end_line = int(
                kwargs.get("end_line")
                or kwargs.get("end")
                or kwargs.get("to_line")
                or (start_line + 79)
            )
            return await asyncio.to_thread(
                self.read_lines,
                relpath,
                start_line=start_line,
                end_line=end_line,
            )

        async def _find_callers(**kwargs: Any) -> dict[str, Any]:
            symbol = str(
                kwargs.get("symbol")
                or kwargs.get("name")
                or kwargs.get("query")
                or ""
            )
            max_hits = int(kwargs.get("max_hits") or kwargs.get("limit") or 30)
            prefer_dir = str(
                kwargs.get("prefer_dir")
                or kwargs.get("directory")
                or kwargs.get("dir")
                or ""
            )
            def_file = str(
                kwargs.get("def_file")
                or kwargs.get("file")
                or kwargs.get("relpath")
                or ""
            )
            return await asyncio.to_thread(
                self.find_callers,
                symbol,
                max_hits=max_hits,
                prefer_dir=prefer_dir,
                def_file=def_file,
            )

        async def _get_outline(**kwargs: Any) -> dict[str, Any]:
            relpath = str(
                kwargs.get("relpath")
                or kwargs.get("file")
                or kwargs.get("path")
                or ""
            )
            max_symbols = int(kwargs.get("max_symbols") or kwargs.get("limit") or 120)
            kind_filter = str(kwargs.get("kind_filter") or kwargs.get("kind") or "")
            name_filter = str(kwargs.get("name_filter") or kwargs.get("filter") or "")
            start_line = int(kwargs.get("start_line") or kwargs.get("from_line") or 1)
            full = await asyncio.to_thread(
                self.get_outline,
                relpath,
                max_symbols=max_symbols,
                kind_filter=kind_filter,
                name_filter=name_filter,
                start_line=start_line,
            )
            # Deliver compact text representation to the agent loop (4x denser
            # than JSON dicts so 1,500-2,800 line files fit without truncation).
            compact = {k: v for k, v in full.items() if k != "symbols"}
            return compact

        async def _read_symbol(**kwargs: Any) -> dict[str, Any]:
            relpath = str(
                kwargs.get("relpath")
                or kwargs.get("file")
                or kwargs.get("path")
                or ""
            )
            symbol = str(
                kwargs.get("symbol")
                or kwargs.get("name")
                or ""
            )
            occurrence = int(kwargs.get("occurrence") or 1)
            max_lines = int(kwargs.get("max_lines") or kwargs.get("limit") or 160)
            return await asyncio.to_thread(
                self.read_symbol,
                relpath,
                symbol,
                occurrence=occurrence,
                max_lines=max_lines,
            )

        async def _diff_sibling_routes(**kwargs: Any) -> dict[str, Any]:
            directory = str(
                kwargs.get("directory")
                or kwargs.get("dir")
                or kwargs.get("path")
                or ""
            )
            max_anomalies = int(kwargs.get("max_anomalies") or kwargs.get("limit") or 20)
            return await asyncio.to_thread(
                self.diff_sibling_routes,
                directory=directory,
                max_anomalies=max_anomalies,
            )

        async def _list_entrypoints(**kwargs: Any) -> dict[str, Any]:
            directory = str(
                kwargs.get("directory")
                or kwargs.get("dir")
                or kwargs.get("path")
                or ""
            )
            kind = str(kwargs.get("kind") or "all")
            query = str(kwargs.get("query") or kwargs.get("filter") or "")
            limit = int(kwargs.get("limit") or kwargs.get("max_results") or 40)
            full = await asyncio.to_thread(
                self.list_entrypoints,
                directory=directory,
                kind=kind,
                query=query,
                limit=limit,
            )
            # Deliver compact entries_text to agent prompts (avoids JSON bloat).
            return {k: v for k, v in full.items() if k != "entries"}

        async def _resolve_callee(**kwargs: Any) -> dict[str, Any]:
            relpath = str(
                kwargs.get("relpath")
                or kwargs.get("file")
                or kwargs.get("path")
                or kwargs.get("caller_file")
                or ""
            )
            symbol = str(
                kwargs.get("symbol")
                or kwargs.get("callee")
                or kwargs.get("name")
                or ""
            )
            caller_symbol = str(
                kwargs.get("caller_symbol")
                or kwargs.get("from_symbol")
                or ""
            )
            max_hits = int(kwargs.get("max_hits") or kwargs.get("limit") or 6)
            return await asyncio.to_thread(
                self.resolve_callee,
                relpath,
                symbol,
                caller_symbol=caller_symbol,
                max_hits=max_hits,
            )

        async def _inspect_function_ops(**kwargs: Any) -> dict[str, Any]:
            relpath = str(
                kwargs.get("relpath")
                or kwargs.get("file")
                or kwargs.get("path")
                or ""
            )
            symbol = str(
                kwargs.get("symbol")
                or kwargs.get("name")
                or ""
            )
            occurrence = int(kwargs.get("occurrence") or 1)
            max_ops = int(kwargs.get("max_ops") or kwargs.get("limit") or 25)
            full = await asyncio.to_thread(
                self.inspect_function_ops,
                relpath,
                symbol,
                occurrence=occurrence,
                max_ops=max_ops,
            )
            return {k: v for k, v in full.items() if k != "ops"}

        async def _repo_map(**kwargs: Any) -> dict[str, Any]:
            query = str(kwargs.get("query") or kwargs.get("hint") or "")
            max_packages = int(kwargs.get("max_packages") or kwargs.get("limit") or 12)
            return await asyncio.to_thread(
                self.repo_map, query=query, max_packages=max_packages)

        async def _trace_calls(**kwargs: Any) -> dict[str, Any]:
            symbol = str(
                kwargs.get("symbol") or kwargs.get("name") or kwargs.get("function") or "")
            direction = str(kwargs.get("direction") or "down")
            max_hops = int(kwargs.get("max_hops") or kwargs.get("hops") or 4)
            max_paths = int(kwargs.get("max_paths") or kwargs.get("limit") or 12)
            return await asyncio.to_thread(
                self.trace_calls, symbol,
                direction=direction, max_hops=max_hops, max_paths=max_paths)

        async def _prove_micro_poc(**kwargs: Any) -> dict[str, Any]:
            kind = str(kwargs.get("kind") or "")
            payload = str(kwargs.get("payload") or "")
            expectation = str(kwargs.get("expectation") or "")
            return await asyncio.to_thread(
                self.prove_micro_poc, kind, payload, expectation)

        tools: dict[str, Any] = {
            "code.list_files": _list_files,
            "code.search_text": _search_text,
            "code.read_lines": _read_lines,
            "code.find_callers": _find_callers,
            "code.diff_sibling_routes": _diff_sibling_routes,
            "code.list_entrypoints": _list_entrypoints,
            "code.repo_map": _repo_map,
            "code.trace_calls": _trace_calls,
            "code.prove_micro_poc": _prove_micro_poc,
        }
        if include_semantic:
            async def _semantic_search(**kwargs: Any) -> dict[str, Any]:
                query = str(
                    kwargs.get("query")
                    or kwargs.get("description")
                    or kwargs.get("text")
                    or ""
                )
                top_k = int(kwargs.get("top_k") or kwargs.get("limit") or 10)
                return await asyncio.to_thread(
                    self.semantic_search, query, top_k=top_k)

            tools["code.semantic_search"] = _semantic_search
        if include_symbol_tools:
            tools["code.get_outline"] = _get_outline
            tools["code.read_symbol"] = _read_symbol
            tools["code.resolve_callee"] = _resolve_callee
            tools["code.inspect_function_ops"] = _inspect_function_ops
        return {k: v for k, v in tools.items() if k in allowed}

    def repo_map(self, *, query: str = "", max_packages: int = 12) -> dict[str, Any]:
        """Return the deterministic zero-LLM package/entry/sink atlas."""
        cache_key = str(query or "")
        if self._repo_atlas_cache is None or self._repo_atlas_cache.get("query") != cache_key:
            atlas = build_repo_atlas(self.root, query=cache_key)
            self._repo_atlas_cache = {
                "query": cache_key,
                "atlas": atlas,
            }
        atlas = self._repo_atlas_cache["atlas"]
        limit = max(1, min(int(max_packages), 50))
        return {
            "status": "ok",
            "query": cache_key,
            "total_files": atlas.total_files,
            "packages": [pkg.as_dict() for pkg in atlas.top(limit)],
            "atlas_text": atlas.to_prompt(max_chars=6000),
        }

    def trace_calls(
        self,
        symbol: str,
        *,
        direction: str = "down",
        max_hops: int = 4,
        max_paths: int = 12,
    ) -> dict[str, Any]:
        """Trace caller/callee chains over the deterministic Python + JS graph."""
        return trace_call_chain(
            self.root,
            symbol,
            direction=direction,
            max_hops=max_hops,
            max_paths=max_paths,
        )

    def prove_micro_poc(
        self, kind: str, payload: str, expectation: str,
    ) -> dict[str, Any]:
        """Run one guarded probe through the injected sandbox runtime."""
        if self.micro_poc_runtime is None:
            return {
                "status": "unavailable",
                "reason": "micro_poc_runtime_not_configured",
            }
        try:
            probe = MicroProbe(
                kind=kind, payload=payload, expectation=expectation)
        except ValueError as exc:
            return {"status": "invalid_probe", "error": str(exc)[:200]}
        return MicroPoCProver(self.micro_poc_runtime).prove(probe).as_dict()

    def semantic_search(self, query: str, *, top_k: int = 10) -> dict[str, Any]:
        """Delegate a behavioural query to the injected dense index (if any)."""
        index = self.semantic_index
        if index is None:
            return {
                "status": "unavailable",
                "reason": "semantic_index_not_configured",
                "hits": 0,
                "results_text": "",
            }
        return index.tool_result(query, top_k=top_k)


def _detect_guards(text: str) -> set[str]:
    found: set[str] = set()
    for name, pattern in _GUARD_PATTERNS:
        if pattern.search(text):
            found.add(name)
    return found


_ROUTER_LEVEL_MIDDLEWARE_RE = re.compile(
    r"(?:router|app|server|api)\s*\.\s*use\s*\(|APIRouter\s*\([^)]*dependencies\s*=|@UseGuards\s*\(",
    re.IGNORECASE,
)


def _detect_router_level_guards(lines: list[str]) -> set[str]:
    """Detect guards applied globally to the whole router/controller file."""
    found: set[str] = set()
    for idx, line in enumerate(lines):
        if _ROUTER_LEVEL_MIDDLEWARE_RE.search(line):
            # Class-level @UseGuards only applies when followed by a class declaration
            if "@UseGuards" in line:
                nearby = "\n".join(lines[idx : min(len(lines), idx + 4)])
                if "class " not in nearby:
                    continue
            found.update(_detect_guards(line))
    return found


__all__ = [
    "RouteGuardRecord",
    "WorkspaceCodeBrowser",
    "is_example_path",
    "is_test_path",
]
