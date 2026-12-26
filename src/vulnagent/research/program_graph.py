"""Unified deterministic multi-language program graph kernel.

The graph is intentionally build-free: Python uses the standard library
``ast`` module, while Go and C/C++ use the already-installed Tree-sitter
wheels.  JavaScript/TypeScript grammars are not installed in the offline
environment, so those files use a bounded deterministic fallback scanner
that still extracts exported functions/classes, route registrations and call
edges.  No remote model, network access or external command is used.

Downstream consumers (source slicing, auth matrices, root-cause tracing and
harness discovery) consume the stable public view exposed by
:class:`MultiLangProgramGraph`: :meth:`extract_routes`,
:meth:`extract_public_apis`, :meth:`shortest_call_path` and
:meth:`collect_k_hop_slice`.
"""

from __future__ import annotations

import ast
import bisect
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import importlib
import json
import logging
import math
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import threading
from typing import Any, Iterable, Sequence

import networkx as nx

LOGGER = logging.getLogger(__name__)

__all__ = [
    "MultiLangProgramGraph",
    "SymbolNode",
    "RouteSpec",
    "PublicAPI",
    "CallEdge",
    "SourceSnippet",
    "ProgramSlice",
    "is_non_production_path",
    "iter_production_files",
    "extract_content_anchor_literals",
    "extract_query_priority_terms",
    "select_content_anchored_files",
    "select_stratified_production_files",
    "PRODUCTION_FILTER_VERSION",
    "build_program_graph",
]

_SOURCE_SUFFIX_LANG: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
}
_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "target", "coverage", ".next", "answers",
    "ground_truth", "third_party",
})
_DENY_SEGMENTS = frozenset({"answers", "ground_truth"})
_MAX_DEFAULT_FILES = 5000
_MAX_DEFAULT_FILE_BYTES = 2 * 1024 * 1024
_MAX_SNIPPET_LINES = 220
_MAX_SNIPPET_CHARS = 12000

# Production-source admission shared by the deterministic audit surfaces.
# Exclude repository-level test/fixture, documentation, benchmark and tooling
# trees, plus conventional per-file test/spec names.  The admission decision is
# made on the repository-relative path, never on the absolute cache path (whose
# parent directories may themselves contain words such as "test" or "tools").
_NON_PRODUCTION_SEGMENTS = frozenset({
    "test", "tests", "__tests__", "unit_tests", "integration_tests", "e2e",
    "spec", "specs",
    "example", "examples", "samples", "cookbook", "cookbooks",
    "doc", "docs", "documentation",
    "benchmark", "benchmarks", "scripts", "migrations",
    "fixture", "fixtures", "testdata", "test_data", "mocks", "__mocks__",
})
# Top-level `tools/` is typically repo dev-tooling, whereas nested
# `src/.../tools/`, `packages/.../tools/`, `internal/.../tools/` are real
# production application code (AI-agent / MCP / SDK tool handlers).
_TOP_LEVEL_ONLY_NON_PRODUCTION_SEGMENTS = frozenset({"tools"})
_NON_PRODUCTION_NAMES = frozenset({"conftest.py", "setup.py"})
_CORE_PRIORITY_DIRS = frozenset({
    "src", "lib", "libs", "server", "api", "routes", "app", "pkg",
    "cmd", "internal", "proxy", "packages", "apps", "extensions", "plugins",
})
_SECURITY_SURFACE_PATH_RE = re.compile(
    r"(?:^|[/_.-])(?:route|routes|router|controller|controllers|handler|handlers|"
    r"endpoint|endpoints|gateway|server|api|auth|oauth|session|jwt|middleware|"
    r"guard|policy|permission|permissions|webhook|webhooks|proxy|exec|sandbox|"
    r"upload|file|files|plugin|plugins|mcp|ws|socket|rpc|graphql|command|"
    r"commands|approve|pairing|security|admin|login|token)(?:[/_.-]|$)",
    re.IGNORECASE,
)


def _stratified_bucket(relpath: str) -> str:
    parts = PurePosixPath(str(relpath).replace("\\", "/")).parts
    if len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}"
    if len(parts) >= 2:
        return parts[0]
    return "(root)"


def _round_robin_take(
    items: Sequence[tuple[str, Path]],
    quota: int,
    taken: set[str],
) -> list[tuple[str, Path]]:
    if quota <= 0 or not items:
        return []
    buckets: dict[str, deque[tuple[str, Path]]] = {}
    for rel, path in items:
        if rel in taken:
            continue
        buckets.setdefault(_stratified_bucket(rel), deque()).append((rel, path))
    picked: list[tuple[str, Path]] = []
    bucket_names = sorted(buckets.keys())
    while len(picked) < quota and bucket_names:
        next_names: list[str] = []
        for bname in bucket_names:
            q = buckets[bname]
            if not q:
                continue
            rel, path = q.popleft()
            taken.add(rel)
            picked.append((rel, path))
            if len(picked) >= quota:
                break
            if q:
                next_names.append(bname)
        bucket_names = next_names
    return picked


_PRIMARY_CORE_DIRS = frozenset({
    "src", "lib", "app", "server", "api", "pkg", "internal", "cmd", "core",
})
_QUERY_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "when", "that", "this", "allow",
    "allows", "allowed", "via", "can", "may", "could", "would", "should",
    "user", "users", "attack", "attacker", "attackers", "vulnerability",
    "arbitrary", "remote", "local", "code", "issue", "bypass", "missing",
    "improper", "check", "checks", "without", "before", "after", "using",
    "into", "over", "under", "between", "file", "files", "line", "lines",
    "function", "method", "request", "requests", "response", "input",
    "output", "value", "values", "data", "error", "handling", "validation",
    "injection", "disclosure", "escalation", "privilege", "denial", "service",
    "execution", "unauthorized", "unauthenticated", "authenticated", "access",
    "control", "security", "flaw", "bug", "cwe", "cve", "ghsa", "high",
    "medium", "low", "critical", "moderate", "affected", "version", "versions",
    "prior", "fixed", "patch", "default", "possible", "lead", "leads",
    "leading", "cause", "causes", "trigger", "triggers", "crafted", "malicious",
})


_ADVISORY_ID_RE = re.compile(
    r"\b(?:cve-\d+-\d+|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b",
    re.IGNORECASE,
)
_ROUTE_PATH_LITERAL_RE = re.compile(
    r"(?<![A-Za-z0-9_.:@])(/[A-Za-z][A-Za-z0-9_.-]{1,32}(?:/[A-Za-z0-9_.:-]{1,32}){0,4})(?![A-Za-z0-9_./])"
)
_NON_ROUTE_SLASH_SEGMENTS = frozenset({
    "json", "html", "plain", "xml", "javascript", "octet-stream", "utf-8",
    "x-www-form-urlencoded", "form-data", "pdf", "png", "jpeg", "svg+xml",
    "http", "https", "tcp", "udp", "tls", "ssl", "xss", "rce", "ssrf", "csrf",
})
_SECURITY_SHORT_ACRONYMS = frozenset({
    "jwt", "sso", "acl", "mcp", "url", "rce", "sql", "xss", "cmd", "key",
    "dns", "xml", "api", "rpc", "tls", "ssh", "otp", "pdf", "zip", "tar",
    "env", "ws",
})
_KEEP_HIGH_DF_ANCHOR_TERMS = frozenset({
    "auth", "token", "jwt", "scope", "scopes", "role", "admin", "proxy",
    "allow", "allowlist", "approve", "approval", "pairing", "sandbox",
    "session", "template", "node", "browser", "command", "commands",
    "profile", "profiles", "device", "platform", "origin", "header",
    "redirect", "verify", "sign", "reset", "reconnect", "connect",
    "relay", "extension", "webhook", "plugin", "plugins", "cache",
    "path", "url", "param", "params", "encode", "quote", "key", "mcp",
    "email", "account", "password", "login", "workflow", "action",
})
_CJK_SECURITY_CONCEPTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("认证", ("auth",)),
    ("授权", ("auth", "allow")),
    ("缓存", ("cache",)),
    ("碰撞", ("cache", "key")),
    ("路径", ("path", "url")),
    ("穿越", ("path",)),
    ("编码", ("encode", "quote")),
    ("参数", ("param",)),
    ("审批", ("approve", "approval")),
    ("白名单", ("allowlist", "allow")),
    ("重连", ("reconnect", "connect")),
    ("沙箱", ("sandbox",)),
    ("会话", ("session",)),
    ("模板", ("template",)),
    ("代理", ("proxy",)),
    ("令牌", ("token",)),
    ("浏览器", ("browser",)),
    ("签名", ("sign", "verify")),
    ("权限", ("scope", "role")),
    ("越权", ("scope", "permission")),
    ("端点", ("route", "endpoint")),
    ("节点", ("node",)),
    ("配对", ("pairing",)),
    ("伪造", ("spoof", "verify")),
    ("可见性", ("visibility",)),
    ("守卫", ("guard",)),
    ("邮箱", ("email",)),
    ("邮件", ("email",)),
    ("账号", ("account",)),
    ("账户", ("account",)),
    ("密码", ("password",)),
    ("重置", ("reset",)),
    ("登录", ("login",)),
    ("接管", ("account", "auth")),
    ("未验证", ("verify", "email")),
    ("供应链", ("workflow", "action", "release")),
)


def extract_query_priority_terms(text: str, *, max_terms: int = 24) -> tuple[str, ...]:
    """Extract normalized lowercase path-matching tokens from public advisory text."""
    raw = _ADVISORY_ID_RE.sub(" ", str(text or ""))
    if not raw.strip():
        return ()
    terms: list[str] = []
    seen: set[str] = set()
    if re.search(r"\bweb[-_\s]?socket\b", raw, re.IGNORECASE):
        for alias in ("websocket", "ws"):
            if alias not in seen:
                seen.add(alias)
                terms.append(alias)
    # Split camelCase/PascalCase before lowercasing so `nodeConnect` -> `node`, `connect`.
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", raw)
    for tok in re.findall(r"[A-Za-z0-9]+", expanded):
        low = tok.lower()
        if (len(low) < 3 and low not in _SECURITY_SHORT_ACRONYMS) or low.isdigit() or low in _QUERY_STOPWORDS:
            continue
        if low not in seen:
            seen.add(low)
            terms.append(low)
        if len(terms) >= max_terms:
            break
    # Map generic CJK security concepts in bilingual advisories to code-vocabulary terms.
    if len(terms) < max_terms and any("\u4e00" <= ch <= "\u9fff" for ch in raw):
        for cjk_key, mapped in _CJK_SECURITY_CONCEPTS:
            if cjk_key in raw:
                for mtok in mapped:
                    if mtok not in seen:
                        seen.add(mtok)
                        terms.append(mtok)
                    if len(terms) >= max_terms:
                        break
            if len(terms) >= max_terms:
                break
    return tuple(terms)


def _path_query_score(relpath: str, terms: Sequence[str]) -> int:
    if not terms:
        return 0
    low = relpath.lower()
    tokens = set(re.findall(r"[a-z0-9]+", low))
    score = 0
    for term in terms:
        if term in tokens:
            score += 3
        elif len(term) >= 4 and term in low:
            score += 1
    return score


def select_stratified_production_files(
    found: Sequence[tuple[str, Path]],
    limit: int,
    *,
    priority_terms: Sequence[str] = (),
) -> list[tuple[str, Path]]:
    """Select up to ``limit`` files without alphabetical subsystem starvation.

    When a monorepo exceeds ``limit`` (e.g. 5,000+ files capped at 800–1,600),
    plain alphabetical slicing traps the index inside ``src/a*``–``src/b*`` and
    blinds every downstream analyzer to ``src/gateway/``, ``src/security/``,
    ``extensions/*``, etc.  When public advisory ``priority_terms`` are supplied,
    up to 50% of ``limit`` is reserved for path-matching files first; the rest
    is filled via primary-core-first stratified round-robin across ALL directory
    buckets so neither early-alphabet directories nor dozens of small plugin
    folders can starve core security boundaries.
    """
    cap = max(1, int(limit))
    if len(found) <= cap:
        return sorted(found, key=lambda item: (
            0 if item[0].split("/", 1)[0].lower() in _PRIMARY_CORE_DIRS else (
                1 if item[0].split("/", 1)[0].lower() in _CORE_PRIORITY_DIRS else 2
            ),
            item[0],
        ))
    ordered = sorted(found, key=lambda item: item[0])
    norm_terms = tuple(
        str(t).strip().lower() for t in priority_terms if str(t).strip()
    )
    taken: set[str] = set()
    selected: list[tuple[str, Path]] = []

    if norm_terms:
        query_quota = max(1, int(cap * 0.50))
        scored: list[tuple[int, int, int, int, str, Path]] = []
        for rel, path in ordered:
            qscore = _path_query_score(rel, norm_terms)
            if qscore <= 0:
                continue
            top_dir = rel.split("/", 1)[0].lower()
            is_sec = 0 if _SECURITY_SURFACE_PATH_RE.search(rel) else 1
            is_prim = 0 if top_dir in _PRIMARY_CORE_DIRS else (
                1 if top_dir in _CORE_PRIORITY_DIRS else 2
            )
            scored.append((-qscore, is_sec, is_prim, len(rel), rel, path))
        scored.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))
        for _neg, _sec, _prim, _ln, rel, path in scored[:query_quota]:
            taken.add(rel)
            selected.append((rel, path))

    primary_sec = [
        item for item in ordered
        if item[0].split("/", 1)[0].lower() in _PRIMARY_CORE_DIRS
        and _SECURITY_SURFACE_PATH_RE.search(item[0])
    ]
    all_sec = [item for item in ordered if _SECURITY_SURFACE_PATH_RE.search(item[0])]
    primary_core = [
        item for item in ordered
        if item[0].split("/", 1)[0].lower() in _PRIMARY_CORE_DIRS
    ]
    core_items = [
        item for item in ordered
        if item[0].split("/", 1)[0].lower() in _CORE_PRIORITY_DIRS
    ]
    remaining = cap - len(selected)
    if remaining > 0:
        prim_sec_quota = max(1, int(remaining * 0.55))
        selected.extend(_round_robin_take(primary_sec, prim_sec_quota, taken))
    remaining = cap - len(selected)
    if remaining > 0:
        all_sec_quota = max(1, int(remaining * 0.50))
        selected.extend(_round_robin_take(all_sec, all_sec_quota, taken))
    selected.extend(_round_robin_take(primary_core, cap - len(selected), taken))
    selected.extend(_round_robin_take(core_items, cap - len(selected), taken))
    selected.extend(_round_robin_take(ordered, cap - len(selected), taken))
    selected.sort(key=lambda item: item[0])
    return selected[:cap]
_NON_PRODUCTION_SUFFIXES = (
    "_test.py", "_test.go", "_test.cc", "_test.cpp", "_test.c",
    "_test.ts", "_test.tsx", "_test.js", "_test.jsx",
    "-test.ts", "-test.tsx", "-test.js", "-test.jsx",
    ".test.ts", ".test.tsx", ".test.js", ".test.jsx",
    ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx",
    "-spec.ts", "-spec.tsx", "-spec.js", "-spec.jsx",
    ".test-harness.ts", ".test-harness.js",
    ".test-helpers.ts", ".test-helpers.js",
    ".test-utils.ts", ".test-utils.js",
    ".mock.ts", ".mock.js", ".mocks.ts", ".mocks.js",
    ".suite.ts", ".suite.tsx", ".suite.js", ".suite.jsx",
    ".e2e.ts", ".e2e.tsx", ".e2e.js", ".e2e.jsx",
    ".fixture.ts", ".fixture.js", ".fixtures.ts", ".fixtures.js",
)
_PRODUCTION_FILTER_VERSION = "production-paths/1"
PRODUCTION_FILTER_VERSION = _PRODUCTION_FILTER_VERSION


def is_non_production_path(
    relpath: str,
    *,
    allow_ci: bool = False,
    include_tests: bool = False,
) -> bool:
    """Return True when a repo-relative path is not production audit input.

    ``include_tests=True`` admits test/fixture/tooling trees (needed for C/C++
    fuzzer harness discovery) while still denying ``answers``/``ground_truth``.
    ``allow_ci`` admits GitHub workflow YAML under ``.github/workflows`` for
    the configuration surface while still excluding test/doc/example trees.
    """
    value = str(relpath or "").replace("\\", "/").strip()
    while value.startswith("./"):
        value = value[2:]
    if not value:
        return True
    parts = [part.lower() for part in PurePosixPath(value).parts]
    if include_tests:
        return any(part in _DENY_SEGMENTS for part in parts)
    if allow_ci and len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows":
        parts = parts[2:]
    if len(parts) >= 2 and parts[0] in _TOP_LEVEL_ONLY_NON_PRODUCTION_SEGMENTS:
        return True
    if any(part in _NON_PRODUCTION_SEGMENTS for part in parts[:-1]):
        return True
    name = parts[-1]
    if name in _NON_PRODUCTION_SEGMENTS or name in _NON_PRODUCTION_NAMES:
        return True
    if name.startswith("test_") or name.startswith("spec_") or name.startswith("gen_"):
        return True
    return name.endswith(_NON_PRODUCTION_SUFFIXES)


_FILENAME_MENTION_RE = re.compile(
    r"\b([A-Za-z0-9_.-]+\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|c|cc|cpp|h|hpp|rs|java))\b"
)
_DOTTED_IDENT_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]{1,32}(?:\.[A-Za-z_][A-Za-z0-9_]{1,32})+)\b"
)
_COMPOUND_IDENT_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)+)\b"
)
_CAMEL_IDENT_RE = re.compile(r"\b([a-z][a-z0-9]{1,20}[A-Z][A-Za-z0-9]{1,28})\b")
_FAST_REL_IMPORT_RE = re.compile(
    r"""(?:from|import|require)\s*\(?\s*['"](\.[^'"]{1,160})['"]"""
)
_FAST_PY_REL_IMPORT_RE = re.compile(
    r"""^\s*from\s+(\.+[A-Za-z0-9_.]*)\s+import\b""",
    re.MULTILINE,
)


def _resolve_ts_relative_spec(
    caller_file: str,
    spec: str,
    indexed_set: set[str],
) -> str | None:
    """Resolve JS/TS relative imports including TypeScript ESM ``.js -> .ts`` mappings."""
    clean_spec = str(spec or "").strip()
    if not clean_spec.startswith("."):
        return None
    base = PurePosixPath(caller_file).parent
    joined = posixpath.normpath((base / clean_spec).as_posix()).lstrip("./")
    candidates: list[str] = [joined]
    # TypeScript ESM emits `.js`/`.jsx`/`.mjs`/`.cjs` specifiers that resolve to
    # `.ts`/`.tsx`/`.mts`/`.cts` source files on disk.
    for js_ext, ts_exts in (
        (".js", (".ts", ".tsx", ".mts", ".cts")),
        (".jsx", (".tsx", ".ts")),
        (".mjs", (".mts", ".ts")),
        (".cjs", (".cts", ".ts")),
    ):
        if joined.endswith(js_ext):
            stem = joined[: -len(js_ext)]
            for ts_ext in ts_exts:
                candidates.append(f"{stem}{ts_ext}")
            for ts_ext in ts_exts[:2]:
                candidates.append(f"{stem}/index{ts_ext}")
            break
    for suffix in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
        candidates.append(f"{joined}{suffix}")
    for suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        candidates.append(f"{joined}/index{suffix}")
    for candidate in candidates:
        norm = candidate.lstrip("./")
        if norm in indexed_set:
            return norm
    return None


def _expand_anchor_case_variants(literal: str) -> list[str]:
    """Expand compound/camel identifiers across snake_case, kebab-case, and camelCase."""
    raw = str(literal or "").strip()
    if not raw or "." in raw:
        return []
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", raw)
    parts = [p.lower() for p in re.split(r"[^A-Za-z0-9]+", spaced) if len(p) >= 2]
    if not (2 <= len(parts) <= 4):
        return []
    out: list[str] = []
    seen = {raw.lower()}
    for cand in (
        "-".join(parts),
        "_".join(parts),
        parts[0] + "".join(p.capitalize() for p in parts[1:]),
    ):
        low = cand.lower()
        if len(low) >= 5 and low not in seen:
            seen.add(low)
            out.append(cand)
    # Also singularize trailing plural token (e.g. `safeBins` -> `safe-bin`, `allowProfiles` -> `allow-profile`).
    last = parts[-1]
    if len(last) >= 4 and last.endswith("s") and not last.endswith(("ss", "us", "is")):
        sing = [*parts[:-1], last[:-1]]
        for cand in ("-".join(sing), "_".join(sing), "".join(sing)):
            low = cand.lower()
            if len(low) >= 5 and low not in seen:
                seen.add(low)
                out.append(cand)
    return out


def extract_content_anchor_literals(
    text: str,
    *,
    max_literals: int = 36,
) -> tuple[tuple[str, str], ...]:
    """Extract typed high-signal code literals from public advisory text.

    Returns ``((literal, kind), ...)`` where ``kind`` is one of
    ``"filename"``, ``"dotted"``, ``"compound"``, ``"camel"``, ``"variant"``,
    or ``"term"``. Uses only public advisory prose; never reads ground-truth labels.
    """
    raw = _ADVISORY_ID_RE.sub(" ", str(text or ""))
    if not raw.strip():
        return ()
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(val: str, kind: str) -> None:
        v = val.strip()
        low = v.lower()
        if not v or len(v) < 3 or low in seen or low in _QUERY_STOPWORDS:
            return
        if re.fullmatch(
            r"(?:cve-\d+-\d+|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", low
        ):
            return
        seen.add(low)
        out.append((v, kind))

    for m in _FILENAME_MENTION_RE.finditer(raw):
        fname = m.group(1)
        _add(fname, "filename")
        stem = PurePosixPath(fname).stem
        if len(stem) >= 4:
            _add(stem, "compound")
    for m in _ROUTE_PATH_LITERAL_RE.finditer(raw):
        rpath = m.group(1)
        rlow = rpath.lower()
        if re.search(r"\.(?:ts|tsx|js|jsx|py|go|c|h|md|json|yml|yaml|txt|bin)$", rlow):
            continue
        segs = [s for s in rpath.split("/") if s]
        if not segs or all(s.lower() in _NON_ROUTE_SLASH_SEGMENTS for s in segs):
            continue
        _add(rpath, "route_path")
        for seg in segs:
            if len(seg) >= 4 and seg.lower() not in _NON_ROUTE_SLASH_SEGMENTS:
                _add(seg, "term")
    for m in _DOTTED_IDENT_RE.finditer(raw):
        lit = m.group(1)
        if not re.search(r"\.(?:ts|tsx|js|jsx|py|go|c|h|md|json|yml|yaml)$", lit, re.I):
            _add(lit, "dotted")
            for seg in lit.split("."):
                if len(seg) >= 4:
                    _add(seg, "camel" if any(c.isupper() for c in seg[1:]) else "term")
                    for var in _expand_anchor_case_variants(seg):
                        _add(var, "variant")
    for m in _COMPOUND_IDENT_RE.finditer(raw):
        lit = m.group(1)
        _add(lit, "compound")
        for var in _expand_anchor_case_variants(lit):
            _add(var, "variant")
    for m in _CAMEL_IDENT_RE.finditer(raw):
        lit = m.group(1)
        _add(lit, "camel")
        for var in _expand_anchor_case_variants(lit):
            _add(var, "variant")
    for term in extract_query_priority_terms(raw, max_terms=16):
        if len(term) >= 4 or term in _SECURITY_SHORT_ACRONYMS:
            _add(term, "term")
    return tuple(out[:max_literals])


def select_content_anchored_files(
    found: Sequence[tuple[str, Path]],
    limit: int,
    *,
    query_text: str,
    priority_terms: Sequence[str] = (),
    max_scan_bytes: int = 160 * 1024 * 1024,
    max_file_bytes: int = 256 * 1024,
) -> list[tuple[str, Path]]:
    """Select up to ``limit`` files via IDF content-anchor scan + 1-2 hop import expansion.

    When a monorepo exceeds ``limit`` (e.g. 5,000–10,000 files capped at 800),
    filename-only matching still misses core handlers whose names are generic
    (e.g. ``message-handler.ts``, ``actions.ts``) even when rare code literals
    from the public advisory (e.g. ``operator.admin``, ``session_status``,
    ``trusted-proxy``) appear directly in the file body or path variants.
    This selector performs a bounded single-pass scan (0 LLM tokens), ranks
    anchors by IDF rarity without alphabetical starvation, expands 1-hop
    forward/reverse relative imports (plus 2nd hop through barrel index files),
    and fills the remaining budget via core-prioritized stratified round-robin.
    """
    cap = max(1, int(limit))
    if len(found) <= cap:
        return select_stratified_production_files(
            found, cap, priority_terms=priority_terms
        )
    literals = extract_content_anchor_literals(query_text)
    if not literals:
        return select_stratified_production_files(
            found, cap, priority_terms=priority_terms
        )

    ordered = sorted(found, key=lambda item: item[0])
    rel_to_path = {rel: path for rel, path in ordered}
    all_rels = set(rel_to_path.keys())
    lit_low = [(lit, lit.lower(), lit.lower().encode("utf-8", errors="ignore"), kind) for lit, kind in literals]
    filename_lits = [low for _lit, low, _lb, kind in lit_low if kind == "filename"]
    path_lits = [
        (low, kind)
        for _lit, low, _lb, kind in lit_low
        if kind in {"compound", "camel", "variant"} and len(low) >= 5
    ]

    def _read_and_match(item: tuple[str, Path]) -> tuple[str, bytes, list[tuple[str, str]]]:
        rel, path = item
        rel_low = rel.lower()
        matched_here: list[tuple[str, str]] = []
        seen_m: set[tuple[str, str]] = set()
        for fname_low in filename_lits:
            if rel_low.endswith("/" + fname_low) or rel_low == fname_low:
                key = (fname_low, "filename_exact")
                seen_m.add(key)
                matched_here.append(key)
        for plit, _pk in path_lits:
            if plit in rel_low:
                key = (plit, "path_literal")
                if key not in seen_m:
                    seen_m.add(key)
                    matched_here.append(key)
        raw = b""
        try:
            with path.open("rb") as fh:
                chunk = fh.read(max_file_bytes + 1)
            if 0 < len(chunk) <= max_file_bytes:
                raw = chunk
        except OSError:
            raw = b""
        if raw:
            raw_low = raw.lower()
            for _lit, low, low_b, kind in lit_low:
                if low_b and low_b in raw_low:
                    key = (low, kind)
                    if key not in seen_m:
                        seen_m.add(key)
                        matched_here.append(key)
        return rel, raw[:32000] if raw else b"", matched_here

    # Single bounded concurrent disk pass: C-speed byte matching, deterministic aggregation.
    file_hits: dict[str, list[tuple[str, str]]] = {}
    doc_freq: dict[str, int] = {}
    raw_heads: dict[str, bytes] = {}
    bytes_scanned = 0
    files_scanned = 0
    max_head_cache = min(max_scan_bytes, 64 * 1024 * 1024)

    workers = min(8, max(1, len(ordered) // 32))
    if workers > 1 and len(ordered) >= 64:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            scan_iter = list(pool.map(_read_and_match, ordered))
    else:
        scan_iter = [_read_and_match(item) for item in ordered]

    for rel, head, matched_here in scan_iter:
        if head:
            files_scanned += 1
            if bytes_scanned + len(head) <= max_head_cache:
                bytes_scanned += len(head)
                raw_heads[rel] = head
        if matched_here:
            file_hits[rel] = matched_here
            for low, _kind in set(matched_here):
                doc_freq[low] = doc_freq.get(low, 0) + 1

    # IDF-weighted scoring so rare advisory literals (`operator.admin`,
    # `session_status`, `trusted-proxy`) dominate over ubiquitous repo words.
    n_docs = max(1, files_scanned or len(ordered))
    kind_weight = {
        "filename_exact": 18.0,
        "path_literal": 9.5,
        "filename": 8.0,
        "route_path": 6.5,
        "dotted": 5.5,
        "compound": 4.2,
        "camel": 3.8,
        "variant": 3.4,
        "term": 1.6,
    }
    norm_terms = tuple(
        str(t).strip().lower() for t in priority_terms if str(t).strip()
    ) or extract_query_priority_terms(query_text)

    scored_anchors: list[tuple[float, int, int, str]] = []
    for rel, hits in file_hits.items():
        score = 0.0
        for low, kind in hits:
            df = doc_freq.get(low, 1)
            idf = math.log((n_docs + 1.0) / (df + 1.0)) + 0.25
            # Suppress ubiquitous non-security repository-wide tokens (>20% of repo),
            # while keeping core security/routing concepts weighted naturally by IDF.
            if (
                kind == "term"
                and low not in _KEEP_HIGH_DF_ANCHOR_TERMS
                and df > max(40, int(n_docs * 0.20))
            ):
                continue
            rarity_bonus = 1.6 if (kind in {"dotted", "compound", "camel", "variant", "path_literal"} and df <= 30) else 1.0
            score += kind_weight.get(kind, 1.5) * idf * rarity_bonus
        path_bonus = _path_query_score(rel, norm_terms) * 1.4
        total = score + path_bonus
        if total <= 0:
            continue
        is_sec = 0 if _SECURITY_SURFACE_PATH_RE.search(rel) else 1
        top_dir = rel.split("/", 1)[0].lower()
        is_prim = 0 if top_dir in _PRIMARY_CORE_DIRS else (1 if top_dir in _CORE_PRIORITY_DIRS else 2)
        scored_anchors.append((-total, is_sec, is_prim, rel))

    scored_anchors.sort(key=lambda item: (item[0], item[1], item[2], item[3]))

    taken: set[str] = set()
    selected: list[tuple[str, Path]] = []
    anchor_quota = max(1, int(cap * 0.35))
    neighbor_quota = max(1, int(cap * 0.20))

    top_anchor_rels: list[str] = []
    for _neg, _sec, _prim, rel in scored_anchors[:anchor_quota]:
        if rel not in taken:
            taken.add(rel)
            selected.append((rel, rel_to_path[rel]))
            if len(top_anchor_rels) < 55:
                top_anchor_rels.append(rel)

    # Reserve monorepo workspace package entry barrels (`packages/*/src/index.ts`,
    # `extensions/*/index.ts`, etc., capped at 16 files) so cross-package imports
    # like `from 'pkg-name'` resolve deterministically even under bounded file caps.
    ws_barrel_re = re.compile(
        r"^(?:packages|extensions|apps|libs)/[^/]+/(?:src/)?index\.(?:ts|tsx|js|jsx|mjs)$",
        re.IGNORECASE,
    )
    ws_barrels_added = 0
    for rel, path in ordered:
        if len(selected) >= cap or ws_barrels_added >= 16:
            break
        if rel not in taken and ws_barrel_re.match(rel):
            taken.add(rel)
            selected.append((rel, path))
            ws_barrels_added += 1

    def _get_head(rel: str) -> bytes:
        cached = raw_heads.get(rel)
        if cached is not None:
            return cached
        p = rel_to_path.get(rel)
        if p is None:
            return b""
        try:
            with p.open("rb") as fh:
                return fh.read(32000)
        except OSError:
            return b""

    def _extract_rel_imports(rel: str, head_bytes: bytes) -> list[str]:
        if not head_bytes:
            return []
        suffix = PurePosixPath(rel).suffix.lower()
        targets: list[str] = []
        if suffix in {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}:
            if b"from" not in head_bytes and b"import" not in head_bytes and b"require" not in head_bytes:
                return []
            head_text = head_bytes.decode("utf-8", errors="ignore")
            for im in _FAST_REL_IMPORT_RE.finditer(head_text):
                resolved = _resolve_ts_relative_spec(rel, im.group(1), all_rels)
                if resolved and resolved != rel:
                    targets.append(resolved)
        elif suffix == ".py":
            if b"from" not in head_bytes:
                return []
            head_text = head_bytes.decode("utf-8", errors="ignore")
            base_dir = PurePosixPath(rel).parent
            for im in _FAST_PY_REL_IMPORT_RE.finditer(head_text):
                spec = im.group(1)
                dots = len(spec) - len(spec.lstrip("."))
                tail = spec.lstrip(".").replace(".", "/")
                parent = base_dir
                for _ in range(max(0, dots - 1)):
                    parent = parent.parent
                joined = ((parent / tail).as_posix() if tail else parent.as_posix()).lstrip("./")
                for cand in (f"{joined}.py", f"{joined}/__init__.py"):
                    if cand in all_rels and cand != rel:
                        targets.append(cand)
                        break
        return list(dict.fromkeys(targets))

    # Lazy 1-hop import extraction: forward edges for top anchors + reverse edges
    # only for files whose bytes mention at least one top-anchor stem.
    forward_edges: dict[str, list[str]] = {}
    reverse_edges: dict[str, list[str]] = {}
    top_anchor_set = set(top_anchor_rels)
    anchor_stems_b: list[bytes] = []
    for a_rel in top_anchor_rels:
        forward_edges[a_rel] = _extract_rel_imports(a_rel, _get_head(a_rel))
        p = PurePosixPath(a_rel)
        stem = p.stem.lower()
        if stem in {"index", "__init__"} and p.parent.name:
            stem = p.parent.name.lower()
        if len(stem) >= 3:
            anchor_stems_b.append(stem.encode("utf-8", errors="ignore"))
    uniq_stems_b = tuple(dict.fromkeys(anchor_stems_b))

    if uniq_stems_b:
        for rel, head_bytes in raw_heads.items():
            if rel in top_anchor_set:
                continue
            head_low = head_bytes.lower()
            if not any(sb in head_low for sb in uniq_stems_b):
                continue
            for tgt in _extract_rel_imports(rel, head_bytes):
                if tgt in top_anchor_set:
                    reverse_edges.setdefault(tgt, []).append(rel)

    # 1-hop forward + reverse import expansion around the top IDF anchors,
    # plus 2nd hop through barrel index files (`index.ts`, `__init__.py`, `mod.rs`).
    neighbor_candidates: list[tuple[int, int, str]] = []
    seen_nb: set[str] = set()
    barrel_hops: list[tuple[int, str]] = []
    for anchor_rank, anchor_rel in enumerate(top_anchor_rels):
        for nb in (*forward_edges.get(anchor_rel, ()), *reverse_edges.get(anchor_rel, ())):
            if nb in taken or nb in seen_nb:
                continue
            seen_nb.add(nb)
            is_sec = 0 if _SECURITY_SURFACE_PATH_RE.search(nb) else 1
            neighbor_candidates.append((anchor_rank, is_sec, nb))
            if PurePosixPath(nb).stem.lower() in {"index", "__init__", "mod"}:
                barrel_hops.append((anchor_rank, nb))
    for anchor_rank, barrel_rel in barrel_hops[:24]:
        for nb2 in _extract_rel_imports(barrel_rel, _get_head(barrel_rel))[:12]:
            if nb2 in taken or nb2 in seen_nb:
                continue
            seen_nb.add(nb2)
            is_sec = 0 if _SECURITY_SURFACE_PATH_RE.search(nb2) else 1
            neighbor_candidates.append((anchor_rank + 5, is_sec, nb2))
    raw_heads.clear()
    neighbor_candidates.sort(key=lambda item: (item[1], item[0], item[2]))
    for _rank, _sec, nb in neighbor_candidates[:neighbor_quota]:
        if len(selected) >= cap:
            break
        taken.add(nb)
        selected.append((nb, rel_to_path[nb]))

    # Reserve a small boundary quota (~10% of cap) for primary server/gateway/
    # router/middleware/auth entry-point files so external attack surfaces are
    # never dropped from huge monorepos when advisory prose only names a
    # downstream subsystem (e.g. an extension/plugin action file).
    remaining = cap - len(selected)
    if remaining > 0:
        boundary_quota = min(remaining, max(1, int(cap * 0.10)))
        boundary_re = re.compile(
            r"(?:^|/)(?:gateway|server|http|mcp|router|routes|middleware|auth|handler|controller|api|rpc|ws)[^/]*\.(?:ts|tsx|js|jsx|py|go)$",
            re.IGNORECASE,
        )
        boundary_cands: list[tuple[int, str, Path]] = []
        for rel, path in ordered:
            if rel in taken:
                continue
            if boundary_re.search(rel):
                top_dir = rel.split("/", 1)[0].lower()
                pri = 0 if top_dir in _PRIMARY_CORE_DIRS else (1 if top_dir in _CORE_PRIORITY_DIRS else 2)
                boundary_cands.append((pri, rel, path))
        boundary_cands.sort(key=lambda item: (item[0], item[1]))
        for _pri, rel, path in boundary_cands[:boundary_quota]:
            if len(selected) >= cap:
                break
            taken.add(rel)
            selected.append((rel, path))

    # Fill remaining budget using stratified round-robin across ALL subsystems.
    remaining = cap - len(selected)
    if remaining > 0:
        leftover = [(rel, path) for rel, path in ordered if rel not in taken]
        strat_fill = select_stratified_production_files(
            leftover, remaining, priority_terms=norm_terms
        )
        for rel, path in strat_fill:
            if rel not in taken:
                taken.add(rel)
                selected.append((rel, path))

    selected.sort(key=lambda item: item[0])
    return selected[:cap]


def iter_production_files(
    root: str | Path,
    *,
    suffixes: Iterable[str],
    max_files: int = _MAX_DEFAULT_FILES,
    max_file_bytes: int = _MAX_DEFAULT_FILE_BYTES,
    allow_hidden: bool = False,
    allow_ci: bool = False,
    include_tests: bool = False,
    prioritize_core: bool = False,
    priority_terms: Sequence[str] = (),
    query_text: str = "",
) -> list[tuple[str, Path]]:
    """Walk a repository and return bounded production files.

    With ``prioritize_core=True`` files under conventional production source
    trees (``src/``, ``lib/``, ``server/`` ...) are selected before other
    directories and only then capped at ``max_files``.
    """
    base = Path(root).resolve()
    wanted = {str(item).lower() for item in suffixes}
    found: list[tuple[str, Path]] = []
    limit = max(1, int(max_files))
    for current, dirs, names in os.walk(base, followlinks=False):
        current_dir = PurePosixPath(Path(current).relative_to(base).as_posix())
        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            low = dirname.lower()
            if low in _SKIP_DIRS or low in _DENY_SEGMENTS:
                continue
            if dirname.startswith(".") and not (
                allow_ci and dirname == ".github" and current_dir == PurePosixPath(".")
            ):
                continue
            candidate_rel = (
                f"{current_dir.as_posix()}/{dirname}"
                if str(current_dir) != "." else dirname
            )
            if is_non_production_path(
                candidate_rel, allow_ci=allow_ci, include_tests=include_tests
            ):
                continue
            kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        for filename in sorted(names):
            workflow_yaml = (
                filename.endswith((".yml", ".yaml"))
                and current_dir.parts[:2] == (".github", "workflows")
            )
            dot_env = allow_ci and filename.startswith(".env")
            if filename.startswith(".") and not (
                workflow_yaml or dot_env or (include_tests and allow_hidden)
            ):
                continue
            suffix = PurePosixPath(filename).suffix.lower()
            if suffix not in wanted and not dot_env:
                continue
            path = Path(current) / filename
            try:
                if path.is_symlink():
                    resolved = path.resolve()
                    if not resolved.is_relative_to(base):
                        continue
                if not path.is_file() or path.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            rel = path.relative_to(base).as_posix()
            if is_non_production_path(
                rel, allow_ci=allow_ci, include_tests=include_tests
            ):
                continue
            found.append((rel, path))
    if query_text and len(found) > limit:
        return select_content_anchored_files(
            found,
            limit,
            query_text=query_text,
            priority_terms=priority_terms,
        )
    if prioritize_core or priority_terms:
        return select_stratified_production_files(
            found, limit, priority_terms=priority_terms
        )
    found.sort(key=lambda item: item[0])
    return found[:limit]

_PY_ROUTE_ATTRS = frozenset({
    "get", "post", "put", "delete", "patch", "head", "options",
    "route", "api_route", "websocket", "add_api_route", "add_url_rule",
    "add_route",
})
_PY_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options"})
_JS_ROUTE_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})
_JS_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "function", "class", "return",
    "typeof", "instanceof", "new", "throw", "try", "else", "do", "with",
    "await", "async", "yield", "import", "export", "default", "extends",
    "super", "this", "in", "of", "delete", "void", "case", "break",
    "continue", "debugger", "finally", "var", "let", "const",
})
_GO_ROUTE_RE = re.compile(
    r"""(?m)\b(?P<recv>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*"""
    r"""(?P<method>HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|Any|Get|Post|Put|Delete|Patch)\s*"""
    r"""\(\s*"(?P<path>[^"]+)"\s*(?:,\s*(?P<handler>[^)]*))?"""
)

_TS_GRAMMARS: dict[str, str] = {
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "go": "tree_sitter_go",
}
_TS_TLS = threading.local()


def _ts_parser(lang: str) -> Any | None:
    grammar_name = _TS_GRAMMARS.get(lang)
    if not grammar_name:
        return None
    try:
        from tree_sitter import Language, Parser

        grammar = importlib.import_module(grammar_name)
        return Parser(Language(grammar.language()))
    except Exception:  # noqa: BLE001 - optional grammar availability
        return None


def _ts_keepalive() -> list[Any]:
    nodes = getattr(_TS_TLS, "nodes", None)
    if nodes is None:
        nodes = []
        _TS_TLS.nodes = nodes
    return nodes


def _ts_text(node: Any, raw: bytes) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace").strip()


@dataclass(frozen=True, slots=True)
class SymbolNode:
    """One source-level symbol or an unresolved external callee node."""

    id: str
    name: str
    qualname: str
    kind: str  # "function" | "method" | "class" | "route" | "external"
    file: str
    language: str
    start_line: int = 0
    end_line: int = 0
    exported: bool = False
    decorators: tuple[str, ...] = ()
    signature: str = ""
    parent_name: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "qualname": self.qualname,
            "kind": self.kind,
            "file": self.file,
            "language": self.language,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "exported": self.exported,
            "decorators": list(self.decorators),
            "signature": self.signature,
            "parent_name": self.parent_name,
        }


@dataclass(frozen=True, slots=True)
class RouteSpec:
    """A deterministically extracted HTTP/RPC route registration."""

    method: str
    path: str
    file: str
    line: int
    handler: str
    handler_id: str
    framework: str
    middlewares: tuple[str, ...] = ()
    decorators: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "file": self.file,
            "line": self.line,
            "handler": self.handler,
            "handler_id": self.handler_id,
            "framework": self.framework,
            "middlewares": list(self.middlewares),
            "decorators": list(self.decorators),
        }


@dataclass(frozen=True, slots=True)
class PublicAPI:
    """An exported/public library entry point (function, class or method)."""

    name: str
    qualname: str
    file: str
    line: int
    kind: str
    language: str
    exported: bool
    node_id: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "qualname": self.qualname,
            "file": self.file,
            "line": self.line,
            "kind": self.kind,
            "language": self.language,
            "exported": self.exported,
            "node_id": self.node_id,
        }


@dataclass(frozen=True, slots=True)
class CallEdge:
    """A directed call edge, resolved or explicitly unresolved."""

    caller_id: str
    callee_id: str
    line: int
    resolved: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "caller_id": self.caller_id,
            "callee_id": self.callee_id,
            "line": self.line,
            "resolved": self.resolved,
        }


@dataclass(frozen=True, slots=True)
class SourceSnippet:
    """Bounded source slice with full-file provenance."""

    file: str
    start_line: int
    end_line: int
    sha256: str
    text: str
    truncated: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "sha256": self.sha256,
            "text": self.text,
            "truncated": self.truncated,
        }


@dataclass(frozen=True, slots=True)
class ProgramSlice:
    """A bounded call path plus source snippets for each symbol on it."""

    entry: str
    sink: str
    found: bool
    call_path: tuple[str, ...] = ()
    nodes: tuple[SymbolNode, ...] = ()
    edges: tuple[CallEdge, ...] = ()
    files: tuple[str, ...] = ()
    snippets: tuple[SourceSnippet, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "entry": self.entry,
            "sink": self.sink,
            "found": self.found,
            "call_path": list(self.call_path),
            "nodes": [node.as_dict() for node in self.nodes],
            "edges": [edge.as_dict() for edge in self.edges],
            "files": list(self.files),
            "snippets": [snippet.as_dict() for snippet in self.snippets],
        }


# ---------------------------------------------------------------------------
# Internal parser records
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class _RawSymbol:
    key: int
    name: str
    qualname: str
    kind: str
    start_line: int
    end_line: int
    exported: bool = False
    public_api: bool = False
    parent_name: str = ""
    decorators: tuple[str, ...] = ()
    signature: str = ""


@dataclass(frozen=True, slots=True)
class _RawRoute:
    method: str
    path: str
    line: int
    framework: str
    handler_name: str
    handler_key: int | None
    middlewares: tuple[str, ...] = ()
    decorators: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _RawCall:
    caller_key: int
    callee: str
    line: int
    callback_only: bool = False


@dataclass(frozen=True, slots=True)
class _ImportBinding:
    local: str
    module: str
    imported: str | None = None
    is_module_alias: bool = False
    is_reexport: bool = False


@dataclass(slots=True)
class _RawFile:
    file: str
    language: str
    source: str
    symbols: list[_RawSymbol] = field(default_factory=list)
    routes: list[_RawRoute] = field(default_factory=list)
    calls: list[_RawCall] = field(default_factory=list)
    imports: list[_ImportBinding] = field(default_factory=list)
    fptr_bindings: list[tuple[str, str]] = field(default_factory=list)
    error: str = ""
    _next_key: int = 0

    def add_symbol(self, **kwargs: Any) -> _RawSymbol:
        key = self._next_key
        self._next_key += 1
        symbol = _RawSymbol(key=key, **kwargs)
        self.symbols.append(symbol)
        return symbol


# ---------------------------------------------------------------------------
# Shared text helpers
# ---------------------------------------------------------------------------

def _line_of(newlines: Sequence[int], position: int) -> int:
    return bisect.bisect_right(newlines, position) + 1


def _newline_offsets(text: str) -> list[int]:
    return [index for index, char in enumerate(text) if char == "\n"]


def _trim_signature(text: str, limit: int = 240) -> str:
    clean = re.sub(r"\s+", " ", str(text or "")).strip()
    return clean[:limit]


def _normalize_callee(text: str) -> str:
    clean = re.sub(r"\s+", "", str(text or ""))
    clean = re.sub(r"^~", "", clean)
    if len(clean) > 240:
        clean = clean[:240]
    return clean


def _split_qualified(ref: str) -> list[str]:
    parts = [part for part in re.split(r"::|->|\.", ref.strip()) if part]
    if parts and parts[0] in {"self", "this"} and len(parts) > 1:
        parts = parts[1:]
    return parts


def _source_lines(source: str) -> list[str]:
    return source.splitlines()


# ---------------------------------------------------------------------------
# Python parser (stdlib ast)
# ---------------------------------------------------------------------------

def _py_dotted_name(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted_name(node.value)
        if base:
            return f"{base}.{node.attr}"
    return None


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_str_list(node: ast.AST | None) -> tuple[str, ...]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = [_const_str(item) for item in node.elts]
        return tuple(value for value in values if value is not None)
    return ()


def _python_middleware_names(expr: ast.AST | None) -> list[str]:
    names: list[str] = []
    if expr is None:
        return names
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        for item in expr.elts:
            names.extend(_python_middleware_names(item))
        return names
    if isinstance(expr, ast.Call):
        func_name = _py_dotted_name(expr.func) or ""
        tail = func_name.rsplit(".", 1)[-1]
        if tail in {"Depends", "Security"} and expr.args:
            inner = _python_middleware_names(expr.args[0])
            names.extend(inner or ([func_name] if func_name else []))
        elif func_name:
            names.append(func_name)
        return names
    dotted = _py_dotted_name(expr)
    if dotted:
        names.append(dotted)
    return names


def _python_default_middlewares(func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    found: list[str] = []
    defaults = list(func.args.defaults) + [
        item for item in func.args.kw_defaults if item is not None
    ]
    for default in defaults:
        if isinstance(default, ast.Call):
            name = _py_dotted_name(default.func) or ""
            if name.rsplit(".", 1)[-1] in {"Depends", "Security"}:
                found.extend(_python_middleware_names(default))
    return tuple(dict.fromkeys(found))


def _python_route_records(
    decorator: ast.Call,
    *,
    handler_name: str,
    handler_key: int,
    decorators: tuple[str, ...],
    handler_node: ast.FunctionDef | ast.AsyncFunctionDef,
    source_has_fastapi: bool,
    source_has_flask: bool,
) -> list[_RawRoute]:
    attr = (_py_dotted_name(decorator.func) or "").rsplit(".", 1)[-1].lower()
    if attr not in _PY_ROUTE_ATTRS:
        return []
    path = _const_str(decorator.args[0]) if decorator.args else None
    methods: tuple[str, ...] = ()
    middlewares: list[str] = list(_python_default_middlewares(handler_node))
    handler_override: str | None = None
    for keyword in decorator.keywords:
        if keyword.arg in {"path", "rule"}:
            path = _const_str(keyword.value) or path
        elif keyword.arg == "methods":
            methods = tuple(item.upper() for item in _const_str_list(keyword.value))
        elif keyword.arg == "dependencies":
            middlewares.extend(_python_middleware_names(keyword.value))
        elif keyword.arg in {"endpoint", "view_func"}:
            handler_override = _py_dotted_name(keyword.value)
    path = (path or "/").strip() or "/"
    if attr in _PY_HTTP_METHODS:
        http_methods = (attr.upper(),)
    elif attr == "websocket":
        http_methods = ("WEBSOCKET",)
    elif methods:
        http_methods = methods
    else:
        http_methods = ("GET",)
    if attr in {"add_api_route", "api_route"}:
        framework = "fastapi" if source_has_fastapi or not source_has_flask else "flask"
    elif attr in {"add_url_rule", "route"}:
        framework = "flask" if source_has_flask else ("fastapi" if source_has_fastapi else "python")
    else:
        framework = "fastapi" if source_has_fastapi else ("flask" if source_has_flask else "python")
    handler = handler_override or handler_name
    return [
        _RawRoute(
            method=method,
            path=path,
            line=decorator.lineno,
            framework=framework,
            handler_name=handler,
            handler_key=handler_key if handler_override in {None, handler_name} else None,
            middlewares=tuple(dict.fromkeys(middlewares)),
            decorators=decorators,
        )
        for method in dict.fromkeys(http_methods)
    ]


class _PyCallCollector(ast.NodeVisitor):
    def __init__(self, raw: _RawFile, caller_key: int) -> None:
        self.raw = raw
        self.caller_key = caller_key

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_Call(self, node: ast.Call) -> None:
        name = _py_dotted_name(node.func)
        if name:
            self.raw.calls.append(
                _RawCall(caller_key=self.caller_key, callee=name, line=node.lineno)
            )
        self.generic_visit(node)


def _collect_python_calls(raw: _RawFile, caller_key: int, body: Sequence[ast.stmt]) -> None:
    collector = _PyCallCollector(raw, caller_key)
    for stmt in body:
        collector.visit(stmt)


def _parse_python(rel: str, source: str) -> _RawFile:
    raw = _RawFile(file=rel, language="python", source=source)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError) as exc:
        raw.error = f"{type(exc).__name__}: {exc}"
        return raw

    source_has_fastapi = "fastapi" in source.lower()
    source_has_flask = "flask" in source.lower()
    lines = _source_lines(source)

    # Collect imports from module scope (and module-level try/if/with blocks)
    # without paying for a full ast.walk over every function body.
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                raw.imports.append(_ImportBinding(
                    local=local,
                    module=alias.name,
                    imported=None,
                    is_module_alias=True,
                ))
            continue
        if isinstance(node, ast.ImportFrom):
            module = "." * int(node.level or 0) + (node.module or "")
            for alias in node.names:
                local = alias.asname or alias.name
                raw.imports.append(_ImportBinding(
                    local=local,
                    module=module,
                    imported=alias.name,
                    is_module_alias=False,
                ))
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        for child in ast.iter_child_nodes(node):
            stack.append(child)

    export_all: set[str] | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    export_all = set(_const_str_list(node.value))
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name) and node.target.id == "__all__":
                export_all = set(export_all or ()) | set(_const_str_list(node.value))

    def _decorator_text(dec: ast.AST) -> str:
        # Slice precomputed source lines instead of ast.get_source_segment(),
        # which re-splits the entire file on every decorator.
        start = int(getattr(dec, "lineno", 1) or 1) - 1
        end = int(getattr(dec, "end_lineno", start + 1) or (start + 1)) - 1
        segment = ""
        if 0 <= start < len(lines) and 0 <= end < len(lines):
            if start == end:
                segment = lines[start][int(getattr(dec, "col_offset", 0) or 0):int(getattr(dec, "end_col_offset", len(lines[start])) or len(lines[start]))]
            else:
                pieces = [lines[start][int(getattr(dec, "col_offset", 0) or 0):]]
                pieces.extend(lines[start + 1:end])
                pieces.append(lines[end][:int(getattr(dec, "end_col_offset", len(lines[end])) or len(lines[end]))])
                segment = "\n".join(pieces)
        if not segment:
            try:
                segment = ast.unparse(dec)
            except Exception:  # noqa: BLE001
                segment = ""
        return _trim_signature(segment, 200)

    def _visit_function(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        parent_class: str | None,
        parent_public_class: bool,
    ) -> None:
        name = node.name
        qualname = f"{parent_class}.{name}" if parent_class else name
        kind = "method" if parent_class else "function"
        decorators = tuple(_decorator_text(dec) for dec in node.decorator_list)
        start_line = int(getattr(node, "lineno", 1) or 1)
        end_line = int(getattr(node, "end_lineno", start_line) or start_line)
        if parent_class:
            public_api = parent_public_class and not name.startswith("_")
        else:
            public_api = not name.startswith("_") and (
                export_all is None or name in export_all
            )
        symbol = raw.add_symbol(
            name=name,
            qualname=qualname,
            kind=kind,
            start_line=start_line,
            end_line=end_line,
            exported=public_api,
            public_api=public_api,
            parent_name=parent_class or "",
            decorators=decorators,
            signature=_trim_signature(lines[start_line - 1]) if start_line <= len(lines) else "",
        )
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call):
                raw.routes.extend(_python_route_records(
                    dec,
                    handler_name=name,
                    handler_key=symbol.key,
                    decorators=decorators,
                    handler_node=node,
                    source_has_fastapi=source_has_fastapi,
                    source_has_flask=source_has_flask,
                ))
        _collect_python_calls(raw, symbol.key, node.body)

    def _visit_class(node: ast.ClassDef, *, parent_class: str | None) -> None:
        name = node.name
        qualname = f"{parent_class}.{name}" if parent_class else name
        public_api = parent_class is None and not name.startswith("_") and (
            export_all is None or name in export_all
        )
        start_line = int(getattr(node, "lineno", 1) or 1)
        end_line = int(getattr(node, "end_lineno", start_line) or start_line)
        raw.add_symbol(
            name=name,
            qualname=qualname,
            kind="class",
            start_line=start_line,
            end_line=end_line,
            exported=public_api,
            public_api=public_api,
            parent_name=parent_class or "",
            decorators=tuple(_decorator_text(dec) for dec in node.decorator_list),
            signature=_trim_signature(lines[start_line - 1]) if start_line <= len(lines) else "",
        )
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _visit_function(
                    child,
                    parent_class=qualname,
                    parent_public_class=public_api,
                )
            elif isinstance(child, ast.ClassDef):
                _visit_class(child, parent_class=qualname)

    for item in tree.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_function(item, parent_class=None, parent_public_class=False)
        elif isinstance(item, ast.ClassDef):
            _visit_class(item, parent_class=None)

    # Procedural route registrations: app.add_api_route / add_url_rule /
    # router.add_route.  They are intentionally scanned across the module so
    # routes registered inside an app factory are not lost.
    seen_routes = {
        (route.method, route.path, route.line, route.handler_name)
        for route in raw.routes
    }
    route_registrars = ("add_api_route", "add_url_rule", "add_route")
    route_calls = (
        [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        if any(token in source for token in route_registrars) else []
    )
    for call in route_calls:
        func_name = _py_dotted_name(call.func) or ""
        attr = func_name.rsplit(".", 1)[-1].lower()
        if attr not in {"add_api_route", "add_url_rule", "add_route"}:
            continue
        if attr == "add_route":
            method_str = _const_str(call.args[0]) if len(call.args) > 0 else None
            path = _const_str(call.args[1]) if len(call.args) > 1 else None
            handler = _py_dotted_name(call.args[2]) if len(call.args) > 2 else None
            methods = (method_str.upper(),) if method_str else ("GET",)
            middlewares: list[str] = []
        else:
            path = _const_str(call.args[0]) if call.args else None
            handler = _py_dotted_name(call.args[1]) if len(call.args) > 1 else None
            methods = ()
            middlewares = []
            for keyword in call.keywords:
                if keyword.arg == "path":
                    path = _const_str(keyword.value) or path
                elif keyword.arg == "methods":
                    methods = tuple(item.upper() for item in _const_str_list(keyword.value))
                elif keyword.arg in {"endpoint", "view_func"}:
                    handler = _py_dotted_name(keyword.value) or handler
                elif keyword.arg == "dependencies":
                    middlewares.extend(_python_middleware_names(keyword.value))
        if not path or not handler:
            continue
        path = path.strip() or "/"
        if not methods:
            methods = ("GET",)
        framework = "fastapi" if attr == "add_api_route" else (
            "flask" if attr == "add_url_rule" else "starlette"
        )
        for method in dict.fromkeys(methods):
            key = (method, path, call.lineno, handler)
            if key in seen_routes:
                continue
            seen_routes.add(key)
            raw.routes.append(_RawRoute(
                method=method,
                path=path,
                line=call.lineno,
                framework=framework,
                handler_name=handler,
                handler_key=None,
                middlewares=tuple(dict.fromkeys(middlewares)),
            ))
    return raw


# ---------------------------------------------------------------------------
# JavaScript / TypeScript deterministic fallback parser
# ---------------------------------------------------------------------------

def _mask_js(source: str) -> str:
    """Mask comments and string/template contents while preserving positions.

    Properly tracks nested template literal interpolations (`` `...${...`...`...}...` ``)
    so nested backticks never desynchronize brace depths or swallow downstream code.
    """
    chars = list(source)
    index = 0
    length = len(chars)
    state = "code"
    quote = ""
    template_expr_braces: list[int] = []
    while index < length:
        char = chars[index]
        nxt = chars[index + 1] if index + 1 < length else ""
        if state == "code":
            if char == "/" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "line_comment"
                continue
            if char == "/" and nxt == "*":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "block_comment"
                continue
            if char in {"'", '"'}:
                quote = char
                chars[index] = " "
                index += 1
                state = "string"
                continue
            if char == "`":
                chars[index] = " "
                index += 1
                state = "template"
                continue
            if char == "{" and template_expr_braces:
                template_expr_braces[-1] += 1
                index += 1
                continue
            if char == "}" and template_expr_braces:
                if template_expr_braces[-1] == 0:
                    template_expr_braces.pop()
                    chars[index] = " "
                    index += 1
                    state = "template"
                    continue
                template_expr_braces[-1] -= 1
                index += 1
                continue
            index += 1
            continue
        if state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                chars[index] = " "
            index += 1
            continue
        if state == "block_comment":
            if char == "*" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                index += 2
                state = "code"
                continue
            if char != "\n":
                chars[index] = " "
            index += 1
            continue
        if state == "string":
            if char == "\\":
                chars[index] = " "
                if index + 1 < length:
                    if chars[index + 1] != "\n":
                        chars[index + 1] = " "
                    index += 2
                else:
                    index += 1
                continue
            if char == quote:
                chars[index] = " "
                index += 1
                state = "code"
                continue
            if char != "\n":
                chars[index] = " "
            index += 1
            continue
        if state == "template":
            if char == "\\":
                chars[index] = " "
                if index + 1 < length:
                    if chars[index + 1] != "\n":
                        chars[index + 1] = " "
                    index += 2
                else:
                    index += 1
                continue
            if char == "$" and nxt == "{":
                chars[index] = chars[index + 1] = " "
                index += 2
                template_expr_braces.append(0)
                state = "code"
                continue
            if char == "`":
                chars[index] = " "
                index += 1
                state = "code"
                continue
            if char != "\n":
                chars[index] = " "
            index += 1
            continue
    return "".join(chars)


def _find_ts_body_brace(masked: str, after_paren: int, *, limit: int = 1200) -> int:
    """Find a function/method body ``{`` after ``)``, skipping TS return-type annotations.

    Handles object return types (``: { ok: boolean } {``), generic object return
    types (``: Promise<{ port: number; close: () => Promise<void> }> {``), and
    union/intersection return types without mistaking a type-literal ``{`` for
    the function body.
    """
    n = len(masked)
    end_lim = min(n, after_paren + limit)
    pos = after_paren
    while pos < end_lim and masked[pos].isspace():
        pos += 1
    if pos >= end_lim:
        return -1
    if masked[pos] == "{":
        return pos
    if masked[pos] != ":":
        return -1
    # Walk TypeScript return-type expression after `:`.
    pos += 1
    angle = 0
    paren = 0
    bracket = 0
    last_sig = ":"
    while pos < end_lim:
        ch = masked[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "<":
            angle += 1
            last_sig = "<"
            pos += 1
            continue
        if ch == ">" and angle > 0:
            # Skip `=>` inside function-type return annotations without closing `<` early.
            if pos > 0 and masked[pos - 1] == "=":
                last_sig = ">"
                pos += 1
                continue
            angle -= 1
            last_sig = ">"
            pos += 1
            continue
        if ch == "(":
            paren += 1
            last_sig = "("
            pos += 1
            continue
        if ch == ")" and paren > 0:
            paren -= 1
            last_sig = ")"
            pos += 1
            continue
        if ch == "[":
            bracket += 1
            last_sig = "["
            pos += 1
            continue
        if ch == "]" and bracket > 0:
            bracket -= 1
            last_sig = "]"
            pos += 1
            continue
        if ch == ";" and angle == 0 and paren == 0 and bracket == 0:
            return -1
        if ch == "{":
            if angle > 0 or paren > 0 or bracket > 0 or last_sig in {":", "|", "&", "<", ",", "(", "=", ">"} and (
                angle > 0 or paren > 0 or bracket > 0 or last_sig != ">"
            ):
                # Type-object literal (e.g. `: { a: number }` or `Promise<{ ... }>`).
                close_b = _find_matching(masked, pos, "{", "}")
                if close_b < 0:
                    return -1
                pos = close_b + 1
                last_sig = "}"
                continue
            return pos
        last_sig = ch
        pos += 1
    return -1


def _find_ts_arrow_token(masked: str, after_paren: int, *, limit: int = 800) -> int:
    """Find top-level ``=>`` after an arrow function's closing ``)``, skipping TS return types."""
    n = len(masked)
    end_lim = min(n, after_paren + limit)
    pos = after_paren
    while pos < end_lim and masked[pos].isspace():
        pos += 1
    if pos + 1 < end_lim and masked[pos : pos + 2] == "=>":
        return pos
    if pos >= end_lim or masked[pos] != ":":
        return -1
    pos += 1
    angle = 0
    paren = 0
    brace = 0
    bracket = 0
    while pos < end_lim:
        ch = masked[pos]
        nxt = masked[pos + 1] if pos + 1 < end_lim else ""
        if ch == "=" and nxt == ">":
            if angle == 0 and paren == 0 and brace == 0 and bracket == 0:
                return pos
            pos += 2
            continue
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == ";" and angle == 0 and paren == 0 and brace == 0 and bracket == 0:
            return -1
        pos += 1
    return -1


def _build_brace_depths(masked: str) -> list[int]:
    depths = [0] * (len(masked) + 1)
    depth = 0
    for index, char in enumerate(masked):
        depths[index] = depth
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
    depths[len(masked)] = depth
    return depths


def _find_matching(masked: str, open_index: int, open_char: str, close_char: str) -> int:
    if open_index < 0 or open_index >= len(masked) or masked[open_index] != open_char:
        return -1
    depth = 0
    for index in range(open_index, len(masked)):
        char = masked[index]
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
    return -1


def _split_js_args(source: str, start: int, end: int) -> list[tuple[str, int, int]]:
    """Split a call argument list at top level, returning (text, start, end)."""
    result: list[tuple[str, int, int]] = []
    index = start
    arg_start = start
    depth = 0
    quote = ""
    while index < end:
        char = source[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in {"'", '"', "`"}:
            quote = char
            index += 1
            continue
        if char == "/" and index + 1 < end and source[index + 1] in {"/", "*"}:
            if source[index + 1] == "/":
                next_nl = source.find("\n", index + 2, end)
                index = end if next_nl < 0 else next_nl + 1
                continue
            close = source.find("*/", index + 2, end)
            index = end if close < 0 else close + 2
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            result.append((source[arg_start:index].strip(), arg_start, index))
            arg_start = index + 1
        index += 1
    tail = source[arg_start:end].strip()
    if tail:
        result.append((tail, arg_start, end))
    return result


def _parse_js_imports(raw: _RawFile, source: str) -> None:
    for match in re.finditer(
        r"""(?m)^\s*import\s+([^;]+?)\s+from\s+['"]([^'"]+)['"]""",
        source,
    ):
        clause = match.group(1).strip()
        module = match.group(2).strip()
        if clause.startswith("*"):
            alias_match = re.match(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
            if alias_match:
                raw.imports.append(_ImportBinding(
                    local=alias_match.group(1), module=module,
                    imported=None, is_module_alias=True,
                ))
            continue
        if clause.startswith("{"):
            body = clause.strip("{}")
            for item in body.split(","):
                text = item.strip()
                if not text:
                    continue
                text = re.sub(r"^type\s+", "", text)
                parts = re.split(r"\s+as\s+", text)
                imported = parts[0].strip()
                local = parts[1].strip() if len(parts) > 1 else imported
                if imported and local:
                    raw.imports.append(_ImportBinding(
                        local=local, module=module, imported=imported,
                    ))
            continue
        default_match = re.match(r"^([A-Za-z_$][\w$]*)", clause)
        if default_match:
            raw.imports.append(_ImportBinding(
                local=default_match.group(1), module=module, imported="default",
            ))
        named_match = re.search(r"\{\s*([^}]+)\}", clause)
        if named_match:
            for item in named_match.group(1).split(","):
                text = re.sub(r"^type\s+", "", item.strip())
                if not text:
                    continue
                parts = re.split(r"\s+as\s+", text)
                imported = parts[0].strip()
                local = parts[1].strip() if len(parts) > 1 else imported
                if imported and local:
                    raw.imports.append(_ImportBinding(
                        local=local, module=module, imported=imported,
                    ))
        namespace_match = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
        if namespace_match:
            raw.imports.append(_ImportBinding(
                local=namespace_match.group(1), module=module,
                imported=None, is_module_alias=True,
            ))

    for match in re.finditer(
        r"""(?m)^\s*(?:const|let|var)\s+(\{[^}]+\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        source,
    ):
        target = match.group(1).strip()
        module = match.group(2).strip()
        if target.startswith("{"):
            for item in target.strip("{}").split(","):
                text = item.strip()
                if not text:
                    continue
                parts = re.split(r"\s*:\s*", text, maxsplit=1)
                imported = parts[0].strip()
                local = parts[1].strip() if len(parts) > 1 else imported
                raw.imports.append(_ImportBinding(
                    local=local, module=module, imported=imported,
                ))
        else:
            raw.imports.append(_ImportBinding(
                local=target, module=module, imported=None,
                is_module_alias=True,
            ))

    # Barrel re-exports: `export { a, b as c } from "./sub.js"` and `export * from "./sub.js"`.
    for match in re.finditer(
        r"""(?m)^\s*export\s+\{\s*([^}]+)\s*\}\s+from\s+['"]([^'"]+)['"]""",
        source,
    ):
        body = match.group(1)
        module = match.group(2).strip()
        for item in body.split(","):
            text = re.sub(r"^type\s+", "", item.strip())
            if not text:
                continue
            parts = re.split(r"\s+as\s+", text)
            imported = parts[0].strip()
            local = parts[1].strip() if len(parts) > 1 else imported
            if imported and local:
                raw.imports.append(_ImportBinding(
                    local=local, module=module, imported=imported, is_reexport=True,
                ))
    for match in re.finditer(
        r"""(?m)^\s*export\s+\*\s+from\s+['"]([^'"]+)['"]""",
        source,
    ):
        module = match.group(1).strip()
        raw.imports.append(_ImportBinding(
            local="*", module=module, imported="*", is_reexport=True,
        ))


def _parse_js(rel: str, source: str) -> _RawFile:
    raw = _RawFile(file=rel, language="typescript" if rel.endswith((".ts", ".tsx")) else "javascript", source=source)
    masked = _mask_js(source)
    depths = _build_brace_depths(masked)
    newlines = _newline_offsets(source)
    lines = _source_lines(source)
    body_ranges: dict[int, tuple[int, int]] = {}
    _parse_js_imports(raw, source)
    framework = "fastify" if re.search(r"\bfastify\b", source) else (
        "express" if re.search(r"\bexpress\b", source) else "js_http"
    )

    def _line(position: int) -> int:
        return _line_of(newlines, position)

    # 1. Classes and their methods.
    class_spans: list[tuple[str, int, int, bool]] = []
    class_re = re.compile(
        r"(?<![\w$])(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][\w$]*)\b"
    )
    for match in class_re.finditer(masked):
        if depths[match.start()] != 0:
            continue
        name = match.group(1)
        brace = masked.find("{", match.end())
        if brace < 0 or masked.find(";", match.end(), brace) >= 0:
            continue
        end = _find_matching(masked, brace, "{", "}")
        if end < 0:
            continue
        prefix = masked[match.start():match.end()]
        exported = prefix.lstrip().startswith("export")
        start_line = _line(match.start())
        raw_symbol = raw.add_symbol(
            name=name,
            qualname=name,
            kind="class",
            start_line=start_line,
            end_line=_line(end),
            exported=exported,
            public_api=False,
            signature=_trim_signature(lines[start_line - 1]) if start_line <= len(lines) else "",
        )
        class_spans.append((name, brace, end, exported))
        body_depth = depths[brace + 1] if brace + 1 < len(depths) else 1
        method_re = re.compile(
            r"(?m)(?:^|\n)[ \t]*(?:(?:public|private|protected|static|async|abstract|readonly|override|get|set)\s+)*"
            r"([A-Za-z_$][\w$]*)\s*(?:<[^>{;\n]{1,180}>)?\s*\("
        )
        for method_match in method_re.finditer(masked, brace + 1, end):
            method_name = method_match.group(1)
            name_pos = method_match.start(1)
            if method_name in _JS_KEYWORDS or depths[name_pos] != body_depth:
                continue
            paren = masked.rfind("(", method_match.start(), method_match.end())
            if paren < 0 or paren >= end:
                continue
            close_paren = _find_matching(masked, paren, "(", ")")
            if close_paren < 0 or close_paren >= end:
                continue
            method_brace = _find_ts_body_brace(masked, close_paren + 1)
            if method_brace < 0 or method_brace >= end:
                continue
            method_end = _find_matching(masked, method_brace, "{", "}")
            if method_end < 0 or method_end > end:
                continue
            method_symbol = raw.add_symbol(
                name=method_name,
                qualname=f"{name}.{method_name}",
                kind="method",
                start_line=_line(name_pos),
                end_line=_line(method_end),
                exported=exported,
                public_api=False,
                parent_name=name,
                signature=_trim_signature(lines[_line(name_pos) - 1])
                if _line(name_pos) <= len(lines) else "",
            )
            body_ranges[method_symbol.key] = (method_brace, method_end + 1)
            # Constructor/methods are public only when the class is exported;
            # that is applied after export/CommonJS discovery below.
            raw_symbol.public_api = raw_symbol.public_api or exported

    # 2. Top-level function declarations (supporting generics + object/Promise return types).
    function_re = re.compile(
        r"(?m)^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*"
        r"([A-Za-z_$][\w$]*)\s*(?:<[^>{;]{1,220}>)?\s*\("
    )
    for match in function_re.finditer(masked):
        if depths[match.start()] != 0:
            continue
        name = match.group(1)
        paren = masked.rfind("(", match.start(), match.end())
        close_paren = _find_matching(masked, paren, "(", ")")
        if close_paren < 0:
            continue
        brace = _find_ts_body_brace(masked, close_paren + 1)
        if brace < 0:
            continue
        body_end = _find_matching(masked, brace, "{", "}")
        if body_end < 0:
            continue
        prefix = masked[match.start():match.end()]
        exported = prefix.lstrip().startswith("export")
        start_line = _line(match.start())
        symbol = raw.add_symbol(
            name=name,
            qualname=name,
            kind="function",
            start_line=start_line,
            end_line=_line(body_end),
            exported=exported,
            public_api=False,
            signature=_trim_signature(lines[start_line - 1]) if start_line <= len(lines) else "",
        )
        body_ranges[symbol.key] = (brace, body_end + 1)

    # 3. Top-level arrow/function-expression bindings (including multiline typed TS arrows).
    arrow_head_re = re.compile(
        r"(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*"
        r"(?::[^=\n]{1,180})?=\s*(?:async\s*)?(?:<[^>{;\n]{1,160}>\s*)?(?P<sig>\(|[A-Za-z_$][\w$]*\s*=>)"
    )
    for match in arrow_head_re.finditer(masked):
        if depths[match.start()] != 0:
            continue
        name = match.group(1)
        sig = match.group("sig")
        if sig == "(":
            paren = match.start("sig")
            close_paren = _find_matching(masked, paren, "(", ")")
            if close_paren < 0:
                continue
            arrow_pos = _find_ts_arrow_token(masked, close_paren + 1)
            if arrow_pos < 0:
                continue
            arrow_end = arrow_pos + 2
        else:
            arrow_end = match.end()
        prefix = masked[match.start():match.end()]
        exported = prefix.lstrip().startswith("export")
        cursor = arrow_end
        while cursor < len(masked) and masked[cursor] in " \t\r\n":
            cursor += 1
        if cursor < len(masked) and masked[cursor] == "{":
            body_end = _find_matching(masked, cursor, "{", "}")
            if body_end < 0:
                continue
            body_start = cursor
        else:
            body_start = cursor
            line_end = masked.find("\n", cursor)
            body_end = len(masked) if line_end < 0 else line_end
        start_line = _line(match.start())
        symbol = raw.add_symbol(
            name=name,
            qualname=name,
            kind="function",
            start_line=start_line,
            end_line=_line(body_end),
            exported=exported,
            public_api=False,
            signature=_trim_signature(lines[start_line - 1]) if start_line <= len(lines) else "",
        )
        body_ranges[symbol.key] = (body_start, body_end + 1)

    # 4. CommonJS/export-list visibility.
    exported_names: set[str] = set()
    for match in re.finditer(r"(?m)^\s*export\s*\{([^}]*)\}", masked):
        for item in match.group(1).split(","):
            text = re.sub(r"^type\s+", "", item.strip())
            if not text:
                continue
            local = re.split(r"\s+as\s+", text)[0].strip()
            if local:
                exported_names.add(local)
    for match in re.finditer(r"(?m)^\s*export\s+default\s+([A-Za-z_$][\w$]*)", masked):
        exported_names.add(match.group(1))
    for match in re.finditer(
        r"(?m)^\s*(?:module\.)?exports\s*=\s*\{([^}]*)\}", masked
    ):
        for item in match.group(1).split(","):
            text = item.strip()
            if not text:
                continue
            local = re.split(r"\s*:\s*|\s+as\s+", text)[0].strip()
            if local:
                exported_names.add(local)
    for match in re.finditer(
        r"(?m)^\s*exports\.([A-Za-z_$][\w$]*)\s*=", masked
    ):
        exported_names.add(match.group(1))
    has_commonjs = bool(re.search(r"\bmodule\.exports\b|\bexports\.[A-Za-z_$]", masked))

    top_level = [item for item in raw.symbols if item.kind in {"function", "class"} and "." not in item.qualname]
    for symbol in raw.symbols:
        if symbol.kind in {"function", "class"} and "." not in symbol.qualname:
            if symbol.name in exported_names or has_commonjs:
                symbol.exported = True
            if symbol.exported:
                symbol.public_api = True
        elif symbol.kind == "method":
            parent = next((item for item in top_level if item.name == symbol.parent_name), None)
            if parent is not None and parent.exported and not symbol.name.startswith("_") and symbol.name != "constructor":
                symbol.exported = True
                symbol.public_api = True

    # 5. Route registrations.
    _js_http_client_receivers = frozenset({
        "client", "axios", "httpclient", "apiclient", "request",
        "got", "superagent", "ky", "http", "fetch", "fetcher",
        "webclient", "restclient", "sdk",
    })
    seen_routes: set[tuple[str, str, int, str]] = set()
    route_re = re.compile(
        r"(?<![\w$])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\.\s*"
        r"(get|post|put|delete|patch|options|head|all)\s*\("
    )
    for match in route_re.finditer(masked):
        receiver_expr = match.group(1)
        receiver_tail = receiver_expr.rsplit(".", 1)[-1].lower()
        if receiver_tail in _js_http_client_receivers or receiver_tail.endswith("client"):
            continue
        method_token = match.group(2).lower()
        if method_token == "all":
            method = "ANY"
        elif method_token in _JS_ROUTE_METHODS:
            method = method_token.upper()
        else:
            continue
        open_paren = masked.find("(", match.start(), match.end())
        close_paren = _find_matching(masked, open_paren, "(", ")")
        if close_paren < 0:
            continue
        args = _split_js_args(source, open_paren + 1, close_paren)
        if len(args) < 2:
            continue
        first_text = args[0][0].strip()
        path_match = re.match(r"""^(['"`])(.*)\1$""", first_text, re.DOTALL)
        if not path_match:
            continue
        path = path_match.group(2).strip()
        if not path.startswith("/") and path != "*":
            continue
        handler_text, handler_start, handler_end = args[-1]
        middlewares: list[str] = []
        for arg_text, _arg_start, _arg_end in args[1:-1]:
            clean = arg_text.strip()
            if re.match(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$", clean):
                middlewares.append(clean)
        line = _line(match.start())
        inline = bool(re.match(
            r"^(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::\s*[^{}=]+)?=>|[A-Za-z_$][\w$]*\s*=>)",
            handler_text.strip(),
        ))
        if inline:
            # Isolate the callback body.  For a braced callback, record the
            # brace span; for an expression arrow, record the expression.
            arrow_pos = source.find("=>", handler_start, handler_end)
            body_start = handler_start
            body_end = handler_end
            if arrow_pos >= 0:
                cursor = arrow_pos + 2
                while cursor < handler_end and source[cursor].isspace():
                    cursor += 1
                if cursor < handler_end and masked[cursor] == "{":
                    matching_end = _find_matching(masked, cursor, "{", "}")
                    if matching_end >= 0 and matching_end < handler_end:
                        body_start, body_end = cursor, matching_end + 1
                    else:
                        body_start, body_end = cursor, handler_end
                else:
                    body_start, body_end = cursor, handler_end
            else:
                brace = masked.find("{", handler_start, handler_end)
                if brace >= 0:
                    matching_end = _find_matching(masked, brace, "{", "}")
                    if matching_end >= 0:
                        body_start, body_end = brace, matching_end + 1
            handler_name = f"<inline@{line}>"
            handler_key: int | None = raw.add_symbol(
                name=handler_name,
                qualname=f"<route {method} {path}@{line}>",
                kind="route",
                start_line=line,
                end_line=_line(max(body_start, body_end)),
                exported=False,
                public_api=False,
                signature=f"{method} {path}",
            ).key
            body_ranges[handler_key] = (body_start, body_end + 1)
        else:
            handler_name = re.sub(r"\s+", "", handler_text)
            handler_key = None
        route_key = (method, path, line, handler_name)
        if route_key in seen_routes:
            continue
        seen_routes.add(route_key)
        raw.routes.append(_RawRoute(
            method=method,
            path=path,
            line=line,
            framework=framework,
            handler_name=handler_name,
            handler_key=handler_key,
            middlewares=tuple(dict.fromkeys(middlewares)),
        ))

    # 5b. Modern RPC / WebSocket / MCP tool & command handler registrations.
    rpc_re = re.compile(
        r"(?<![\w$])(?:[A-Za-z_$][\w$]*\s*\.\s*)?"
        r"(registerTool|registerMethod|registerHandler|registerCommand|tool|on)\s*\("
    )
    for match in rpc_re.finditer(masked):
        reg_name = match.group(1)
        open_paren = masked.find("(", match.start(), match.end())
        close_paren = _find_matching(masked, open_paren, "(", ")")
        if close_paren < 0:
            continue
        args = _split_js_args(source, open_paren + 1, close_paren)
        if len(args) < 2:
            continue
        first_text = args[0][0].strip()
        name_match = re.match(r"""^(['"`])([A-Za-z0-9_.:/-]{2,80})\1$""", first_text)
        if not name_match:
            continue
        ev_name = name_match.group(2)
        if reg_name == "on" and ev_name.lower() not in {
            "message", "request", "connection", "upgrade", "command", "rpc", "call",
        }:
            continue
        handler_text, handler_start, handler_end = args[-1]
        line = _line(match.start())
        inline = bool(re.match(
            r"^(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::\s*[^{}=]+)?=>|[A-Za-z_$][\w$]*\s*=>)",
            handler_text.strip(),
        ))
        method = "WS" if reg_name == "on" else ("TOOL" if "tool" in reg_name.lower() else "RPC")
        route_path = f"{method.lower()}://{ev_name}"
        if inline:
            brace = source.find("{", handler_start, handler_end)
            body_start = brace if brace >= 0 else handler_start
            body_end = handler_end
            if brace >= 0:
                m_end = _find_matching(masked, brace, "{", "}")
                if m_end >= 0 and m_end < handler_end:
                    body_end = m_end + 1
            handler_name = f"<inline@{line}>"
            handler_key = raw.add_symbol(
                name=handler_name,
                qualname=f"<route {method} {route_path}@{line}>",
                kind="route",
                start_line=line,
                end_line=_line(max(body_start, body_end)),
                exported=False,
                public_api=False,
                signature=f"{method} {route_path}",
            ).key
            body_ranges[handler_key] = (body_start, body_end + 1)
        else:
            handler_name = re.sub(r"\s+", "", handler_text)
            handler_key = None
        route_key = (method, route_path, line, handler_name)
        if route_key not in seen_routes:
            seen_routes.add(route_key)
            raw.routes.append(_RawRoute(
                method=method,
                path=route_path,
                line=line,
                framework="rpc_ws_mcp",
                handler_name=handler_name,
                handler_key=handler_key,
                middlewares=(),
            ))

    # 5c. Object-literal RPC/WS/MCP handler maps (`"method.name": async (...) => { ... }`),
    # supporting multiline destructured parameter lists and TypeScript return types.
    obj_handler_re = re.compile(
        r"""(?m)^[ \t]*(['"])([A-Za-z0-9_.:/-]{3,64})\1\s*:\s*"""
        r"""(?:async\s+)?(?P<kind>function\s*(?:[A-Za-z_$][\w$]*)?\s*\(|\()"""
    )
    _handler_key_hint_re = re.compile(
        r"(?:[./_-]|^(?:get|set|create|delete|update|reset|list|run|exec|"
        r"send|handle|node|session|browser|config|auth|approve|invoke|proxy|pair|device|chat|agent))",
        re.IGNORECASE,
    )
    for match in obj_handler_re.finditer(source):
        key_name = match.group(2)
        if not _handler_key_hint_re.search(key_name):
            continue
        paren = match.end() - 1
        if paren < 0 or paren >= len(masked) or masked[paren] != "(":
            continue
        close_paren = _find_matching(masked, paren, "(", ")")
        if close_paren < 0:
            continue
        is_fn = match.group("kind").startswith("function")
        if is_fn:
            brace = _find_ts_body_brace(masked, close_paren + 1)
        else:
            arrow_pos = _find_ts_arrow_token(masked, close_paren + 1)
            if arrow_pos < 0:
                continue
            cursor = arrow_pos + 2
            while cursor < len(masked) and masked[cursor] in " \t\r\n":
                cursor += 1
            brace = cursor if (cursor < len(masked) and masked[cursor] == "{") else -1
        if brace < 0 or brace >= len(masked) or masked[brace] != "{":
            continue
        body_end = _find_matching(masked, brace, "{", "}")
        if body_end < 0:
            continue
        line = _line(match.start())
        route_path = f"handler://{key_name}"
        handler_name = key_name
        handler_key = raw.add_symbol(
            name=handler_name,
            qualname=f"<handler {key_name}@{line}>",
            kind="route",
            start_line=line,
            end_line=_line(body_end),
            exported=True,
            public_api=True,
            signature=_trim_signature(lines[line - 1]) if line <= len(lines) else f"HANDLER {route_path}",
        ).key
        body_ranges[handler_key] = (brace, body_end + 1)
        route_key = ("HANDLER", route_path, line, handler_name)
        if route_key not in seen_routes:
            seen_routes.add(route_key)
            raw.routes.append(_RawRoute(
                method="HANDLER",
                path=route_path,
                line=line,
                framework="rpc_ws_mcp",
                handler_name=handler_name,
                handler_key=handler_key,
                middlewares=(),
            ))

    # 5d. Unquoted object-literal tool/action handler properties (`execute: async (...) => {`,
    # `handleAction: async (...) => {`, `async handleAction(...) {`) inside adapter/tool objects.
    obj_action_arrow_re = re.compile(
        r"(?m)^[ \t]*(execute|handleAction|handleRequest|handleMessage|handleCommand|"
        r"handler|invoke|dispatch|authorize|authenticate|run)\s*:\s*(?:async\s*)?\("
    )
    obj_action_method_re = re.compile(
        r"(?m)^[ \t]*(?:async\s+)(execute|handleAction|handleRequest|handleMessage|"
        r"handleCommand|handler|invoke|dispatch|authorize|authenticate|run)\s*\("
    )
    seen_action_lines: set[int] = set()
    for pat, is_arrow in ((obj_action_arrow_re, True), (obj_action_method_re, False)):
        for match in pat.finditer(masked):
            if depths[match.start()] < 1:
                continue
            prop_name = match.group(1)
            line = _line(match.start())
            if line in seen_action_lines:
                continue
            paren = masked.rfind("(", match.start(), match.end())
            close_paren = _find_matching(masked, paren, "(", ")")
            if close_paren < 0:
                continue
            if is_arrow:
                arrow_pos = _find_ts_arrow_token(masked, close_paren + 1)
                if arrow_pos < 0:
                    continue
                cursor = arrow_pos + 2
                while cursor < len(masked) and masked[cursor] in " \t\r\n":
                    cursor += 1
                if cursor >= len(masked) or masked[cursor] != "{":
                    continue
                brace = cursor
            else:
                brace = _find_ts_body_brace(masked, close_paren + 1)
                if brace < 0:
                    continue
            body_end = _find_matching(masked, brace, "{", "}")
            if body_end < 0:
                continue
            end_line = _line(body_end)
            if end_line - line < 3:
                continue
            seen_action_lines.add(line)
            action_sym = raw.add_symbol(
                name=prop_name,
                qualname=f"<action {prop_name}@{line}>",
                kind="route",
                start_line=line,
                end_line=end_line,
                exported=True,
                public_api=True,
                signature=_trim_signature(lines[line - 1]) if line <= len(lines) else prop_name,
            )
            body_ranges[action_sym.key] = (brace, body_end + 1)

    # 6. Call extraction from every function/method/route body.
    call_re = re.compile(
        r"(?<![\w$.])(?:new\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\("
    )
    for key, (body_start, body_end) in sorted(body_ranges.items()):
        body = masked[body_start:body_end]
        for call_match in call_re.finditer(body):
            callee = re.sub(r"\s+", "", call_match.group(1))
            first = callee.split(".", 1)[0]
            if first in _JS_KEYWORDS or not callee:
                continue
            before = body[max(0, call_match.start() - 20):call_match.start()]
            if re.search(r"(?:function|class)\s*\*?\s*$", before):
                continue
            position = body_start + call_match.start(1)
            raw.calls.append(_RawCall(
                caller_key=key,
                callee=callee,
                line=_line(position),
            ))
    return raw


# ---------------------------------------------------------------------------
# Go parser (Tree-sitter)
# ---------------------------------------------------------------------------

def _extract_go_calls(raw: _RawFile, caller_key: int, body_node: Any, raw_bytes: bytes) -> None:
    keep = _ts_keepalive()
    stack = [body_node]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        keep.append(node)
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                keep.append(fn)
                callee = _normalize_callee(_ts_text(fn, raw_bytes))
                if callee:
                    raw.calls.append(_RawCall(
                        caller_key=caller_key,
                        callee=callee,
                        line=node.start_point[0] + 1,
                    ))
        for child in reversed(getattr(node, "children", []) or []):
            stack.append(child)


def _parse_go(rel: str, source: str) -> _RawFile:
    raw = _RawFile(file=rel, language="go", source=source)
    parser = _ts_parser("go")
    if parser is None:
        raw.error = "tree_sitter_go_unavailable"
        return raw
    raw_bytes = source.encode("utf-8", errors="replace")
    keep = _ts_keepalive()
    keep.clear()
    try:
        tree = parser.parse(raw_bytes)
        keep.append(tree)
        root = tree.root_node
        keep.append(root)
        stack = [root]
        while stack:
            node = stack.pop()
            keep.append(node)
            ntype = node.type
            if ntype == "import_spec":
                path_node = node.child_by_field_name("path")
                alias_node = node.child_by_field_name("name")
                if path_node is not None:
                    keep.append(path_node)
                    imp_path = _ts_text(path_node, raw_bytes).strip().strip('"`')
                    if imp_path:
                        alias = _ts_text(alias_node, raw_bytes).strip() if alias_node is not None else ""
                        if alias and alias not in {"_", "."}:
                            local_name = alias
                        else:
                            local_name = imp_path.rstrip("/").rsplit("/", 1)[-1]
                        if local_name:
                            raw.imports.append(_ImportBinding(
                                local=local_name,
                                module=imp_path,
                                imported="*" if alias == "." else None,
                                is_module_alias=alias != ".",
                            ))
            elif ntype == "function_declaration":
                name_node = node.child_by_field_name("name")
                body_node = node.child_by_field_name("body")
                if name_node is not None and body_node is not None:
                    keep.extend([name_node, body_node])
                    name = _ts_text(name_node, raw_bytes)
                    if name:
                        symbol = raw.add_symbol(
                            name=name,
                            qualname=name,
                            kind="function",
                            start_line=node.start_point[0] + 1,
                            end_line=node.end_point[0] + 1,
                            exported=name[:1].isupper(),
                            public_api=name[:1].isupper(),
                            signature=_ts_text(node, raw_bytes).splitlines()[0][:240],
                        )
                        _extract_go_calls(raw, symbol.key, body_node, raw_bytes)
            elif ntype == "method_declaration":
                name_node = node.child_by_field_name("name")
                receiver_node = node.child_by_field_name("receiver")
                body_node = node.child_by_field_name("body")
                if name_node is not None and body_node is not None:
                    keep.extend([name_node, body_node])
                    receiver = ""
                    if receiver_node is not None:
                        keep.append(receiver_node)
                        match = re.search(r"\*?([A-Za-z_]\w*)\s*\)", _ts_text(receiver_node, raw_bytes))
                        if match:
                            receiver = match.group(1)
                    name = _ts_text(name_node, raw_bytes)
                    if name:
                        qualname = f"{receiver}.{name}" if receiver else name
                        public = bool(name[:1].isupper())
                        symbol = raw.add_symbol(
                            name=name,
                            qualname=qualname,
                            kind="method" if receiver else "function",
                            start_line=node.start_point[0] + 1,
                            end_line=node.end_point[0] + 1,
                            exported=public,
                            public_api=public,
                            parent_name=receiver,
                            signature=_ts_text(node, raw_bytes).splitlines()[0][:240],
                        )
                        _extract_go_calls(raw, symbol.key, body_node, raw_bytes)
            elif ntype == "type_spec":
                name_node = node.child_by_field_name("name")
                type_node = node.child_by_field_name("type")
                if name_node is not None and type_node is not None:
                    keep.extend([name_node, type_node])
                    if type_node.type in {"struct_type", "interface_type"}:
                        name = _ts_text(name_node, raw_bytes)
                        if name:
                            public = bool(name[:1].isupper())
                            raw.add_symbol(
                                name=name,
                                qualname=name,
                                kind="class",
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                exported=public,
                                public_api=public,
                                signature=f"type {name} {type_node.type}",
                            )
            else:
                for child in reversed(getattr(node, "children", []) or []):
                    stack.append(child)
        for match in _GO_ROUTE_RE.finditer(source):
            receiver = match.group("recv")
            token = match.group("method")
            path = match.group("path")
            if not path.startswith("/") and not re.match(
                r"^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/", path
            ):
                continue
            handler_text = (match.group("handler") or "").strip()
            handler = ""
            if handler_text:
                first_arg = handler_text.split(",", 1)[0].strip()
                handler_match = re.search(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*$", first_arg)
                handler = handler_match.group(1) if handler_match else first_arg[:80]
            if token in {"HandleFunc", "Handle"}:
                method = "ANY"
                framework = "go_net_http"
            elif token in {"Any", "Get"} and token == "Any":
                method = "ANY"
                framework = "go_router"
            else:
                method = token.upper()
                framework = "go_router"
            raw.routes.append(_RawRoute(
                method=method,
                path=path,
                line=source.count("\n", 0, match.start()) + 1,
                framework=framework,
                handler_name=handler,
                handler_key=None,
            ))
    except Exception as exc:  # noqa: BLE001 - tree-sitter recovery failure
        raw.error = f"{type(exc).__name__}: {exc}"
    finally:
        keep.clear()
    return raw


# ---------------------------------------------------------------------------
# C / C++ parser (Tree-sitter)
# ---------------------------------------------------------------------------

def _extract_c_declarator(node: Any, raw_bytes: bytes) -> tuple[str, str]:
    keep = _ts_keepalive()
    stack = [node]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        keep.append(current)
        ntype = current.type
        if ntype == "function_declarator":
            declarator = current.child_by_field_name("declarator")
            if declarator is not None:
                keep.append(declarator)
                if declarator.type == "qualified_identifier":
                    text = _ts_text(declarator, raw_bytes)
                    if "::" in text:
                        parent, name = text.rsplit("::", 1)
                        return parent.strip(), name.strip()
                    return "", text
                if declarator.type in {
                    "identifier", "field_identifier", "destructor_name", "operator_name",
                }:
                    return "", _ts_text(declarator, raw_bytes)
                stack.append(declarator)
                continue
        if ntype in {
            "pointer_declarator", "reference_declarator", "parenthesized_declarator",
            "attributed_declarator", "array_declarator",
        }:
            inner = current.child_by_field_name("declarator")
            if inner is not None:
                keep.append(inner)
                stack.append(inner)
                continue
        for child in reversed(getattr(current, "children", []) or []):
            stack.append(child)
    return "", ""


def _extract_c_fptr_target(node: Any, raw_bytes: bytes) -> str:
    """Extract a function identifier from ``func``, ``&func``, or ``(fn_t)func``."""
    cur = node
    for _ in range(4):
        if cur is None:
            return ""
        ntype = cur.type
        if ntype == "identifier":
            return _ts_text(cur, raw_bytes).strip()
        if ntype == "qualified_identifier":
            txt = _ts_text(cur, raw_bytes).strip()
            return txt.rsplit("::", 1)[-1].strip()
        if ntype in {"pointer_expression", "cast_expression", "parenthesized_expression"}:
            inner = cur.child_by_field_name("argument") or cur.child_by_field_name("value")
            if inner is None:
                children = [c for c in (getattr(cur, "children", ()) or ()) if getattr(c, "is_named", False)]
                inner = children[-1] if children else None
            cur = inner
            continue
        break
    return ""


def _record_c_fptr_binding(raw: _RawFile, node: Any, raw_bytes: bytes) -> None:
    ntype = node.type
    if ntype == "assignment_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is not None and left.type == "field_expression" and right is not None:
            field_node = left.child_by_field_name("field")
            field_name = _ts_text(field_node, raw_bytes).strip() if field_node is not None else ""
            target_fn = _extract_c_fptr_target(right, raw_bytes)
            if field_name and target_fn and len(target_fn) >= 3:
                raw.fptr_bindings.append((field_name, target_fn))
    elif ntype == "initializer_pair":
        desig = node.child_by_field_name("designator")
        val = node.child_by_field_name("value")
        if desig is not None and val is not None:
            dtxt = _ts_text(desig, raw_bytes).strip().lstrip(".")
            target_fn = _extract_c_fptr_target(val, raw_bytes)
            if dtxt and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", dtxt) and target_fn and len(target_fn) >= 3:
                raw.fptr_bindings.append((dtxt, target_fn))


def _extract_c_calls(raw: _RawFile, caller_key: int, body: Any, raw_bytes: bytes) -> None:
    keep = _ts_keepalive()
    stack = [body]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        ntype = node.type
        if ntype == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                callee = _normalize_callee(_ts_text(fn, raw_bytes))
                if callee:
                    raw.calls.append(_RawCall(
                        caller_key=caller_key,
                        callee=callee,
                        line=node.start_point[0] + 1,
                    ))
            # C/C++ higher-order callback registration: function identifiers
            # passed as call arguments (e.g. ``pthread_create(..., worker, ...)``,
            # ``register_format(..., rar5_read_data, ...)``, ``qsort(..., cmp)``).
            args = node.child_by_field_name("arguments")
            if args is not None:
                for arg in getattr(args, "children", ()) or ():
                    if not getattr(arg, "is_named", False):
                        continue
                    if arg.type not in {
                        "identifier", "qualified_identifier",
                        "pointer_expression", "cast_expression", "parenthesized_expression",
                    }:
                        continue
                    cb_name = _extract_c_fptr_target(arg, raw_bytes)
                    if (
                        cb_name
                        and len(cb_name) >= 3
                        and not cb_name.isupper()
                        and cb_name not in {"true", "false", "null", "nullptr", "this", "self"}
                    ):
                        raw.calls.append(_RawCall(
                            caller_key=caller_key,
                            callee=cb_name,
                            line=arg.start_point[0] + 1,
                            callback_only=True,
                        ))
        elif ntype in {"assignment_expression", "initializer_pair"}:
            _record_c_fptr_binding(raw, node, raw_bytes)
        for child in reversed(getattr(node, "children", []) or []):
            stack.append(child)


def _parse_c_cpp(rel: str, source: str, language: str) -> _RawFile:
    raw = _RawFile(file=rel, language=language, source=source)
    parser = _ts_parser(language)
    if parser is None:
        raw.error = f"tree_sitter_{language}_unavailable"
        return raw
    raw_bytes = source.encode("utf-8", errors="replace")
    keep = _ts_keepalive()
    keep.clear()
    try:
        tree = parser.parse(raw_bytes)
        keep.append(tree)
        root = tree.root_node
        keep.append(root)
        stack: list[tuple[Any, str]] = [(root, "")]
        while stack:
            node, current_class = stack.pop()
            if node is None:
                continue
            ntype = node.type
            if ntype in {"class_specifier", "struct_specifier"}:
                name_node = node.child_by_field_name("name")
                body_node = node.child_by_field_name("body")
                class_name = current_class
                if name_node is not None and body_node is not None:
                    keep.extend([name_node, body_node])
                    class_name = _ts_text(name_node, raw_bytes)
                    if class_name:
                        qualname = f"{current_class}::{class_name}" if current_class else class_name
                        public = not class_name.startswith("_")
                        raw.add_symbol(
                            name=class_name,
                            qualname=qualname,
                            kind="class",
                            start_line=node.start_point[0] + 1,
                            end_line=node.end_point[0] + 1,
                            exported=public,
                            public_api=public,
                            parent_name=current_class,
                            signature=_trim_signature(_ts_text(node, raw_bytes).splitlines()[0])
                            if _ts_text(node, raw_bytes) else "",
                        )
                if body_node is not None:
                    for child in reversed(getattr(body_node, "children", []) or []):
                        stack.append((child, class_name))
                continue
            if ntype == "function_definition":
                declarator = node.child_by_field_name("declarator")
                if declarator is not None:
                    keep.append(declarator)
                    explicit_parent, fn_name = _extract_c_declarator(declarator, raw_bytes)
                    parent = explicit_parent or current_class
                    if fn_name:
                        start_line = node.start_point[0] + 1
                        end_line = node.end_point[0] + 1
                        header = _ts_text(node, raw_bytes)[:80].lstrip()
                        is_static = header.startswith("static ")
                        public = not is_static and not fn_name.startswith("_")
                        qualname = f"{parent}::{fn_name}" if parent else fn_name
                        symbol = raw.add_symbol(
                            name=fn_name,
                            qualname=qualname,
                            kind="method" if parent else "function",
                            start_line=start_line,
                            end_line=end_line,
                            exported=public,
                            public_api=public,
                            parent_name=parent or "",
                            signature=_trim_signature(header),
                        )
                        _extract_c_calls(raw, symbol.key, node, raw_bytes)
            elif ntype == "initializer_pair":
                _record_c_fptr_binding(raw, node, raw_bytes)
                for child in reversed(getattr(node, "children", []) or []):
                    stack.append((child, current_class))
            else:
                for child in reversed(getattr(node, "children", []) or []):
                    stack.append((child, current_class))
    except Exception as exc:  # noqa: BLE001
        raw.error = f"{type(exc).__name__}: {exc}"
    finally:
        keep.clear()
    return raw


# ---------------------------------------------------------------------------
# Multi-language program graph
# ---------------------------------------------------------------------------

class MultiLangProgramGraph:
    """Build and query a deterministic multi-language call/route graph.

    ``graph`` is a ``networkx.DiGraph``.  Source symbols are nodes identified
    by stable ``file:qualname`` ids; unresolved external callees are explicit
    ``external:<name>`` nodes so missing edges are never silently treated as
    resolved.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        max_files: int = _MAX_DEFAULT_FILES,
        max_file_bytes: int = _MAX_DEFAULT_FILE_BYTES,
        include_tests: bool = False,
        prioritize_core: bool = False,
        priority_terms: Sequence[str] = (),
        query_text: str = "",
    ) -> None:
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise ValueError(f"program graph root is not a directory: {self.root}")
        self.max_files = max(1, int(max_files))
        self.max_file_bytes = max(1, int(max_file_bytes))
        self.include_tests = bool(include_tests)
        self.prioritize_core = bool(prioritize_core)
        self.priority_terms = tuple(str(t) for t in priority_terms if str(t).strip())
        self.query_text = str(query_text or "")
        self.graph: nx.DiGraph = nx.DiGraph()
        self.files_indexed: tuple[str, ...] = ()
        self.parse_failures: tuple[dict[str, str], ...] = ()
        self._nodes: dict[str, SymbolNode] = {}
        self._raw_files: list[_RawFile] = []
        self._by_name: dict[str, list[str]] = {}
        self._by_qualname: dict[str, list[str]] = {}
        self._symbols_by_file: dict[str, list[SymbolNode]] = {}
        self._key_to_id: dict[tuple[str, int], str] = {}
        self._imports: dict[str, list[_ImportBinding]] = {}
        self._py_module_index: dict[str, list[str]] = {}
        self._method_index: dict[tuple[str, str], list[SymbolNode]] = {}
        self._go_dir_index: dict[tuple[str, str], list[SymbolNode]] = {}
        self._go_pkg_files: dict[str, list[str]] = {}
        self._ts_workspace_pkgs: dict[str, str] = {}
        self._c_fptr_index: dict[str, list[str]] = {}
        self._call_resolve_cache: dict[tuple[str, str, str], str | None] = {}
        self._routes: tuple[RouteSpec, ...] = ()
        self._public_apis: tuple[PublicAPI, ...] = ()
        self._build()

    # -- construction -----------------------------------------------------
    def _iter_files(self) -> list[tuple[str, str, Path]]:
        files = iter_production_files(
            self.root,
            suffixes=_SOURCE_SUFFIX_LANG.keys(),
            max_files=self.max_files,
            max_file_bytes=self.max_file_bytes,
            include_tests=self.include_tests,
            prioritize_core=self.prioritize_core,
            priority_terms=self.priority_terms,
            query_text=self.query_text,
        )
        return [
            (rel, _SOURCE_SUFFIX_LANG[PurePosixPath(rel).suffix.lower()], path)
            for rel, path in files
        ]

    def _build(self) -> None:
        failures: list[dict[str, str]] = []
        files = self._iter_files()
        self.files_indexed = tuple(rel for rel, _lang, _path in files)
        for rel, language, path in files:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                failures.append({"file": rel, "error": f"{type(exc).__name__}: {exc}"})
                continue
            if language == "python":
                raw = _parse_python(rel, source)
            elif language in {"javascript", "typescript"}:
                raw = _parse_js(rel, source)
            elif language == "go":
                raw = _parse_go(rel, source)
            else:
                raw = _parse_c_cpp(rel, source, language)
            if raw.error:
                failures.append({"file": rel, "error": raw.error})
            self._raw_files.append(raw)

        # Register symbols with stable unique ids.
        for raw in self._raw_files:
            self._imports[raw.file] = list(raw.imports)
            used_ids: dict[str, int] = {}
            for item in raw.symbols:
                base_id = f"{raw.file}:{item.qualname or item.name}"
                count = used_ids.get(base_id, 0) + 1
                used_ids[base_id] = count
                node_id = base_id if count == 1 else f"{base_id}#{count}"
                node = SymbolNode(
                    id=node_id,
                    name=item.name,
                    qualname=item.qualname,
                    kind=item.kind,
                    file=raw.file,
                    language=raw.language,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    exported=item.exported,
                    decorators=item.decorators,
                    signature=item.signature,
                    parent_name=item.parent_name,
                )
                self._nodes[node_id] = node
                self._key_to_id[(raw.file, item.key)] = node_id
                self._by_name.setdefault(node.name, []).append(node_id)
                self._by_qualname.setdefault(node.qualname, []).append(node_id)
                self._symbols_by_file.setdefault(raw.file, []).append(node)
                self.graph.add_node(node_id, **node.as_dict())
        for values in self._by_name.values():
            values.sort()
        for values in self._by_qualname.values():
            values.sort()
        for values in self._symbols_by_file.values():
            values.sort(key=lambda item: (item.start_line, item.end_line, item.id))

        self._indexed_set = set(self.files_indexed)
        # Index monorepo JS/TS workspace packages (`packages/*/package.json`,
        # `extensions/*/package.json`, `apps/*/package.json`, `libs/*/package.json`)
        # so cross-package imports (`from 'pkg-name'` / `from '@scope/pkg/sub'`)
        # resolve deterministically without hardcoding project names.
        for ws_parent in ("packages", "extensions", "apps", "libs"):
            ws_dir = self.root / ws_parent
            if not ws_dir.is_dir():
                continue
            try:
                children = sorted(ws_dir.iterdir())
            except OSError:
                continue
            for pkg_dir in children:
                if not pkg_dir.is_dir():
                    continue
                pkg_json = pkg_dir / "package.json"
                if not pkg_json.is_file():
                    continue
                try:
                    meta = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
                except (OSError, ValueError):
                    continue
                if not isinstance(meta, dict):
                    continue
                pkg_name = str(meta.get("name") or "").strip()
                if pkg_name and pkg_name not in self._ts_workspace_pkgs:
                    self._ts_workspace_pkgs[pkg_name] = f"{ws_parent}/{pkg_dir.name}"
        # O(1) suffix/method indexes: the old linear scans of all files/nodes
        # dominated large-repo build time (tens of seconds per repository).
        for rel in sorted(self._indexed_set):
            if rel.endswith(".go"):
                gdir = PurePosixPath(rel).parent.as_posix()
                if gdir and gdir != ".":
                    gparts = gdir.split("/")
                    for i in range(len(gparts)):
                        self._go_pkg_files.setdefault("/".join(gparts[i:]), []).append(rel)
                continue
            if not rel.endswith(".py"):
                continue
            parts = rel[:-3].split("/")
            if parts and parts[-1] == "__init__":
                for i in range(len(parts) - 1):
                    self._py_module_index.setdefault(
                        "/".join(parts[i:-1]), []).append(rel)
            for i in range(len(parts)):
                self._py_module_index.setdefault(
                    "/".join(parts[i:]), []).append(rel)
        for node in self._nodes.values():
            if node.language == "go" and node.kind in {"function", "method"} and node.file:
                directory = PurePosixPath(node.file).parent.as_posix()
                self._go_dir_index.setdefault((directory, node.name), []).append(node)
            if node.kind != "method":
                continue
            qual = node.qualname
            if "." in qual:
                parent, method = qual.rsplit(".", 1)
                parent_parts = parent.split(".")
                for i in range(len(parent_parts)):
                    key = (".".join(parent_parts[i:]), method)
                    self._method_index.setdefault(key, []).append(node)
            elif "::" in qual:
                parent, method = qual.rsplit("::", 1)
                parent_parts = parent.split("::")
                for i in range(len(parent_parts)):
                    key = ("::".join(parent_parts[i:]), method)
                    self._method_index.setdefault(key, []).append(node)
        for nodes in self._method_index.values():
            nodes.sort(key=lambda item: (item.file, item.start_line, item.id))
        for nodes in self._go_dir_index.values():
            nodes.sort(key=lambda item: (item.file, item.start_line, item.id))

        # Build field-based C/C++ function-pointer dispatch table (vtable / callbacks).
        fptr_map: dict[str, set[str]] = {}
        for raw in self._raw_files:
            if raw.language not in {"c", "cpp"} or not raw.fptr_bindings:
                continue
            for field_name, target_fn in raw.fptr_bindings:
                targets = [
                    nid
                    for nid in self._by_name.get(target_fn, ())
                    if nid in self._nodes
                    and self._nodes[nid].kind in {"function", "method"}
                    and self._nodes[nid].language in {"c", "cpp"}
                ]
                if targets:
                    fptr_map.setdefault(field_name, set()).update(targets)
        self._c_fptr_index = {k: sorted(v) for k, v in fptr_map.items()}

        # Resolve calls and add edges.
        for raw in self._raw_files:
            for call in raw.calls:
                caller_id = self._key_to_id.get((raw.file, call.caller_key))
                if not caller_id:
                    continue
                if call.callback_only:
                    # Only emit callback-argument edges when the argument resolves
                    # to a real internal C/C++ function/method (never external nodes).
                    cb_id = self._find_in_file(raw.file, call.callee)
                    if cb_id is None and len(call.callee) >= 6 and (
                        "_" in call.callee or any(ch.isupper() for ch in call.callee[1:])
                    ):
                        cand = self._resolve_call(raw.file, call.callee, caller_id)
                        if cand and not cand.startswith("external:"):
                            cb_id = cand
                    if cb_id and cb_id != caller_id:
                        node_obj = self._nodes.get(cb_id)
                        if (
                            node_obj is not None
                            and node_obj.kind in {"function", "method"}
                            and node_obj.language in {"c", "cpp"}
                        ):
                            self._add_edge(caller_id, cb_id, call.line, True)
                    continue
                callee_id = self._resolve_call(raw.file, call.callee, caller_id)
                if callee_id and not callee_id.startswith("external:"):
                    self._add_edge(caller_id, callee_id, call.line, True)
                    continue
                if raw.language in {"c", "cpp"}:
                    multi = self._resolve_c_cpp_multi(raw.file, call.callee, caller_id)
                    if multi:
                        for tgt_id in multi:
                            self._add_edge(caller_id, tgt_id, call.line, True)
                        continue
                ext_id = callee_id or self._ensure_external(call.callee)
                self._add_edge(caller_id, ext_id, call.line, False)

        # Resolve route handlers and freeze route view.
        routes: list[RouteSpec] = []
        seen_routes: set[tuple[str, str, str, str, int]] = set()
        for raw in self._raw_files:
            for route in raw.routes:
                handler_id = ""
                if route.handler_key is not None:
                    handler_id = self._key_to_id.get((raw.file, route.handler_key), "")
                elif route.handler_name:
                    resolved_id = self._resolve_call(raw.file, route.handler_name, None)
                    if resolved_id and not resolved_id.startswith("external:"):
                        handler_id = resolved_id
                dedupe = (route.method, route.path, raw.file, route.handler_name, route.line)
                if dedupe in seen_routes:
                    continue
                seen_routes.add(dedupe)
                routes.append(RouteSpec(
                    method=route.method,
                    path=route.path,
                    file=raw.file,
                    line=route.line,
                    handler=route.handler_name,
                    handler_id=handler_id,
                    framework=route.framework,
                    middlewares=route.middlewares,
                    decorators=route.decorators,
                ))
        routes.sort(key=lambda item: (item.file, item.line, item.path, item.method, item.handler))
        self._routes = tuple(routes)

        public_items: list[PublicAPI] = []
        for raw in self._raw_files:
            for item in raw.symbols:
                if not item.public_api:
                    continue
                node_id = self._key_to_id.get((raw.file, item.key), "")
                node = self._nodes.get(node_id)
                if node is None:
                    continue
                public_items.append(PublicAPI(
                    name=node.name,
                    qualname=node.qualname,
                    file=node.file,
                    line=node.start_line,
                    kind=node.kind,
                    language=node.language,
                    exported=node.exported,
                    node_id=node.id,
                ))
        public_items.sort(key=lambda item: (item.file, item.line, item.qualname, item.kind))
        self._public_apis = tuple(public_items)
        self.parse_failures = tuple(failures)

    def _ensure_external(self, callee: str) -> str:
        node_id = f"external:{callee}"
        if node_id not in self._nodes:
            node = SymbolNode(
                id=node_id,
                name=callee,
                qualname=callee,
                kind="external",
                file="",
                language="external",
            )
            self._nodes[node_id] = node
            self._by_name.setdefault(node.name, []).append(node_id)
            self._by_qualname.setdefault(node.qualname, []).append(node_id)
            self.graph.add_node(node_id, **node.as_dict())
        return node_id

    def _add_edge(self, caller_id: str, callee_id: str, line: int, resolved: bool) -> None:
        if self.graph.has_edge(caller_id, callee_id):
            edge = self.graph[caller_id][callee_id]
            edge["line"] = min(int(edge.get("line", line)), int(line))
            edge["call_count"] = int(edge.get("call_count", 1)) + 1
            edge["resolved"] = bool(edge.get("resolved", False)) and resolved
            return
        self.graph.add_edge(
            caller_id,
            callee_id,
            kind="call",
            line=int(line),
            resolved=bool(resolved),
            call_count=1,
        )

    # -- reference resolution --------------------------------------------
    def _resolve_go_package_files(self, import_spec: str) -> list[str]:
        """Resolve a Go import path (e.g. ``github.com/org/repo/internal/mcp``) to indexed `.go` files."""
        spec = str(import_spec or "").strip().strip('"`').rstrip("/")
        if not spec or not self._go_pkg_files:
            return []
        parts = [p for p in spec.split("/") if p]
        for i in range(len(parts)):
            suffix = "/".join(parts[i:])
            files = self._go_pkg_files.get(suffix)
            if files:
                # Require >=2 path segments if the 1-segment leaf could be ambiguous across dirs.
                if len(parts) - i == 1:
                    dirs = {PurePosixPath(f).parent.as_posix() for f in files}
                    if len(dirs) > 1:
                        return []
                return list(files)
        return []

    def _resolve_module_file(self, caller_file: str, spec: str) -> str | None:
        spec = str(spec or "").strip()
        language = _SOURCE_SUFFIX_LANG.get(PurePosixPath(caller_file).suffix.lower())
        if not spec:
            return None
        if language == "go":
            gfiles = self._resolve_go_package_files(spec)
            return gfiles[0] if gfiles else None
        if language == "python":
            if spec.startswith("."):
                dots = len(spec) - len(spec.lstrip("."))
                tail = spec.lstrip(".").replace(".", "/")
                base = PurePosixPath(caller_file).parent
                for _ in range(max(0, dots - 1)):
                    base = base.parent
                joined = (base / tail).as_posix() if tail else base.as_posix()
            else:
                joined = spec.replace(".", "/")
            for suffix in (".py", "/__init__.py"):
                candidate = f"{joined}{suffix}".lstrip("./")
                if candidate in self._indexed_set:
                    return candidate
            if not spec.startswith(".") and joined:
                matches = self._py_module_index.get(joined, [])
                if matches:
                    return matches[0]
            return None
        if language in {"javascript", "typescript"}:
            resolved_rel = _resolve_ts_relative_spec(caller_file, spec, self._indexed_set)
            if resolved_rel:
                return resolved_rel
            if not spec.startswith(".") and self._ts_workspace_pkgs:
                return self._resolve_ts_workspace_spec(spec)
            return None
        return None

    def _resolve_ts_workspace_spec(self, spec: str) -> str | None:
        """Resolve a monorepo JS/TS workspace package import (e.g. ``pkg`` or ``@scope/pkg/sub``)."""
        clean = str(spec or "").strip()
        if not clean:
            return None
        pkg_dir = self._ts_workspace_pkgs.get(clean)
        subpath = ""
        if pkg_dir is None:
            parts = clean.split("/")
            if clean.startswith("@") and len(parts) >= 2:
                pkg_key = "/".join(parts[:2])
                pkg_dir = self._ts_workspace_pkgs.get(pkg_key)
                subpath = "/".join(parts[2:])
            elif len(parts) >= 2:
                pkg_dir = self._ts_workspace_pkgs.get(parts[0])
                subpath = "/".join(parts[1:])
        if not pkg_dir:
            return None
        if not subpath:
            for cand in (
                f"{pkg_dir}/src/index.ts",
                f"{pkg_dir}/src/index.tsx",
                f"{pkg_dir}/src/index.js",
                f"{pkg_dir}/index.ts",
                f"{pkg_dir}/index.js",
            ):
                if cand in self._indexed_set:
                    return cand
            return None
        sub = subpath.lstrip("/")
        for base in (f"{pkg_dir}/src/{sub}", f"{pkg_dir}/{sub}"):
            if base in self._indexed_set:
                return base
            for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.js"):
                cand = f"{base}{ext}"
                if cand in self._indexed_set:
                    return cand
        return None

    def _find_in_file(
        self,
        file: str,
        name: str,
        *,
        prefer: str = "callable",
        _depth: int = 0,
    ) -> str | None:
        candidates = self._symbols_by_file.get(file, [])
        matches = [item for item in candidates if item.name == name]
        if not matches:
            matches = [item for item in candidates if item.qualname == name]
        if not matches:
            if _depth < 2:
                for binding in self._imports.get(file, ()):
                    if not binding.is_reexport:
                        continue
                    if binding.imported == "*" or binding.local == name:
                        target_file = self._resolve_module_file(file, binding.module)
                        if target_file and target_file != file:
                            target_name = name if binding.imported == "*" else (binding.imported or name)
                            found = self._find_in_file(
                                target_file, target_name, prefer=prefer, _depth=_depth + 1
                            )
                            if found:
                                return found
            return None
        if prefer == "callable":
            callable_matches = [item for item in matches if item.kind in {"function", "method"}]
            if callable_matches:
                matches = callable_matches
        matches.sort(key=lambda item: (item.start_line, item.id))
        return matches[0].id

    def _find_method(self, file: str | None, class_name: str, method_name: str) -> str | None:
        candidates = self._method_index.get((class_name, method_name), ())
        if not candidates and "::" in class_name:
            candidates = self._method_index.get((class_name, method_name), ())
        for node in candidates:
            if not file or node.file == file:
                return node.id
        return None

    def _resolve_import_binding(
        self,
        caller_file: str,
        binding: _ImportBinding,
        parts: Sequence[str],
    ) -> str | None:
        if _SOURCE_SUFFIX_LANG.get(PurePosixPath(caller_file).suffix.lower()) == "go":
            gfiles = self._resolve_go_package_files(binding.module)
            if gfiles and parts:
                target_name = parts[-1]
                for gf in gfiles:
                    found = self._find_in_file(gf, target_name)
                    if found:
                        return found
            return None
        module_file = self._resolve_module_file(caller_file, binding.module)
        if binding.imported == "*":
            if module_file and parts:
                return self._find_in_file(module_file, parts[-1])
            return None
        if binding.is_module_alias:
            if not module_file:
                return None
            if len(parts) >= 2:
                # Namespace import: ns.foo(); also allow nested package
                # attribute for Python imports if the module path resolves.
                if len(parts) > 2:
                    middle = ".".join(parts[1:-1])
                    nested = self._resolve_module_file(
                        caller_file, f"{binding.module}.{middle}"
                    )
                    if nested:
                        found = self._find_in_file(nested, parts[-1])
                        if found:
                            return found
                return self._find_in_file(module_file, parts[-1])
            return None
        imported_name = binding.imported or binding.local
        # ``from package import module``: the imported name can itself be a
        # submodule file rather than a symbol in the package __init__.
        if len(parts) >= 2 and imported_name:
            nested_spec = (
                f"{binding.module}.{imported_name}"
                if not binding.module.endswith(".")
                else f"{binding.module}{imported_name}"
            )
            nested = self._resolve_module_file(caller_file, nested_spec)
            if nested:
                return self._find_in_file(nested, parts[-1])
        if imported_name == "default" and module_file:
            if len(parts) >= 2:
                member = self._find_in_file(module_file, parts[-1])
                if member:
                    return member
            candidates = self._symbols_by_file.get(module_file, [])
            exported = [item for item in candidates if item.exported and item.kind in {"function", "class"}]
            if len(parts) >= 2:
                for cls_item in exported or candidates:
                    if cls_item.kind == "class":
                        method = self._find_method(module_file, cls_item.name, parts[-1])
                        if method:
                            return method
            if exported:
                return exported[0].id
            functions = [item for item in candidates if item.kind in {"function", "class"}]
            if functions:
                return functions[0].id
            return None
        if module_file and imported_name:
            found = self._find_in_file(module_file, imported_name)
            if found:
                if len(parts) == 1:
                    return found
                # Imported class/object followed by a method call.
                node = self._nodes.get(found)
                if node is not None and node.kind == "class":
                    method = self._find_method(module_file, node.name, parts[-1])
                    if method:
                        return method
                return self._find_in_file(module_file, parts[-1])
        return None

    def _resolve_call(
        self,
        file: str,
        callee: str,
        caller_id: str | None,
    ) -> str | None:
        caller = self._nodes.get(caller_id) if caller_id else None
        cache_scope = ""
        if caller is not None and str(callee).startswith(("self.", "this.", "this->")):
            class_name = caller.parent_name
            if not class_name and "." in caller.qualname:
                class_name = caller.qualname.rsplit(".", 1)[0]
            elif not class_name and "::" in caller.qualname:
                class_name = caller.qualname.rsplit("::", 1)[0]
            cache_scope = class_name or ""
        cache_key = (file, str(callee), cache_scope)
        if cache_key in self._call_resolve_cache:
            return self._call_resolve_cache[cache_key]
        resolved = self._resolve_call_uncached(file, callee, caller_id)
        self._call_resolve_cache[cache_key] = resolved
        return resolved

    def _resolve_call_uncached(
        self,
        file: str,
        callee: str,
        caller_id: str | None,
    ) -> str | None:
        ref = _normalize_callee(callee)
        if not ref:
            return None
        if ref in self._nodes:
            return ref
        parts = _split_qualified(ref)
        if not parts:
            return None
        caller = self._nodes.get(caller_id) if caller_id else None
        # self.method()/this.method() stays inside the caller's class.
        raw_first = re.split(r"::|->|\.", ref, maxsplit=1)[0]
        if raw_first in {"self", "this"} and caller is not None:
            class_name = caller.parent_name
            if not class_name and "." in caller.qualname:
                class_name = caller.qualname.rsplit(".", 1)[0]
            elif not class_name and "::" in caller.qualname:
                class_name = caller.qualname.rsplit("::", 1)[0]
            if class_name:
                found_method = self._find_method(file, class_name, parts[-1])
                if found_method:
                    return found_method
        # Imported references.
        for binding in self._imports.get(file, ()):  # deterministic source order
            if binding.local == raw_first:
                found = self._resolve_import_binding(file, binding, parts)
                if found:
                    return found
                return None
        # Same-file resolution.
        if len(parts) == 1:
            found = self._find_in_file(file, parts[0])
            if found:
                return found
        else:
            class_name = parts[-2]
            found_method = self._find_method(file, class_name, parts[-1])
            if found_method:
                return found_method
            # Qualified C++ definitions may use namespace::function; try the
            # exact suffix in the same file.
            for candidate in self._symbols_by_file.get(file, []):
                if candidate.kind in {"function", "method"} and (
                    candidate.qualname.endswith("::" + "::".join(parts))
                    or candidate.qualname.endswith("." + ".".join(parts))
                ):
                    return candidate.id
            # Receiver-variable method references (e.g. Go ``s.DeleteHandler``,
            # JS/TS ``ctrl.removeUser``): when the receiver is a local variable
            # rather than a struct/class name, match a unique same-file method.
            same_file_methods = [
                candidate
                for candidate in self._symbols_by_file.get(file, [])
                if candidate.kind in {"function", "method"}
                and candidate.name == parts[-1]
            ]
            if len(same_file_methods) == 1:
                return same_file_methods[0].id
        # Same-directory Go package functions and receiver methods.
        if _SOURCE_SUFFIX_LANG.get(PurePosixPath(file).suffix.lower()) == "go":
            directory = PurePosixPath(file).parent.as_posix()
            candidates = self._go_dir_index.get((directory, parts[-1]), ())
            if len(parts) == 1 and candidates:
                return candidates[0].id
            if len(parts) >= 2 and len(candidates) == 1:
                return candidates[0].id
        # Global unique callable fallback.  Ambiguous names stay unresolved
        # instead of guessing a cross-project edge.
        global_matches = [
            self._nodes[node_id]
            for node_id in self._by_name.get(parts[-1], ())
            if node_id in self._nodes
            and self._nodes[node_id].kind in {"function", "method"}
            and self._nodes[node_id].language != "external"
        ]
        if len(parts) >= 2:
            class_matches = [
                item for item in global_matches
                if item.qualname in {
                    f"{parts[-2]}.{parts[-1]}",
                    f"{parts[-2]}::{parts[-1]}",
                } or item.qualname.endswith(
                    f".{parts[-2]}.{parts[-1]}"
                ) or item.qualname.endswith(
                    f"::{parts[-2]}::{parts[-1]}"
                )
            ]
            if class_matches:
                class_matches.sort(key=lambda item: item.id)
                return class_matches[0].id
        if len(global_matches) == 1:
            return global_matches[0].id
        # Import-scoped disambiguation for instance/service method calls (`obj.method()`)
        # when `method` is globally non-unique: narrow to files imported by `file`
        # (including all `.go` files inside imported Go packages).
        if len(parts) >= 2 and len(global_matches) > 1:
            imported_files: set[str] = set()
            is_go = _SOURCE_SUFFIX_LANG.get(PurePosixPath(file).suffix.lower()) == "go"
            for binding in self._imports.get(file, ()):
                if is_go:
                    imported_files.update(self._resolve_go_package_files(binding.module))
                else:
                    mfile = self._resolve_module_file(file, binding.module)
                    if mfile:
                        imported_files.add(mfile)
            if imported_files:
                imp_matches = [item for item in global_matches if item.file in imported_files]
                if len(imp_matches) == 1:
                    return imp_matches[0].id
                if len(imp_matches) > 1:
                    same_dir = [
                        item for item in imp_matches
                        if PurePosixPath(item.file).parent == PurePosixPath(file).parent
                    ]
                    if len(same_dir) == 1:
                        return same_dir[0].id
                    # Prefer exported/public methods whose class name loosely matches receiver tail.
                    recv_low = parts[-2].lower()
                    recv_matches = [
                        item for item in imp_matches
                        if item.parent_name and (
                            item.parent_name.lower() in recv_low
                            or recv_low in item.parent_name.lower()
                        )
                    ]
                    if len(recv_matches) == 1:
                        return recv_matches[0].id
        return None

    def _resolve_c_cpp_multi(
        self,
        file: str,
        callee: str,
        caller_id: str | None,
    ) -> list[str]:
        """CHA polymorphic C++ method resolution + C field-based function-pointer dispatch."""
        ref = _normalize_callee(callee)
        if not ref:
            return []
        parts = _split_qualified(ref)
        if not parts:
            return []
        tail = parts[-1]
        caller = self._nodes.get(caller_id) if caller_id else None

        # 1. Cross-file sibling method call inside a C++ class (`OurReader::parse` -> `readValue`).
        if len(parts) == 1 and caller is not None and caller.parent_name:
            found_method = self._find_method(None, caller.parent_name, tail)
            if found_method:
                return [found_method]

        c_matches = [
            self._nodes[nid]
            for nid in self._by_name.get(tail, ())
            if nid in self._nodes
            and self._nodes[nid].kind in {"function", "method"}
            and self._nodes[nid].language in {"c", "cpp"}
        ]

        # 2. C/C++ unqualified call with multiple defs (e.g. lib vs test/example):
        # prefer same-directory or exported non-test definition.
        if len(parts) == 1 and len(c_matches) > 1:
            caller_dir = PurePosixPath(file).parent.as_posix()
            same_dir = [m for m in c_matches if PurePosixPath(m.file).parent.as_posix() == caller_dir]
            if len(same_dir) == 1:
                return [same_dir[0].id]
            prod = [m for m in c_matches if not is_non_production_path(m.file)]
            if len(prod) == 1:
                return [prod[0].id]
            exported = [m for m in prod if m.exported]
            if len(exported) == 1:
                return [exported[0].id]
            return []

        # 3. Member/pointer dispatch (`reader->parse(...)`, `md->methods.load(...)`).
        if len(parts) >= 2:
            # 3a. Field-based function-pointer table bindings (bounded to <=10 targets).
            fptr_targets = self._c_fptr_index.get(tail, ())
            if 1 <= len(fptr_targets) <= 10:
                return list(fptr_targets)
            # 3b. C++ CHA polymorphic method dispatch across subclasses (bounded to <=6).
            method_matches = [m.id for m in c_matches if m.kind == "method"]
            if 1 <= len(method_matches) <= 6:
                return sorted(method_matches)
        return []

    # -- public query API -------------------------------------------------
    @property
    def routes(self) -> tuple[RouteSpec, ...]:
        return self._routes

    @property
    def public_apis(self) -> tuple[PublicAPI, ...]:
        return self._public_apis

    def symbols(self) -> tuple[SymbolNode, ...]:
        return tuple(sorted(self._nodes.values(), key=lambda item: (item.kind == "external", item.file, item.start_line, item.id)))

    def get_symbol(self, node_id: str) -> SymbolNode | None:
        return self._nodes.get(node_id)

    def call_edges(self) -> tuple[CallEdge, ...]:
        edges: list[CallEdge] = []
        for caller, callee, attrs in self.graph.edges(data=True):
            edges.append(CallEdge(
                caller_id=caller,
                callee_id=callee,
                line=int(attrs.get("line", 0)),
                resolved=bool(attrs.get("resolved", False)),
            ))
        edges.sort(key=lambda item: (item.caller_id, item.line, item.callee_id))
        return tuple(edges)

    def extract_routes(self, *, framework: str | None = None) -> list[RouteSpec]:
        if framework is None:
            return list(self._routes)
        wanted = framework.lower()
        return [item for item in self._routes if item.framework.lower() == wanted]

    def extract_public_apis(self, *, file: str | None = None) -> list[PublicAPI]:
        if file is None:
            return list(self._public_apis)
        normalized = str(file).replace("\\", "/")
        return [item for item in self._public_apis if item.file == normalized]

    def _resolve_candidates(self, ref: str) -> list[str]:
        text = str(ref or "").strip()
        if not text:
            return []
        if text in self._nodes:
            return [text]
        candidates: set[str] = set()
        for node_id in self._by_name.get(text, ()):
            candidates.add(node_id)
        for node_id in self._by_qualname.get(text, ()):
            candidates.add(node_id)
        external_id = f"external:{text}"
        if external_id in self._nodes:
            candidates.add(external_id)
        return sorted(candidates)

    def trace_symbol_calls(
        self,
        symbol: str,
        *,
        direction: str = "down",
        max_hops: int = 3,
        max_paths: int = 6,
    ) -> dict[str, Any]:
        """In-memory bounded call trace over this already-built graph.

        Same public shape as ``call_graph.trace_call_chain`` so L3 enrichment
        can reuse the graph built by ``build_audit_bundle`` without rescanning
        the repository.
        """
        cleaned = str(symbol or "").strip()
        if not cleaned:
            return {"tool": "trace_call_chain", "status": "invalid_symbol", "paths": []}
        if direction not in {"up", "down"}:
            return {"tool": "trace_call_chain", "status": "invalid_direction", "paths": []}
        candidates = self._resolve_candidates(cleaned)
        if not candidates:
            return {
                "tool": "trace_call_chain", "status": "ok", "symbol": cleaned,
                "direction": direction, "paths": [], "edge_count": len(self.graph.edges),
            }
        hops = max(1, min(int(max_hops), 6))
        limit = max(1, int(max_paths))
        paths: list[dict[str, Any]] = []
        for start in candidates[:4]:
            queue: deque[tuple[str, tuple[str, ...]]] = deque([(start, (start,))])
            visited = {start}
            while queue and len(paths) < limit:
                current, path_nodes = queue.popleft()
                if len(path_nodes) - 1 >= hops:
                    continue
                if direction == "down":
                    neighbours = sorted(str(n) for n in self.graph.successors(current))
                else:
                    neighbours = sorted(str(n) for n in self.graph.predecessors(current))
                for neighbour in neighbours:
                    if neighbour in visited:
                        continue
                    visited.add(neighbour)
                    next_nodes = path_nodes + (neighbour,)
                    edge = (
                        self.graph.get_edge_data(current, neighbour)
                        if direction == "down" else
                        self.graph.get_edge_data(neighbour, current)
                    ) or {}
                    next_node = self._nodes.get(neighbour)
                    paths.append({
                        "direction": direction,
                        "hops": len(next_nodes) - 1,
                        "symbols": [
                            self._nodes[n].name if n in self._nodes else n
                            for n in next_nodes
                        ],
                        "files": [{
                            "file": getattr(next_node, "file", ""),
                            "line": int(edge.get("line", 0) or 0),
                            "kind": getattr(next_node, "kind", "external"),
                        }],
                    })
                    if len(next_nodes) - 1 < hops:
                        queue.append((neighbour, next_nodes))
                    if len(paths) >= limit:
                        break
        return {
            "tool": "trace_call_chain",
            "status": "ok",
            "symbol": cleaned,
            "direction": direction,
            "paths": paths,
            "edge_count": len(self.graph.edges),
        }

    def shortest_call_path(self, src: str, dst: str, max_hops: int = 3) -> list[str]:
        """Return the deterministic shortest call path within ``max_hops`` edges.

        ``src``/``dst`` may be node ids, qualified names, simple symbol names or
        explicit external callee names.  An empty list means no path was found
        within the requested bound.
        """
        max_hops = max(0, int(max_hops))
        sources = self._resolve_candidates(src)
        targets = set(self._resolve_candidates(dst))
        if not sources or not targets:
            return []
        best: tuple[int, tuple[str, ...]] | None = None
        for source in sources:
            if source in targets:
                candidate = (0, (source,))
                if best is None or candidate < best:
                    best = candidate
                continue
            queue: deque[tuple[str, tuple[str, ...]]] = deque([(source, (source,))])
            visited = {source}
            while queue:
                current, path = queue.popleft()
                if len(path) - 1 >= max_hops:
                    continue
                successors = sorted(
                    str(item) for item in self.graph.successors(current)
                )
                for successor in successors:
                    if successor in visited:
                        continue
                    next_path = path + (successor,)
                    if successor in targets:
                        candidate = (len(next_path) - 1, next_path)
                        if best is None or candidate < best:
                            best = candidate
                        continue
                    if len(next_path) - 1 < max_hops:
                        visited.add(successor)
                        queue.append((successor, next_path))
        return list(best[1]) if best else []

    def _snippet_for(self, node: SymbolNode) -> SourceSnippet | None:
        if node.kind == "external" or not node.file:
            return None
        path = (self.root / node.file).resolve()
        if not path.is_relative_to(self.root) or not path.is_file():
            return None
        try:
            raw_bytes = path.read_bytes()
            text = raw_bytes.decode("utf-8", errors="replace")
        except OSError:
            return None
        lines = text.splitlines()
        start = max(1, int(node.start_line or 1))
        end = max(start, int(node.end_line or start))
        truncated = False
        if end - start + 1 > _MAX_SNIPPET_LINES:
            end = start + _MAX_SNIPPET_LINES - 1
            truncated = True
        snippet_text = "\n".join(lines[start - 1:end])
        if len(snippet_text) > _MAX_SNIPPET_CHARS:
            snippet_text = snippet_text[:_MAX_SNIPPET_CHARS]
            truncated = True
        return SourceSnippet(
            file=node.file,
            start_line=start,
            end_line=end,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            text=snippet_text,
            truncated=truncated,
        )

    def collect_k_hop_slice(
        self,
        entry: str,
        sink: str,
        max_hops: int = 3,
    ) -> ProgramSlice:
        """Collect a bounded call-path slice with source snippets and hashes."""
        path = self.shortest_call_path(entry, sink, max_hops=max_hops)
        if not path:
            return ProgramSlice(entry=str(entry), sink=str(sink), found=False)
        nodes = tuple(
            self._nodes[node_id]
            for node_id in path
            if node_id in self._nodes
        )
        edges: list[CallEdge] = []
        for left, right in zip(path, path[1:]):
            attrs = self.graph.get_edge_data(left, right) or {}
            edges.append(CallEdge(
                caller_id=left,
                callee_id=right,
                line=int(attrs.get("line", 0)),
                resolved=bool(attrs.get("resolved", False)),
            ))
        files: list[str] = []
        snippets: list[SourceSnippet] = []
        for node in nodes:
            if node.file and node.file not in files:
                files.append(node.file)
            snippet = self._snippet_for(node)
            if snippet is not None:
                snippets.append(snippet)
        return ProgramSlice(
            entry=str(entry),
            sink=str(sink),
            found=True,
            call_path=tuple(path),
            nodes=nodes,
            edges=tuple(edges),
            files=tuple(files),
            snippets=tuple(snippets),
        )


def build_program_graph(
    root: str | Path,
    *,
    max_files: int = _MAX_DEFAULT_FILES,
    max_file_bytes: int = _MAX_DEFAULT_FILE_BYTES,
    include_tests: bool = False,
    prioritize_core: bool = False,
    priority_terms: Sequence[str] = (),
    query_text: str = "",
) -> MultiLangProgramGraph:
    """Convenience constructor for :class:`MultiLangProgramGraph`.

    ``include_tests=False`` (default) excludes tests/fixtures/examples/docs/
    benchmarks/tools/scripts so static audit packets cannot be polluted by
    non-production files.  Harness discovery may opt in with
    ``include_tests=True``.
    """
    return MultiLangProgramGraph(
        root,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        include_tests=include_tests,
        prioritize_core=prioritize_core,
        priority_terms=priority_terms,
        query_text=query_text,
    )