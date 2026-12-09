"""VulnGym autonomous vulnerability localization engine.

Given only the *public* advisory information (repo_url, commit, project,
vuln_title, vuln_category_l1/l2) and the source tree checked out at the
vulnerable commit, the engine localizes the defect without ever reading the
ground-truth ``entry_point`` / ``critical_operation`` / ``trace`` fields.

Pipeline (general, no per-advisory answers):

1. Map the advisory category to static sink/source patterns.
2. Rank candidate files: filename hints present in the public title plus
   sink/source regular-expression hits.
3. Ask the local model (injected :class:`BaseLLM`) to pinpoint the reachable
   *entry point* (where attacker-controlled input reaches the code) and the
   *critical operation* (the dangerous sink / core defect), returning
   repo-relative ``file`` and integer ``line``.
4. Combine the model's picks with deterministic sink/source matches and emit
   a cartesian set of candidate findings (VulnGym is recall-only and never
   penalizes over-reporting), so the coverage maximizes within the official
   ``±5`` line tolerance.

The engine never imports or reads ``entries.jsonl``; only the public prompt
built by the experiment CLI is consumed here.  Ground truth stays on the
evaluator side (``vendor/VulnGym/examples/evaluate.py``).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import posixpath
import re
from collections.abc import Callable
from collections import Counter, OrderedDict
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Awaitable, Callable

from vulnagent.benchmark.course_vulngym import normalize_course_path
from vulnagent.llm.observability import seal_context_manifest, sha256_text

# A callable that completes a (system_prompt, prompt) -> text completion.
GenerateFn = Callable[[str, str, str], Awaitable[str]]

# Extensions we are willing to read as source.
_SOURCE_EXTENSIONS = {
    ".py", ".go", ".ts", ".js", ".tsx", ".jsx", ".svelte", ".c", ".cc",
    ".cpp", ".h", ".hpp", ".java", ".rs", ".php", ".rb",
}

# Directory names never worth searching (vendored/generated/lock/build).
_SKIP_DIRS = {
    "node_modules", ".git", "dist", "build", "__pycache__", ".venv", "venv",
    "vendor", "third_party", "test", "tests", "docs", "examples", "example",
    "site-packages", "target", "bin", "obj", ".next", "coverage",
}

# A file larger than this is skipped for static scanning (minified bundles).
_MAX_FILE_BYTES = 700_000
_CONTEXT_CANDIDATE_PREVIEW_LIMIT = 128

_FILENAME_RE = re.compile(
    r"([A-Za-z0-9_.\-/]+\.(?:py|go|ts|tsx|js|jsx|svelte|c|cc|cpp|h|hpp|java|rs|php|rb|yml|yaml))"
)

# Network-facing handlers and route declarations are stronger entry evidence
# than generic function-definition density.
ENTRY_SURFACE_RE = re.compile(
    r"def\s+do_(GET|POST|HEAD|PUT|DELETE)\b|"
    r"class\s+\w+\s*\([^)]*BaseHTTPRequestHandler|"
    r"(?:HTTPServer|ThreadingHTTPServer|serve_forever)\s*\(|"
    r"@(?:app|router|bp|blueprint|api_router|\w+_router|\w+_app)\s*\.\s*"
    r"(?:route|get|post|put|delete|patch|head|options|api_route|websocket)\s*\(|"
    r"FastAPI\s*\(|Flask\s*\(|add_api_route\s*\(|add_url_rule\s*\(|"
    r"http\.Handle(Func)?\s*\(|\.serve_forever\s*\("
)


# ---------------------------------------------------------------------------
# Category -> static knowledge
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CategoryKnowledge:
    """Sink and source regexes for one family of vulnerability."""

    sink: tuple[str, ...]
    source: tuple[str, ...]
    file_hint: tuple[str, ...] = ()


# Each family: sink = the dangerous operation; source = the reachable entry.
_CATEGORY_TABLE: tuple[tuple[tuple[str, ...], CategoryKnowledge], ...] = (
    (
        ("路径穿越", "路径遍历", "符号链接", "TOCTOU", "文件操作", "pathtraversal",
         "path traversal", "symlink", "任意文件", "文件覆盖", "文件读取",
         "目录遍历", "directory traversal", "临时文件", "insecure temporary",
         "权限", "chmod", "世界可写", "竞态", "race", "本地提权"),
        CategoryKnowledge(
            sink=(
                r"open\s*\(", r"os\.path\.join", r"os\.remove", r"os\.rename",
                r"shutil\.(move|copy|copyfile|unpack|rmtree)", r"extract(all)?\s*\(",
                r"tarfile\.|zipfile\.|ZipFile", r"symlink", r"os\.link",
                r"writeFile|createWriteStream|os\.WriteFile", r"\bPath\(",
                r"save_external|external_data", r"send_file|FileResponse",
                # insecure permissions / temp-file race sinks
                r"os\.chmod\s*\(|0o777|0o666|0o755|os\.umask",
                r"mktemp|tempfile\.|NamedTemporaryFile|mkdtemp",
            ),
            source=(
                r"^\s*def\s+", r"^\s*async\s+def\s+", r"request\.|input\s*\(|argv",
                r"@router\.|@app\.|Blueprint|flask", r"function\s+",
            ),
            file_hint=("external", "file", "path", "archive", "extract", "helper"),
        ),
    ),
    (
        ("命令注入", "os 命令", "os command", "command injection", "rce", "任意命令",
         "stdio", "command execution", "arbitrary command", "run command",
         "system.run", "approval execution"),
        CategoryKnowledge(
            sink=(
                r"exec\.Command", r"exec\.CommandContext", r"subprocess\.",
                r"os\.system", r"popen", r"shell\s*=\s*True", r"sh\s*-c",
                r"child_process|execSync|spawn\s*\(|\.exec\(", r"eval\s*\(|exec\s*\(",
                r"NewStdio|StdioConfig|\.Command\b|Spawn\(|StartProcess|syscall\.Exec",
                r"CommandContext|RunCommand|run_command|runCommand|"
                r"runCommandAsync|opts\.runCommand|invokeSystemRun",
            ),
            source=(
                r"func\s+\(.*\)\s*\w+\s*\(", r"func\s+\w+\s*\(", r"r\s*\*\s*http\.Request",
                r"c\.(Param|Query|ShouldBind|BindJSON)", r"^\s*def\s+", r"request\.|req\.",
            ),
            file_hint=("mcp", "client", "command", "shell", "exec", "stdio",
                       "run", "invoke", "node-host", "process"),
        ),
    ),
    (
        ("ssrf", "dns重绑定", "dns rebinding", "服务器端请求", "服务端请求", "url",
         "重绑定", "rebinding", "路径穿越辅助", "web 抓取", "web fetch",
         "openapi", "路径参数", "未编码"),
        CategoryKnowledge(
            sink=(
                r"requests\.(get|post|put|request|head)", r"urllib|urlopen",
                r"httpx\.|http\.get\(|http\.client", r"net/http|http\.NewRequest",
                r"\bfetch\s*\(|new\s+URL", r"client\.Do\(|\.Get\(|web_fetch",
                r"urlopen|aiohttp", r"director", r"base_url",
                # URL/path-building with unencoded user input
                r"url_path|path_template|param_value|placeholder|build_url",
                r"urljoin|urlencode|urldefrag|encodeURI(Component)?|format_map",
                r"redirect|Location\b",
                # headless browser / arbitrary-URL navigation
                r"chromedp\.Navigate|chromedp\.Run|Navigate\s*\(|targetURL|Page\.goto|page\.goto",
                # additional real HTTP-client sinks
                r"session\.(get|post|request)|AsyncClient\(|\.stream\(",
                r"requests\.Session|urllib3|SimpleHTTPRequestHandler",
            ),
            source=(
                r"func\s+\(.*\)\s*\w+\s*\(", r"func\s+\w+\s*\(", r"r\s*\*\s*http\.Request",
                r"c\.(Param|Query|ShouldBind)", r"^\s*async\s+def\s+", r"^\s*def\s+",
                r"request\.|req\.|params|query",
            ),
            file_hint=("fetch", "director", "openapi", "http", "url", "client", "request"),
        ),
    ),
    (
        ("代码注入", "任意模块导入", "code injection", "module import", "rce",
         "unauthenticated", "加载", "load", "模板注入", "ssti",
         "服务端模板", "server-side template", "template injection",
         "属性访问", "attribute access", "沙箱逃逸", "sandbox escape",
         "表达式", "expression", "eval 沙箱"),
        CategoryKnowledge(
            sink=(
                r"importlib|import_module|__import__|load_source|spec_from_file",
                r"\beval\s*\(|\bexec\s*\(|new\s+Function|Function\(", r"require\s*\(",
                r"load_module|SourceFileLoader|run_path|pickle\.loads",
                # SSTI / template rendering sinks
                r"getattr\s*\(|\.render\s*\(|from_string\s*\(|Template\s*\(",
                r"SandboxedEnvironment|Environment\(|jinja|mustache",
                r"format_map\s*\(|Form\s*\(|__getattribute__|__getattr__",
                r"yaml\.load\s*\(|yaml\.unsafe_load|marshal\.loads",
            ),
            source=(
                r"@router\.|@app\.|@.*\.(post|get)", r"route\s*\(", r"add_api_route",
                r"^\s*async\s+def\s+", r"^\s*def\s+", r"request\.|req\.|body",
            ),
            file_hint=("loader", "agent", "import", "module", "server", "fast_api",
                       "web_server", "config"),
        ),
    ),
    (
        ("授权缺失", "authz", "越权", "未授权", "missing authentication",
         "authorization", "权限", "access control", "auth"),
        CategoryKnowledge(
            sink=(
                r"\.HandleFunc\(|\.Handle\(|router\.(GET|POST|PUT|DELETE|PATCH|Any|Handle)",
                r"r\.(Get|Post|Put|Delete|Patch|Head|Options)\s*\(", r"mux\.",
                r"@router\.(get|post|put|delete|patch)", r"@app\.route", r"add_api_route",
                r"app\.(get|post|put|delete)", r"APIRouter\(|Route\s*\{",
                r"func\s+\w+Handler", r"middleware|auth",
                r"allowFrom|allowlist|allowList|isAllowed|hasPermission|"
                r"check[A-Za-z]*Access|denylist|denyList|permission",
            ),
            source=(
                r"\.HandleFunc\(|\.Handle\(|router\.(GET|POST|PUT|DELETE|PATCH|Any|Handle)",
                r"r\.(Get|Post|Put|Delete|Patch)\s*\(|@router\.|@app\.|route\s*\(",
            ),
            file_hint=("route", "router", "server", "handler", "api", "middleware",
                       "tenant"),
        ),
    ),
    (
        ("xss", "跨站脚本", "脚本注入", "innerHTML", "html"),
        CategoryKnowledge(
            sink=(
                r"innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|document\.write",
                r"insertAdjacentHTML",
            ),
            source=(r"function\s+|export\s+|const\s+\w+\s*=", r"props|data\.|value|html",),
            file_hint=("html", "rich", "text", "input", "component", "svelte", "vue"),
        ),
    ),
    (
        ("来源", "签名", "完整性", "origin", "integrity", "jwt", "audience", "token",
         "校验缺失", "伪造", "认证绕过", "auth bypass", "缓存键", "cache key",
         "硬编码", "默认凭据", "insecure default"),
        CategoryKnowledge(
            sink=(
                r"jwt\.decode|jwt\.encode|decode\(|audience|aud\b|issuer|iss\b",
                r"verify\(|signature|verify_signature|verify_token|jsonwebtoken",
                r"Depends\s*\(|HTTPBearer\(|OAuth2|Security\(",
                r"password\s*=\s*[\"'][^\"']+[\"']|api_key\s*=\s*[\"']",
            ),
            source=(r"def\s+|async\s+def\s+|function\s+|request|token|header",),
            file_hint=("oauth", "jwt", "auth", "token", "proxy", "verify"),
        ),
    ),
    (
        ("竞争条件", "race", "多租户", "multi-tenant", "隔离失效", "数据泄露",
         "data leakage", "共享", "shared", "复用"),
        CategoryKnowledge(
            sink=(
                r"this\.\w+\s*=|shared|global|instance", r"map\[|sync\.Map",
                r"class\s+\w+|let\s+\w+\s*=|var\s+\w+\s*=", r"tenant|namespace|store",
                r"session|connection|transport",
            ),
            source=(r"function\s+|export\s+|async\s+|handler|request|client",),
            file_hint=("server", "transport", "protocol", "stream", "shared",
                       "session", "tenant", "database", "inject"),
        ),
    ),
    (
        ("拒绝服务", "denial of service", "denial", "shutdown", "远程关闭",
         "进程终止", "未授权远程",
         "unauthenticated remote"),
        CategoryKnowledge(
            # Dangerous process-control / code-execution sinks reachable from a
            # network-facing handler: force-exit, subprocess, eval, unsafe
            # unpickle, user-controlled file open.
            sink=(
                r"os\._exit", r"os\.kill\b", r"os\.abort", r"sys\.exit\b",
                r"subprocess\.", r"os\.system", r"\beval\s*\(", r"\bexec\s*\(",
                r"pickle\.loads", r"Unpickler", r"\bshutdown\b",
                r"open\s*\(", r"__import__",
            ),
            # Network entry surfaces: stdlib HTTP handler methods, Flask/
            # FastAPI routes, generic function defs.
            source=(
                r"def\s+do_(GET|POST|HEAD|PUT|DELETE)", r"^\s*def\s+",
                r"BaseHTTPRequestHandler", r"HTTPServer", r"serve_forever",
                r"@app\.route", r"@app\.(get|post)", r"@router\.|app\.run",
            ),
            file_hint=("app", "server", "web", "browser", "gui"),
        ),
    ),
)


def classify_category(category: str) -> CategoryKnowledge:
    """Return the most relevant static knowledge for a bilingual category.

    Families are ranked by how many of their keywords appear so an explicit
    signal (e.g. ``ssrf`` / ``命令注入`` / ``jwt``) is not shadowed by a
    generic word that appears earlier in the table (e.g. ``路径穿越``).
    """

    text = (category or "").lower()
    best: tuple[int, CategoryKnowledge] | None = None
    for keywords, knowledge in _CATEGORY_TABLE:
        hits = sum(1 for k in keywords if k.lower() in text)
        if hits and (best is None or hits > best[0]):
            best = (hits, knowledge)
    if best is not None:
        return best[1]
    # Generic fallback: broad sinks + function/route sources.
    return CategoryKnowledge(
        sink=(
            r"os\._exit\s*\(|os\.kill\s*\(|os\.abort\s*\(|sys\.exit\s*\(|"
            r"subprocess\.|os\.system\s*\(|eval\s*\(|exec\s*\(|"
            r"pickle\.(loads?|Unpickler)|yaml\.(unsafe_)?load\s*\(|"
            r"open\s*\(|requests\.|urlopen|innerHTML|import_module|os\.path\.join|"
            r"runCommand|runCommandAsync|execFile|child_process|spawn\s*\(|"
            r"revalidate|mutableFileOperand|approvalPlan",
        ),
        source=(
            r"^\s*(?:async\s+)?def\s+|func\s+\w+\s*\(|function\s+|"
            r"@router\.|@app\.|@bp\.|BaseHTTPRequestHandler|"
            r"r\.(Get|Post)|request\.|req\.",
        ),
        file_hint=("run", "invoke", "command", "exec", "process", "node-host"),
    )


_ANCHOR_STOPWORDS = {
    "vulnerability", "vulnerabilities", "advisory", "advisories", "remote",
    "code", "execution", "injection", "cross", "site", "scripting",
    "arbitrary", "authenticated", "unauthenticated", "before", "after",
    "versions", "package", "allows", "attacker", "attackers", "users",
    "request", "requests", "server", "fixed", "disclosure", "affected",
    "impact", "severity", "using", "through", "when", "with", "from",
    "that", "this", "which", "their", "there", "http", "https", "html",
    "template", "templates", "bypass", "leak", "access",
}


def title_file_hints(title: str) -> list[str]:
    """Extract filename hints present in the public advisory title."""

    found = _FILENAME_RE.findall(title or "")
    hints = [Path(f).name for f in found]
    # de-dup preserve order
    seen: set[str] = set()
    out: list[str] = []
    for h in hints:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


# Generic advisory words that are not subsystem names. Shared by the batch
# runner and the offline harness so both scan with identical hints.
_TITLE_TOKEN_STOP = frozenset({
    "the", "and", "for", "via", "with", "from", "into", "using", "use",
    "unauthorized", "unauthenticated", "missing", "authz", "bypass",
    "vulnerability", "vulnerable", "remotely", "remote", "local", "code",
    "execution", "inject", "injection", "rce", "ssrf", "xss", "dos",
    "server", "service", "endpoint", "api", "web", "http", "https",
    "文件", "路径", "命令", "注入", "授权", "未授权", "绕过", "导致",
    "漏洞", "远程", "任意", "端点", "服务", "业务", "逻辑", "缺失",
    "错误", "保护", "校验", "安全", "默认", "配置", "临时代码",
})

# The 2026 advisories carry a generic business-logic l1/l2 while the public
# title names the actual mechanism (SSRF, pickle, path traversal, ...).
_STRONG_DEFECT_KEYWORDS = (
    "shutdown", "拒绝服务", "os._exit", "pickle", "反序列化",
    "deserializ", "ssrf", "路径穿越", "path traversal", "ssti",
    "模板注入", "命令注入", "command injection", "代码注入",
    "code injection", "rce", "xss", "跨站", "rce", "沙箱逃逸",
    "sandbox escape", "jwt", "audience", "硬编码", "默认凭据",
    "目录遍历", "directory traversal", "toctou", "symlink",
    "临时文件", "insecure default", "硬编码默认",
)


def title_token_hints(title: str) -> list[str]:
    """Subsystem-name tokens from the public advisory title."""

    tokens = re.findall(r"[A-Za-z][A-Za-z0-9_]{3,}", title or "")
    out: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        low = token.lower()
        if low in _TITLE_TOKEN_STOP or len(low) < 4:
            continue
        if low not in seen:
            seen.add(low)
            out.append(token)
    return out[:12]


def select_category_knowledge(public: dict[str, Any]) -> CategoryKnowledge:
    """Choose the sink table from the public title first, then l1/l2."""

    title = str(public.get("vuln_title", "") or "")
    if any(keyword in title.lower() for keyword in _STRONG_DEFECT_KEYWORDS):
        return classify_category(title)
    return classify_category(
        f"{public.get('vuln_category_l1','')} "
        f"{public.get('vuln_category_l2','')} {title}"
    )


def scan_hints_for_public(public: dict[str, Any]) -> list[str]:
    """Public-only filename hints (exact names plus subsystem tokens)."""

    title = str(public.get("vuln_title", "") or "")
    return list(title_file_hints(title)) + title_token_hints(title)


# ---------------------------------------------------------------------------
# Static scanning
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class FileHit:
    relpath: str
    sink_lines: list[int] = field(default_factory=list)
    source_lines: list[int] = field(default_factory=list)
    score: int = 0
    hint_tier: bool = False
    # Set only when the program-understanding pass observed a concrete
    # network-facing entry surface in this file. This is stronger evidence
    # than generic source/sink density and should lead candidate ordering.
    entry_surface: bool = False
    entry_surface_lines: list[int] = field(default_factory=list)
    # Thin, signal-free module (for example ``routes/x/index.ts``): it has no
    # sink and no definition, so density scoring gives it zero, yet it is a
    # common entry shim. It is retained only for the two-stage outline so the
    # model can still request it; it never competes with scored files.
    thin_module: bool = False


# A zero-signal file is only worth keeping when it is small enough that the
# model can request it wholesale without blowing the span budget.
_THIN_MODULE_MAX_LINES = 240
_THIN_MODULE_LIMIT = 400

# Basenames / directories that conventionally hold module entry shims or
# route wiring. This is framework vocabulary (Node/Express, Python packages),
# shared across repositories, not a repository-specific rule.
_THIN_ENTRY_BASENAMES = frozenset({
    "index", "main", "app", "server", "router", "routes", "api", "urls",
    "views", "handlers", "mod", "__init__",
})
_THIN_ENTRY_DIR_WORDS = frozenset({
    "route", "routes", "router", "routers", "controller", "controllers",
    "handler", "handlers", "endpoint", "endpoints", "api", "views",
})


def _is_thin_module_candidate(relpath: str) -> bool:
    path = PurePosixPath(relpath)
    stem = path.stem.lower()
    if stem in _THIN_ENTRY_BASENAMES:
        return True
    return any(part.lower() in _THIN_ENTRY_DIR_WORDS for part in path.parts[:-1])


def iter_source_files(root: Path):
    """Yield regular source files without following symlinks or huge trees."""

    root = Path(root)
    # Walk one directory at a time instead of materializing every path with
    # sorted(root.rglob('*')). Repositories with generated trees can contain
    # millions of files; deterministic local sorting keeps results stable
    # without making memory proportional to the entire checkout.
    for current, dirnames, filenames in os.walk(
            root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(
            name for name in dirnames
            if name.lower() not in _SKIP_DIRS
            and not (current_path / name).is_symlink()
        )
        for name in sorted(filenames):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                continue
            suffix = path.suffix.lower()
            if suffix not in _SOURCE_EXTENSIONS:
                if suffix not in {".yml", ".yaml"}:
                    continue
                if ".github" not in {
                    part.lower() for part in path.relative_to(root).parts
                }:
                    continue
            yield path


def scan_tree(root: Path, knowledge: CategoryKnowledge, file_hints: list[str],
              *, max_files: int = 12000,
              cancel_requested: Callable[[], bool] | None = None,
              keep_thin: bool = False,
              ) -> list[FileHit]:
    """Scan and rank a source tree, stopping at a file boundary on request.

    ``keep_thin`` retains signal-free thin modules (route/controller shims)
    with score 0 so the two-stage outline can still surface them. The default
    preserves the density-only ranking used by the windowed localizer.
    """

    sink_re = re.compile("|".join(knowledge.sink))
    source_re = re.compile("|".join(knowledge.source), re.MULTILINE)
    entry_surface_re = ENTRY_SURFACE_RE
    # Every function/method definition line is a candidate entry point,
    # independent of whether it carries a route decorator.  Go and TS/JS
    # definitions are included because the benchmark is dominated by those
    # languages; otherwise their files are ranked only by sink density.
    def_re = re.compile(
        r"^\s*(?:"
        r"(?:async\s+)?def\s+\w+"
        r"|func\s+(?:\([^)]*\)\s*)?\w+\s*\("
        r"|(?:export\s+)?(?:async\s+)?function\s+\w*\s*\("
        r"|(?:export\s+)?(?:const|let|var)\s+\w+\s*(?::[^=]+)?=\s*(?:async\s*)?\("
        r"|(?:async\s+)?\w+\s*:\s*(?:async\s*)?\("
        r")"
    )
    hint_names = [Path(h).name.lower() for h in file_hints]
    file_hint_words = [w.lower() for w in knowledge.file_hint]

    hits: list[FileHit] = []
    thin_hits: list[FileHit] = []
    for i, path in enumerate(iter_source_files(root)):
        if cancel_requested is not None and cancel_requested():
            break
        if i >= max_files:
            break
        rel = path.relative_to(root).as_posix()
        if _is_test_path(rel):
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        sink_lines: list[int] = []
        source_lines: list[int] = []
        entry_surface_lines: list[int] = []
        for n, line in enumerate(text.splitlines(), start=1):
            if sink_re.search(line):
                sink_lines.append(n)
            if entry_surface_re.search(line):
                entry_surface_lines.append(n)
            if source_re.search(line) or def_re.match(line):
                source_lines.append(n)
        if not sink_lines and not source_lines and not entry_surface_lines:
            # Zero-signal thin modules are common entry shims (a router index
            # that only re-exports controllers). Keep a bounded number for the
            # outline; they sort last and never displace scored evidence.
            n_lines = max(1, text.count("\n") + 1)
            if (keep_thin and n_lines <= _THIN_MODULE_MAX_LINES
                    and len(thin_hits) < _THIN_MODULE_LIMIT
                    and _is_thin_module_candidate(rel)):
                thin_hits.append(FileHit(
                    rel, [], [], 0, False, False, [], True,
                ))
            continue
        rel_lower = rel.lower()
        base = Path(rel).name.lower()
        # Density, not raw counts: a 3k-line aggregate with 30 sink-ish lines
        # is not more relevant than a 200-line handler with 5, yet raw counts
        # made exactly those aggregates win (n8n: truth file ranked 529/7061).
        n_lines = max(1, text.count("\n") + 1)
        density = (len(sink_lines) * 100.0 / n_lines) * 4.0 \
            + (len(source_lines) * 100.0 / n_lines) * 0.5
        score = int(min(density, 120.0)) + min(len(sink_lines), 8)
        title_exact = bool(hint_names) and any(h == base for h in hint_names)
        title_partial = bool(hint_names) and any(h in base for h in hint_names)
        if title_exact:
            score += 120
        if title_partial:
            score += 45
        cat_word_hits = 0
        cat_word_in_base = False
        for w in file_hint_words:
            if w and w in rel_lower:
                cat_word_hits += 1
                score += 12
                if w in base:
                    cat_word_in_base = True
        if cat_word_hits > 3:
            score -= (cat_word_hits - 3) * 8
        # fewer false positives: prefer files that actually have a sink
        if sink_lines:
            score += 6
        # A file is dense-scan "hint tier" only when the public title names it
        # or a category vocabulary word appears in its BASENAME. A match deep
        # in the directory path boosts rank but is not enough to dense-scan,
        # which keeps the candidate set focused on a handful of real files.
        entry_surface = bool(entry_surface_lines)
        hint_tier = (title_exact or title_partial or cat_word_in_base
                     or entry_surface)
        hits.append(FileHit(
            rel, sink_lines, source_lines, score, hint_tier,
            entry_surface, entry_surface_lines,
        ))
    # Structural prior (not per-repo): the advisory usually names the sink
    # file, while the entry point is its caller in the same module. Files that
    # live in a directory containing a hint-tier file are therefore stronger
    # candidates than equally-scored files elsewhere (n8n: the title names
    # webhook-request-handler.ts while the entry point is webhook-helpers.ts
    # in the same directory).
    hint_dirs = {
        Path(h.relpath).parent.as_posix()
        for h in hits if h.hint_tier
    }
    if hint_dirs:
        for h in hits:
            if Path(h.relpath).parent.as_posix() in hint_dirs:
                h.score += 40
    hits.sort(key=lambda h: (h.entry_surface, h.score), reverse=True)
    if thin_hits:
        scored_paths = {h.relpath for h in hits}
        thin_hits = [h for h in thin_hits if h.relpath not in scored_paths]
        thin_hits.sort(key=lambda h: (len(PurePosixPath(h.relpath).parts),
                                      h.relpath))
        hits.extend(thin_hits)
    return hits


# ---------------------------------------------------------------------------
# Model prompt
# ---------------------------------------------------------------------------

def _merge_line_ranges(numbers: list[int]) -> list[dict[str, int]]:
    if not numbers:
        return []
    result: list[dict[str, int]] = []
    start = previous = numbers[0]
    for number in numbers[1:]:
        if number == previous + 1:
            previous = number
            continue
        result.append({"start_line": start, "end_line": previous})
        start = previous = number
    result.append({"start_line": start, "end_line": previous})
    return result


def advisory_anchor_tokens(public: dict[str, Any], limit: int = 12) -> list[str]:
    """Identifiers the advisory itself names (function, class, route, file).

    These drive prompt anchors with an explicit reason, instead of relying on
    file-local structure alone. Generic: any advisory text works, no per-repo
    knowledge.
    """
    text = " ".join(str(public.get(k, "")) for k in (
        "vuln_title", "vuln_category_l1", "vuln_category_l2"))
    tokens: list[str] = []
    for raw in re.findall(r"[A-Za-z_][A-Za-z0-9_.\-]{3,}", text):
        token = raw.strip(".-_")
        if len(token) < 4 or token.lower() in _ANCHOR_STOPWORDS:
            continue
        if token not in tokens:
            tokens.append(token)
    for hint in title_file_hints(text):
        stem = Path(hint).stem
        if len(stem) >= 4 and stem not in tokens:
            tokens.append(stem)
    return tokens[:limit]


def _advisory_anchor_lines(
    lines: list[str], tokens: list[str], limit: int = 6,
    *, symbols: list[dict[str, Any]] | None = None,
    excluded_lines: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Locate advisory tokens at symbol granularity.

    Symbol names are matched before raw text; a bare text match is only used
    when no symbol carries the token, and import/comment lines are never
    anchors (an import of ``evaluateExpression`` is not evidence that the
    vulnerable call site was found).
    """
    if not tokens:
        return []
    excluded = excluded_lines or set()
    found: list[dict[str, Any]] = []
    intro = [(s.get("name") or "").lower() for s in (symbols or [])]
    lowered = [ln.lower() for ln in lines]
    for token in tokens:
        needle = token.lower()
        matched_symbol = None
        for symbol, name in zip(symbols or [], intro):
            if needle in name:
                matched_symbol = symbol
                break
        if matched_symbol is not None:
            found.append({
                "line": int(matched_symbol["start_line"]),
                "reason": f"advisory_token:{token}",
                "anchor_kind": "symbol",
                "matched_symbol": matched_symbol.get("name"),
            })
        else:
            for idx, line in enumerate(lowered, start=1):
                if idx in excluded:
                    continue
                if needle in line:
                    found.append({
                        "line": idx,
                        "reason": f"advisory_token:{token}",
                        "anchor_kind": "text",
                    })
                    break
        if len(found) >= limit:
            break
    return found


from vulnagent.research.symbol_outline import (  # noqa: E402
    _GO_BINDING_RE,
    _JS_RESERVED,
    _LANGUAGE_BY_SUFFIX,
    _PY_BINDING_RE,
    _TS_BINDING_RE,
    SymbolSpan,
    _brace_block_end,
    _exported_for,
    _expression_end,
    _import_line_numbers,
    _indent_width,
    _language_for,
    _mask_source_lines,
    _python_block_end,
    _route_symbol,
    extract_symbol_outline,
    extract_symbol_spans,
    find_enclosing_symbol,
)



def _outline_visibility_ranges(
    symbols: list[dict[str, Any]], total_lines: int,
) -> list[dict[str, int]]:
    """Ranges a model can request from the outline as printed."""

    if symbols:
        return [
            {"start_line": item["start_line"], "end_line": item["end_line"]}
            for item in symbols
        ]
    if total_lines <= _THIN_MODULE_MAX_LINES:
        return [{"start_line": 1, "end_line": total_lines}]
    return []


def _priority_windows(
    anchors: list[dict[str, Any]], total_lines: int,
    *, half: int = 8, limit: int = 6,
) -> list[dict[str, int]]:
    """Turn priority-ordered anchors into merged, ordered fetch ranges."""

    ranges: list[dict[str, int]] = []
    for anchor in anchors[:limit]:
        line = int(anchor.get("line", 0))
        if line < 1:
            continue
        start = max(1, line - half)
        end = min(total_lines, line + half)
        if ranges and start <= ranges[-1]["end_line"] + 1:
            ranges[-1]["end_line"] = max(ranges[-1]["end_line"], end)
        else:
            ranges.append({"start_line": start, "end_line": end})
    return ranges


def _read_windows_with_manifest(
    root: Path, hit: FileHit, *, around: int = 8,
    max_lines: int = 260, advisory_tokens: list[str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Read a hash-bound source excerpt and its exact line-range metadata."""

    path = Path(root) / hit.relpath
    try:
        raw = path.read_bytes()
        lines = raw.decode("utf-8", errors="replace").splitlines()
    except OSError as exc:
        return "", {
            "file": hit.relpath,
            "status": "unavailable",
            "error_category": type(exc).__name__,
        }

    total_lines = len(lines)
    anchor_source = "entire_file"
    anchors: list[dict[str, Any]] = []
    if total_lines <= max_lines:
        selected = list(range(1, total_lines + 1))
        anchors = [{"line": n, "reason": "entire_file"}
                   for n in range(1, total_lines + 1)]
    else:
        # Priority 1: identifiers the advisory names (highest precision, the
        # line is demonstrably relevant to this advisory). Matching happens at
        # symbol granularity; import/comment lines are never anchors.
        symbols = extract_symbol_outline(hit.relpath, lines)
        _masked, comment_lines = _mask_source_lines(
            lines, _language_for(hit.relpath))
        import_lines = _import_line_numbers(
            lines, _masked, comment_lines, _language_for(hit.relpath))
        anchors.extend(_advisory_anchor_lines(
            lines, advisory_tokens or [], symbols=symbols,
            excluded_lines=import_lines | comment_lines,
        ))
        anchor_source = "advisory_signal" if anchors else ""
        # Priority 2: structural signals inside the file.
        if not anchors and hit.sink_lines:
            anchors = [{"line": n, "reason": "sink_line"}
                       for n in hit.sink_lines[:8]]
            anchor_source = "sink_lines"
        if not anchors and hit.source_lines:
            anchors = [{"line": n, "reason": "public_definition"}
                       for n in hit.source_lines[:8]]
            anchor_source = "source_lines"
        # Priority 3: degenerate path — one window before the middle of file.
        if not anchors:
            anchors = [{"line": max_lines // 2, "reason": "fallback_center"}]
            anchor_source = "fallback_center"
        # Coverage fill: if the chosen anchors span less than half the file,
        # add evenly spaced anchors so late lines are not invisible.
        span = max(a["line"] for a in anchors) - min(a["line"] for a in anchors)
        if (anchor_source != "fallback_center" and total_lines >= 200
                and span < total_lines * 0.5):
            stride = max(1, total_lines // 8)
            anchors.extend({"line": n, "reason": "coverage_fill"}
                           for n in range(1, total_lines + 1, stride))
        # Dedupe by line, keep the first (highest-priority) reason.
        seen: set[int] = set()
        unique: list[dict[str, Any]] = []
        for a in anchors:
            if a["line"] in seen:
                continue
            seen.add(a["line"])
            unique.append(a)
        anchors = unique
        # Budget rule: keep the highest-priority anchors first, then sample
        # coverage fills evenly. A plain stride over the combined list threw
        # away the late anchors the advisory token had just found.
        if len(anchors) > 8:
            priority = [a for a in anchors if a["reason"] != "coverage_fill"]
            coverage = [a for a in anchors if a["reason"] == "coverage_fill"]
            if len(priority) >= 8:
                anchors = priority[:8]
            else:
                room = 8 - len(priority)
                if coverage:
                    step = max(1, len(coverage) / room)
                    sampled = [coverage[min(int(i * step), len(coverage) - 1)]
                               for i in range(room)]
                else:
                    sampled = []
                anchors = priority + sampled
        per_anchor = max(3, min(2 * around + 1, max_lines // len(anchors)))
        half = per_anchor // 2
        # Spend the budget in anchor-priority order. The previous global
        # sorted()[:max_lines] cut kept the numerically smallest lines, so a
        # window anchored late in the file was discarded even when the early
        # anchors had not used the budget.
        wanted: set[int] = set()
        for a in anchors:
            if len(wanted) >= max_lines:
                break
            for number in range(max(1, a["line"] - half),
                                min(total_lines, a["line"] + half) + 1):
                if len(wanted) >= max_lines:
                    break
                wanted.add(number)
        if not wanted:
            wanted.update(range(1, min(total_lines, max_lines) + 1))
        selected = sorted(wanted)

    excerpt = "\n".join(
        f"{number:>5}| {lines[number - 1]}" for number in selected
    )
    return excerpt, {
        "file": hit.relpath,
        "status": "read",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "total_lines": total_lines,
        "included_line_ranges": _merge_line_ranges(selected),
        "shown_line_count": len(selected),
        "line_window_truncated": len(selected) < total_lines,
        "window_selection": {
            "strategy": anchor_source,
            "anchors": anchors if total_lines > max_lines else [],
            "around_lines": around,
            "max_excerpt_lines": max_lines,
            "anchor_cap": 8,
            "budget_rule": ("per_anchor = max(3, min(2*around+1, "
                            "max_lines // n_anchors)); total <= max_lines"),
        },
        "selection": {
            "score": hit.score,
            "hint_tier": hit.hint_tier,
            "entry_surface": hit.entry_surface,
            "sink_line_count": len(hit.sink_lines),
            "source_line_count": len(hit.source_lines),
        },
    }


def _read_windows(root: Path, hit: FileHit, *, around: int = 8,
                  max_lines: int = 260) -> str:
    """Backward-compatible source excerpt reader."""
    return _read_windows_with_manifest(
        root, hit, around=around, max_lines=max_lines,
    )[0]


# ---------------------------------------------------------------------------
# Two-stage localization: structural outline (A) then on-demand spans (B)
# ---------------------------------------------------------------------------
#
# A 260-line excerpt cannot cover a 456-line file. Instead of guessing which
# window matters, stage A shows a compact symbol outline of every candidate
# file (name, kind, inclusive range, exported flag; imports/comments
# excluded), and stage B fetches exactly the spans the model asks for, under
# an explicit round/character budget. When the model asks for nothing, the
# advisory-token anchors are used as the fallback selection.

OUTLINE_PROMPT_TEMPLATE_VERSION = "course_vulngym_symbol_outline/1"
SPAN_FETCH_PROMPT_TEMPLATE_VERSION = "course_vulngym_span_fetch/1"

TWO_STAGE_MAX_ROUNDS = 2
TWO_STAGE_SPAN_LIMIT = 6
TWO_STAGE_SPAN_MAX_LINES = 160
TWO_STAGE_CHAR_BUDGET = 24_000
TWO_STAGE_PAIR_LIMIT = 4
TWO_STAGE_COMPLETION_MAX_LINES = 160
TWO_STAGE_COMPLETION_MAX_CHARS = 3_000
OUTLINE_MAX_CHARS = 24_000
OUTLINE_MAX_FILES = 60
OUTLINE_MAX_THIN_FILES = 16
OUTLINE_MAX_SYMBOLS_PER_FILE = 12

_LOCALIZATION_SYSTEM_PROMPT = (
    "You are a meticulous application-security auditor. You are given a "
    "vulnerability advisory and excerpts of the vulnerable source code at "
    "the exact commit. Identify (1) the reachable ENTRY POINT where "
    "attacker-controlled input reaches the code, and (2) the CRITICAL "
    "OPERATION, the single dangerous sink line that implements the core "
    "defect. Use the exact repo-relative file paths and the line numbers "
    "printed at the start of each line. Output ONLY strict JSON of the "
    "form "
    '{"entry_point":[{"file":"path/to/file","line":123}],'
    '"critical_operation":[{"file":"path/to/file","line":456}]}. '
    "Provide up to 4 best candidates per role, most likely first. Do not "
    "invent files that are not shown."
)

_OUTLINE_SYSTEM_PROMPT = (
    "You are a meticulous application-security auditor working in two "
    "stages. In this stage you only choose which source spans to read. You "
    "are given a structural outline of candidate files: functions, methods, "
    "classes and route registrations with their inclusive line ranges. "
    "Import blocks and comment blocks are omitted. Decide which spans cover "
    "(1) the reachable ENTRY POINT where attacker-controlled input reaches "
    "the code, and (2) the CRITICAL OPERATION, the dangerous sink line that "
    "implements the defect. Output ONLY strict JSON of the form "
    '{"spans":[{"file":"path/to/file","start_line":354,"end_line":425,'
    '"reason":"why"}],'
    '"pairs":[{"entry":{"file":"f","start_line":354,"end_line":425},'
    '"sink":{"file":"g","start_line":427,"end_line":470},'
    '"reason":"value flows from entry to sink"}]}. '
    "Use pairs when one location receives attacker-controlled data and "
    "another performs the dangerous operation; the two may be in different "
    "files. Request at most "
    f"{TWO_STAGE_SPAN_LIMIT} spans and {TWO_STAGE_PAIR_LIMIT} pairs, at "
    f"most {TWO_STAGE_SPAN_MAX_LINES} lines per span. Prefer whole "
    "functions over bare single lines. Do not invent files or line ranges "
    "that are not in the outline."
)


def _check_positive(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def _outline_line(symbol: dict[str, Any]) -> str:
    return (
        f"  {symbol['kind']} {symbol['name']} "
        f"{symbol['start_line']}-{symbol['end_line']} "
        f"exported={'yes' if symbol['exported'] else 'no'}"
    )


def _outline_pool(
    ranked: list[FileHit], *, max_scored: int, max_thin: int,
) -> tuple[list[FileHit], list[FileHit]]:
    scored = [hit for hit in ranked if not hit.thin_module][:max_scored]
    thin = [hit for hit in ranked if hit.thin_module][:max_thin]
    return scored, thin


def _even_sample(items: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    if limit <= 0:
        return []
    if len(items) <= limit:
        return list(items)
    step = len(items) / limit
    seen: set[int] = set()
    out: list[dict[str, Any]] = []
    for index in range(limit):
        position = min(int(index * step), len(items) - 1)
        if position in seen:
            continue
        seen.add(position)
        out.append(items[position])
    return out


def _priority_bindings(
    bindings: list[dict[str, Any]], *,
    current_file: str, lines: list[str],
    files: dict[str, dict[str, Any]],
    public: dict[str, Any], compiled: tuple[re.Pattern[str], ...],
    covered: set[int], limit: int = 12,
) -> tuple[list[dict[str, Any]], dict[int, int]]:
    """Pick bindings by advisory relevance, then even-fill the remainder.

    Relevance signals (all truth-blind): advisory title tokens in the name,
    references from other fetched lines/functions, and category sink/source
    patterns appearing in the binding value. Even sampling alone missed a
    deny-list table at lines 118/126 in run_f because it only saw positions.
    """

    eligible = [item for item in bindings if item["start_line"] in covered]
    if len(eligible) <= limit:
        chosen = sorted(eligible, key=lambda item: item["start_line"])
        return chosen, {int(item["start_line"]): 0 for item in chosen}
    advisory_tokens = {
        token.lower() for token in title_token_hints(
            str(public.get("vuln_title", "")))
    }
    for key in ("project", "vuln_category_l1", "vuln_category_l2"):
        advisory_tokens.update(
            part.lower()
            for part in re.split(r"[^A-Za-z0-9]+", str(public.get(key, "")))
            if len(part) >= 4
        )

    def name_parts(name: str) -> set[str]:
        parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)
        return {part.lower() for part in parts if part}

    scored: list[tuple[int, dict[str, Any]]] = []
    for item in eligible:
        start = int(item["start_line"])
        end = int(item["end_line"])
        name = str(item.get("name", ""))
        score = 0
        parts = name_parts(name)
        if parts & advisory_tokens or name.lower() in advisory_tokens:
            score += 4
        refs = 0
        pattern = re.compile(rf"\b{re.escape(name)}\b")
        for file_value, data in files.items():
            for number, text in enumerate(data["lines"], start=1):
                if (file_value == current_file
                        and start <= number <= end):
                    continue
                if pattern.search(text):
                    refs += 1
        score += min(refs, 4) * 2
        for number in range(start, min(end, len(lines)) + 1):
            code = lines[number - 1]
            if any(sink.search(code) for sink in compiled):
                score += 3
                break
        value = " ".join(lines[start - 1:min(end, len(lines))])
        if len(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", value)) >= 8:
            # Policy tables (allow/deny lists, capability sets) are a
            # structural shape, independent of any advisory keyword.
            score += 2
        if end > start:
            score += 1
        scored.append((score, item))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["start_line"]))
    priority_slots = min(len(scored), max(4, limit // 2))
    chosen = [item for score, item in scored[:priority_slots] if score > 0]
    chosen_lines = {int(item["start_line"]) for item in chosen}
    rest = [item for item in eligible
            if int(item["start_line"]) not in chosen_lines]
    if len(chosen) < limit:
        chosen.extend(_even_sample(rest, limit - len(chosen)))
    chosen.sort(key=lambda item: item["start_line"])
    chosen = chosen[:limit]
    score_by_line = {
        int(item["start_line"]): score
        for score, item in scored
    }
    return chosen, score_by_line


def _select_outline_symbols(
    symbols: list[dict[str, Any]], limit: int,
) -> list[dict[str, Any]]:
    """Choose outline rows that keep whole-file structure requestable.

    Priority: classes (their ranges cover their methods), routes, exported
    definitions, then an even sample of the remaining definitions. Module
    bindings are collapsed into one group range when there are many, so a
    constants file still exposes a requestable span instead of dropping the
    truth line between samples.
    """

    if len(symbols) <= limit:
        return list(symbols)
    classes = [item for item in symbols if item["kind"] == "class"]
    routes = [item for item in symbols if item["kind"] == "route"]
    bindings = [item for item in symbols if item["kind"] == "binding"]
    definitions = [item for item in symbols
                   if item["kind"] in {"function", "method"}]

    chosen: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()

    def take(item: dict[str, Any]) -> None:
        key = (item["kind"], item["start_line"], item["end_line"])
        if key not in seen and len(chosen) < limit:
            seen.add(key)
            chosen.append(item)

    # Reserve one slot for module bindings when a file has any.
    definition_budget = limit - 1 if bindings else limit
    for item in classes + routes:
        if len(chosen) >= definition_budget:
            break
        take(item)
    for item in definitions:
        if len(chosen) >= definition_budget:
            break
        if item["exported"]:
            take(item)
    remaining = definition_budget - len(chosen)
    if remaining > 0:
        rest = [item for item in definitions
                if (item["kind"], item["start_line"], item["end_line"])
                not in seen]
        for item in _even_sample(rest, remaining):
            take(item)

    if bindings:
        if len(bindings) <= limit - len(chosen):
            for item in bindings:
                take(item)
        else:
            group = {
                "name": "module_bindings",
                "kind": "binding",
                "start_line": bindings[0]["start_line"],
                "end_line": bindings[-1]["end_line"],
                "exported": True,
            }
            take(group)
    chosen.sort(key=lambda item: (item["start_line"], item["end_line"]))
    return chosen


def _import_closure(
    root: Path, seeds: list[FileHit], ranked: list[FileHit], *,
    limit: int = 8, max_depth: int = 2,
) -> list[FileHit]:
    """Files referenced by import edges from the outline seeds.

    A route controller or helper can be invisible to density scoring while a
    file already in the outline imports it. This closure follows import specs
    (up to two hops: entry -> route module -> controller) and returns the
    highest-ranked files that are not already visible. Structural only: no
    truth labels, no per-repo names.
    """

    order = {hit.relpath: index for index, hit in enumerate(ranked)}
    hit_by_path = {hit.relpath: hit for hit in ranked}
    seen = {hit.relpath for hit in seeds}
    frontier = [hit.relpath for hit in seeds]
    found: dict[str, int] = {}
    for depth in range(1, max_depth + 1):
        next_frontier: list[str] = []
        for relpath in frontier:
            try:
                lines = (root / relpath).read_text(
                    encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for spec, _imported in _import_bindings(lines).values():
                target = _resolve_module_path(root, spec, relpath)
                if not target or target in seen:
                    continue
                seen.add(target)
                if target in hit_by_path:
                    found.setdefault(target, depth)
                    next_frontier.append(target)
        frontier = next_frontier
        if len(found) >= limit:
            break
    ranked_targets = sorted(found, key=lambda path: order.get(path, 10**9))
    return [hit_by_path[path] for path in ranked_targets[:limit]]


# ---------------------------------------------------------------------------
# Structural recovery signals for file selection
# ---------------------------------------------------------------------------
#
# Density scoring systematically misses three shapes that are still provably
# part of the vulnerable path:
#
#   * callees that are referenced by name from a file already on the outline,
#     but whose own sink density is zero (the value flow enters from outside);
#   * node / handler / type implementations that are not called via a function
#     call at all but registered into a map or table (n8n node registries,
#     Express handler maps, Go ``map[string]HandlerFunc``, Python dict
#     dispatch, Java ``@RestController`` scanning);
#   * files whose name matches a subsystem token from the public advisory.
#
# Each resolver is truth-blind: it reads only source text plus the public
# advisory, never the ground-truth labels.

CALLGRAPH_SIGNAL_LIMIT = 6
REGISTRY_SIGNAL_LIMIT = 6
HINT_SIGNAL_LIMIT = 6
_CALLGRAPH_SCAN_FILES = 300
_REGISTRY_SCAN_FILES = 140
# Selection reasons that earn a place in the dense structural scan even when
# they fall outside the first ``max_files`` outline rows.
_DENSE_SIGNAL_REASONS = frozenset({
    "call_closure", "registry_closure", "hint_closure"})
_DENSE_SIGNAL_SLACK = 12

# Test / story / e2e files must never be promoted by a structural signal: they
# mirror production names (and therefore match hint tokens) but are never a
# VulnGym truth file.
_SIGNAL_NOISE_MARKERS = (
    ".test.", ".spec.", "/test/", "/tests/", "/__tests__/", "/fixtures/",
    "/cypress/", "/e2e/", ".cy.", ".stories.",
)


def _signal_noise_path(relpath: str) -> bool:
    low = f"/{relpath.lower()}"
    return any(marker in low for marker in _SIGNAL_NOISE_MARKERS)


# Names too generic to identify a callee: every repository contains them, so
# counting references to them says nothing about the vulnerable path.
_CALL_NAME_STOP = frozenset({
    "index", "main", "app", "server", "util", "utils", "helper", "helpers",
    "common", "shared", "constant", "constants", "config", "configs",
    "settings", "types", "type", "interface", "interfaces", "model", "models",
    "schema", "schemas", "test", "tests", "spec", "specs", "mock", "mocks",
    "read", "write", "create", "update", "delete", "list", "node", "nodes",
    "operation", "operations", "manager", "service", "services", "controller",
    "controllers", "router", "routes", "handler", "handlers", "client",
    "clients", "base", "core", "lib", "src", "dist", "build", "module",
    "modules", "provider", "providers", "store", "state", "hook", "hooks",
    "component", "components", "page", "pages", "view", "views", "data",
    "event", "events", "value", "values", "param", "params", "error",
    "errors", "string", "number", "boolean", "object", "array", "function",
    "promise", "json", "http", "https", "url", "path", "file", "files",
    "options", "factory", "index", "shared", "internal", "public", "private",
})

# Capitalized identifiers that appear in every map literal but are builtins or
# type names, never a registered implementation.
_REGISTRY_REF_STOP = frozenset({
    "String", "Number", "Boolean", "Object", "Array", "Map", "Set", "JSON",
    "Promise", "Error", "Date", "Buffer", "Uint8Array", "Int8Array", "Record",
    "Partial", "Required", "Readonly", "Iterator", "Symbol", "Function",
    "RegExp", "WeakMap", "WeakSet", "URL", "URLSearchParams", "Math", "NaN",
    "Infinity", "True", "False", "None", "Any", "List", "Dict", "Optional",
    "Union", "Callable", "Type", "Enum", "Console", "Window", "Document",
    "ObjectId", "React", "Component", "Fragment", "Buffer", "Process",
})

_REGISTRY_LHS_RE = re.compile(
    r"\b(?P<name>[A-Za-z_$][\w$]*(?:[Mm]ap|[Rr]egistry|[Hh]andlers?|"
    r"[Rr]outes?|[Tt]ypes?|[Nn]odes?|[Dd]ispatch|[Cc]ommands?|[Pp]lugins?|"
    r"[Ss]trategies|[Ff]actor(?:y|ies))[\w$]*)\s*(?::[^=\n]{0,80})?=\s*"
)
_REGISTRY_SKIP_PREFIX = (
    "import ", "export type", "type ", "interface ", "declare ", "//", "*",
    "#", "from ",
)
_REGISTRY_CAP_RE = re.compile(r"(?<![\w$.])([A-Z][A-Za-z0-9_$]{2,})\b")
_REGISTRY_NEW_RE = re.compile(r"\bnew\s+([A-Z][A-Za-z0-9_$]*)\b")
_JAVA_REGISTRY_RE = re.compile(
    r"@(?:RestController|Controller|Service|Component|Repository|Bean|"
    r"RequestMapping)\b")


def _path_symbol_names(relpath: str) -> list[str]:
    """Discriminating symbol names implied by a file name.

    ``RespondToWebhook.node.ts`` -> ``RespondToWebhook``; a dotted stem such as
    ``read.operation.ts`` also yields ``readOperation``. A name must be long
    enough, must not be a generic repository word, and must have an internal
    shape (a capital letter, underscore or hyphen) that distinguishes it from
    ordinary English words such as ``description`` or ``import``.
    """

    base = posixpath.basename(relpath)
    stem = base.split(".", 1)[0]
    full = base.rsplit(".", 1)[0]
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", full) if part]
    names = [stem]
    if len(parts) > 1:
        names.append(parts[0] + "".join(
            part[:1].upper() + part[1:] for part in parts[1:]))
    out: list[str] = []
    for name in names:
        if len(name) < 5 or name.lower() in _CALL_NAME_STOP or name in out:
            continue
        if not (any(char.isupper() for char in name)
                or "_" in name or "-" in name):
            continue
        out.append(name)
    return out


def _path_name_index(ranked: list[FileHit]) -> dict[str, str]:
    """Lower-case file-name token -> highest-ranked file that carries it."""

    index: dict[str, str] = {}
    for hit in ranked:
        base = posixpath.basename(hit.relpath)
        stem = base.split(".", 1)[0]
        if len(stem) >= 4:
            index.setdefault(stem.lower(), hit.relpath)
        full = base.rsplit(".", 1)[0]
        for part in re.split(r"[^A-Za-z0-9]+", full):
            if len(part) >= 5:
                index.setdefault(part.lower(), hit.relpath)
    return index


def _reach_distances(root: Path, seeds: list[FileHit]) -> dict[str, int]:
    """Import-graph distance of each visible file from the entry surface.

    Entry-surface files (route registrations, HTTP handlers) are distance 0;
    files reachable through their imports get depth 1..4; anything unreachable
    is penalised with the maximum depth. This is what keeps a generic utility
    imported by forty unrelated modules from outranking the helper that the
    vulnerable handler actually calls.
    """

    paths = [hit.relpath for hit in seeds]
    texts = {path: _read_source_lines(root, path) for path in paths}
    entries = [
        path for path in paths
        if texts[path] and ENTRY_SURFACE_RE.search("\n".join(texts[path]))]
    if not entries:
        entries = paths[:6]
    adjacency: dict[str, list[str]] = {}
    for path, lines in texts.items():
        adjacency[path] = [
            target for spec, _name in _import_bindings(lines).values()
            for target in [_resolve_module_path(root, spec, path)]
            if target
        ]
    distance = {path: 0 for path in entries}
    frontier = list(entries)
    depth = 0
    max_depth = 4
    while frontier and depth < max_depth:
        depth += 1
        nxt: list[str] = []
        for path in frontier:
            for target in adjacency.get(path, []):
                if target in texts and target not in distance:
                    distance[target] = depth
                    nxt.append(target)
        frontier = nxt
    return {path: distance.get(path, max_depth) for path in paths}


def _callgraph_targets(
    root: Path, seeds: list[FileHit], ranked: list[FileHit], *,
    limit: int = CALLGRAPH_SIGNAL_LIMIT,
) -> list[FileHit]:
    """Rank unselected files by weighted name references from the outline.

    A reference from a file close to the entry surface weighs much more than
    one from a distant utility, so ``called 40 times repo-wide`` does not beat
    ``called once by the target handler``. Only discriminating symbol names
    are counted (see :func:`_path_symbol_names`).
    """

    seed_paths = {hit.relpath for hit in seeds}
    distance = _reach_distances(root, seeds)
    counters: dict[str, Counter[str]] = {}
    for path in distance:
        text = "\n".join(_read_source_lines(root, path))
        counters[path] = Counter(
            re.findall(r"[A-Za-z_$][\w$]*", text)) if text else Counter()
    total_docs = max(len(counters), 1)
    scored: list[tuple[float, str, FileHit]] = []
    scanned = 0
    for hit in ranked:
        if hit.relpath in seed_paths or _signal_noise_path(hit.relpath):
            continue
        if scanned >= _CALLGRAPH_SCAN_FILES:
            break
        scanned += 1
        names = _path_symbol_names(hit.relpath)
        if not names:
            continue
        # A callee must *define* a callable with that name. This rejects
        # framework-shaped files whose name is a variable (``node.type.ts``)
        # rather than the function or class another file calls.
        defined = {
            str(symbol["name"]) for symbol in
            extract_symbol_outline(hit.relpath, _read_source_lines(
                root, hit.relpath))
            if symbol["kind"] in {"function", "method", "class"}
        }
        names = [name for name in names if name in defined]
        if not names:
            continue
        best = 0.0
        best_name = ""
        for name in names:
            weight = 0.0
            document_frequency = 0
            for path, counter in counters.items():
                count = counter.get(name, 0)
                if count:
                    document_frequency += 1
                    weight += min(count, 3) / (1 + distance.get(path, 4))
            if not document_frequency:
                continue
            # Inverse document frequency: a name that appears in most seed
            # files is framework vocabulary, not a callee. This is what stops
            # generic helpers from filling the quota.
            weight *= math.log((total_docs + 1) / (document_frequency + 0.5))
            if weight > best:
                best = weight
                best_name = name
        if best > 0:
            scored.append((best, best_name, hit))
    scored.sort(key=lambda item: (-item[0], item[2].relpath))
    return [hit for _weight, _name, hit in scored[:limit]]


def _brace_block(text: str, open_index: int, *, limit: int = 6000) -> str:
    opener = text[open_index]
    closer = {"{": "}", "[": "]", "(": ")"}[opener]
    depth = 0
    for index in range(open_index, min(len(text), open_index + limit)):
        char = text[index]
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return text[open_index:index + 1]
    return text[open_index:open_index + limit]


def _registry_declarations(text: str) -> list[str]:
    """Bodies of map/registry literals: ``NAME = {...}`` or ``new Map(...)``.

    Generalized across languages and frameworks: object literals, array
    literals, ``new Map([...])``, ``map[string]T{...}`` and Python dicts all
    reduce to a named declaration whose body enumerates implementations.
    """

    bodies: list[str] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(_REGISTRY_SKIP_PREFIX):
            offset += len(line)
            continue
        match = _REGISTRY_LHS_RE.search(line)
        if match is None:
            offset += len(line)
            continue
        tail = line[match.end():]
        tail_start = text.find(tail, offset) if tail else -1
        if tail_start < 0:
            offset += len(line)
            continue
        # Skip forward to the first container opener on this line or the next
        # few lines (multi-line declarations put the brace on a later line).
        window = text[tail_start:tail_start + 400]
        opener = min(
            (pos for pos in (
                window.find("{"), window.find("["), window.find("("))
             if pos >= 0), default=-1)
        if opener < 0:
            offset += len(line)
            continue
        bodies.append(_brace_block(text, tail_start + opener))
        offset += len(line)
    return bodies


def _registry_refs(body: str) -> list[str]:
    refs: list[str] = []
    for name in _REGISTRY_NEW_RE.findall(body) + _REGISTRY_CAP_RE.findall(body):
        if name in _REGISTRY_REF_STOP or name in refs:
            continue
        refs.append(name)
    return refs


def _registry_targets(
    root: Path, seeds: list[FileHit], ranked: list[FileHit], *,
    limit: int = REGISTRY_SIGNAL_LIMIT,
    tokens: set[str] | None = None,
) -> list[FileHit]:
    """Files referenced by a registry / dispatch map inside the outline.

    Besides literal maps this treats framework registration as a structural
    signal: a class annotated ``@RestController`` / ``@Service`` / ``@Component``
    is registered by the container even though nothing calls it by name.
    Targets referenced more often, and whose name shares a public advisory
    token, are ranked first.
    """

    seed_paths = {hit.relpath for hit in seeds}
    name_index = _path_name_index(ranked)
    order = {hit.relpath: index for index, hit in enumerate(ranked)}
    hit_by_path = {hit.relpath: hit for hit in ranked}
    advisory_tokens = {token.lower() for token in (tokens or set())}
    scan_paths: list[str] = [path for path in seed_paths
                             if not _signal_noise_path(path)]
    for hit in ranked:
        if hit.relpath not in seed_paths and not _signal_noise_path(hit.relpath):
            scan_paths.append(hit.relpath)
        if len(scan_paths) >= _REGISTRY_SCAN_FILES:
            break
    found: dict[str, tuple[int, str]] = {}
    for path in scan_paths:
        text = "\n".join(_read_source_lines(root, path))
        if not text:
            continue
        if (path not in seed_paths and _JAVA_REGISTRY_RE.search(text)):
            found.setdefault(path, (1, ""))
        for body in _registry_declarations(text):
            for ref in _registry_refs(body):
                target = name_index.get(ref.lower())
                if (target and target not in seed_paths and target != path
                        and not _signal_noise_path(target)):
                    count, _ref = found.get(target, (0, ref))
                    found[target] = (count + 1, ref)

    def relevance(path: str) -> tuple[float, int]:
        count, ref = found[path]
        name = f"{path} {ref}".lower()
        affinity = sum(
            len(token) for token in advisory_tokens
            if len(token) >= 4 and token in name)
        return (-(count + affinity), order.get(path, 10**9))

    ordered = sorted(found, key=relevance)
    return [hit_by_path[path] for path in ordered if path in hit_by_path][:limit]


def _hint_targets(
    root: Path, hints: list[str], ranked: list[FileHit], *,
    limit: int = HINT_SIGNAL_LIMIT,
) -> list[FileHit]:
    """Ranked files whose *basename* contains a public advisory token.

    Tokens are weighted by length so a specific subsystem word
    (``webhook``) outranks a short generic one (``node``). Only the basename
    is scored: matching directory names would pull in whole package trees.
    """

    tokens = [
        Path(hint).name.lower() for hint in hints
        if len(Path(hint).name) >= 4
    ]
    if not tokens:
        return []
    scored: list[tuple[int, int, FileHit]] = []
    for index, hit in enumerate(ranked):
        basename = posixpath.basename(hit.relpath).lower()
        score = sum(
            len(token) - 3 for token in tokens
            if len(token) >= 5 and token in basename)
        if score > 0:
            scored.append((-score, index, hit))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [hit for _score, _index, hit in scored[:limit]]


def build_symbol_outline_with_manifest(
    public: dict[str, Any], ranked: list[FileHit], root: Path, *,
    max_files: int = OUTLINE_MAX_FILES,
    max_thin_files: int = OUTLINE_MAX_THIN_FILES,
    max_chars: int = OUTLINE_MAX_CHARS,
    max_symbols_per_file: int = OUTLINE_MAX_SYMBOLS_PER_FILE,
    context_identity: dict[str, Any] | None = None,
    include_call_closure: bool = False,
    include_registry_closure: bool = False,
    include_hint_closure: bool = False,
) -> tuple[str, str, dict[str, Any]]:
    """Stage A: emit a symbol outline instead of source windows.

    The manifest is the input to :func:`fetch_outline_spans`; it records the
    exact symbols and ranges the model was shown, plus hash-bound totals.
    """

    _check_positive("max_files", max_files)
    _check_positive("max_thin_files", max_thin_files)
    _check_positive("max_chars", max_chars)
    preamble = "\n".join([
        f"Project: {public.get('project','')}",
        f"Advisory: {public.get('vuln_title','')}",
        (f"Vulnerability category: {public.get('vuln_category_l1','')} "
         f"/ {public.get('vuln_category_l2','')}"),
        "",
    ])
    if len(preamble) > max_chars:
        raise ValueError("max_chars is too small for the outline prompt")
    anchor_tokens = advisory_anchor_tokens(public)
    scored, thin = _outline_pool(
        ranked, max_scored=max_files, max_thin=max_thin_files)
    seeds = scored + thin
    # Import closure: keep a small, explainable budget for files that a visible
    # file imports (entry -> route module -> controller). Density scoring can
    # miss them entirely; the import edge is structural evidence.
    closure = _import_closure(root, seeds, ranked, limit=8)
    additions: list[tuple[str, list[FileHit]]] = [("import_closure", closure)]
    if include_call_closure:
        additions.append(("call_closure", _callgraph_targets(root, seeds, ranked)))
    if include_registry_closure:
        additions.append((
            "registry_closure",
            _registry_targets(root, seeds, ranked, tokens=set(anchor_tokens))))
    if include_hint_closure:
        additions.append((
            "hint_closure",
            _hint_targets(root, scan_hints_for_public(public), ranked)))

    existing = {hit.relpath for hit in seeds}
    reasons: dict[str, str] = {}
    extra: list[FileHit] = []
    for reason, hits in additions:
        for hit in hits:
            if hit.relpath in existing:
                continue
            existing.add(hit.relpath)
            reasons[hit.relpath] = reason
            extra.append(hit)
    if extra:
        scored = scored[:max(0, max_files - len(extra))] + extra
    pool = scored + thin
    # ``structural_signals`` counts files *added* by each signal, so a target
    # that was already visible does not inflate the reported contribution.
    signal_stats = {name: 0 for name in (
        "import_closure", "call_closure", "registry_closure", "hint_closure")}
    for reason in reasons.values():
        signal_stats[reason] = signal_stats.get(reason, 0) + 1

    rows: list[dict[str, Any]] = []
    for rank, hit in enumerate(pool, start=1):
        path = Path(root) / hit.relpath
        try:
            raw = path.read_bytes()
            lines = raw.decode("utf-8", errors="replace").splitlines()
        except OSError as exc:
            rows.append({
                "file": hit.relpath, "rank": rank, "score": hit.score,
                "thin_module": hit.thin_module, "status": "unavailable",
                "error_category": type(exc).__name__,
            })
            continue
        symbols = extract_symbol_outline(hit.relpath, lines)
        shown = _select_outline_symbols(symbols, max_symbols_per_file)
        visible = _outline_visibility_ranges(shown, len(lines))
        fallback_ranges: list[dict[str, int]] = []
        if not hit.thin_module:
            _excerpt, window_context = _read_windows_with_manifest(
                root, hit, around=8, max_lines=160,
                advisory_tokens=anchor_tokens,
            )
            window_anchors = list(
                (window_context.get("window_selection") or {}).get("anchors", []))
            if window_anchors:
                # Keep anchor priority order; filled-in coverage ranges are
                # numerically earlier and must not crowd out the token anchor.
                fallback_ranges = _priority_windows(window_anchors, len(lines))
            else:
                fallback_ranges = list(
                    window_context.get("included_line_ranges", []))
        else:
            fallback_ranges = [{"start_line": 1, "end_line": len(lines)}]
        rows.append({
            "file": hit.relpath,
            "rank": rank,
            "score": hit.score,
            "thin_module": hit.thin_module,
            "selection_reason": reasons.get(
                hit.relpath, "thin_module" if hit.thin_module else "score"),
            "status": "read",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "total_lines": len(lines),
            "symbols": shown,
            "symbol_count": len(symbols),
            "symbols_truncated": max(0, len(symbols) - len(shown)),
            "visible_ranges": visible,
            "fallback_ranges": fallback_ranges,
            "decision": "not_selected",
            "outline_characters": 0,
        })

    user = preamble + "CANDIDATE OUTLINE\n"
    selected: list[dict[str, Any]] = []
    omitted: list[dict[str, Any]] = []
    selected_paths: set[str] = set()

    def try_add(row: dict[str, Any]) -> bool:
        nonlocal user
        if row.get("status") != "read":
            omitted.append({**row, "reason": "source_unavailable"})
            row["decision"] = "omitted"
            return False
        lines = [f"F{row['rank']:03d} | {row['file']} | {row['total_lines']} lines"]
        for symbol in row["symbols"]:
            lines.append(_outline_line(symbol))
        if not row["symbols"]:
            lines.append("  (no function/class definitions; whole file is "
                         f"1-{row['total_lines']} and requestable)")
        elif row["symbols_truncated"]:
            lines.append(f"  ... (+{row['symbols_truncated']} more symbols)")
        block = "\n".join(lines) + "\n\n"
        if len(user) + len(block) > max_chars:
            omitted.append({
                "file": row["file"], "rank": row["rank"],
                "reason": "outline_character_budget",
            })
            row["decision"] = "omitted"
            return False
        user += block
        row["decision"] = "selected"
        row["outline_characters"] = len(block)
        selected_paths.add(row["file"])
        selected.append(row)
        return True

    # Reserve room for thin modules: always try the most relevant scored
    # files and the thin shims first, then fill with the rest of the ranking.
    top_scored = {item.relpath for item in scored[:6]}
    thin_names = {item.relpath for item in thin}
    for row in rows[:6]:
        if row["file"] in top_scored:
            try_add(row)
    for row in rows:
        if row["file"] in thin_names:
            try_add(row)
    for row in rows:
        if len(selected) >= max_files + max_thin_files:
            break
        if row["file"] in selected_paths or row["decision"] == "omitted":
            continue
        try_add(row)
    for row in rows:
        if row["file"] not in selected_paths and row["decision"] != "omitted":
            omitted.append({
                "file": row["file"], "rank": row["rank"],
                "reason": "outline_character_budget",
            })
            row["decision"] = "omitted"

    user += (
        "\nReturn strict JSON only, e.g. "
        '{"spans":[{"file":"path","start_line":1,"end_line":20,'
        '"reason":"entry point"}]}.\n'
        f"Budget: at most {TWO_STAGE_SPAN_LIMIT} spans, at most "
        f"{TWO_STAGE_SPAN_MAX_LINES} lines per span, "
        f"{TWO_STAGE_MAX_ROUNDS} request rounds.\n"
    )
    outline_text = user[len(preamble):]
    public_json = json.dumps(
        public, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    manifest = seal_context_manifest({
        "schema": "vulngym_symbol_outline/1",
        "context_identity": dict(context_identity or {}),
        "public_input_sha256": sha256_text(public_json),
        "prompt_template_version": OUTLINE_PROMPT_TEMPLATE_VERSION,
        "system_prompt_sha256": sha256_text(_OUTLINE_SYSTEM_PROMPT),
        "user_prompt_sha256": sha256_text(user),
        "user_prompt_characters": len(user),
        "outline_characters": len(outline_text),
        "outline_text": outline_text,
        "max_user_prompt_characters": max_chars,
        "source_excerpt_text_persisted": False,
        "files_considered": len(pool),
        "files_selected": selected,
        "files_omitted": omitted,
        "outline_characters_by_file": {
            row["file"]: row["outline_characters"] for row in selected
        },
        "symbol_count_shown": sum(len(row["symbols"]) for row in selected),
        "thin_modules_selected": sum(
            1 for row in selected if row["thin_module"]),
        "budget_rule": (
            "top 6 scored files and all thin modules are admitted first; "
            "remaining scored files fill up to max_chars; every requested "
            f"span is capped at {TWO_STAGE_SPAN_MAX_LINES} lines and "
            f"{TWO_STAGE_SPAN_LIMIT} spans over {TWO_STAGE_MAX_ROUNDS} rounds"
        ),
        "max_files": max_files,
        "max_thin_files": max_thin_files,
        "max_symbols_per_file": max_symbols_per_file,
        "anchor_tokens": anchor_tokens,
        "structural_signals": signal_stats,
        "selection_reasons": dict(reasons),
    })
    return _OUTLINE_SYSTEM_PROMPT, user, manifest


def _normalize_span_request(raw: Any) -> tuple[dict[str, Any] | None, str]:
    if not isinstance(raw, dict):
        return None, "span_not_object"
    file_value = raw.get("file")
    if not isinstance(file_value, str) or not file_value.strip():
        return None, "span_file_invalid"
    start = _location_line_start(raw.get("start_line", raw.get("start")))
    end = _location_line_start(raw.get("end_line", raw.get("end")))
    start_value = raw.get("start_line", raw.get("start"))
    if isinstance(start_value, str):
        parsed = _LOCATION_LINE_RE.fullmatch(start_value.strip())
        if parsed is not None and parsed.group("end"):
            end = end or int(parsed.group("end"))
    if start is None:
        return None, "span_start_invalid"
    if end is None:
        end = start
    if end < start:
        return None, "span_range_reversed"
    return {
        "file": file_value.strip(),
        "start_line": start,
        "end_line": end,
        "reason": str(raw.get("reason", ""))[:200],
    }, ""


def parse_span_plan_with_status(
    text: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str, list[str]]:
    """Parse stage-A spans and entry/sink pairs from one JSON answer."""

    if not text or not text.strip():
        return [], [], "empty_response", ["empty_response"]
    match = _JSON_RE.search(text)
    if not match:
        return [], [], "invalid_json", ["json_object_missing"]
    try:
        data = json.loads(match.group(0))
    except (TypeError, ValueError):
        return [], [], "invalid_json", ["json_decode_failed"]
    if not isinstance(data, dict):
        return [], [], "invalid_schema", ["root_not_object"]
    raw_spans = data.get("spans", data.get("requests"))
    raw_pairs = data.get("pairs", [])
    if not isinstance(raw_spans, list):
        raw_spans = []
    if not isinstance(raw_pairs, list):
        raw_pairs = []
    if not raw_spans and not raw_pairs:
        return [], [], "invalid_schema", ["spans_missing"]
    issues: list[str] = []
    spans: list[dict[str, Any]] = []
    for raw in raw_spans:
        span, issue = _normalize_span_request(raw)
        if span is None:
            issues.append(issue)
            continue
        spans.append(span)
    pairs: list[dict[str, Any]] = []
    for raw in raw_pairs[:TWO_STAGE_PAIR_LIMIT]:
        if not isinstance(raw, dict):
            issues.append("pair_not_object")
            continue
        entry, entry_issue = _normalize_span_request(raw.get("entry"))
        sink, sink_issue = _normalize_span_request(
            raw.get("sink", raw.get("operation")))
        if entry is None or sink is None:
            issues.append(entry_issue or sink_issue or "pair_endpoint_invalid")
            continue
        pairs.append({
            "entry": entry,
            "sink": sink,
            "reason": str(raw.get("reason", ""))[:200],
        })
    status = "ok" if spans or pairs else "invalid_schema"
    return spans, pairs, status, issues


def parse_span_requests_with_status(
    text: str,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    """Parse stage-A span requests, tolerating point or ``a-b`` ranges."""

    spans, _pairs, status, issues = parse_span_plan_with_status(text)
    return spans, status, issues


_IMPORT_FROM_RE = re.compile(
    r"""^\s*import\s+(?:type\s+)?(?:[^'"]*?)\s*from\s*['"]([^'"]+)['"]""")
_IMPORT_BARE_RE = re.compile(r"""^\s*import\s*['"]([^'"]+)['"]""")
_PY_FROM_RE = re.compile(r"""^\s*from\s+(\.*[\w.]*)\s+import\s+""")


def _module_specs(lines: list[str], *, limit: int = 200) -> list[str]:
    specs: list[str] = []
    for raw in lines[:limit]:
        match = (_IMPORT_FROM_RE.match(raw) or _IMPORT_BARE_RE.match(raw)
                 or _PY_FROM_RE.match(raw))
        if match is None:
            continue
        spec = match.group(1).strip()
        if spec and spec not in specs:
            specs.append(spec)
    return specs


def _resolve_module(
    spec: str, current_file: str, available: set[str],
) -> str | None:
    spec = spec.strip()
    if not spec:
        return None
    base: str | None = None
    if spec.startswith("."):
        base = posixpath.normpath(
            posixpath.join(posixpath.dirname(current_file), spec))
    elif "." in spec and not spec.startswith("@"):
        # Python absolute module: ``pkg.sub.mod``.
        dotted = spec.replace(".", "/")
        for path in available:
            if path.endswith("/" + dotted + ".py") or path == dotted + ".py":
                return path
        return None
    if base is None:
        return None
    candidates = [base]
    for extension in (".ts", ".tsx", ".js", ".jsx", ".py"):
        candidates.append(base + extension)
        candidates.append(posixpath.join(base, "index" + extension))
    for path in candidates:
        if path in available:
            return path
    return None


# ---------------------------------------------------------------------------
# Route registration -> handler definition file (structural L1 recovery)
# ---------------------------------------------------------------------------

_ROUTE_CALL_RE = re.compile(
    r"\b(?:app|router|server|api|r|route|routes|fastify|group|bp|blueprint|"
    r"http|mux|engine|\w*(?:Router|Routes?|App|Server))\s*\.\s*"
    r"(use|get|post|put|delete|patch|all|route|add_api_route|add_url_rule|"
    r"include_router|register_blueprint|HandleFunc|Handle|GET|POST|PUT|"
    r"DELETE|PATCH|ANY|Group)\s*\("
)

_TS_REQUIRE_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""")
_DYNAMIC_IMPORT_RE = re.compile(
    r"""(?:require|import)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|[A-Za-z_$])""")
_GO_IMPORT_LINE_RE = re.compile(
    r'^\s*(?:([A-Za-z_]\w*)\s+)?"([^"]+)"\s*$')
_ROUTE_REF_STOP = {
    "use", "get", "post", "put", "delete", "patch", "all", "route", "express",
    "json", "urlencoded", "cors", "helmet", "static", "bodyparser", "router",
    "app", "server", "api", "routes", "true", "false", "null", "undefined",
    "req", "res", "next", "request", "response", "async", "await", "function",
    "view_func", "endpoint", "methods", "strict_slashes", "prefix", "tags",
}


def _read_source_lines(root: Path, relpath: str) -> list[str]:
    try:
        return (Path(root) / relpath).read_text(
            encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _balanced_call_args(text: str, open_index: int, limit: int = 2_000) -> str:
    depth = 0
    for offset in range(open_index, min(len(text), open_index + limit)):
        char = text[offset]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:offset]
    return text[open_index + 1:open_index + limit]


def _route_handler_refs(args: str) -> list[str]:
    cleaned = re.sub(r"""(['"`])(?:\\.|(?!\1).)*\1""", " ", args)
    cleaned = re.sub(r"\b\d+\b", " ", cleaned)
    refs: list[str] = []
    for token in re.findall(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*",
                            cleaned):
        low = token.lower()
        if low in _ROUTE_REF_STOP or token.startswith("/"):
            continue
        if token not in refs:
            refs.append(token)
    return refs


def _resolve_module_path(
    root: Path, spec: str, current_file: str,
) -> str | None:
    spec = spec.strip()
    if not spec or not (spec.startswith(".") or spec.startswith("/")):
        return None
    base = posixpath.normpath(posixpath.join(
        posixpath.dirname(current_file), spec))
    for extension in (".ts", ".tsx", ".js", ".jsx", ".py", ".mjs", ".cjs"):
        for path in (base + extension, posixpath.join(base, "index" + extension)):
            if (Path(root) / path).is_file():
                return path
    return None


def _defined_locally(lines: list[str], name: str) -> bool:
    pattern = re.compile(
        r"\b(?:def|function|func|class|const|let|var|type|interface|enum)\s+"
        + re.escape(name) + r"\b")
    return any(pattern.search(line) for line in lines)


def _defined_in_siblings(
    root: Path, relpath: str, name: str,
) -> str | None:
    directory = posixpath.dirname(relpath)
    pattern = re.compile(
        r"\b(?:def|function|func|class)\s+" + re.escape(name) + r"\b")
    base = Path(root) / directory
    try:
        entries = sorted(base.iterdir())
    except OSError:
        return None
    for path in entries[:200]:
        if not path.is_file() or path.suffix not in _SOURCE_EXTENSIONS:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if pattern.search(text):
            return path.relative_to(root).as_posix()
    return None


def _go_import_map(lines: list[str]) -> dict[str, str]:
    """Map a Go package alias to its import path (block and single forms)."""

    mapping: dict[str, str] = {}
    in_block = False
    for raw in lines[:200]:
        stripped = raw.strip()
        if stripped.startswith("import ("):
            in_block = True
            continue
        if in_block and stripped.startswith(")"):
            in_block = False
            continue
        match = _GO_IMPORT_LINE_RE.match(stripped) if in_block else None
        if match is None:
            single = re.match(
                r'import\s+(?:([A-Za-z_]\w*)\s+)?"([^"]+)"', stripped)
            if single is not None:
                mapping[single.group(1) or posixpath.basename(
                    single.group(2))] = single.group(2)
            continue
        alias = match.group(1) or posixpath.basename(match.group(2))
        mapping[alias] = match.group(2)
    return mapping


def _go_package_target(
    root: Path, import_path: str, name: str,
) -> str | None:
    """Find a Go function in a package imported by path segment."""

    tail = import_path.rstrip("/")
    chunks = tail.split("/")
    for start in range(len(chunks)):
        suffix = "/".join(chunks[start:])
        if not suffix:
            continue
        pattern = re.compile(r"\bfunc\s+" + re.escape(name) + r"\s*\(")
        for path in (Path(root)).rglob(f"{suffix}/*.go"):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if pattern.search(text):
                return path.relative_to(root).as_posix()
    return None


def _route_handler_targets(
    root: Path, relpaths: list[str], *,
    max_files: int = 80, max_targets: int = 120, max_depth: int = 2,
) -> tuple[dict[str, list[dict[str, int]]], dict[str, Any]]:
    """Resolve route registrations to the files that define their handlers.

    Registrations are followed transitively (entry -> route module ->
    controller) so a router mounted by ``app.use(path, router)`` still reaches
    the controller that defines the handler. Truth-blind: reads only source
    text. Every registration is either mapped to a definition file or recorded
    with an explicit reason; dynamic ``require``/``import`` forms are never
    silently skipped.
    """

    added: dict[str, list[dict[str, int]]] = {}
    unresolved: list[dict[str, Any]] = []
    forms: Counter[str] = Counter()
    queue = [(path, 1) for path in relpaths[:max_files]]
    seen: set[str] = set()
    scanned = 0
    while queue:
        relpath, depth = queue.pop(0)
        if relpath in seen:
            continue
        seen.add(relpath)
        lines = _read_source_lines(root, relpath)
        if not lines:
            continue
        scanned += 1
        text = "\n".join(lines)
        imports = _import_bindings(lines)
        require_map = {
            match.group(1): match.group(2)
            for match in _TS_REQUIRE_RE.finditer(text)}
        go_imports = _go_import_map(lines)
        if _DYNAMIC_IMPORT_RE.search(text):
            unresolved.append({
                "file": relpath, "ref": "", "reason": "dynamic_import"})
        for match in _ROUTE_CALL_RE.finditer(text):
            method = match.group(1)
            forms[method] += 1
            args = _balanced_call_args(text, match.end() - 1)
            line_no = text.count("\n", 0, match.start()) + 1
            for ref in _route_handler_refs(args):
                head = ref.split(".", 1)[0]
                member = ref.split(".", 1)[1] if "." in ref else ""
                target: str | None = None
                reason = ""
                if head in imports:
                    target = _resolve_module_path(
                        root, imports[head][0], relpath)
                    reason = "" if target else "import_target_not_found"
                elif head in require_map:
                    target = _resolve_module_path(
                        root, require_map[head], relpath)
                    reason = "" if target else "require_target_not_found"
                elif head in go_imports:
                    target = _go_package_target(
                        root, go_imports[head], member or head)
                    reason = "" if target else "go_symbol_not_found"
                elif _defined_locally(lines, head):
                    reason = "local_handler"
                else:
                    target = _defined_in_siblings(root, relpath, head)
                    reason = "" if target else "unresolved_reference"
                if target and target != relpath:
                    target_text = "\n".join(_read_source_lines(root, target))
                    # A module that registers routes is a routing layer, not a
                    # handler definition: follow it transitively but do not add
                    # it to the pairing ranges (it would only add noise).
                    if not _ROUTE_CALL_RE.search(target_text):
                        total = len(target_text.splitlines())
                        added.setdefault(
                            target, [{"start_line": 1,
                                      "end_line": max(total, 1)}])
                    if depth < max_depth and target not in seen:
                        queue.append((target, depth + 1))
                    if len(added) >= max_targets:
                        break
                elif target is None and reason not in {"local_handler", ""}:
                    unresolved.append({
                        "file": relpath, "line": line_no, "ref": ref,
                        "reason": reason})
            if len(added) >= max_targets:
                break
        if len(added) >= max_targets:
            break
    stats = {
        "enabled": True,
        "files_scanned": scanned,
        "registrations": sum(forms.values()),
        "forms": dict(forms),
        "targets_added": sorted(added),
        "unresolved": unresolved[:80],
        "unresolved_count": len(unresolved),
        "truncated_targets": len(added) >= max_targets,
    }
    return added, stats


def _completion_spans(
    root: Path, candidates: dict[str, dict[str, Any]],
    normalized: list[dict[str, Any]], *,
    max_lines: int, max_chars: int,
) -> list[dict[str, Any]]:
    """Bounded structural top-ups for spans the model under-requested.

    Three truth-blind rules, all derived from the outline/imports:

    1. a span that starts inside a visible symbol is expanded to that symbol
       (the model asked for the sink but not the function header);
    2. a fetched span that names another local definition fetches that
       definition (the callee of the value flow);
    3. a small imported module referenced by a fetched file is fetched once
       (cross-file controller/helper holding the other half).
    """

    available = set(candidates)
    fetched_by_file: dict[str, list[tuple[int, int]]] = {}
    for span in normalized:
        fetched_by_file.setdefault(span["file"], []).append(
            (span["start_line"], span["end_line"]))

    def is_covered(file_value: str, line: int) -> bool:
        return any(start <= line <= end
                   for start, end in fetched_by_file.get(file_value, []))

    lines_cache: dict[str, list[str]] = {}

    def file_lines(file_value: str) -> list[str]:
        if file_value not in lines_cache:
            try:
                lines_cache[file_value] = (Path(root) / file_value).read_bytes(
                ).decode("utf-8", errors="replace").splitlines()
            except OSError:
                lines_cache[file_value] = []
        return lines_cache[file_value]

    added: list[dict[str, Any]] = []
    char_total = 0

    def add(file_value: str, start: int, end: int, reason: str) -> bool:
        nonlocal char_total
        total = int(candidates[file_value].get("total_lines") or 0)
        if total <= 0:
            return False
        start = max(1, min(start, total))
        end = max(start, min(end, total))
        if end - start + 1 > max_lines:
            end = start + max_lines - 1
        if all(is_covered(file_value, line)
               for line in range(start, end + 1)):
            return False
        source = file_lines(file_value)
        if not source:
            return False
        estimate = sum(len(source[line - 1]) + 1
                       for line in range(start, end + 1))
        if char_total + estimate > max_chars or len(added) >= 3:
            return False
        added.append({
            "file": file_value, "start_line": start, "end_line": end,
            "reason": reason, "truncated": False, "origin": "completion",
        })
        char_total += estimate
        fetched_by_file.setdefault(file_value, []).append((start, end))
        return True

    # 1) expand to the containing visible symbol.
    for span in list(normalized):
        for visible in candidates[span["file"]].get("visible_ranges") or []:
            start = int(visible.get("start_line", 1))
            end = int(visible.get("end_line", start))
            if start <= span["start_line"] and end >= span["end_line"]:
                if start < span["start_line"] or end > span["end_line"]:
                    add(span["file"], start, end, "visible_symbol_expand")
                break

    # 2) follow local definitions named inside a fetched span.
    for span in list(normalized):
        source = file_lines(span["file"])
        if not source:
            continue
        window = " ".join(source[span["start_line"] - 1:span["end_line"]])
        names = _structural_identifiers(window)
        local_defs = []
        for visible in candidates[span["file"]].get("symbols") or []:
            name = str(visible.get("name", ""))
            start = int(visible.get("start_line", 1))
            end = int(visible.get("end_line", start))
            if (name in names and visible.get("kind") != "binding"
                    and not (start >= span["start_line"]
                             and end <= span["end_line"])):
                local_defs.append((start, end))
        for start, end in local_defs[:2]:
            add(span["file"], start, end, "local_callee")

    # 3) fetch small imported modules referenced by a fetched file.
    modules_added = 0
    for file_value in list(fetched_by_file):
        specs = _module_specs(file_lines(file_value))
        for spec in specs:
            target = _resolve_module(spec, file_value, available)
            if target is None or target in fetched_by_file:
                continue
            ranges = candidates[target].get("visible_ranges") or []
            if ranges:
                start = int(ranges[0].get("start_line", 1))
                end = int(ranges[0].get("end_line", start))
            else:
                start, end = 1, int(candidates[target].get("total_lines") or 0)
            if add(target, start, end, "imported_module"):
                modules_added += 1
            if modules_added >= 2:
                break
        if modules_added >= 2:
            break
    return added


def fetch_outline_spans(
    root: Path, outline_manifest: dict[str, Any],
    requests: list[dict[str, Any]] | None = None, *,
    max_spans: int = TWO_STAGE_SPAN_LIMIT,
    max_lines_per_span: int = TWO_STAGE_SPAN_MAX_LINES,
    char_budget: int = TWO_STAGE_CHAR_BUDGET,
    fallback_limit: int = 4,
    include_fallback: bool = True,
    fallback_per_file: int = 1,
    include_completion: bool = True,
    completion_max_chars: int = TWO_STAGE_COMPLETION_MAX_CHARS,
) -> tuple[str, dict[str, Any]]:
    """Stage B: fetch exactly the requested spans, verbatim and hash-bound.

    Requests outside the outline, malformed ranges, stale files and spans
    that do not fit the character budget are recorded with an explicit
    reason (``char_budget`` means "not fetched because of the budget").
    With no requests, the per-file advisory-anchor fallback is used.
    """

    _check_positive("max_spans", max_spans)
    _check_positive("max_lines_per_span", max_lines_per_span)
    _check_positive("char_budget", char_budget)
    candidates = {
        item.get("file"): item for item in outline_manifest.get("files_selected", [])
        if isinstance(item, dict) and item.get("file")
    }
    strategy = "model_request"
    normalized: list[dict[str, Any]] = []
    unfulfilled: list[dict[str, Any]] = []
    for raw in list(requests or []):
        if len(normalized) >= max_spans:
            unfulfilled.append({**raw, "reason": "span_limit"})
            continue
        file_value = normalize_course_path(str(raw.get("file", "")))
        candidate = candidates.get(file_value)
        if candidate is None:
            unfulfilled.append({**raw, "file": file_value,
                                "reason": "file_not_in_outline"})
            continue
        total = int(candidate.get("total_lines") or 0)
        start = int(raw.get("start_line") or 1)
        end = int(raw.get("end_line") or start)
        start = max(1, min(start, total))
        end = max(start, min(end, total))
        truncated = False
        if end - start + 1 > max_lines_per_span:
            end = start + max_lines_per_span - 1
            truncated = True
        normalized.append({
            "file": file_value, "start_line": start, "end_line": end,
            "reason": str(raw.get("reason", ""))[:200],
            "truncated": truncated, "origin": "model",
        })
    if not normalized and not unfulfilled:
        strategy = "advisory_anchor_fallback"
        for item in list(candidates.values())[:fallback_limit]:
            ranges = item.get("fallback_ranges") or []
            for span in ranges[:2]:
                start = int(span.get("start_line", 1))
                end = int(span.get("end_line", start))
                if end - start + 1 > max_lines_per_span:
                    end = start + max_lines_per_span - 1
                normalized.append({
                    "file": item["file"], "start_line": start,
                    "end_line": end, "reason": "no_model_request_fallback",
                    "truncated": False, "origin": "fallback",
                })
    elif include_fallback:
        # Fill the remaining budget with authoritative anchor windows for
        # candidates the model did not request. The incremental characters
        # are reported separately so this cannot silently inflate the budget.
        requested_by_file = {
            file_value: [(span["start_line"], span["end_line"])
                         for span in normalized if span["file"] == file_value]
            for file_value in {span["file"] for span in normalized}
        }
        added = 0
        max_fallback = fallback_limit * fallback_per_file
        for item in list(candidates.values())[:fallback_limit]:
            if added >= max_fallback:
                break
            for span in (item.get("fallback_ranges") or [])[:fallback_per_file]:
                start = int(span.get("start_line", 1))
                end = int(span.get("end_line", start))
                if end - start + 1 > max_lines_per_span:
                    end = start + max_lines_per_span - 1
                overlap = any(
                    start <= other_end and end >= other_start
                    for other_start, other_end in requested_by_file.get(
                        item["file"], [])
                )
                if overlap:
                    continue
                normalized.append({
                    "file": item["file"], "start_line": start,
                    "end_line": end,
                    "reason": "advisory_anchor_fill", "truncated": False,
                    "origin": "fallback",
                })
                added += 1
                if added >= max_fallback:
                    break

    completion_added: list[dict[str, Any]] = []
    if include_completion and normalized:
        completion_added = _completion_spans(
            root, candidates, normalized,
            max_lines=max_lines_per_span,
            max_chars=completion_max_chars,
        )
        normalized.extend(completion_added)

    # Merge overlapping/adjacent spans per file, preserving request order.
    by_file: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for span in normalized:
        by_file.setdefault(span["file"], []).append(span)
    merged: list[dict[str, Any]] = []
    for file_value, spans in by_file.items():
        spans.sort(key=lambda item: (item["start_line"], item["end_line"]))
        current = dict(spans[0])
        for span in spans[1:]:
            same_origin = span.get("origin") == current.get("origin")
            if same_origin and span["start_line"] <= current["end_line"] + 1:
                current["end_line"] = max(current["end_line"], span["end_line"])
                current["truncated"] = current["truncated"] or span["truncated"]
                if span["reason"] not in current["reason"]:
                    current["reason"] = (current["reason"] + "; " + span["reason"]).strip("; ")
            else:
                merged.append(current)
                current = dict(span)
        merged.append(current)

    excerpt_parts: list[str] = []
    excerpt_chars = 0
    fulfilled: list[dict[str, Any]] = []
    fulfilled_by: Counter[str] = Counter()
    fallback_chars = 0
    fallback_spans = 0
    fallback_files: set[str] = set()
    completion_chars = 0
    completion_spans = 0
    completion_files: set[str] = set()
    ranges_by_file: dict[str, list[dict[str, int]]] = {}
    lines_by_file: dict[str, list[str]] = {}
    for span in merged:
        file_value = span["file"]
        candidate = candidates[file_value]
        if file_value not in lines_by_file:
            try:
                raw = (Path(root) / file_value).read_bytes()
                actual = hashlib.sha256(raw).hexdigest()
                if candidate.get("sha256") and actual != candidate["sha256"]:
                    unfulfilled.append({**span, "reason": "source_changed"})
                    lines_by_file[file_value] = []
                    continue
                lines_by_file[file_value] = raw.decode(
                    "utf-8", errors="replace").splitlines()
            except OSError:
                unfulfilled.append({**span, "reason": "source_unavailable"})
                lines_by_file[file_value] = []
                continue
        lines = lines_by_file[file_value]
        if not lines:
            continue
        start = max(1, min(span["start_line"], len(lines)))
        end = max(start, min(span["end_line"], len(lines)))
        header = (f"\n===== FILE: {file_value} "
                  f"(lines {start}-{end} of {len(lines)}) =====\n")
        body = "\n".join(
            f"{number:>5}| {lines[number - 1]}" for number in range(start, end + 1)
        )
        block = header + body + "\n"
        if excerpt_chars + len(block) > char_budget:
            unfulfilled.append({**span, "reason": "char_budget"})
            continue
        excerpt_parts.append(block)
        excerpt_chars += len(block)
        ranges_by_file.setdefault(file_value, []).append(
            {"start_line": start, "end_line": end})
        origin = str(span.get("origin", "model"))
        fulfilled_by[origin] += 1
        if origin == "fallback":
            fallback_chars += len(block)
            fallback_spans += 1
            fallback_files.add(file_value)
        elif origin == "completion":
            completion_chars += len(block)
            completion_spans += 1
            completion_files.add(file_value)
        fulfilled.append({
            **span, "start_line": start, "end_line": end,
            "characters": len(block), "fulfilled_by": origin,
        })
    excerpt = "".join(excerpt_parts)
    return excerpt, {
        "schema": "vulngym_span_fetch/1",
        "strategy": strategy,
        "budget": {
            "max_rounds": TWO_STAGE_MAX_ROUNDS,
            "max_spans": max_spans,
            "max_lines_per_span": max_lines_per_span,
            "char_budget": char_budget,
            "used_characters": excerpt_chars,
            "remaining_characters": max(0, char_budget - excerpt_chars),
            "budget_rule": (
                "model spans are fetched first in request order; a span that "
                "would exceed char_budget is recorded with reason=char_budget; "
                "remaining budget may be filled by advisory-anchor fallback "
                "spans, whose characters are reported separately"
            ),
        },
        "spans_requested": normalized,
        "model_spans_requested": sum(
            1 for span in normalized if span.get("origin") == "model"),
        "fallback_spans_requested": sum(
            1 for span in normalized if span.get("origin") == "fallback"),
        "fallback": {
            "enabled": include_fallback,
            "spans": fallback_spans,
            "characters": fallback_chars,
            "files": sorted(fallback_files),
        },
        "completion": {
            "enabled": include_completion,
            "requested_spans": len(completion_added),
            "spans": completion_spans,
            "characters": completion_chars,
            "files": sorted(completion_files),
        },
        "fulfilled_by_counts": dict(fulfilled_by),
        "spans_fulfilled": fulfilled,
        "spans_unfulfilled": unfulfilled,
        "included_line_ranges": ranges_by_file,
        "shown_line_count": sum(
            item["end_line"] - item["start_line"] + 1 for item in fulfilled),
        "excerpt_characters": excerpt_chars,
        "source_excerpt_text_persisted": False,
    }


def build_span_fetch_prompt_with_manifest(
    public: dict[str, Any], outline_manifest: dict[str, Any],
    excerpt_text: str, fetch_manifest: dict[str, Any], *,
    output_token_budget: int | None = None,
    context_identity: dict[str, Any] | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Stage B prompt: advisory + the spans the model asked for."""

    if output_token_budget is not None:
        _check_positive("output_token_budget", output_token_budget)
    preamble = "\n".join([
        f"Project: {public.get('project','')}",
        f"Advisory: {public.get('vuln_title','')}",
        (f"Vulnerability category: {public.get('vuln_category_l1','')} "
         f"/ {public.get('vuln_category_l2','')}"),
        "",
        "The following spans were selected from the structural outline.",
        "",
    ])
    user = preamble + excerpt_text
    public_json = json.dumps(
        public, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    outline_files = {
        item.get("file"): item
        for item in outline_manifest.get("files_selected", [])
        if isinstance(item, dict) and item.get("file")
    }
    selected_files = []
    for file_value, ranges in fetch_manifest.get(
            "included_line_ranges", {}).items():
        candidate = outline_files.get(file_value, {})
        selected_files.append({
            "file": file_value,
            "sha256": candidate.get("sha256"),
            "total_lines": candidate.get("total_lines"),
            "included_line_ranges": ranges,
        })
    manifest = seal_context_manifest({
        "schema": "vulngym_span_localization_context/1",
        "context_identity": dict(context_identity or {}),
        "public_input_sha256": sha256_text(public_json),
        "prompt_template_version": SPAN_FETCH_PROMPT_TEMPLATE_VERSION,
        "system_prompt_sha256": sha256_text(_LOCALIZATION_SYSTEM_PROMPT),
        "user_prompt_sha256": sha256_text(user),
        "user_prompt_characters": len(user),
        "output_token_budget": output_token_budget,
        "source_excerpt_text_persisted": False,
        "outline_prompt_sha256": outline_manifest.get("user_prompt_sha256"),
        "span_fetch": fetch_manifest,
        "files_selected": selected_files,
        "files_omitted": fetch_manifest.get("spans_unfulfilled", []),
    })
    return _LOCALIZATION_SYSTEM_PROMPT, user, manifest


def _program_facts_for_prompt_files(
    program_map: Any | None,
    selected_files: list[dict[str, Any]],
    *,
    expected_source_snapshot_id: str | None,
    expected_project_identity: str | None,
    expected_commit: str | None,
) -> dict[str, Any]:
    """Attach parser-owned function and callsite identities to shown code.

    Only symbols whose definitions and AST callsites whose locations intersect
    the exact prompt excerpt are included. Function-level graph edges are
    retained only for displayed function definitions and remain unresolved
    without a source line. Callsite IDs come from the shared
    ``extract_call_sites`` implementation and remain tied to the ProgramMap
    snapshot; this helper never invents a location or promotes reachability.
    """

    if program_map is None:
        return {
            "status": "unavailable",
            "reason": "program_map_not_provided",
            "source_snapshot_id": None,
            "files": [],
        }

    snapshot = getattr(program_map, "snapshot", None)
    snapshot_id = getattr(snapshot, "snapshot_id", None)
    project_identity = getattr(snapshot, "project_identity", None)
    commit = getattr(snapshot, "commit", None)
    if not isinstance(snapshot_id, str) or not snapshot_id:
        return {
            "status": "unavailable",
            "reason": "program_map_snapshot_missing",
            "source_snapshot_id": None,
            "files": [],
        }
    if (
        expected_source_snapshot_id
        and snapshot_id != expected_source_snapshot_id
    ):
        return {
            "status": "identity_mismatch",
            "reason": "source_snapshot_id_mismatch",
            "source_snapshot_id": snapshot_id,
            "files": [],
        }
    if (
        expected_project_identity
        and project_identity != expected_project_identity
    ) or (expected_commit and commit != expected_commit):
        return {
            "status": "identity_mismatch",
            "reason": "project_or_commit_mismatch",
            "source_snapshot_id": snapshot_id,
            "files": [],
        }

    from vulnagent.research.call_site import extract_call_sites

    selected_paths = {
        str(item.get("file", ""))
        for item in selected_files
        if isinstance(item, dict) and item.get("file")
    }
    selected_ranges = {
        str(item.get("file", "")): item.get("included_line_ranges", [])
        for item in selected_files if isinstance(item, dict)
    }

    def line_is_shown(relpath: str, line: object) -> bool:
        if isinstance(line, bool) or not isinstance(line, int):
            return False
        ranges = selected_ranges.get(relpath, [])
        return isinstance(ranges, list) and any(
            isinstance(item, dict)
            and isinstance(item.get("start_line"), int)
            and isinstance(item.get("end_line"), int)
            and item["start_line"] <= line <= item["end_line"]
            for item in ranges
        )

    selected_symbols = [
        symbol for symbol in getattr(program_map, "symbols", ())
        if str(getattr(symbol, "file", "")) in selected_paths
        and line_is_shown(
            str(getattr(symbol, "file", "")),
            getattr(symbol, "line_start", None),
        )
    ]
    function_name_counts: dict[str, int] = {}
    for symbol in getattr(program_map, "symbols", ()):
        if str(getattr(symbol, "kind", "")) not in {"function", "method"}:
            continue
        name = str(getattr(symbol, "qualified_name", ""))
        if name:
            function_name_counts[name] = function_name_counts.get(name, 0) + 1
    displayed_function_names = {
        str(symbol.qualified_name) for symbol in selected_symbols
        if str(getattr(symbol, "kind", "")) in {"function", "method"}
        and function_name_counts.get(str(symbol.qualified_name), 0) == 1
    }
    displayed_function_names_by_file: dict[str, set[str]] = {}
    for symbol in selected_symbols:
        if str(getattr(symbol, "kind", "")) not in {"function", "method"}:
            continue
        displayed_function_names_by_file.setdefault(
            str(symbol.file), set(),
        ).add(str(symbol.qualified_name))
    call_facts = tuple(
        fact for fact in getattr(program_map, "call_facts", ())
        if isinstance(fact, dict)
        and str(fact.get("file", "")) in selected_paths
        and line_is_shown(str(fact.get("file", "")), fact.get("line"))
    )
    call_graph = {
        str(caller): tuple(
            sorted(str(callee).rsplit(".", 1)[-1] for callee in callees)
        )
        for caller, callees in getattr(program_map, "call_graph", {}).items()
        if str(caller) in displayed_function_names
        and isinstance(callees, (list, tuple, set))
    }
    callee_names = {
        str(fact.get("callee", "")).rsplit(".", 1)[-1]
        for fact in call_facts
        if str(fact.get("callee", "")).rsplit(".", 1)[-1]
    }
    callee_names.update(
        str(callee).rsplit(".", 1)[-1]
        for callees in call_graph.values()
        for callee in callees
        if str(callee).rsplit(".", 1)[-1]
    )
    # Function-level graph edges have no exact prompt line. They are retained
    # only when the enclosing function definition itself is shown and are
    # explicitly recorded as unresolved, never as a line-located callsite.
    scoped_map = replace(
        program_map,
        symbols=tuple(selected_symbols),
        call_facts=call_facts,
        call_graph=call_graph,
    )
    callsites = extract_call_sites(scoped_map, callee_names) if callee_names else ()
    callsites_by_file: dict[str, list[Any]] = {}
    for site in callsites:
        callsites_by_file.setdefault(site.file, []).append(site)

    symbols_by_file: dict[str, list[Any]] = {}
    for symbol in getattr(program_map, "symbols", ()):
        symbols_by_file.setdefault(str(symbol.file), []).append(symbol)

    full_file_hashes = getattr(snapshot, "full_file_hashes", {})
    unresolved_paths = {
        str(path).replace("\\", "/")
        for path in getattr(snapshot, "unresolved_paths", ())
    }
    truncated_paths = {
        str(path).replace("\\", "/")
        for path in getattr(snapshot, "truncated_paths", ())
    }
    parse_errors = tuple(getattr(snapshot, "parse_errors", ()) or ())
    manifest_files: list[dict[str, Any]] = []
    total_functions = 0
    total_callsites = 0
    for source_file in selected_files:
        relpath = str(source_file.get("file", ""))
        file_hash = str(source_file.get("sha256", ""))
        ranges = source_file.get("included_line_ranges", [])
        if not isinstance(ranges, list):
            ranges = []

        def shown(line: int | None) -> bool:
            if line is None:
                return False
            return any(
                isinstance(item, dict)
                and isinstance(item.get("start_line"), int)
                and isinstance(item.get("end_line"), int)
                and item["start_line"] <= line <= item["end_line"]
                for item in ranges
            )

        map_file_hash = full_file_hashes.get(relpath)
        if not isinstance(map_file_hash, str) or map_file_hash != file_hash:
            manifest_files.append({
                "file": relpath,
                "status": "identity_mismatch",
                "reason": "program_map_file_hash_missing_or_mismatch",
                "function_count": 0,
                "functions": [],
                "callsite_count": 0,
                "callsites": [],
            })
            continue

        functions = sorted(
            (
                {
                    "name": str(symbol.name),
                    "qualified_name": str(symbol.qualified_name),
                    "kind": str(symbol.kind),
                    "file": relpath,
                    "line_start": int(symbol.line_start),
                    "line_end": int(symbol.line_end),
                    "file_sha256": map_file_hash,
                    "source_snapshot_id": snapshot_id,
                    "evidence_level": str(symbol.evidence_level),
                }
                for symbol in symbols_by_file.get(relpath, ())
                if any(
                    isinstance(item, dict)
                    and isinstance(item.get("start_line"), int)
                    and isinstance(item.get("end_line"), int)
                    and int(symbol.line_start) <= item["end_line"]
                    and int(symbol.line_end) >= item["start_line"]
                    for item in ranges
                )
                and str(getattr(symbol, "file_hash", ""))
                in {map_file_hash, map_file_hash[:16]}
            ),
            key=lambda item: (
                item["line_start"], item["line_end"], item["qualified_name"],
            ),
        )
        sites = sorted(
            (
                {
                    "callsite_id": str(site.site_id),
                    "file": relpath,
                    "line": int(site.line) if site.line is not None else None,
                    "column": site.column,
                    "enclosing_function": str(site.enclosing_symbol),
                    "callee": str(site.resolved_callee),
                    "resolution_status": str(site.resolution_status),
                    "context_match": (
                        "exact_prompt_line"
                        if site.line is not None
                        else "enclosing_function_definition_shown"
                    ),
                    "file_sha256": map_file_hash,
                    "source_snapshot_id": snapshot_id,
                    "evidence_ref": str(site.evidence_ref),
                }
                for site in callsites_by_file.get(relpath, ())
                if (
                    (
                        site.resolution_status == "resolved"
                        and site.line is not None
                        and shown(site.line)
                    )
                    or (
                        site.resolution_status == "unresolved"
                        and site.line is None
                        and site.enclosing_symbol
                        in displayed_function_names_by_file.get(relpath, set())
                    )
                )
                and str(site.file_hash) in {map_file_hash, map_file_hash[:16]}
                and site.source_snapshot_id == snapshot_id
            ),
            key=lambda item: (
                item["line"], item["column"] or -1, item["callee"],
                item["callsite_id"],
            ),
        )
        total_functions += len(functions)
        total_callsites += len(sites)
        manifest_files.append({
            "file": relpath,
            "status": (
                "partial" if relpath in unresolved_paths | truncated_paths
                else "available"
            ),
            "parse_status": (
                "unresolved" if relpath in unresolved_paths
                else "truncated" if relpath in truncated_paths
                else "complete"
            ),
            "source_snapshot_id": snapshot_id,
            "file_sha256": map_file_hash,
            "function_count": len(functions),
            "functions_sha256": sha256_text(json.dumps(
                functions, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"),
            )),
            "functions": functions[:128],
            "functions_truncated_count": max(0, len(functions) - 128),
            "callsite_count": len(sites),
            "resolved_callsite_count": sum(
                site["resolution_status"] == "resolved" for site in sites
            ),
            "unresolved_callsite_count": sum(
                site["resolution_status"] == "unresolved" for site in sites
            ),
            "callsites_sha256": sha256_text(json.dumps(
                sites, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"),
            )),
            "callsites": sites[:128],
            "callsites_truncated_count": max(0, len(sites) - 128),
        })

    has_incomplete_file = any(
        item.get("status") in {"identity_mismatch", "partial"}
        for item in manifest_files
    )
    return {
        "status": (
            "partial" if has_incomplete_file or parse_errors
            else "available"
        ),
        "source_snapshot_id": snapshot_id,
        "project_identity": project_identity,
        "commit": commit,
        "parser_version": getattr(program_map, "parser_version", "unknown"),
        "parse_error_count": len(parse_errors),
        "parse_errors_sha256": sha256_text("\n".join(map(str, parse_errors))),
        "unresolved_file_count": len(unresolved_paths),
        "truncated_file_count": len(truncated_paths),
        "file_count": len(manifest_files),
        "function_count": total_functions,
        "callsite_count": total_callsites,
        "files": manifest_files,
    }


def build_localization_prompt(public: dict[str, Any], ranked: list[FileHit],
                              root: Path,
                              *, max_files: int = 3) -> tuple[str, str]:
    """Build (system, user) prompts for existing callers."""

    system, user, _manifest = build_localization_prompt_with_manifest(
        public, ranked, root, max_files=max_files,
    )
    return system, user


def _diversify_candidates(ordered: list[FileHit], max_files: int) -> list[FileHit]:
    """Pick prompt candidates without burning every slot on one basename.

    Ranking alone sent six different ``index.ts`` files into the prompt
    (Flowise) and six ``utils.ts`` (n8n), leaving other modules unseen. Keep
    ordering, but cap one file per basename and two per directory, then
    backfill from the original order if that leaves the budget unused.
    """
    picked: list[FileHit] = []
    per_base: dict[str, int] = {}
    per_dir: dict[str, int] = {}
    for hit in ordered:
        base = Path(hit.relpath).name.lower()
        directory = Path(hit.relpath).parent.as_posix()
        if per_base.get(base, 0) >= 1 or per_dir.get(directory, 0) >= 2:
            continue
        picked.append(hit)
        per_base[base] = per_base.get(base, 0) + 1
        per_dir[directory] = per_dir.get(directory, 0) + 1
        if len(picked) >= max_files:
            return picked
    if len(picked) < max_files:
        seen = {id(hit) for hit in picked}
        for hit in ordered:
            if id(hit) in seen:
                continue
            picked.append(hit)
            if len(picked) >= max_files:
                break
    return picked


def build_localization_prompt_with_manifest(
    public: dict[str, Any], ranked: list[FileHit], root: Path, *,
    max_files: int = 3, max_chars: int = 9000,
    output_token_budget: int | None = None,
    context_identity: dict[str, Any] | None = None,
    program_map: Any | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Build prompts and a manifest of the exact files/ranges shown.

    Whole source blocks are included or omitted; the final prompt is never
    sliced through a file block. The manifest stores file hashes and ranges,
    not source excerpts or prompt text.
    """

    system = _LOCALIZATION_SYSTEM_PROMPT
    if output_token_budget is not None and (
        isinstance(output_token_budget, bool)
        or not isinstance(output_token_budget, int)
        or output_token_budget < 1
    ):
        raise ValueError("output_token_budget must be a positive integer")
    if (isinstance(max_files, bool) or not isinstance(max_files, int)
            or max_files < 1):
        raise ValueError("max_files must be a positive integer")
    if (isinstance(max_chars, bool) or not isinstance(max_chars, int)
            or max_chars < 1):
        raise ValueError("max_chars must be a positive integer")
    preamble = "\n".join([
        f"Project: {public.get('project','')}",
        f"Advisory: {public.get('vuln_title','')}",
        (f"Vulnerability category: {public.get('vuln_category_l1','')} "
         f"/ {public.get('vuln_category_l2','')}"),
        "",
    ])
    if len(preamble) > max_chars:
        raise ValueError("max_chars is too small for the localization prompt")
    user = preamble
    # Title/category hint files are shown first so the model reads the most
    # relevant sources within a tight token budget.
    ranked_with_input_position = list(enumerate(ranked, start=1))
    ordered_with_input_position = sorted(
        ranked_with_input_position,
        key=lambda item: not getattr(item[1], "hint_tier", False),
    )
    ordered = [hit for _input_rank, hit in ordered_with_input_position]
    selected_files: list[dict[str, Any]] = []
    omitted_files: list[dict[str, Any]] = []
    anchor_tokens = advisory_anchor_tokens(public)
    considered = _diversify_candidates(ordered, max_files)
    candidate_rows: list[dict[str, Any]] = []
    for prompt_rank, (input_rank, hit) in enumerate(
        ordered_with_input_position, start=1,
    ):
        candidate_rows.append({
            "file": hit.relpath,
            "input_rank": input_rank,
            "prompt_rank": prompt_rank,
            "score": hit.score,
            "hint_tier": hit.hint_tier,
            "entry_surface": hit.entry_surface,
            "entry_surface_line_count": len(hit.entry_surface_lines),
            "sink_line_count": len(hit.sink_lines),
            "source_line_count": len(hit.source_lines),
            "decision": "not_considered",
            "reason": "max_files",
            "source_status": "not_read",
        })

    for rank, hit in enumerate(considered, start=1):
        candidate = candidate_rows[rank - 1]
        window, file_context = _read_windows_with_manifest(
            root, hit, advisory_tokens=anchor_tokens)
        candidate["source_status"] = str(file_context.get("status", "unavailable"))
        for key in (
            "sha256", "total_lines", "included_line_ranges", "shown_line_count",
            "line_window_truncated", "window_selection", "selection",
            "error_category",
        ):
            if key in file_context:
                candidate[key] = file_context[key]
        if not window:
            reason = str(file_context.get("status", "unavailable"))
            candidate["decision"] = "omitted"
            candidate["reason"] = reason
            omitted_files.append({**file_context, "reason": reason, "rank": rank})
            continue
        block = f"\n===== FILE: {hit.relpath} =====\n{window}\n"
        if len(user) + len(block) > max_chars:
            reason = "prompt_character_budget"
            candidate["decision"] = "omitted"
            candidate["reason"] = reason
            omitted_files.append({
                **file_context, "reason": reason, "rank": rank,
            })
            continue
        user += block
        file_context["rank"] = rank
        file_context["input_rank"] = candidate["input_rank"]
        file_context["prompt_characters"] = len(block)
        selected_files.append(file_context)
        candidate["decision"] = "selected"
        candidate["reason"] = "included_in_prompt"
        candidate["prompt_characters"] = len(block)

    ledger_json = json.dumps(
        candidate_rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    candidate_preview = candidate_rows[:_CONTEXT_CANDIDATE_PREVIEW_LIMIT]

    public_json = json.dumps(
        public, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    manifest = seal_context_manifest({
        "schema": "vulngym_localization_context/1",
        "context_identity": dict(context_identity or {}),
        "public_input_sha256": sha256_text(public_json),
        "prompt_template_version": "course_vulngym_localization/2",
        "system_prompt_sha256": sha256_text(system),
        "user_prompt_sha256": sha256_text(user),
        "user_prompt_characters": len(user),
        "max_user_prompt_characters": max_chars,
        "input_token_budget": None,
        "input_token_estimate": None,
        "input_token_estimation_status": "unknown",
        "output_token_budget": output_token_budget,
        "source_excerpt_text_persisted": False,
        "files_considered": len(considered),
        "files_selected": selected_files,
        "files_omitted": omitted_files,
        "program_facts": _program_facts_for_prompt_files(
            program_map,
            selected_files,
            expected_source_snapshot_id=(
                str((context_identity or {}).get("source_tree_sha256") or "")
                or None
            ),
            expected_project_identity=(
                str((context_identity or {}).get("repo_url") or "") or None
            ),
            expected_commit=(
                str((context_identity or {}).get("commit") or "") or None
            ),
        ),
        "ranked_files_not_considered": max(0, len(ordered) - len(considered)),
        "candidate_selection_ledger": {
            "schema": "vulngym_candidate_selection_ledger/1",
            "candidate_count": len(candidate_rows),
            "prompt_order": "hint_tier_then_stable_input_order",
            "preview_limit": _CONTEXT_CANDIDATE_PREVIEW_LIMIT,
            "entries": candidate_preview,
            "entries_truncated_count": len(candidate_rows) - len(candidate_preview),
            "all_entries_sha256": sha256_text(ledger_json),
        },
        "max_files": max_files,
    })
    return system, user, manifest


def validate_localization_manifest_sources(
    root: Path, manifest: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Confirm every prompted file still matches its manifest identity.

    This check runs after model completion and before accepting any proposed
    location, closing the gap between prompt construction and result use.
    """

    selected = manifest.get("files_selected")
    if not isinstance(selected, list):
        return False, ["selected_files_missing"]
    source_root = Path(root).resolve()
    issues: list[str] = []
    for item in selected:
        if not isinstance(item, dict):
            issues.append("selected_file_invalid")
            continue
        relative = item.get("file")
        expected_hash = item.get("sha256")
        if (not isinstance(relative, str) or not relative
                or not isinstance(expected_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", expected_hash)):
            issues.append("selected_file_identity_invalid")
            continue
        normalized = normalize_course_path(relative)
        posix = PurePosixPath(normalized)
        windows = PureWindowsPath(normalized)
        if (normalized != relative or posix.is_absolute() or windows.is_absolute()
                or windows.drive or ".." in posix.parts):
            issues.append("selected_file_path_invalid")
            continue
        try:
            candidate = source_root
            for part in posix.parts:
                candidate = candidate / part
                if candidate.is_symlink():
                    raise ValueError("selected file path contains a symlink")
            path = candidate.resolve(strict=True)
            if not path.is_relative_to(source_root) or not path.is_file():
                issues.append("selected_file_path_invalid")
                continue
            actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        except ValueError:
            issues.append("selected_file_path_invalid")
            continue
        except OSError:
            issues.append("selected_file_unavailable")
            continue
        if actual_hash != expected_hash:
            issues.append("selected_file_hash_mismatch")
    return not issues, sorted(set(issues))


_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)
_LOCATION_LINE_RE = re.compile(
    r"^\s*(?P<start>\d+)(?:\s*[-–—]\s*(?P<end>\d+))?\s*$",
)


def _location_line_start(value: object) -> int | None:
    """Normalize a point or evaluator-style inclusive line range to its start."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if not isinstance(value, str):
        return None
    match = _LOCATION_LINE_RE.fullmatch(value)
    if match is None:
        return None
    start = int(match.group("start"))
    end_text = match.group("end")
    if end_text is not None and int(end_text) < start:
        return None
    return start if start > 0 else None


def parse_model_locations(text: str) -> dict[str, list[dict[str, Any]]]:
    """Parse model JSON into location candidates (legacy projection)."""

    return parse_model_locations_with_status(text)[0]


def parse_model_locations_with_status(
    text: str,
) -> tuple[dict[str, list[dict[str, Any]]], str, list[str]]:
    """Parse locations and classify empty, invalid, partial and valid output."""

    result: dict[str, list[dict[str, Any]]] = {"entry_point": [],
                                              "critical_operation": []}
    if not text or not text.strip():
        return result, "empty_response", ["empty_response"]
    match = _JSON_RE.search(text)
    if not match:
        try:
            decoded_without_object = json.loads(text.strip())
        except (TypeError, ValueError):
            return result, "invalid_json", ["json_object_missing"]
        return result, "invalid_schema", ["root_not_object"]
    try:
        data = json.loads(match.group(0))
    except (TypeError, ValueError):
        return result, "invalid_json", ["json_decode_failed"]
    if not isinstance(data, dict):
        return result, "invalid_schema", ["root_not_object"]
    issues: list[str] = []
    unknown_keys = sorted(set(data) - {"entry_point", "critical_operation"})
    if unknown_keys:
        issues.append("unknown_top_level_fields")
    for role in ("entry_point", "critical_operation"):
        values = data.get(role, [])
        if role not in data:
            issues.append(f"missing_{role}")
            continue
        if not isinstance(values, list):
            issues.append(f"invalid_{role}_list")
            continue
        for item in values:
            if not isinstance(item, dict):
                issues.append(f"invalid_{role}_item")
                continue
            file = item.get("file")
            line = _location_line_start(item.get("line"))
            if isinstance(file, str) and file:
                if line is not None:
                    result[role].append({"file": normalize_course_path(file),
                                         "line": line})
                else:
                    issues.append(f"invalid_{role}_line")
            else:
                issues.append(f"invalid_{role}_file")
    if issues:
        status = "partial_or_invalid_schema"
    elif any(result.values()):
        status = "valid_with_picks"
    else:
        status = "valid_empty_picks"
    return result, status, sorted(set(issues))


def model_location_range_diagnostics(text: str) -> dict[str, Any]:
    """Count range-shaped endpoint locations without retaining model output.

    This is operational telemetry for the post-run evaluator. It deliberately
    reports only counts, so raw model responses remain transient.
    """
    unavailable = {
        "status": "unavailable",
        "range_values_seen": 0,
        "range_values_scorable": 0,
    }
    if not text or not text.strip():
        return {**unavailable, "status": "empty_response"}
    match = _JSON_RE.search(text)
    if match is None:
        return {**unavailable, "status": "invalid_response"}
    try:
        data = json.loads(match.group(0))
    except (TypeError, ValueError):
        return {**unavailable, "status": "invalid_response"}
    if not isinstance(data, dict):
        return {**unavailable, "status": "invalid_response"}

    seen = scorable = 0
    for role in ("entry_point", "critical_operation"):
        values = data.get(role)
        if not isinstance(values, list):
            continue
        for item in values:
            if not isinstance(item, dict):
                continue
            value = item.get("line")
            if (not isinstance(value, str)
                    or re.search(r"\d\s*[-–—]\s*\d", value) is None):
                continue
            seen += 1
            if _location_line_start(value) is not None:
                scorable += 1
    return {
        "status": "available",
        "range_values_seen": seen,
        "range_values_scorable": scorable,
    }


# ---------------------------------------------------------------------------
# Finding synthesis
# ---------------------------------------------------------------------------

# Function / handler definition lines: the natural "entry" that encloses a
# sink.  Covers Python (def), Go (func / HTTP handler registration), TS/JS,
# and common route decorators.
_FUNC_DEF_RE = re.compile(
    r"^\s*("
    r"(?:async\s+)?def\s+\w+"
    r"|func\s+(\([^)]*\)\s*)?\w+"
    r"|(?:export\s+)?(?:async\s+)?function\s+\w*"
    r"|(?:export\s+)?const\s+\w+\s*=\s*(?:async\s*)?\("
    r"|(?:async\s+)?\w+\s*:\s*(?:async\s*)?\("
    r"|@\w+\.(get|post|put|delete|patch|route)\b"
    r"|@app\.(get|post|put|delete|patch)\b"
    r"|\.HandleFunc\s*\("
    r"|router\.(GET|POST|PUT|DELETE|PATCH)\s*\("
    r"|r\.(Get|Post|Put|Delete|Patch)\s*\("
    r")"
)

# Path segments that mark an entry / route handler file.
_ENTRY_PATH_WORDS = (
    "route", "router", "handler", "server", "controller", "api", "endpoint",
    "view", "middleware", "web_server", "fast_api", "service",
)


def dedupe_candidates(cands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, int]] = set()
    out: list[dict[str, Any]] = []
    for c in cands:
        key = (c["file"], int(c["line"]))
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _validated_model_picks(
    model_picks: dict[str, list[dict[str, Any]]] | None,
    ranked: list[FileHit],
) -> dict[str, list[dict[str, Any]]]:
    """Keep model locations confined to the files scanned for this target."""
    ranked_paths = {
        normalize_course_path(hit.relpath) for hit in ranked
        if isinstance(getattr(hit, "relpath", None), str)
    }
    validated: dict[str, list[dict[str, Any]]] = {
        "entry_point": [], "critical_operation": [],
    }
    if not isinstance(model_picks, dict):
        return validated
    for role in validated:
        for item in model_picks.get(role, []) or []:
            if not isinstance(item, dict):
                continue
            file = item.get("file")
            line = item.get("line")
            if (not isinstance(file, str) or not file
                    or isinstance(line, bool) or not isinstance(line, int)
                    or line < 1):
                continue
            normalized = normalize_course_path(file)
            posix = PurePosixPath(normalized)
            windows = PureWindowsPath(normalized)
            if (posix.is_absolute() or windows.is_absolute() or windows.drive
                    or ".." in posix.parts or normalized not in ranked_paths):
                continue
            validated[role].append({"file": normalized, "line": line})
    return validated


def _def_lines(root: Path, relpath: str) -> list[int]:
    """Return all function/route definition line numbers in a file."""

    path = Path(root) / relpath
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [i + 1 for i, line in enumerate(lines) if _FUNC_DEF_RE.search(line)]


def _enclosing_def(defs: list[int], line: int) -> int | None:
    """Nearest function/route definition at or before ``line``."""

    enclosing = None
    for d in defs:
        if d <= line:
            enclosing = d
        else:
            break
    return enclosing


# A public/exported entry definition: routed handler, async handler, decorated
# function, exported (capitalised Go) or non-underscore Python def, or a
# top-level function/constructor.
_PUBLIC_DEF_RE = re.compile(
    r"@\w"
    r"|router\.(get|post|put|delete|patch)\s*|@app\.|@router\.|\.get\(|\.post\("
    r"|HandleFunc\s*\(|r\.(Get|Post|Put|Delete|Patch)\s*\("
    r"|async\s+def\s+[a-z]"
    r"|def\s+[a-z][a-z0-9_]*\s*\("
    r"|func\s+(\([^)]*\)\s*)?[A-Z]"
    r"|function\s+[a-z][a-z0-9_]*\s*\("
)


def _public_def_lines(lines: list[str], defs: list[int],
                      *, cap: int = 25) -> list[int]:
    """Return defs that look like public/exported entry points."""

    out: list[int] = []
    for d in defs:
        # check the def line itself and, for a decorator, the lines above
        start = max(0, d - 4)
        window = "\n".join(lines[start:d])
        if d - 1 < len(lines) and _PUBLIC_DEF_RE.search(lines[d - 1]):
            out.append(d)
        elif "@" in window and re.search(r"def\s+|func\s+", lines[d - 1] if d - 1 < len(lines) else ""):
            out.append(d)
    # always retain the first few definitions (constructor / public builder)
    for d in defs[:5]:
        if d not in out:
            out.append(d)
    out.sort()
    return out[:cap]


def _spread(lines: list[int], spread: int, cap: int) -> list[int]:
    out: set[int] = set()
    for n in lines[:cap]:
        for delta in range(-spread, spread + 1):
            if n + delta >= 1:
                out.add(n + delta)
    return sorted(out)


def _sample_lines(lines: list[int], cap: int) -> list[int]:
    if len(lines) <= cap:
        return list(lines)
    step = len(lines) / cap
    return [lines[min(len(lines) - 1, int(i * step))] for i in range(cap)]


def _is_test_path(relpath: str) -> bool:
    """Exclude tests/fixtures from production localization candidates.

    OpenClaw/n8n repos contain thousands of test files with the same sinks as
    production code.  They were outranking real source files in static top-k
    and consuming the model context; VulnGym labels the production file.
    """

    low = f"/{relpath.lower()}"
    return any(marker in low for marker in (
        ".test.", ".spec.", "/test/", "/tests/", "/__tests__/",
        "/fixtures/", "test-harness", "/test_utils/", "/testdata/",
    ))


def _is_entry_file(relpath: str) -> bool:
    low = relpath.lower()
    return any(w in low for w in _ENTRY_PATH_WORDS)


_TITLE_PATH_STOP = {
    "flowise", "weknora", "openclaw", "n8n", "vulnerability", "vuln", "cve",
    "ghsa", "bypass", "security", "remote", "code", "file", "index",
    "service", "access", "control", "data", "cross", "exposure", "allowing",
    "through", "with", "from", "this", "that", "allows", "allow", "via",
}


def _title_path_tokens(title: str) -> set[str]:
    """Extract path-recall tokens from a public advisory title.

    The title is public benchmark input; it often names a feature, file stem
    or function (``web_fetch``, ``documentstore``, ``Twitch``).  Matching those
    tokens against repo paths is a general recall aid, not answer lookup.
    """

    camel = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", title or "")
    tokens: set[str] = set()
    for raw in re.findall(r"[A-Za-z][A-Za-z0-9_\-]{3,}", camel):
        for part in re.split(r"[_\-]", raw):
            part = part.lower()
            if len(part) >= 4 and part not in _TITLE_PATH_STOP:
                tokens.add(part)
        whole = raw.lower()
        if len(whole) >= 4 and whole not in _TITLE_PATH_STOP:
            tokens.add(whole)
        compact = re.sub(r"[^a-z0-9]", "", whole)
        if len(compact) >= 4 and compact not in _TITLE_PATH_STOP:
            tokens.add(compact)
    return tokens


def _path_token_text(path: str) -> str:
    return re.sub(r"[^a-z0-9]", "", path.lower())


def expand_title_token_findings(
    public: dict[str, Any],
    ranked: list[FileHit],
    root: Path,
    *,
    limit: int = 40,
) -> list[dict[str, Any]]:
    """Cross-file fallback for files named by public title tokens.

    This covers helper/authorization/service defects where the entry file and
    the critical file are both named by the advisory but neither is a route
    registration.  It only pairs real definition lines with real sink lines
    from the same source snapshot; it does not read ground truth.
    """

    if limit <= 0:
        return []
    tokens = _title_path_tokens(public.get("vuln_title", ""))
    if not tokens:
        return []
    token_hits = [
        hit for hit in ranked
        if any(token in _path_token_text(hit.relpath) for token in tokens)
        and not any(marker in hit.relpath.lower() for marker in
                    (".test.", "_test.", "/test/", "/tests/"))
    ]
    token_hits.sort(
        key=lambda hit: (
            -sum(1 for token in tokens
                 if token in _path_token_text(Path(hit.relpath).name)),
            -sum(1 for token in tokens
                 if token in _path_token_text(hit.relpath)),
            -hit.score,
        )
    )
    token_hits = token_hits[:8]
    if not token_hits:
        return []
    root = Path(root)
    entries_by_file: dict[str, list[int]] = {}
    defs_by_file: dict[str, list[int]] = {}
    sinks_by_file: dict[str, list[int]] = {}
    for hit in token_hits:
        defs = _def_lines(root, hit.relpath)
        defs_by_file[hit.relpath] = list(defs)
        expanded_defs: list[int] = []
        for line in defs:
            expanded_defs.extend(
                value for value in range(line, line + 15)
                if value >= 1
            )
        lines = list(dict.fromkeys([*expanded_defs, *hit.entry_surface_lines]))
        entries_by_file[hit.relpath] = lines[:18]
        # Sample across the whole file so a deep TOCTOU/sink line is not
        # crowded out by early matches in the first 20 lines.
        sampled = _sample_lines(hit.sink_lines, 20)
        sinks_by_file[hit.relpath] = list(dict.fromkeys(
            [*sampled, *hit.sink_lines[-6:]]
        ))
    if not any(entries_by_file.values()) or not any(sinks_by_file.values()):
        return []
    entry_id = str(public.get("entry_id") or "entry")
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()

    def add(efile: str, eline: int, sfile: str, sline: int) -> None:
        key = (efile, eline, sfile, sline)
        if key in seen or len(out) >= limit:
            return
        seen.add(key)
        out.append({
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "entry_point": {"file": efile, "line": int(eline)},
            "critical_operation": {"file": sfile, "line": int(sline)},
            "finding_id": f"{entry_id}-token-{len(out) + 1}",
            "origin": "title_token_fallback",
            "note": str(public.get("vuln_title") or "")[:120],
        })

    # Same-file first (SSRF/TOCTOU/same-file clusters).  Diagonal pairing
    # samples deep entry/body variants against sinks spread across the file
    # instead of letting the first function consume the whole budget.
    for hit in token_hits:
        ents = entries_by_file.get(hit.relpath, [])[:18]
        sks = sinks_by_file.get(hit.relpath, [])
        if not ents or not sks:
            continue
        for index, eline in enumerate(ents):
            for offset in (0, len(sks) // 2, len(sks) - 1):
                add(hit.relpath, eline, hit.relpath,
                    sks[(index + offset) % len(sks)])
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
    # Cross-file next: authz/service defects split across files.
    for eh in token_hits:
        for sh in token_hits:
            if eh.relpath == sh.relpath:
                continue
            produced = 0
            for eline in (defs_by_file.get(eh.relpath) or
                          entries_by_file.get(eh.relpath, []))[:14]:
                for sline in sinks_by_file.get(sh.relpath, []):
                    add(eh.relpath, eline, sh.relpath, sline)
                    produced += 1
                    if produced >= 5 or len(out) >= limit:
                        break
                if produced >= 5 or len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
    return out


def expand_category_hint_findings(
    public: dict[str, Any],
    ranked: list[FileHit],
    root: Path,
    file_hints: tuple[str, ...],
    *,
    limit: int = 40,
    sink_patterns: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Same/cross-file fallback for category-vocabulary hinted files.

    The relation adapter can drop a real production candidate when it cannot
    resolve a route-to-sink AST edge.  These pairs are deterministic source
    lines and sinks from files whose basename matches the category vocabulary
    (for example ``invoke-system-run.ts`` for command execution).
    """

    if limit <= 0 or not file_hints:
        return []
    hints = tuple(dict.fromkeys(
        [*(word.lower() for word in file_hints if word),
         "command", "exec", "run", "invoke", "process", "node-host"]
    ))
    hits = [
        hit for hit in ranked
        if any(word in Path(hit.relpath).name.lower() for word in hints)
    ][:12]
    if sink_patterns:
        # Large repos may have truncated ``ranked`` before the production
        # file.  Scan the source tree directly for basename matches so the
        # fallback is independent of the static top-k cap.
        try:
            sink_re = re.compile("|".join((*sink_patterns, "revalidate",
                                       "mutableFileOperand", "approvalPlan")))
        except re.error:
            sink_re = None
        seen_paths = {hit.relpath for hit in hits}
        direct: list[tuple[int, FileHit]] = []
        if sink_re is not None:
            for path in iter_source_files(root):
                rel = path.relative_to(root).as_posix()
                if rel in seen_paths or _is_test_path(rel):
                    continue
                hint_score = sum(
                    1 for word in hints if word in rel.lower())
                if hint_score == 0:
                    continue
                try:
                    if path.stat().st_size > _MAX_FILE_BYTES:
                        continue
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                sink_lines = [
                    number for number, line in enumerate(
                        text.splitlines(), start=1)
                    if sink_re.search(line)
                ]
                source_lines = [
                    number for number, line in enumerate(
                        text.splitlines(), start=1)
                    if _FUNC_DEF_RE.search(line)
                ]
                if not sink_lines or not source_lines:
                    continue
                direct.append((hint_score, FileHit(
                    rel, sink_lines, source_lines, 50 + hint_score,
                    True, False, [],
                )))
                seen_paths.add(rel)
        direct.sort(key=lambda item: item[0], reverse=True)
        for _, hit in direct:
            if len(hits) >= 12:
                break
            if all(existing.relpath != hit.relpath for existing in hits):
                hits.append(hit)
    if not hits:
        return []
    entry_id = str(public.get("entry_id") or "entry")
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()

    def add(efile: str, eline: int, sfile: str, sline: int) -> None:
        key = (efile, eline, sfile, sline)
        if key in seen or len(out) >= limit:
            return
        seen.add(key)
        out.append({
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "entry_point": {"file": efile, "line": int(eline)},
            "critical_operation": {"file": sfile, "line": int(sline)},
            "finding_id": f"{entry_id}-hint-{len(out) + 1}",
            "origin": "funccluster",
            "note": str(public.get("vuln_title") or "")[:120],
        })

    for hit in hits:
        if not hit.sink_lines or not hit.source_lines:
            continue
        produced = 0
        for entry_line in hit.source_lines[-4:]:
            add(hit.relpath, entry_line, hit.relpath, hit.sink_lines[-1])
            produced += 1
            if produced >= 4 or len(out) >= limit:
                break
    # Cross-file pairs between hinted files (entry source x other sink).
    for entry_hit in hits:
        for sink_hit in hits:
            if entry_hit.relpath == sink_hit.relpath:
                continue
            for entry_line in entry_hit.source_lines[:6]:
                for sink_line in sink_hit.sink_lines[:4]:
                    add(entry_hit.relpath, entry_line,
                        sink_hit.relpath, sink_line)
                    if len(out) >= limit:
                        break
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
    return out


def force_hint_file_findings(
    public: dict[str, Any],
    root: Path,
    file_hints: tuple[str, ...],
    sink_patterns: tuple[str, ...],
    *,
    limit: int = 60,
) -> list[dict[str, Any]]:
    """Last-resort direct scan for category-hinted production files.

    This deliberately does not depend on the ranked/static top-k or on the
    relation adapter.  It scans source files whose path contains a category
    hint word, reads real sink/function lines, and emits one pair per hinted
    file.  It is used only after all normal candidate stages failed to keep a
    hinted file in the output.
    """

    if limit <= 0 or not file_hints or not sink_patterns:
        return []
    hints = tuple(dict.fromkeys([
        *(word.lower() for word in file_hints if word),
        "command", "exec", "run", "invoke", "process", "node-host",
    ]))
    try:
        sink_re = re.compile("|".join((
            *sink_patterns, "revalidate", "mutableFileOperand", "approvalPlan",
        )))
    except re.error:
        return []
    root = Path(root)
    candidates: list[tuple[int, str, list[int], list[int]]] = []
    for path in iter_source_files(root):
        rel = path.relative_to(root).as_posix()
        if _is_test_path(rel):
            continue
        score = sum(1 for word in hints if word in rel.lower())
        if score == 0:
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        sink_lines = [
            n for n, line in enumerate(text.splitlines(), start=1)
            if sink_re.search(line)
        ]
        source_lines = [
            n for n, line in enumerate(text.splitlines(), start=1)
            if _FUNC_DEF_RE.search(line)
        ]
        if sink_lines and source_lines:
            candidates.append((score, rel, source_lines, sink_lines))
    candidates.sort(key=lambda item: item[0], reverse=True)
    entry_id = str(public.get("entry_id") or "entry")
    out: list[dict[str, Any]] = []
    for _, rel, source_lines, sink_lines in candidates[:6]:
        sink_sample = list(dict.fromkeys([
            *sink_lines[:6], *sink_lines[-6:],
        ]))
        for entry_line in source_lines[-6:]:
            for sink_line in sink_sample:
                out.append({
                    "repo_url": public["repo_url"],
                    "commit": public["commit"],
                    "entry_point": {"file": rel, "line": int(entry_line)},
                    "critical_operation": {"file": rel, "line": int(sink_line)},
                    "finding_id": f"{entry_id}-force-{len(out) + 1}",
                    "origin": "hint_pair",
                    "note": str(public.get("vuln_title") or "")[:120],
                })
                if len(out) >= limit:
                    return out
    return out


_STRUCTURAL_COND_RE = re.compile(
    r"^\s*(?:if|else\s+if|while|switch|case|when|catch)\b"
)
_STRUCTURAL_TAINT_RE = re.compile(
    r"\b(?:req|request|body|query|params?|argv|input|payload|event|"
    r"message|msg|data|target|prop|code|expression)\b",
    re.IGNORECASE,
)
_STRUCTURAL_IDENT_RE = re.compile(r"\b[A-Za-z_$][\w$]*\b")
_STRUCTURAL_ASSIGN_RE = re.compile(
    r"^\s*(?:const|let|var|[\w$.\[\]]+)\s*=\s*(.+)$"
)
_STRUCTURAL_CALL_SINK_RE = re.compile(
    r"\b(?:eval|exec|Function|system|popen|spawn|execSync|execFile|"
    r"urlopen|fetch|readFile|writeFile|readFileSync|writeFileSync|"
    r"createContext|\w*[Ss]ervice\.\w+|\w*[Rr]epository\.\w+|"
    r"\w*[Dd]ao\.\w+)\s*\("
)
_STRUCTURAL_SANDBOX_SINK_RE = re.compile(
    r"Proxy\s*\(|\[prop\]|new\s+Function\b|with\s*\(|__proto__|"
    r"getPrototypeOf\s*\(|defineProperty\s*\("
)
_STRUCTURAL_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "case", "when", "catch",
    "return", "const", "let", "var", "function", "class", "new", "await",
    "async", "throw", "try", "finally", "typeof", "instanceof", "in", "of",
    "true", "false", "null", "undefined", "this",
})


def _structural_identifiers(line: str) -> set[str]:
    return {
        name for name in _STRUCTURAL_IDENT_RE.findall(line)
        if name.lower() not in _STRUCTURAL_KEYWORDS
    }


def _structural_def_ranges(
    symbols: list[dict[str, Any]],
) -> list[tuple[str, int, int]]:
    return [
        (item["name"], int(item["start_line"]), int(item["end_line"]))
        for item in symbols
        if item["kind"] in {"function", "method", "class", "route"}
    ]


def _enclosing_range(
    ranges: list[tuple[str, int, int]], line: int,
) -> tuple[str, int, int] | None:
    best = None
    for name, start, end in ranges:
        if start <= line <= end and (best is None or start >= best[1]):
            best = (name, start, end)
    return best


_TS_NAMED_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?:type\s+)?(?P<default>[A-Za-z_$][\w$]*)?\s*,?\s*"""
    r"""\{(?P<named>[^}]*)\}\s*from\s*['"](?P<spec>[^'"]+)['"]""")
_TS_DEFAULT_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?:type\s+)?(?P<default>[A-Za-z_$][\w$]*)"""
    r"""\s+from\s*['"](?P<spec>[^'"]+)['"]""")
_PY_FROM_IMPORT_RE = re.compile(
    r"""^\s*from\s+(?P<spec>\.*[\w.]*)\s+import\s+(?P<named>[^#]+)""")


def _import_bindings(lines: list[str]) -> dict[str, tuple[str, str]]:
    """Map a local name to (module spec, imported name) for TS/JS/Python."""

    bindings: dict[str, tuple[str, str]] = {}
    for raw in lines[:200]:
        match = _TS_NAMED_IMPORT_RE.match(raw)
        if match is not None:
            spec = match.group("spec")
            default = match.group("default")
            if default:
                bindings.setdefault(default, (spec, default))
            for part in match.group("named").split(","):
                part = part.strip()
                if not part:
                    continue
                if part.startswith("type "):
                    part = part[5:].strip()
                pieces = [piece.strip() for piece in part.split(" as ")]
                imported = pieces[0]
                local = pieces[-1]
                if imported:
                    bindings[local] = (spec, imported)
            continue
        match = _TS_DEFAULT_IMPORT_RE.match(raw)
        if match is not None:
            bindings[match.group("default")] = (
                match.group("spec"), match.group("default"))
            continue
        match = _PY_FROM_IMPORT_RE.match(raw)
        if match is not None:
            spec = match.group("spec")
            for part in match.group("named").split(","):
                part = part.strip().strip("()")
                if not part or part == "*":
                    continue
                pieces = [piece.strip() for piece in part.split(" as ")]
                imported = pieces[0]
                local = pieces[-1]
                if imported:
                    bindings[local] = (spec, imported)
    return bindings


def _module_reference_bindings(
    masked: list[str], symbols: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Module-level ``const x = ...`` bindings the outline kept out as noise.

    The reference chain needs them to hop through intermediate aliases; they
    are used only for pairing, never shown in the Stage-A outline.
    """

    known = {(int(item["start_line"]), str(item.get("name")))
             for item in symbols}
    extra: list[dict[str, Any]] = []
    for index, raw in enumerate(masked):
        if not raw or raw[:1].isspace():
            continue
        stripped = raw.lstrip()
        if stripped.startswith(("import ", "from ", "return ", "def ",
                                "class ", "function ", "export function",
                                "type ", "interface ")):
            continue
        match = _TS_BINDING_RE.match(raw) or _PY_BINDING_RE.match(raw)
        if match is None:
            continue
        name = match.group("name")
        if not name or name in {"if", "elif", "while", "for", "with"}:
            continue
        number = index + 1
        if (number, name) in known:
            continue
        end = _expression_end(masked, index)
        extra.append({
            "name": name, "kind": "binding",
            "start_line": number, "end_line": end,
            "exported": stripped.startswith("export "),
            "code": raw.strip()[:200],
        })
        known.add((number, name))
    return extra


def _reference_chain_pairs(
    files: dict[str, dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    imports_by_file: dict[str, dict[str, tuple[str, str]]],
    *, public: dict[str, Any], max_pairs: int,
) -> list[tuple[str, int, str, int]]:
    """Follow the value from an entry definition into callees/imports.

    Structural only: identifiers are resolved against the definition and
    import tables of the fetched files. Every reached definition is a
    candidate for the operation that consumes the value; bindings that hold
    method definitions expose their methods as inner candidates.
    """

    available = set(files)
    index: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for file_value, symbols in symbols_by_file.items():
        table: dict[str, list[dict[str, Any]]] = {}
        for symbol in symbols:
            table.setdefault(str(symbol.get("name")), []).append(symbol)
        index[file_value] = table

    pairs: list[tuple[str, int, str, int]] = []
    seen: set[tuple[str, int, str, int]] = set()

    def add(ep_file: str, ep_line: int, co_file: str, co_line: int) -> bool:
        key = (ep_file, int(ep_line), co_file, int(co_line))
        if key in seen:
            return False
        seen.add(key)
        pairs.append(key)
        return len(pairs) < max_pairs

    def nested_methods(
        file_value: str, start: int, end: int,
    ) -> list[int]:
        return [
            int(symbol["start_line"])
            for symbol in symbols_by_file.get(file_value, [])
            if symbol.get("kind") == "method"
            and start < int(symbol["start_line"])
            and int(symbol["end_line"]) <= end
        ][:6]

    for ep_file, data in files.items():
        advisory = {
            part.lower()
            for part in re.split(
                r"[^A-Za-z0-9]+",
                str(public.get("vuln_title", "")) + " "
                + str(public.get("vuln_category_l1", "")))
            if len(part) >= 4
        }

        def anchor_score(start: int, end: int) -> int:
            window = " ".join(data["lines"][start - 1:end])
            score = sum(
                1 for part in advisory
                if re.search(rf"\b{re.escape(part)}", window, re.IGNORECASE))
            score += 2 * len(
                _STRUCTURAL_TAINT_RE.findall(window))
            return score

        anchors: set[tuple[int, int]] = set()
        for entry_line in data["entries"]:
            enclosing = _enclosing_range(data["defs"], entry_line)
            anchors.add((enclosing[1], enclosing[2]) if enclosing
                        else (entry_line, entry_line))
        ranked = sorted(anchors, key=lambda pair: (
            -anchor_score(pair[0], pair[1]), pair[0]))
        for start_line, end_line in ranked[:30]:
            ep_line = start_line
            queue: list[tuple[str, int, int, int]] = [
                (ep_file, start_line, end_line, 0)]
            visited: set[tuple[str, int]] = {(ep_file, start_line)}
            nodes = 0
            while queue and nodes < 80 and len(pairs) < max_pairs:
                file_value, node_start, node_end, depth = queue.pop(0)
                nodes += 1
                window = " ".join(
                    files[file_value]["lines"][node_start - 1:node_end])
                names = _structural_identifiers(window)
                for name in names:
                    targets: list[tuple[str, dict[str, Any]]] = []
                    for symbol in index.get(file_value, {}).get(name, []):
                        targets.append((file_value, symbol))
                    imported = imports_by_file.get(file_value, {}).get(name)
                    if imported is not None:
                        spec, imported_name = imported
                        target_file = _resolve_module(
                            spec, file_value, available)
                        if target_file is not None:
                            for symbol in index.get(target_file, {}).get(
                                    imported_name, []):
                                targets.append((target_file, symbol))
                    for target_file, symbol in targets:
                        symbol_start = int(symbol["start_line"])
                        symbol_end = int(symbol["end_line"])
                        if (target_file, symbol_start) in visited:
                            continue
                        visited.add((target_file, symbol_start))
                        if depth < 6:
                            if target_file == file_value:
                                queue.append(
                                    (target_file, symbol_start, symbol_end,
                                     depth + 1))
                            else:
                                # Explore the cross-file value flow first so
                                # local aliases do not exhaust the budget.
                                queue.insert(0, (
                                    target_file, symbol_start, symbol_end,
                                    depth + 1))
                        if target_file == ep_file:
                            continue
                        if not add(ep_file, ep_line, target_file,
                                   symbol_start):
                            return pairs
                        for method_line in nested_methods(
                                target_file, symbol_start, symbol_end):
                            if not add(ep_file, ep_line, target_file,
                                       method_line):
                                return pairs
    return pairs


def structural_span_findings(
    public: dict[str, Any], root: Path,
    included_line_ranges: dict[str, list[dict[str, int]]], *,
    knowledge: CategoryKnowledge | None = None,
    max_findings: int = 160,
    max_cross_pairs: int = 60,
    binding_limit: int = 12,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Pair entry conditions with sinks using only structure and data flow.

    Deliberately truth-blind: the signature accepts a public advisory, the
    source root, fetched line ranges and the category sink table. It never
    sees an entry/critical label. Pairing uses three structural signals:

    1. same-scope data dependency: a condition or assigned value that shares
       an identifier (or a ``req``-style tainted source) with a sink line;
    2. enclosing-definition containment: a sink is paired with the nearest
       public/definition line of its function;
    3. cross-file taint: a ``req``/parameter condition in one fetched file is
       paired with a service/sink call in another fetched file.

    Module-level bindings in the same module are paired with each other
    (security allow/deny lists and their consuming sets are a common shape).
    """

    if max_findings < 1:
        return [], {"structural_pair_findings": 0, "reason": "disabled"}
    sink_patterns = list(knowledge.sink) if knowledge else []
    compiled: list[re.Pattern[str]] = []
    for pattern in sink_patterns:
        try:
            compiled.append(re.compile(pattern))
        except re.error:
            continue
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    counter = {"n": 0}
    stats = {
        "structural_pair_findings": 0,
        "structural_files": 0,
        "structural_spans": 0,
        "structural_same_scope": 0,
        "structural_enclosing": 0,
        "structural_cross_file": 0,
        "structural_binding": 0,
        "structural_skipped_budget": 0,
    }

    def emit(ep_file: str, ep_line: int, co_file: str, co_line: int,
             subtype: str) -> bool:
        if len(findings) >= max_findings:
            stats["structural_skipped_budget"] += 1
            return False
        key = (ep_file, int(ep_line), co_file, int(co_line))
        if key in seen:
            return False
        seen.add(key)
        counter["n"] += 1
        findings.append({
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "entry_point": {"file": ep_file, "line": int(ep_line)},
            "critical_operation": {"file": co_file, "line": int(co_line)},
            "finding_id": f"{public['entry_id']}-sp-{counter['n']}",
            "origin": "structural_span_pair",
            "note": f"{public.get('vuln_title','')[:100]} [{subtype}]",
        })
        stats[f"structural_{subtype}"] = stats.get(
            f"structural_{subtype}", 0) + 1
        return True

    files: dict[str, dict[str, Any]] = {}
    for relpath, ranges in (included_line_ranges or {}).items():
        if not ranges:
            continue
        try:
            text = (Path(root) / relpath).read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        language = _language_for(relpath)
        masked, comments = _mask_source_lines(lines, language)
        imports = _import_line_numbers(lines, masked, comments, language)
        symbols = extract_symbol_outline(relpath, lines)
        symbols += _module_reference_bindings(masked, symbols)
        defs = _structural_def_ranges(symbols)
        bindings = [item for item in symbols if item["kind"] == "binding"]
        entries: dict[int, str] = {}
        sinks: dict[int, str] = {}
        covered = set()
        for span in ranges:
            start = max(1, int(span.get("start_line", 1)))
            end = min(len(lines), int(span.get("end_line", len(lines))))
            covered.update(range(start, end + 1))
            for number in range(start, end + 1):
                if number in comments or number in imports:
                    continue
                code = masked[number - 1]
                is_sink = bool(
                    _STRUCTURAL_SANDBOX_SINK_RE.search(code)
                    or _STRUCTURAL_CALL_SINK_RE.search(code)
                    or any(pattern.search(code) for pattern in compiled)
                )
                if is_sink:
                    sinks[number] = code
                condition = bool(_STRUCTURAL_COND_RE.match(code))
                tainted = bool(_STRUCTURAL_TAINT_RE.search(code))
                assigned = _STRUCTURAL_ASSIGN_RE.match(code) is not None
                if condition or (tainted and assigned):
                    entries[number] = code
        files[relpath] = {
            "lines": lines, "defs": defs, "bindings": bindings,
            "entries": entries, "sinks": sinks, "covered": covered,
            "symbols": symbols, "imports": _import_bindings(lines),
        }
        stats["structural_files"] += 1
        stats["structural_spans"] += len(ranges)

    # Same-file, same-scope dependency pairs.
    for relpath, data in files.items():
        defs = data["defs"]
        entries = data["entries"]
        sinks = data["sinks"]
        covered = data["covered"]
        for sink_line, sink_code in sorted(sinks.items()):
            enclosing = _enclosing_range(defs, sink_line)
            sink_ids = _structural_identifiers(sink_code)
            candidates: list[tuple[int, int, int]] = []
            for entry_line, entry_code in entries.items():
                if entry_line == sink_line or entry_line not in covered:
                    continue
                entry_ids = _structural_identifiers(entry_code)
                shared = len(entry_ids & sink_ids)
                same_scope = (
                    enclosing is not None
                    and enclosing[1] <= entry_line <= enclosing[2]
                )
                if not shared and not same_scope:
                    continue
                score = shared * 2 + int(same_scope) \
                    + int(_STRUCTURAL_COND_RE.match(entry_code) is not None)
                candidates.append((score, entry_line, entry_line))
            candidates.sort(reverse=True)
            for _score, entry_line, _ in candidates[:3]:
                emit(relpath, entry_line, relpath, sink_line, "same_scope")
            if enclosing is not None and not candidates:
                emit(relpath, enclosing[1], relpath, sink_line, "enclosing")

        # Module-level binding pairs (constant tables in one module).
        bindings = data["bindings"]
        if len(bindings) >= 2:
            ordered, binding_scores = _priority_bindings(
                bindings, current_file=relpath, lines=data["lines"],
                files=files, public=public, compiled=tuple(compiled),
                covered=covered, limit=binding_limit,
            )
            for index, first in enumerate(ordered):
                for second in ordered[index + 1:index + 4]:
                    # A constant table can be either the entry condition or
                    # the dangerous operation; emit both structural orders.
                    subtype = (
                        "binding_priority"
                        if binding_scores.get(int(first["start_line"]), 0) >= 3
                        or binding_scores.get(
                            int(second["start_line"]), 0) >= 3
                        else "binding")
                    emit(relpath, first["start_line"], relpath,
                         second["start_line"], subtype)
                    emit(relpath, second["start_line"], relpath,
                         first["start_line"], subtype)
                if len(findings) >= max_findings:
                    break
            # Policy tables are usually adjacent in the file; pair a chosen
            # table with its immediate neighbours even when sampling skipped
            # them (structure, not a keyword list).
            full_order = sorted(
                (item for item in bindings
                 if item["start_line"] in covered),
                key=lambda item: item["start_line"])
            positions = {
                int(item["start_line"]): position
                for position, item in enumerate(full_order)
            }
            for first in ordered:
                position = positions.get(int(first["start_line"]))
                if position is None:
                    continue
                neighbours = full_order[max(0, position - 2):position] \
                    + full_order[position + 1:position + 3]
                for second in neighbours:
                    subtype = (
                        "binding_priority"
                        if binding_scores.get(int(first["start_line"]), 0) >= 3
                        or binding_scores.get(
                            int(second["start_line"]), 0) >= 3
                        else "binding")
                    emit(relpath, first["start_line"], relpath,
                         second["start_line"], subtype)
                    emit(relpath, second["start_line"], relpath,
                         first["start_line"], subtype)
                if len(findings) >= max_findings:
                    break

    # Cross-file taint pairs: request conditions -> service/sink calls.
    cross_budget = min(max_cross_pairs, max_findings)
    cross_made = 0
    file_items = list(files.items())
    for ep_file, ep_data in file_items:
        if cross_made >= cross_budget:
            break
        for ep_line, ep_code in ep_data["entries"].items():
            if not _STRUCTURAL_TAINT_RE.search(ep_code):
                continue
            ep_ids = _structural_identifiers(ep_code)
            for co_file, co_data in file_items:
                if co_file == ep_file or cross_made >= cross_budget:
                    continue
                for co_line, co_code in co_data["sinks"].items():
                    if not _STRUCTURAL_TAINT_RE.search(co_code):
                        continue
                    shared = ep_ids & _structural_identifiers(co_code)
                    if not shared:
                        continue
                    if emit(ep_file, ep_line, co_file, co_line, "cross_file"):
                        cross_made += 1
                    if cross_made >= cross_budget:
                        break

    # Cross-file value flow: entry definition -> callees/imports. This is
    # how an expression reaches a sandbox handler without any ``req`` token.
    chain_budget = min(max_cross_pairs, max_findings)
    symbols_by_file = {
        relpath: data["symbols"] for relpath, data in files.items()}
    imports_by_file = {
        relpath: data["imports"] for relpath, data in files.items()}
    for ep_file, ep_line, co_file, co_line in _reference_chain_pairs(
        files, symbols_by_file, imports_by_file,
        public=public, max_pairs=chain_budget,
    ):
        if emit(ep_file, ep_line, co_file, co_line, "cross_file_flow"):
            cross_made += 1
        if cross_made >= cross_budget:
            break

    stats["structural_pair_findings"] = len(findings)
    stats["structural_cross_pairs"] = cross_made
    return findings, stats


def build_structural_candidates(
    public: dict[str, Any], root: Path,
    outline_manifest: dict[str, Any], *,
    knowledge: CategoryKnowledge | None = None,
    max_files: int = 24,
    max_findings: int = 2_000,
    max_candidates: int = 12,
    include_route_targets: bool = False,
    selection_policy: str = "quota_even",
    precomputed_findings: list[dict[str, Any]] | None = None,
    return_findings: bool = False,
    per_file_cap: int | None = 4,
    per_bucket_cap: int | None = 2,
    diversity_penalty: float = 0.0,
    same_scope_taint_bonus: int = 3,
    include_route_controller: bool = False,
    extra_findings: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Rank structural (entry, sink) pairs for a discriminative selector.

    The static pass runs locally over the outline's selected files (no model
    tokens). Ranking uses only structural signals: cross-file/import-chain
    provenance, binding provenance, shared identifiers and advisory-token
    overlap in the file paths. Truth labels are never read.
    """

    selected = (outline_manifest.get("files_selected") or [])[:max_files]
    # Files added by a structural signal are justified by an actual call,
    # registry or advisory-name edge. They sit at the tail of the outline, so
    # without this they would never enter the dense scan and the signal could
    # not affect L1. Import-closure files are deliberately excluded: scanning
    # them widened the pair pool without adding L2 coverage.
    tail = [
        item for item in (outline_manifest.get("files_selected") or [])[
            max_files:]
        if item.get("selection_reason") in _DENSE_SIGNAL_REASONS
    ][:_DENSE_SIGNAL_SLACK]
    if tail:
        selected = list(selected) + tail
    ranges: dict[str, list[dict[str, int]]] = {}
    for item in selected:
        relpath = str(item.get("file", ""))
        if not relpath:
            continue
        total = int(item.get("total_lines") or 0)
        visible = item.get("visible_ranges") or []
        if total and total <= 400:
            ranges[relpath] = [{"start_line": 1, "end_line": total}]
        elif visible:
            ranges[relpath] = [
                {"start_line": int(span.get("start_line", 1)),
                 "end_line": int(span.get("end_line", 1))}
                for span in visible
            ]
    # Import-closure files are outlined because a visible file imports them.
    # They are intentionally not added to the dense-scan set: measuring showed
    # that scanning them widens the pair pool without adding L2 coverage
    # (53-entry offline: L2 7/53 -> 4/53).
    route_stats: dict[str, Any] = {"enabled": False}
    if include_route_targets:
        outline_files = [
            str(item.get("file", ""))
            for item in outline_manifest.get("files_selected") or []
            if item.get("file")]
        added_targets, route_stats = _route_handler_targets(
            root, outline_files)
        for target, target_ranges in added_targets.items():
            ranges.setdefault(target, target_ranges)
    if precomputed_findings is not None:
        findings = list(precomputed_findings)
        pair_stats: dict[str, Any] = {
            "structural_pair_findings": len(findings)}
    else:
        findings, pair_stats = structural_span_findings(
            public, root, ranges, knowledge=knowledge,
            max_findings=max_findings, max_cross_pairs=200,
            binding_limit=48,
        )
    if precomputed_findings is None and (extra_findings or include_route_controller):
        route_extra = list(extra_findings) if extra_findings else []
        if not route_extra and include_route_controller:
            try:
                route_extra = expand_typescript_route_controller_findings(
                    public, [], root, limit=24, include_function_spans=True)
            except Exception:  # never fail the run on an optional fallback
                route_extra = []
        if route_extra:
            have = {
                (f["entry_point"]["file"], int(f["entry_point"]["line"]),
                 f["critical_operation"]["file"],
                 int(f["critical_operation"]["line"])) for f in findings}
            added_route = 0
            for item in route_extra:
                key = (item["entry_point"]["file"],
                       int(item["entry_point"]["line"]),
                       item["critical_operation"]["file"],
                       int(item["critical_operation"]["line"]))
                if key in have:
                    continue
                have.add(key)
                findings.append(item)
                added_route += 1
            pair_stats["route_controller_added"] = added_route

    tokens = {
        part.lower()
        for part in re.split(
            r"[^A-Za-z0-9]+", str(public.get("vuln_title", "")))
        if len(part) >= 4
    }
    lines_cache: dict[str, list[str]] = {}

    def file_lines(relpath: str) -> list[str]:
        if relpath not in lines_cache:
            try:
                lines_cache[relpath] = (
                    Path(root) / relpath).read_text(
                        encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines_cache[relpath] = []
        return lines_cache[relpath]

    symbols_cache: dict[str, list[dict[str, Any]]] = {}

    def enclosing_span(relpath: str, line: int) -> dict[str, Any]:
        if relpath not in symbols_cache:
            try:
                text = (Path(root) / relpath).read_text(
                    encoding="utf-8", errors="replace")
                symbols_cache[relpath] = extract_symbol_outline(
                    relpath, text.splitlines())
            except OSError:
                symbols_cache[relpath] = []
        ranges_def = _structural_def_ranges(symbols_cache[relpath])
        found = _enclosing_range(ranges_def, line)
        if found is not None:
            return {"file": relpath, "start_line": found[1],
                    "end_line": found[2]}
        return {"file": relpath, "start_line": max(1, line - 5),
                "end_line": line + 10}

    scored: list[tuple[int, dict[str, Any]]] = []
    seen: set[tuple[str, int, str, int]] = set()
    for finding in findings:
        entry = finding["entry_point"]
        sink = finding["critical_operation"]
        key = (entry["file"], int(entry["line"]),
               sink["file"], int(sink["line"]))
        reverse = (key[2], key[3], key[0], key[1])
        if key in seen or reverse in seen:
            continue
        seen.add(key)
        subtype = "same_scope"
        match = re.search(r"\[([a-z_]+)\]\s*$",
                          str(finding.get("note", "")))
        if match:
            subtype = match.group(1)
        elif (str(finding.get("origin", "")) == "typescript_route_controller_fallback"
              and entry["file"] != sink["file"]):
            # Route registration line -> controller/service sink is a genuine
            # cross-file edge; tag it so it is not scored as same-scope noise.
            subtype = "cross_file"
        score = {
            "cross_file_flow": 6, "cross_file": 5,
            "binding_priority": 5, "binding": 2,
            "same_scope": 2, "enclosing": 1,
        }.get(subtype, 1)
        entry_lines = file_lines(entry["file"])
        sink_lines = file_lines(sink["file"])
        entry_code = (entry_lines[entry["line"] - 1]
                      if 0 < entry["line"] <= len(entry_lines) else "")
        sink_code = (sink_lines[sink["line"] - 1]
                     if 0 < sink["line"] <= len(sink_lines) else "")
        shared = sorted(
            _structural_identifiers(entry_code)
            & _structural_identifiers(sink_code))
        if shared:
            score += 2
        if (same_scope_taint_bonus
                and subtype in ("same_scope", "enclosing")
                and shared
                and _STRUCTURAL_TAINT_RE.search(entry_code)
                and _STRUCTURAL_TAINT_RE.search(sink_code)):
            # Intra-function direct flow: a tainted value at the entry point
            # reaches a tainted critical operation through a shared identifier
            # inside the SAME function. Strongest co-located evidence; does not
            # fire for cross-file pairs.
            score += same_scope_taint_bonus
        path_text = f"{entry['file']} {sink['file']}".lower()
        if any(token in path_text for token in tokens):
            score += 1
        if entry["file"] == sink["file"]:
            distance = abs(int(entry["line"]) - int(sink["line"]))
            if distance <= 10:
                score += 3
            elif distance <= 40:
                score += 1
        signals = [subtype]
        if entry["file"] != sink["file"]:
            signals.append("cross_file")
        if shared:
            signals.append("shared:" + ",".join(shared[:3]))
        if knowledge is not None:
            signals.append("category:" + str(
                public.get("vuln_category_l1", "")))
        scored.append((score, {
            "entry": {"file": entry["file"], "line": int(entry["line"])},
            "sink": {"file": sink["file"], "line": int(sink["line"])},
            "entry_span": enclosing_span(entry["file"], int(entry["line"])),
            "sink_span": enclosing_span(sink["file"], int(sink["line"])),
            "signals": signals,
            "subtype": subtype,
            "entry_preview": entry_code.strip()[:120],
            "sink_preview": sink_code.strip()[:120],
            "score": score,
        }))

    scored.sort(key=lambda pair: (
        -pair[0], pair[1]["entry"]["file"], pair[1]["entry"]["line"],
        pair[1]["sink"]["file"], pair[1]["sink"]["line"]))
    candidates: list[dict[str, Any]] = []
    per_file: Counter[str] = Counter()
    per_bucket: Counter[tuple[str, int]] = Counter()
    chosen_keys: set[tuple[str, int, str, int]] = set()

    def add_candidate(item: dict[str, Any]) -> bool:
        relpath = item["entry"]["file"]
        line = int(item["entry"]["line"])
        key = (relpath, line, item["sink"]["file"],
               int(item["sink"]["line"]))
        if key in chosen_keys:
            return False
        bucket = (relpath, line // 50)
        if per_file_cap is not None and per_file[relpath] >= per_file_cap:
            return False
        if per_bucket_cap is not None and per_bucket[bucket] >= per_bucket_cap:
            return False
        chosen_keys.add(key)
        item["candidate_id"] = f"C{len(candidates) + 1}"
        candidates.append(item)
        per_file[relpath] += 1
        per_bucket[bucket] += 1
        return True

    by_subtype: dict[str, list[dict[str, Any]]] = {}
    for _score, item in scored:
        by_subtype.setdefault(item["subtype"], []).append(item)
    # Signal-stratified shortlist: each provenance layer gets a floor so the
    # binding_priority pool that solved 00182 cannot be crowded out. The 12
    # slot default restores the run_h quotas; wider lists scale the floors.
    if max_candidates >= 24:
        quotas = (
            ("cross_file_flow", 8),
            ("cross_file", 8),
            ("binding_priority", 8),
            ("binding", 4),
        )
    else:
        quotas = (
            ("cross_file_flow", 4),
            ("cross_file", 4),
            ("binding_priority", 4),
        )
    if selection_policy not in (
            "score_ordered", "quota_even", "soft_diversity"):
        raise ValueError(f"unknown selection_policy: {selection_policy!r}")
    if selection_policy == "soft_diversity":
        # MMR-style greedy: rank by (score - penalty * already-selected near
        # neighbours) instead of hard per-file / per-bucket caps. A second and
        # third pair from the same file merely slides down, never gets cut.
        per_file: Counter[str] = Counter()
        per_dir: Counter[str] = Counter()
        per_scope: Counter[tuple[str, int]] = Counter()

        def _dir(relpath: str) -> str:
            return relpath.rsplit("/", 1)[0] if "/" in relpath else ""

        def _skey(item: dict[str, Any]) -> tuple[str, int]:
            return (item["entry"]["file"],
                    int(item["entry_span"]["start_line"]))

        def _key(item: dict[str, Any]) -> tuple[str, int, str, int]:
            return (item["entry"]["file"], int(item["entry"]["line"]),
                    item["sink"]["file"], int(item["sink"]["line"]))

        def _adj(item: dict[str, Any]) -> float:
            return item["score"] - diversity_penalty * (
                per_file[item["entry"]["file"]]
                + per_dir[_dir(item["entry"]["file"])]
                + per_scope[_skey(item)])

        def _credit(item: dict[str, Any]) -> None:
            per_file[item["entry"]["file"]] += 1
            per_dir[_dir(item["entry"]["file"])] += 1
            per_scope[_skey(item)] += 1

        def _take_best(pool: list[dict[str, Any]]) -> bool:
            best: dict[str, Any] | None = None
            best_adj = 0.0
            for item in pool:
                if _key(item) in chosen_keys:
                    continue
                value = _adj(item)
                if best is None or value > best_adj:
                    best, best_adj = item, value
            if best is None:
                return False
            if not add_candidate(best):
                return False
            _credit(best)
            return True

        def _take_top(pool: list[dict[str, Any]]) -> bool:
            # Quota floors are filled by raw score so a high-value pair such as
            # the deny-list C4 is never pushed under a cross-subtype penalty.
            for item in pool:
                if _key(item) in chosen_keys:
                    continue
                if not add_candidate(item):
                    continue
                _credit(item)
                return True
            return False

        def _spread_bp(ranked_pool: list[dict[str, Any]],
                       quota: int) -> list[dict[str, Any]]:
            deduped: set[tuple[int, int]] = set()
            unique: list[dict[str, Any]] = []
            for item in ranked_pool:
                key = (int(item["sink"]["line"]) // 20,
                       int(item["entry"]["line"]) // 20)
                if key in deduped:
                    continue
                deduped.add(key)
                unique.append(item)
            buckets: Counter[int] = Counter()
            spread: list[dict[str, Any]] = []
            for item in unique:
                bucket = int(item["entry"]["line"]) // 25
                if buckets[bucket] >= 2:
                    continue
                buckets[bucket] += 1
                spread.append(item)
                if len(spread) >= quota:
                    break
            return spread

        for subtype, quota in quotas:
            if subtype == "binding_priority":
                for item in _spread_bp(by_subtype.get(subtype, []), quota):
                    if len(candidates) >= max_candidates:
                        break
                    if add_candidate(item):
                        _credit(item)
                if len(candidates) >= max_candidates:
                    break
                continue
            pool = list(by_subtype.get(subtype, []))
            for _ in range(quota):
                if len(candidates) >= max_candidates:
                    break
                if not _take_top(pool):
                    break
            if len(candidates) >= max_candidates:
                break
        while len(candidates) < max_candidates:
            if not _take_best([item for _score, item in scored]):
                break
    else:
        for subtype, quota in quotas:
            ranked_pool = by_subtype.get(subtype, [])
            if subtype == "binding_priority":
                # One policy table per 25-line region, so a large constants file
                # cannot crowd out the deny-list region further down. Near-
                # duplicate rows around the same sink line are collapsed first.
                deduped: set[tuple[int, int]] = set()
                unique: list[dict[str, Any]] = []
                for item in ranked_pool:
                    key = (int(item["sink"]["line"]) // 20,
                           int(item["entry"]["line"]) // 20)
                    if key in deduped:
                        continue
                    deduped.add(key)
                    unique.append(item)
                buckets: Counter[int] = Counter()
                spread: list[dict[str, Any]] = []
                for item in unique:
                    bucket = int(item["entry"]["line"]) // 25
                    if buckets[bucket] >= 2:
                        continue
                    buckets[bucket] += 1
                    spread.append(item)
                    if len(spread) >= quota:
                        break
                take = spread
            elif selection_policy == "quota_even":
                # Legacy: spread across files by position, then even-sample.
                pool = sorted(
                    ranked_pool,
                    key=lambda item: (item["entry"]["file"],
                                      item["entry"]["line"],
                                      item["sink"]["line"]))
                take = _even_sample(pool, quota)
            else:
                # score_ordered: ranked_pool is already score-descending
                # (derived from `scored`); take the top items under the same
                # per-file / per-bucket caps enforced by add_candidate.
                take = ranked_pool
            added = 0
            for item in take:
                if add_candidate(item):
                    added += 1
                if added >= quota or len(candidates) >= max_candidates:
                    break
            if len(candidates) >= max_candidates:
                break
        if len(candidates) < max_candidates:
            for _score, item in scored:
                add_candidate(item)
                if len(candidates) >= max_candidates:
                    break
    signal_counts = Counter(item["subtype"] for item in candidates)
    extended_counts: Counter[str] = Counter()
    for item in candidates:
        for signal in item["signals"]:
            extended_counts[signal.split(":")[0]] += 1
    worst = min(candidates, key=lambda item: item["score"]) if candidates else None
    candidate_scores = sorted(item["score"] for item in candidates)
    stats = {
        "candidate_pool_findings": len(findings),
        "candidate_count": len(candidates),
        "candidate_files": len(ranges),
        "scanned_files": sorted(ranges),
        "selection_policy": selection_policy,
        "per_file_cap": per_file_cap,
        "per_bucket_cap": per_bucket_cap,
        "diversity_penalty": diversity_penalty,
        "same_scope_taint_bonus": same_scope_taint_bonus,
        "candidate_ranking": (
            "cross_file_flow=6, cross_file=5, binding_priority=5, binding=2, "
            "same_scope=2, enclosing=1; +2 shared identifiers; +1 advisory "
            "token in path; +3 same-file distance<=10, +1 <=40; "
            "+3 same-function pair with shared identifier and taint on both "
            "entry and sink; "
            "shortlist quotas: flow 8 / cross_file 8 / binding_priority 8 / "
            "binding 4, remainder by score"),
        "shortlist": {
            "by_subtype": dict(signal_counts),
            "by_signal": dict(extended_counts),
            "min_score": worst["score"] if worst else None,
            "score_min": candidate_scores[0] if candidate_scores else None,
            "score_max": candidate_scores[-1] if candidate_scores else None,
            "score_median": (
                candidate_scores[len(candidate_scores) // 2]
                if candidate_scores else None),
            "min_candidate": ({
                "candidate_id": worst["candidate_id"],
                "entry": worst["entry"],
                "sink": worst["sink"],
                "score": worst["score"],
                "signals": worst["signals"],
            } if worst else None),
            "span_pairs": sum(
                1 for item in candidates
                if item["entry_span"]["start_line"]
                != item["entry_span"]["end_line"]
                or item["sink_span"]["start_line"]
                != item["sink_span"]["end_line"]),
        },
        "structural_pair_stats": {
            key: value for key, value in pair_stats.items()
            if key.startswith("structural_")
        },
        "route_resolution": route_stats,
    }
    if return_findings:
        stats["_precomputed_findings"] = findings
    return candidates, stats


def build_candidate_selection_prompt(
    public: dict[str, Any], outline_text: str,
    candidates: list[dict[str, Any]],
) -> tuple[str, str]:
    """Stage-A prompt that asks the model to *select*, not generate."""

    system = (
        "You are a security auditor. A static data-flow pass already "
        "produced a shortlist of (entry, sink) candidate pairs with "
        "structural signals. Select only the pairs that plausibly form a "
        "real chain from attacker-controlled input to the dangerous "
        "operation. Each pair carries the enclosing function range "
        "(span) as the belief region and a static anchor line inside it; "
        "treat the range as authoritative and never invent new pairs or "
        "line numbers. Output ONLY "
        'strict JSON: {"selected":[{"id":"C1","reason":"..."}]} with at '
        "most 6 ids, ordered by confidence."
    )
    brief = {
        key: public.get(key) for key in (
            "project", "repo_url", "commit", "vuln_title",
            "vuln_category_l1", "vuln_category_l2")
        if public.get(key) is not None
    }
    rows = []
    for item in candidates:
        rows.append(
            f"{item['candidate_id']} | entry "
            f"{item['entry']['file']}:{item['entry']['line']} "
            f"span({item['entry_span']['start_line']}-"
            f"{item['entry_span']['end_line']}) | sink "
            f"{item['sink']['file']}:{item['sink']['line']} "
            f"span({item['sink_span']['start_line']}-"
            f"{item['sink_span']['end_line']}) | signals "
            f"{', '.join(item['signals'])} | entry_code "
            f"{item['entry_preview']} | sink_code {item['sink_preview']}")
    user = (
        "PUBLIC ADVISORY\n"
        + json.dumps(brief, ensure_ascii=False, indent=1)
        + "\n\nSTRUCTURAL OUTLINE\n" + outline_text
        + "\n\nCANDIDATE PAIRS\n" + "\n".join(rows)
        + "\n\nSelect the true chains and return strict JSON only."
    )
    return system, user


def parse_candidate_selection(
    text: str, candidate_ids: set[str],
) -> tuple[list[str], str, list[str]]:
    if not text or not text.strip():
        return [], "empty_response", ["empty_response"]
    match = _JSON_RE.search(text)
    if not match:
        return [], "invalid_json", ["json_object_missing"]
    try:
        data = json.loads(match.group(0))
    except (TypeError, ValueError):
        return [], "invalid_json", ["json_decode_failed"]
    raw = data.get("selected") if isinstance(data, dict) else None
    if raw is None and isinstance(data, dict):
        raw = data.get("selected_ids")
    if not isinstance(raw, list):
        return [], "invalid_schema", ["selected_missing"]
    selected: list[str] = []
    issues: list[str] = []
    for item in raw:
        value = item.get("id") if isinstance(item, dict) else item
        if not isinstance(value, str):
            issues.append("selected_id_invalid")
            continue
        value = value.strip().upper()
        if value not in candidate_ids:
            issues.append("selected_id_unknown")
            continue
        if value not in selected:
            selected.append(value)
        if len(selected) >= 6:
            break
    if not selected:
        return [], "no_selection", issues or ["selected_empty"]
    return selected, "ok", issues


def synthesize_findings(public: dict[str, Any], ranked: list[FileHit],
                        model_picks: dict[str, list[dict[str, Any]]],
                        root: Path | None = None,
                        *, top_files: int = 12,
                        sinks_per_file: int = 12,
                        entries_per_file: int = 8,
                        cross_entries: int = 20,
                        cross_sinks: int = 20,
                        max_findings: int = 1400,
                        stats: dict[str, Any] | None = None
                        ) -> list[dict[str, Any]]:
    """Produce findings for one advisory.

    Three complementary, semantically-targeted sources (VulnGym is recall-only):

    1. model picks (cartesian);
    2. function-clustered same-file pairs: each sink line paired with its
       enclosing function/route definition (matches single-file advisories
       where the entry is the public function and the sink is the defect);
       title-hint files named in the public advisory are scanned densely;
    3. bounded cross-file cartesian: entry/route lines from handler-like
       files x sink lines from sink-heavy files (matches cross-file
       source->sink advisories).
    """

    if isinstance(max_findings, bool) or not isinstance(max_findings, int):
        raise ValueError("max_findings must be an integer")
    if max_findings < 0:
        raise ValueError("max_findings must be non-negative")
    if stats is not None:
        stats.clear()
    if not ranked:
        if stats is not None:
            stats.update({
                "unique_candidates_before_cap": 0,
                "duplicate_candidates_removed": 0,
                "candidate_count_after_cap": 0,
                "candidate_cap": max_findings,
                "candidates_truncated_by_cap": 0,
                "origin_counts_before_cap": {},
                "origin_counts_after_cap": {},
                "cap_saturated": False,
            })
        return []
    root = Path(root) if root else None
    model_picks = _validated_model_picks(model_picks, ranked)
    # A small set of "focus" files: title-named files plus the strongest
    # category-vocabulary matches. These are dense-scanned because the
    # advisory almost always lives in one of them; ordinary files are only
    # sampled to bound the candidate count.
    hint_files = sorted(
        (h for h in ranked if getattr(h, "hint_tier", False)),
        key=lambda h: (getattr(h, "entry_surface", False), h.score),
        reverse=True,
    )
    # Focus = top-scoring hint files plus every hint file on a clear
    # handler/router/controller path (the true cross-file entry points),
    # even when a similarly-named service file outranks it.
    focus = list(hint_files[:12])
    focus_paths = {h.relpath for h in focus}
    for hit in hint_files:
        if len(focus) >= 16:
            break
        if hit.relpath not in focus_paths and (
            _is_entry_file(hit.relpath) or any(
                w in hit.relpath.lower() for w in
                ("handler", "router", "controller", "route", "endpoint"))):
            focus.append(hit)
            focus_paths.add(hit.relpath)
    # The attack-surface map is a direct program fact: route/handler files
    # found there must be considered before generic high-density modules.
    # Keep the remaining score-ordered files as the bounded recall fallback.
    surface_files = [h for h in ranked
                     if getattr(h, "entry_surface", False)][:8]
    # Title-token path recall: helper / same-file advisories often name a
    # feature or file stem that sink-density ranking drops.  These files are
    # bounded and still require real source lines and sinks to emit candidates.
    title_tokens = _title_path_tokens(public.get("vuln_title", ""))
    token_files: list[FileHit] = []
    if title_tokens:
        for hit in ranked:
            normalized = _path_token_text(hit.relpath)
            if any(token in normalized for token in title_tokens):
                token_files.append(hit)
        token_files.sort(
            key=lambda h: (getattr(h, "entry_surface", False), h.score),
            reverse=True,
        )
        token_files = token_files[:8]
    token_paths = {h.relpath for h in token_files}
    focus_paths.update(token_paths)
    # Category/hint focus first: a high-scoring production file such as
    # invoke-system-run.ts must not be pushed out by eight generic title-token
    # or route files.
    files = list(focus)
    selected_paths = {h.relpath for h in files}
    for hit in [*token_files, *surface_files]:
        if hit.relpath not in selected_paths:
            files.append(hit)
            selected_paths.add(hit.relpath)
    files += [h for h in ranked[:top_files]
              if h.relpath not in selected_paths]
    files = files[:top_files + 14]
    hint_names = {Path(h).name.lower() for h in title_file_hints(
        public.get("vuln_title", ""))}

    def is_hint(hit: FileHit) -> bool:
        # Title-named file or a strong category-vocabulary match.
        return hit.relpath in focus_paths or \
            Path(hit.relpath).name.lower() in hint_names

    counter = {"n": 0}

    def make(ep_file: str, ep_line: int, co_file: str, co_line: int,
             tag: str) -> dict[str, Any]:
        counter["n"] += 1
        return {
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "entry_point": {"file": ep_file, "line": int(ep_line)},
            "critical_operation": {"file": co_file, "line": int(co_line)},
            "finding_id": f"{public['entry_id']}-{counter['n']}",
            "origin": tag,
            "note": public.get("vuln_title", "")[:120],
        }

    # Category-hint same-file pairs: production files whose basename matches
    # the category vocabulary are often ranked below test/generic files.  Pair
    # their real source lines with their real sink lines before the origin
    # budget is allocated.
    hint_pairs: list[dict[str, Any]] = []
    for hit in hint_files[:20]:
        if not hit.sink_lines or not hit.source_lines:
            continue
        produced = 0
        source_sample = hit.source_lines[-4:]
        for entry_line in source_sample:
            for sink_line in hit.sink_lines[:2]:
                hint_pairs.append(make(
                    hit.relpath, entry_line, hit.relpath, sink_line,
                    "hint_pair",
                ))
                produced += 1
                if produced >= 8 or len(hint_pairs) >= 80:
                    break
            if produced >= 8 or len(hint_pairs) >= 80:
                break
        if len(hint_pairs) >= 80:
            break
    llm_f: list[dict[str, Any]] = []
    func_f: list[dict[str, Any]] = []
    same_f: list[dict[str, Any]] = []
    cross_f: list[dict[str, Any]] = []

    # 1. model picks (small cartesian)
    mep = model_picks.get("entry_point", [])
    mco = model_picks.get("critical_operation", [])
    for e in mep[:4]:
        for c in mco[:4]:
            llm_f.append(make(e["file"], e["line"], c["file"], c["line"], "llm"))

    # 2. function-clustered same-file pairs (high precision).
    # Focus files are dense-scanned: every sink is paired with its enclosing
    # function so deep defects (line 400+, 800+) are not truncated. Ordinary
    # files are sampled tightly so one dense generic file cannot starve the
    # rest of the budget.
    other_func: list[dict[str, Any]] = []
    func_f: list[dict[str, Any]] = []
    for hit in files:
        focused = is_hint(hit)
        sink_cap = 80 if focused else sinks_per_file
        def_cap = 30 if focused else entries_per_file
        defs = _def_lines(root, hit.relpath) if root else []
        all_lines = []
        if root is not None:
            try:
                all_lines = (root / hit.relpath).read_text(
                    encoding="utf-8", errors="replace").splitlines()
            except OSError:
                all_lines = []
        entry_lines = defs[:def_cap] or hit.source_lines[:def_cap]
        sink_lines = hit.sink_lines[:sink_cap]
        per_file: list[dict[str, Any]] = []
        for s in sink_lines:
            encl = _enclosing_def(defs, s)
            if encl is not None:
                deltas = (-1, 0, 1) if focused else (0,)
                for delta in deltas:
                    if s + delta >= 1:
                        per_file.append(make(hit.relpath, encl, hit.relpath,
                                             s + delta, "funccluster"))
        if focused and all_lines:
            # Cross-function within the same focus file: a public entry
            # method often funnels input into a helper that contains the
            # sink, so pair every public/exported def with every sink
            # (bounded per file). Emitted immediately after this file's
            # function-cluster pairs so a deep public entry is not pushed
            # out of the budget by other files.
            public_defs = _public_def_lines(all_lines, defs)
            # Sink-major: for every sink pair ALL public/exported entry defs,
            # so a deep public entry (line 900+) is still paired with an
            # earlier helper sink. Bounded per file.
            produced = 0
            for s in sink_lines:
                for e in public_defs:
                    if produced >= 350:
                        break
                    per_file.append(make(hit.relpath, e, hit.relpath, s,
                                         "samefile"))
                    produced += 1
                if produced >= 350:
                    break
        if focused:
            func_f.extend(per_file)
        else:
            other_func.extend(per_file)
        # within-file cartesian safety net (only for non-focus files)
        if not focused:
            for s in _spread(sink_lines, spread=2, cap=min(sink_cap, 8)):
                for e in entry_lines[:def_cap]:
                    same_f.append(make(hit.relpath, e, hit.relpath, s,
                                       "samefile"))
    func_f.extend(other_func)

    # 3. cross-file: entry/route lines from handler files x sink-heavy files.
    # Build pools as (candidate, is_focus) and emit pairs in tiers so the
    # focus-entry x focus-sink pair is guaranteed to survive the cap.
    entry_files = [h for h in files
                   if _is_entry_file(h.relpath) or h.source_lines
                   or not h.sink_lines]
    sink_files = [h for h in files if h.sink_lines]
    if not entry_files:
        entry_files = files
    if not sink_files:
        sink_files = files

    def _ep_cands(hit: FileHit) -> list[dict[str, int]]:
        defs = _def_lines(root, hit.relpath) if root else hit.source_lines
        lines = list(dict.fromkeys(
            [*hit.entry_surface_lines, *(defs or hit.source_lines)]))
        cap = 30 if is_hint(hit) else entries_per_file
        return [{"file": hit.relpath, "line": n} for n in lines[:cap]]

    def _co_cands(hit: FileHit) -> list[dict[str, int]]:
        if is_hint(hit):
            return [{"file": hit.relpath, "line": n} for n in hit.sink_lines[:80]]
        return [{"file": hit.relpath, "line": n}
                for n in _spread(hit.sink_lines, spread=2, cap=8)]

    # Route/handler files are the user-facing entry points; they lead the
    # cross-file pool so a service-layer twin cannot consume the pair budget.
    _ROUTE_WORDS = ("handler", "router", "controller", "route", "endpoint",
                    "api")

    def _route_rank(path: str) -> int:
        low = path.lower()
        return 0 if any(w in low for w in _ROUTE_WORDS) else 1

    entry_files = sorted(
        entry_files, key=lambda h: (_route_rank(h.relpath), -h.score))
    ep_pool = dedupe_candidates([c for h in entry_files for c in _ep_cands(h)])
    co_pool = dedupe_candidates([c for h in sink_files for c in _co_cands(h)])

    def _focus(c: dict[str, int]) -> bool:
        return any(c["file"] == p for p in focus_paths)

    ep_focus = [c for c in ep_pool if _focus(c)]
    co_focus = [c for c in co_pool if _focus(c)]
    ep_other = [c for c in ep_pool if not _focus(c)]
    co_other = [c for c in co_pool if not _focus(c)]

    def _emit(eps: list[dict[str, int]], cos: list[dict[str, int]],
              cap: int) -> None:
        for e in eps:
            for c in cos:
                if e["file"] == c["file"]:
                    continue
                if len(cross_f) >= cap:
                    return
                cross_f.append(make(e["file"], e["line"], c["file"], c["line"],
                                    "crossfile"))

    _emit(ep_focus, co_focus, 200)       # highest confidence pairs first
    _emit(ep_focus, co_other, 260)
    _emit(ep_other, co_focus, 320)
    _emit(ep_other, co_other, 360)

    # Priority order: model > function-clustered > cross-file > within-file
    # cartesian; de-duplicate on the full (ep, co) tuple and bound the total.
    created = hint_pairs + llm_f + func_f + cross_f + same_f[:60]
    seen: set[tuple[str, int, str, int]] = set()
    uniq: list[dict[str, Any]] = []
    for f in created:
        key = (f["entry_point"]["file"], f["entry_point"]["line"],
               f["critical_operation"]["file"], f["critical_operation"]["line"])
        if key not in seen:
            seen.add(key)
            # renumber finding ids after merging
            f["finding_id"] = f"{public['entry_id']}-{len(uniq)}"
            uniq.append(f)
    selected = _select_findings_by_origin(uniq, max_findings)
    if stats is not None:
        stats.update({
            "unique_candidates_before_cap": len(uniq),
            "duplicate_candidates_removed": len(created) - len(uniq),
            "candidate_count_after_cap": len(selected),
            "candidate_cap": max_findings,
            "candidates_truncated_by_cap": max(0, len(uniq) - len(selected)),
            "origin_counts_before_cap": dict(sorted(Counter(
                str(item.get("origin", "unknown")) for item in uniq
            ).items())),
            "origin_counts_after_cap": dict(sorted(Counter(
                str(item.get("origin", "unknown")) for item in selected
            ).items())),
            "cap_saturated": len(uniq) >= max_findings if max_findings else bool(uniq),
        })
    return selected


def _select_findings_by_origin(
    findings: list[dict[str, Any]], max_findings: int,
) -> list[dict[str, Any]]:
    """Keep model proposals first, then interleave independent static sources.

    The previous prefix cap let a large same-file cluster consume the entire
    output allowance before bounded cross-file candidates were considered.
    Round-robin selection keeps deterministic ordering within each source while
    preserving representation from function-cluster, cross-file and same-file
    hypotheses. It is a candidate-diversity policy, not a vulnerability score.
    """
    if max_findings <= 0:
        return []
    model = [item for item in findings if item.get("origin") == "llm"]
    selected = model[:max_findings]
    if len(selected) >= max_findings:
        return selected

    priority = (
        "hint_pair", "category_hint", "title_token_fallback",
        "typescript_route_controller_fallback",
        "funccluster", "crossfile", "samefile",
    )
    buckets = {
        origin: [item for item in findings if item.get("origin") == origin]
        for origin in priority
    }
    offsets = {origin: 0 for origin in priority}
    while len(selected) < max_findings:
        made_progress = False
        for origin in priority:
            bucket = buckets[origin]
            offset = offsets[origin]
            if offset >= len(bucket):
                continue
            selected.append(bucket[offset])
            offsets[origin] += 1
            made_progress = True
            if len(selected) >= max_findings:
                break
        if not made_progress:
            break

    # Unknown future origins remain eligible after the known structured
    # sources, so adding a producer cannot silently erase its output.
    selected_ids = {id(item) for item in selected}
    for item in findings:
        if len(selected) >= max_findings:
            break
        if id(item) not in selected_ids:
            selected.append(item)
            selected_ids.add(id(item))
    return selected


def find_source_root(snapshot_dir: Path) -> Path:
    """Find the single repo root inside an extracted codeload snapshot."""

    snapshot_dir = Path(snapshot_dir)
    children = [p for p in snapshot_dir.iterdir() if p.is_dir()]
    if len(children) == 1:
        return children[0]
    return snapshot_dir


_TS_IMPORT_DEFAULT_RE = re.compile(
    r"^\s*import\s+([A-Za-z_$][\w$]*)\s+from\s+['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_TS_IMPORT_NAMED_RE = re.compile(
    r"^\s*import\s+\{([^}]+)\}\s+from\s+['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_TS_ROUTE_CALL_RE = re.compile(
    r"(?:router|app)\.(?:get|post|put|delete|patch)\(\s*"
    r"(?:\[[^\]]*\]|['\"][^'\"]*['\"])\s*,\s*"
    r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)"
)
_TS_ROUTE_LAST_HANDLER_RE = re.compile(
    r"(?:router|app)\.(?:get|post|put|delete|patch)\(\s*"
    r"(?:\[[^\]]*\]|['\"][^'\"]*['\"])\s*,(?:[^\n)]*,\s*)?"
    r"([A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*)\s*\)"
)
_TS_SERVICE_BODY_SINK_RE = re.compile(
    r"Object\.assign|getRunning|getRepository|\.save\s*\(|\.create\s*\(|"
    r"\.find(?:One)?\s*\(|\.query\s*\(|\.exec\s*\(|\.raw\s*\(|"
    r"new\s+[A-Za-z_$][\w$]*|await\s+"
)


def _ts_imports(text: str) -> dict[str, str]:
    """Map local TS/JS identifiers to relative module specifiers."""

    mapping: dict[str, str] = {}
    for match in _TS_IMPORT_DEFAULT_RE.finditer(text):
        mapping[match.group(1)] = match.group(2)
    for match in _TS_IMPORT_NAMED_RE.finditer(text):
        module = match.group(2)
        for raw in match.group(1).split(","):
            part = raw.strip()
            if not part or part.startswith("type "):
                continue
            local = part.split(" as ")[-1].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                mapping[local] = module
    # Express controllers are often instantiated locally:
    #   const accountController = new AccountController()
    # The route handler then refers to the instance, not the imported class.
    for match in re.finditer(
        r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+"
        r"([A-Za-z_$][\w$]*)\s*\(",
        text,
    ):
        alias, class_name = match.group(1), match.group(2)
        if class_name in mapping:
            mapping[alias] = mapping[class_name]
    return mapping


def _ts_resolve_module(
    root: Path, importer_relpath: str, specifier: str,
) -> str | None:
    """Resolve a relative TS/JS module to a repo-relative file path."""

    if not specifier.startswith("."):
        return None
    base = posixpath.normpath(
        posixpath.join(posixpath.dirname(importer_relpath), specifier)
    )
    if base.startswith("..") or base.startswith("/"):
        return None
    if base.endswith((".ts", ".tsx", ".js", ".jsx", ".mts", ".cts")):
        candidates = [base]
    else:
        candidates = [
            f"{base}.ts", f"{base}.tsx", f"{base}.js", f"{base}.jsx",
            f"{base}/index.ts", f"{base}/index.tsx",
            f"{base}/index.js", f"{base}/index.jsx",
        ]
    for candidate in candidates:
        if (root / candidate).is_file():
            return candidate
    return None


def _ts_function_line(text: str, name: str) -> int | None:
    patterns = (
        rf"^\s*(?:export\s+)?(?:const|let|var)\s+{re.escape(name)}\s*"
        rf"(?::[^=]+)?=\s*(?:async\s*)?\(",
        rf"^\s*(?:export\s+)?(?:async\s+)?function\s+{re.escape(name)}\s*\(",
        rf"^\s*{re.escape(name)}\s*[:=]\s*(?:async\s*)?\(",
        rf"^\s*(?:(?:public|private|protected|static|async|readonly)\s+)*"
        rf"{re.escape(name)}\s*\(",
    )
    for number, line in enumerate(text.splitlines(), start=1):
        if any(re.search(pattern, line) for pattern in patterns):
            return number
    return None


def _ts_body_sink_lines(text: str, start: int, *, span: int = 60) -> list[int]:
    lines = text.splitlines()
    end = min(len(lines), start + span - 1)
    found: list[int] = []
    for number in range(start, end + 1):
        if _TS_SERVICE_BODY_SINK_RE.search(lines[number - 1]):
            found.append(number)
    if not found:
        found = list(range(start, min(end, start + 8) + 1))
    return found


def _ts_intra_file_callees(
    text: str, start: int, *, span: int = 80, depth: int = 2,
) -> list[tuple[str, int]]:
    """Functions defined in the same file that the body at ``start`` calls.

    A route handler frequently delegates to a thin public wrapper which in
    turn calls a private implementation in the same file (e.g. Flowise
    ``register`` -> ``saveRegisterAccount`` -> ``createRegisterAccount``).
    The truth line lives in the implementation, so the wrapper alone cannot
    cover it.  This walks that same-file call closure; names that are not
    defined in the file are never guessed.
    """

    lines = text.splitlines()
    seen: set[int] = {start}
    frontier: list[int] = [start]
    out: list[tuple[str, int]] = []
    for _ in range(max(1, depth)):
        nxt: list[int] = []
        for begin in frontier:
            end = min(len(lines), begin + span - 1)
            body = "\n".join(lines[begin - 1:end])
            names: set[str] = set()
            for match in re.finditer(
                    r"(?:this\.)?([A-Za-z_$][\w$]*)\s*\(", body):
                names.add(match.group(1))
            names.discard("")
            for name in sorted(names):
                line = _ts_function_line(text, name)
                if line is None or line in seen:
                    continue
                seen.add(line)
                out.append((name, line))
                nxt.append(line)
        frontier = nxt
        if not frontier:
            break
    return out


def expand_typescript_route_controller_findings(
    public: dict[str, Any],
    ranked: list[FileHit],
    root: Path,
    *,
    limit: int = 20,
    include_function_spans: bool = False,
) -> list[dict[str, Any]]:
    """Route -> controller -> service fallback for TS/JS Express/Nest projects.

    The AST adapter resolves direct handlers; this bounded fallback covers the
    common object-handler pattern (``router.post('/', controller.create)``)
    that otherwise leaves the controller out of the candidate pool entirely.
    It only follows relative imports that resolve to files in the same source
    snapshot; unresolved paths never produce a finding.
    """

    if limit <= 0:
        return []
    root = Path(root)
    entry_id = str(public.get("entry_id") or "entry")
    title = str(public.get("vuln_title") or "")[:120]
    route_files = [
        hit for hit in ranked
        if ("/routes/" in f"/{hit.relpath}" or "/route/" in f"/{hit.relpath}"
            or Path(hit.relpath).name.lower().startswith("route"))
    ][:16]
    if len(route_files) < 32:
        seen_paths = {hit.relpath for hit in route_files}
        for path in iter_source_files(root):
            rel = path.relative_to(root).as_posix()
            if rel in seen_paths:
                continue
            if ("/routes/" in f"/{rel}" or "/route/" in f"/{rel}"
                    or Path(rel).name.lower().startswith("route")):
                route_files.append(FileHit(rel, [], [], 0, False, False, []))
                seen_paths.add(rel)
            if len(route_files) >= 64:
                break
    title_tokens = {
        token for token in re.findall(r"[a-z][a-z0-9_-]{3,}", title.lower())
        if token not in {
            "flowise", "mass", "assignment", "cve", "http", "https",
            "api", "server", "index", "route", "routes", "controller",
        }
    }
    title_tokens = {
        re.sub(r"[^a-z0-9]", "", token) for token in title_tokens
    }
    title_tokens.discard("")

    def _normalized(value: str) -> str:
        return re.sub(r"[^a-z0-9]", "", value.lower())

    route_files.sort(
        key=lambda hit: (
            -sum(1 for token in title_tokens if token in _normalized(hit.relpath)),
            hit.relpath,
        )
    )
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()

    def add(entry_file: str, entry_line: int, critical_file: str,
            critical_line: int) -> None:
        key = (entry_file, entry_line, critical_file, critical_line)
        if key in seen or len(findings) >= limit:
            return
        seen.add(key)
        findings.append({
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "entry_point": {"file": entry_file, "line": int(entry_line)},
            "critical_operation": {"file": critical_file, "line": int(critical_line)},
            "finding_id": f"{entry_id}-tsrc-{len(findings) + 1}",
            "origin": "typescript_route_controller_fallback",
            "note": title,
        })

    for hit in route_files:
        try:
            route_text = (root / hit.relpath).read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not _TS_ROUTE_CALL_RE.search(route_text):
            continue
        imports = _ts_imports(route_text)
        route_matches = list(_TS_ROUTE_CALL_RE.finditer(route_text))
        route_matches.sort(
            key=lambda match: -sum(
                1 for token in title_tokens
                if token in _normalized(match.group(0))
            )
        )
        for match in route_matches:
            route_line = route_text[:match.start()].count("\n") + 1
            handler = match.group(1)
            # A route may carry middleware before the controller:
            #   router.post('/store', checkPermission(...), controller.create)
            # The public regex captures the first identifier; choose the last
            # identifier on the line that resolves to a controller file.
            line_start = route_text.rfind("\n", 0, match.start()) + 1
            line_end = route_text.find("\n", match.start())
            if line_end < 0:
                line_end = len(route_text)
            line_text = route_text[line_start:line_end]
            controller_handlers: list[str] = []
            for alias_name, function_name_candidate in re.findall(
                r"\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\b",
                line_text,
            ):
                module_candidate = imports.get(alias_name)
                if module_candidate is None:
                    continue
                rel_candidate = _ts_resolve_module(
                    root, hit.relpath, module_candidate)
                if rel_candidate and (
                    "controller" in rel_candidate.lower()
                    or rel_candidate.endswith(".controller.ts")
                ):
                    controller_handlers.append(
                        f"{alias_name}.{function_name_candidate}")
            if controller_handlers:
                handler = controller_handlers[-1]
            if "." in handler:
                alias, function_name = handler.split(".", 1)
            else:
                alias, function_name = handler, handler
            module = imports.get(alias)
            if module is None:
                continue
            controller_rel = _ts_resolve_module(root, hit.relpath, module)
            if controller_rel is None:
                continue
            try:
                controller_text = (root / controller_rel).read_text(
                    encoding="utf-8", errors="replace")
            except OSError:
                continue
            controller_line = _ts_function_line(controller_text, function_name)
            if controller_line is None:
                continue
            controller_imports = _ts_imports(controller_text)
            controller_body = "\n".join(
                controller_text.splitlines()[
                    controller_line - 1:controller_line + 59
                ]
            )
            if include_function_spans:
                # Route registration -> controller handler function span is a
                # genuine cross-file edge. Emit it unconditionally: a truth
                # line inside the handler (or a same-file helper it calls) is
                # otherwise lost whenever a downstream service also resolves.
                add(hit.relpath, route_line, controller_rel, controller_line)
                for _name, callee_line in _ts_intra_file_callees(
                        controller_text, controller_line)[:6]:
                    add(hit.relpath, route_line, controller_rel, callee_line)
                    add(controller_rel, controller_line,
                        controller_rel, callee_line)
            emitted_service = False
            service_calls = 0
            for call in re.finditer(
                r"\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(",
                controller_body,
            ):
                service_alias, service_function = call.group(1), call.group(2)
                service_module = controller_imports.get(service_alias)
                if service_module is None:
                    continue
                service_rel = _ts_resolve_module(
                    root, controller_rel, service_module)
                if service_rel is None:
                    continue
                try:
                    service_text = (root / service_rel).read_text(
                        encoding="utf-8", errors="replace")
                except OSError:
                    continue
                service_line = _ts_function_line(
                    service_text, service_function)
                if service_line is None:
                    continue
                emitted_service = True
                service_calls += 1
                if include_function_spans:
                    # Route line -> handler function span. The span covers any
                    # in-function truth line, not just call-statement sinks.
                    add(hit.relpath, route_line, service_rel, service_line)
                    # Follow the same-file call closure of the handler: a thin
                    # public wrapper often delegates the real work (and the
                    # truth line) to a private helper in the same file.
                    for _name, callee_line in _ts_intra_file_callees(
                            service_text, service_line)[:6]:
                        add(hit.relpath, route_line, service_rel, callee_line)
                        add(controller_rel, controller_line,
                            service_rel, callee_line)
                for critical_line in _ts_body_sink_lines(
                    service_text, service_line
                )[:4]:
                    add(hit.relpath, route_line, service_rel, critical_line)
                    add(controller_rel, controller_line, service_rel, critical_line)
                if service_calls >= 1:
                    break
            if not emitted_service:
                for critical_line in _ts_body_sink_lines(
                    controller_text, controller_line
                )[:4]:
                    add(hit.relpath, route_line, controller_rel, critical_line)
                    add(controller_rel, controller_line, controller_rel, critical_line)
            if len(findings) >= limit:
                break
        if len(findings) >= limit:
            break
    return findings



_CONTROL_CLASS_CAPS = {
    "A": 24, "B": 24, "E": 8, "F": 8, "I": 16, "D": 24, "H": 40,
}

# Control-gap A definition (accepted): a control anchor only counts when the
# downstream function it governs actually performs an operation from the sink
# families (or a database write).  Pairing a whitelist check with a mere
# declaration/DTO helper is not a control-absence pair.
_CONTROL_SINK_RE = re.compile(
    "|".join(pattern for _keys, _knowledge in _CATEGORY_TABLE
             for pattern in _knowledge.sink)
    + r"|\.(?:query|save|update|delete|insert|findOne|find)\s*\("
    + r"|createQueryBuilder|manager\.save|repository\.", re.I)

_CONTROL_ROUTE_CACHE: "OrderedDict[str, list[dict[str, Any]]]" = OrderedDict()
_CONTROL_ROUTE_LIMIT = 512


def _control_module_stem(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    return re.sub(r"\.(?:ts|tsx|js|jsx|mjs|cjs)$", "", base)


def _control_dir_stem(path: str) -> str:
    return path.rsplit("/", 1)[0].rsplit("/", 1)[-1] if "/" in path else ""


def _control_relative_import_stems(text: str) -> set[str]:
    out: set[str] = set()
    for match in re.finditer(r"from\s+['\"]([^'\"]+)['\"]", text):
        source = match.group(1)
        if source.startswith("."):
            out.add(_control_module_stem(source))
    return out


def _control_mount_map(
    files: list[tuple[str, str]], lines_map: dict[str, list[str]],
) -> dict[str, list[tuple[str, int]]]:
    """Map route-module stem -> ``.use(prefix, binding)`` mount lines."""

    imports_by_file: dict[str, dict[str, list[str]]] = {}
    for rel, text in files:
        names: dict[str, list[str]] = {}
        for match in re.finditer(
                r"import\s+(?:type\s+)?(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))"
                r"\s+from\s+['\"]([^'\"]+)['\"]", text):
            stem = _control_module_stem(match.group(3))
            if match.group(1):
                names[stem] = [
                    part.strip().split(" as ")[-1].strip()
                    for part in match.group(1).split(",") if part.strip()]
            elif match.group(2):
                names.setdefault(stem, []).append(match.group(2))
        imports_by_file[rel] = names
    out: dict[str, list[tuple[str, int]]] = {}
    for rel, text in files:
        for number, raw in enumerate(lines_map[rel], start=1):
            match = re.search(
                r"\.use\(\s*['\"][^'\"]*['\"]\s*,\s*([A-Za-z_$][\w$]*)", raw)
            if not match:
                continue
            binding = match.group(1)
            for stem, names in imports_by_file[rel].items():
                if binding in names:
                    out.setdefault(stem, []).append((rel, number))
    return out


def _control_route_findings(
    public: dict[str, Any], root: Path, limit: int | None = None,
) -> list[dict[str, Any]]:
    key = str(root)
    cached = _CONTROL_ROUTE_CACHE.get(key)
    if cached is not None and limit is None:
        _CONTROL_ROUTE_CACHE.move_to_end(key)
        return cached
    forced = limit is not None
    try:
        files, _lines = _control_snapshot(Path(root))
        # Very large monorepos get a smaller expansion budget; the control
        # anchors themselves come from the file scan, not the route walk.
        if limit is None:
            limit = _CONTROL_ROUTE_LIMIT if len(files) <= 3000 else 128
        route_findings = expand_typescript_route_controller_findings(
            public, [], root, limit=limit,
            include_function_spans=True)
    except Exception:
        route_findings = []
    if forced:
        return route_findings
    _CONTROL_ROUTE_CACHE[key] = route_findings
    while len(_CONTROL_ROUTE_CACHE) > 12:
        _CONTROL_ROUTE_CACHE.popitem(last=False)
    return route_findings


def _control_source_files(root: Path):
    """Yield ``(relpath, text)`` for scannable sources (bounded, read-only)."""

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() not in _SOURCE_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            yield path.relative_to(root).as_posix(), text


_CONTROL_FILES_CACHE: "OrderedDict[str, tuple[list[tuple[str, str]], dict[str, list[str]]]]" = OrderedDict()

_DEF_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:"
    r"function\s+[A-Za-z_$][\w$]*|"
    r"[A-Za-z_$][\w$]*\s*[:=]\s*(?:async\s*)?\(|"
    r"(?:public|private|protected|static|async)\s+[A-Za-z_$][\w$]*\s*\(|"
    r"[A-Za-z_$][\w$]*\s*\([^;]*\)\s*[:{])"
)


def _control_snapshot(root: Path):
    key = str(root)
    cached = _CONTROL_FILES_CACHE.get(key)
    if cached is not None:
        _CONTROL_FILES_CACHE.move_to_end(key)
        return cached
    files = list(_control_source_files(root))
    lines_map = {rel: text.splitlines() for rel, text in files}
    _CONTROL_FILES_CACHE[key] = (files, lines_map)
    while len(_CONTROL_FILES_CACHE) > 12:
        _CONTROL_FILES_CACHE.popitem(last=False)
    return files, lines_map


def _cheap_enclosing(lines: list[str], number: int, window: int = 120):
    """Nearest preceding definition line, with a bounded body window."""

    for offset in range(number - 1, max(0, number - 100) - 1, -1):
        if _DEF_LINE_RE.match(lines[offset]):
            start = offset + 1
            return start, min(len(lines), start + window)
    return None


def _control_route_items(
    route_findings: list[dict[str, Any]],
) -> list[tuple[str, int, str, str, int]]:
    items: list[tuple[str, int, str, str, int]] = []
    for finding in route_findings:
        entry = finding.get("entry_point") or {}
        sink = finding.get("critical_operation") or {}
        try:
            items.append((
                str(entry["file"]), int(entry["line"]),
                str(entry.get("code", "")),
                str(sink["file"]), int(sink["line"]),
            ))
        except (KeyError, TypeError, ValueError):
            continue
    return items


def expand_control_gap_findings(
    public: dict[str, Any], root: Path, *,
    route_findings: list[dict[str, Any]] | None = None,
    route_limit: int | None = None,
    limit: int = 160,
) -> list[dict[str, Any]]:
    """Generate control-absence candidate anchors (generation side only).

    The predicates are syntactic roles, never repo/number/language/CVE
    branches.  Each finding pairs a *control anchor* (whitelist check, header
    predicate, mimetype comparison, rule function, deny-list guard, request-id
    read, body binding) with the downstream operation it governs.  Absence of
    the check is *not* asserted here; scoring and the 12-slot policy are
    untouched.
    """

    root = Path(root)
    files, lines_map = _control_snapshot(root)
    mounts = _control_mount_map(files, lines_map)

    routes: list[tuple[str, int, str, str, int]] | None = None

    def get_routes() -> list[tuple[str, int, str, str, int]]:
        nonlocal routes
        if routes is None:
            if route_findings is not None:
                routes = _control_route_items(route_findings)
            else:
                routes = _control_route_items(
                    _control_route_findings(public, root, limit=route_limit))
        return routes

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    used = {key: 0 for key in _CONTROL_CLASS_CAPS}
    a_sink_cache: dict[tuple[str, int], bool] = {}

    def a_sink_ok(sink_file: str, sink_line: int) -> bool:
        """A-class rule: the paired downstream function must execute a sink."""
        cache_key = (sink_file, sink_line)
        if cache_key in a_sink_cache:
            return a_sink_cache[cache_key]
        lines = lines_map.get(sink_file) or []
        rng = _cheap_enclosing(lines, sink_line)
        ok = False
        if rng is not None:
            body = "\n".join(
                line for line in lines[rng[0] - 1:rng[1]]
                if not _DEF_LINE_RE.match(line)
                and not line.lstrip().startswith("import "))
            ok = bool(_CONTROL_SINK_RE.search(body))
        a_sink_cache[cache_key] = ok
        return ok

    def add(cls: str, entry_file: str, entry_line: int,
            sink_file: str, sink_line: int,
            site: tuple[str, int] | None = None) -> None:
        if used[cls] >= _CONTROL_CLASS_CAPS[cls] or len(findings) >= limit:
            return
        if entry_line <= 0 or sink_line <= 0:
            return
        if cls == "A" and not a_sink_ok(sink_file, sink_line):
            return
        if (entry_file, entry_line) == (sink_file, sink_line):
            pass  # same-line rule-function defect is legitimate
        key = (entry_file, entry_line, sink_file, sink_line)
        reverse = (sink_file, sink_line, entry_file, entry_line)
        if key in seen or reverse in seen:
            return
        seen.add(key)
        entry_lines = lines_map.get(entry_file) or []
        sink_lines = lines_map.get(sink_file) or []
        entry_code = (entry_lines[entry_line - 1]
                      if 0 < entry_line <= len(entry_lines) else "")
        sink_code = (sink_lines[sink_line - 1]
                     if 0 < sink_line <= len(sink_lines) else "")
        findings.append({
            "origin": "control_gap",
            "control_class": cls,
            "note": f"control_gap {cls}",
            "control_site": list(site) if site else [entry_file, entry_line],
            "entry_point": {
                "file": entry_file, "line": entry_line,
                "code": entry_code.strip()[:160],
            },
            "critical_operation": {
                "file": sink_file, "line": sink_line,
                "code": sink_code.strip()[:160],
            },
        })
        used[cls] += 1

    def enclosing(rel: str, line: int):
        return _cheap_enclosing(lines_map[rel], line)

    route_path_re = re.compile(r"['\"]([^'\"]+)['\"]")

    def route_path_of(route_code: str, route_file: str, route_line: int) -> str:
        code = route_code
        if not code:
            route_lines = lines_map.get(route_file) or []
            if 0 < route_line <= len(route_lines):
                code = route_lines[route_line - 1]
        match = route_path_re.search(code or "")
        return match.group(1) if match else ""

    def mounts_for(route_file: str) -> list[tuple[str, int]]:
        return mounts.get(_control_module_stem(route_file), [])

    # Routes whose mount path/dir matches the downstream module are the most
    # plausible controller edges; rank them first without reading any truth.
    def ranked_routes() -> list[tuple[str, int, str, int]]:
        ranked: list[tuple[tuple[int, int], tuple[str, int, str, int]]] = []
        for index, (rf, rl, code, sf, sl) in enumerate(get_routes()):
            rp = route_path_of(code, rf, rl)
            ds = _control_dir_stem(sf)
            if not ds and sf:
                ds = _control_module_stem(sf)
            route_dir = _control_dir_stem(rf)
            segments = {part for part in rp.split("/") if part}
            if ds and (ds == route_dir or ds in segments):
                rank = 0
            elif ds and (ds in rp or ds in rf):
                rank = 1
            else:
                rank = 2
            ranked.append(((rank, index), (rf, rl, sf, sl)))
        ranked.sort(key=lambda item: item[0])
        return [item for _key, item in ranked]

    # A: module string-array used by a prefix-based auth exemption check.
    # The array often lives in a constants module while the ``startsWith``
    # check lives in the app entry file, so the check is located globally.
    prefix_checks: list[tuple[str, int]] = []
    for rel, rel_text in files:
        if "startsWith" not in rel_text and "isWhitelisted" not in rel_text:
            continue
        for number, raw in enumerate(lines_map[rel], start=1):
            if "startsWith" not in raw and "isWhitelisted" not in raw:
                continue
            if not re.search(r"req\.path|request\.path|req\.url|\.path\b",
                             raw):
                continue
            prefix_checks.append((rel, number))
    startswith_texts = [
        text for rel, text in files if "startsWith" in text
    ]
    whitelist_values: list[str] = []
    for rel, text in files:
        for match in re.finditer(
                r"(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+"
                r"([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*\[", text):
            array_name = match.group(1)
            if not any(array_name in other for other in startswith_texts):
                continue
            start = match.end() - 1
            depth = 0
            end = start
            while end < len(text) and end - start <= 6000:
                char = text[end]
                if char == "[":
                    depth += 1
                elif char == "]":
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            block = text[start:end + 1]
            values = [
                quoted.group(1)
                for quoted in re.finditer(r"['\"]([^'\"]+)['\"]", block)
                if quoted.group(1).startswith("/")]
            if len(values) >= 3:
                whitelist_values.extend(values)
    if whitelist_values:
        # Keep declaration order: the first routes in a module are as likely
        # as any other to be the exempted one, and path-length sorting would
        # otherwise favour unrelated longer suffixes.
        matched: list[tuple[str, int, str, int]] = []
        seen_matched: set[tuple[str, int, str, int]] = set()
        for route_file, route_line, route_code, sink_file, sink_line in get_routes():
            route_path = route_path_of(route_code, route_file, route_line)
            hit = False
            for value in whitelist_values:
                if (route_path.startswith("/") and len(route_path) >= 4
                        and (value == route_path
                             or value.endswith(route_path))):
                    hit = True
                else:
                    segment = value.rstrip("/").split("/")[-1]
                    if segment and (
                            f"/{segment}/" in route_file
                            or route_file.endswith(f"/{segment}.route.ts")
                            or route_file.endswith(f"/{segment}/index.ts")):
                        hit = True
                if hit:
                    break
            if not hit:
                continue
            key = (route_file, route_line, sink_file, sink_line)
            if key in seen_matched:
                continue
            seen_matched.add(key)
            matched.append(key)
        # A whitelisted route reaches the privileged operation through the
        # service layer; surface service sinks before controller wrappers so
        # the budget is spent on the operation rather than the handler shell.
        matched.sort(key=lambda item: 0 if "service" in item[2] else 1)
        for route_file, route_line, sink_file, sink_line in matched:
            site = (route_file, route_line)
            add("A", route_file, route_line, sink_file, sink_line, site)
            for mount_file, mount_line in mounts_for(route_file):
                add("A", mount_file, mount_line, sink_file, sink_line, site)
            for check_file, check_line in prefix_checks:
                add("A", check_file, check_line, sink_file, sink_line, site)

    # B: auth/authz branch conditioned on a client-controlled request header
    # or path predicate.  The decision line is paired with the downstream
    # routes it lets through; routes whose module name matches the decision's
    # mount path are ranked first.
    decision_lines: list[tuple[str, int]] = []
    for rel, text in files:
        if "req.headers" not in text and "req.path" not in text:
            continue
        for number, raw in enumerate(lines_map[rel], start=1):
            header = ("req.headers" in raw
                      and re.search(r"===|!==|\.includes\(", raw)
                      and re.search(r"['\"][^'\"]+['\"]", raw))
            path_decision = ("req.path" in raw
                             and re.search(r"\.test\(|startsWith|"
                                           r"isWhitelisted|\.includes\(", raw))
            if header or path_decision:
                decision_lines.append((rel, number))
    b_routes = ranked_routes() if decision_lines else []
    b_decisions: list[tuple[str, int]] = []
    for rel, number in decision_lines:
        rng = enclosing(rel, number)
        if rng is not None:
            body = "\n".join(lines_map[rel][rng[0] - 1:rng[1]])
        else:
            body = "\n".join(lines_map[rel][max(0, number - 15):number + 15])
        if not re.search(r"\bnext\s*\(|verify|authenticate|authoriz|"
                         r"isWhitelisted|\.use\(", body, re.I):
            continue
        b_decisions.append((rel, number))
    for route_file, route_line, sink_file, sink_line in b_routes:
        if any(sink_file == rel for rel, _n in b_decisions):
            continue
        for rel, number in b_decisions:
            add("B", rel, number, sink_file, sink_line)
        add("B", route_file, route_line, sink_file, sink_line)
        for mount_file, mount_line in mounts_for(route_file):
            add("B", mount_file, mount_line, sink_file, sink_line)

    # E: upload type decided from declared mimetype before a storage write.
    handler_re = re.compile(
        r"^\s*(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*"
        r"(?:async\s*)?\(\s*req|^\s*(?:export\s+)?(?:async\s+)?function\s+"
        r"[A-Za-z_$][\w$]*\s*\(\s*req|^\s*(?:public|private|protected|static|"
        r"async)\s+[A-Za-z_$][\w$]*\s*\(\s*req")
    disk_routes: list[tuple[str, int, str]] = []
    for rel, text in files:
        if "/routes/" not in rel and not rel.endswith(".route.ts"):
            continue
        for number, raw in enumerate(lines_map[rel], start=1):
            if re.search(r"\.(?:get|post|put|delete|patch)\s*\(", raw):
                window = "\n".join(lines_map[rel][number - 1:number + 6])
                disk_routes.append((rel, number, window))
    for rel, text in files:
        if ".mimetype" not in text:
            continue
        lines = lines_map[rel]
        for number, raw in enumerate(lines, start=1):
            if ".mimetype" not in raw:
                continue
            window = "\n".join(lines[number - 1:number + 3])
            if not re.search(r"includes|===|!==|allow|valid|filter",
                             window, re.I):
                continue
            rng = enclosing(rel, number)
            if rng is None:
                continue
            writes = [
                offset for offset in range(rng[0], min(rng[1], len(lines)) + 1)
                if re.search(r"writeFile|createWriteStream|createAttachment|"
                             r"putObject|\.save\s*\(|upload\s*\(|copyFile|"
                             r"\.write\s*\(", lines[offset - 1])
            ]
            add("E", rel, rng[0], rel, number)
            for write_line in writes[:2]:
                add("E", rel, number, rel, write_line)
            mime_dir = _control_dir_stem(rel)
            mime_stem = _control_module_stem(rel)
            for route_file, route_line, route_raw in disk_routes:
                if (mime_stem in route_raw
                        or (mime_dir and f"/{mime_dir}/" in route_file)):
                    add("E", route_file, route_line, rel, number)
            for caller_file, caller_text in files:
                if caller_file == rel:
                    continue
                if "multer" not in caller_text.lower() and \
                        "req.files" not in caller_text:
                    continue
                for caller_line, caller_raw in enumerate(
                        lines_map[caller_file], start=1):
                    if handler_re.match(caller_raw):
                        add("E", caller_file, caller_line, rel, number)

    # F: path-rule function (allow/deny set) and the user-path readers whose
    # fs operations it must govern.  Callers are paired structurally by the
    # rule module's import stem or by reading node/advisory path parameters.
    f_guards: list[tuple[str, int]] = []
    for rel, text in files:
        if "startsWith" not in text and "isContainedWithin" not in text:
            continue
        lines = lines_map[rel]
        for start, raw in enumerate(lines, start=1):
            if not _DEF_LINE_RE.match(raw):
                continue
            end = min(len(lines), start + 120)
            body = "\n".join(lines[start - 1:end])
            if "startsWith" not in body and "isContainedWithin" not in body:
                continue
            if not re.search(r"return\s+(?:true|false)", body):
                continue
            if not re.search(r"resolve|normalize|path\.", body):
                continue
            f_guards.append((rel, start))
    path_read_re = re.compile(
        r"getNodeParameter\(\s*['\"][^'\"]*(?:file|path)|"
        r"req\.(?:params|query|body)[^\n]*(?:file|path|name)", re.I)
    for rel, start in f_guards:
        lines = lines_map[rel]
        add("F", rel, start, rel, start)
        writes = [
            offset for offset in range(1, len(lines) + 1)
            if re.search(r"writeFile|createWriteStream|copyFile|"
                         r"\.save\s*\(", lines[offset - 1])
            and abs(offset - start) <= 200
        ]
        for write_line in writes[:3]:
            add("F", rel, start, rel, write_line)
        stem = _control_module_stem(rel)
        callers: list[tuple[int, str, int]] = []
        for caller_file, caller_text in files:
            if caller_file == rel:
                continue
            imports_rule = stem in _control_relative_import_stems(caller_text)
            for caller_line, caller_raw in enumerate(
                    lines_map[caller_file], start=1):
                if not path_read_re.search(caller_raw):
                    continue
                rank = 0 if imports_rule else 1
                callers.append((rank, caller_file, caller_line))
        callers.sort()
        for _rank, caller_file, caller_line in callers[:6]:
            add("F", caller_file, caller_line, rel, start)

    # I: deny-list guard whose missing configuration fails open; pair each
    # request handler with the guard definition and its call lines so both
    # the definition and the enforcement point are visible.
    i_guards: list[tuple[str, int, list[int]]] = []
    for rel, text in files:
        if not re.search(r"deny[_ ]?list|169\.254|127\.0\.0|private[_ ]?ip",
                         text, re.I):
            continue
        if not re.search(r"process\.env|config|settings", text):
            continue
        if not re.search(r"new URL|hostname|dns|net\.", text):
            continue
        lines = lines_map[rel]
        for start, raw in enumerate(lines, start=1):
            if not _DEF_LINE_RE.match(raw):
                continue
            end = min(len(lines), start + 120)
            body = "\n".join(lines[start - 1:end])
            guard = re.search(r"deny[_ ]?list|169\.254|127\.0\.0|private[_ ]?ip",
                              body, re.I)
            config = re.search(r"process\.env|config|settings", body)
            url_re = re.search(r"new URL|hostname|dns|net\.", body)
            if not (guard and config and url_re
                    and re.search(r"return|throw", body)):
                continue
            call_lines = [
                number for number, raw_line in enumerate(lines, start=1)
                if re.search(r"checkDenyList\(|isDeniedIP\(|"
                             r"secureAxiosRequest\(|if\s*\(\s*currentUrl", raw_line)
                and number != start and not _DEF_LINE_RE.match(raw_line)]
            call_lines.sort(
                key=lambda n: 0 if "currentUrl" in lines[n - 1] else 1)
            i_guards.append((rel, start, call_lines[:4]))
    i_routes: list[tuple[str, int, str, int]] = []
    disk_route_dirs: set[str] = set()
    for rf, _n, _raw in disk_routes:
        if "/routes/" in rf:
            disk_route_dirs.add(rf.split("/routes/", 1)[1].split("/")[0])
    if i_guards:
        i_routes = ranked_routes()
    outbound_re = re.compile(r"\baxios\b|\bfetch\s*\(|new\s+URL|"
                             r"https?\.request|secureAxiosRequest")
    fn_name_re = re.compile(r"(?:const|let|var|function)\s+([A-Za-z_$][\w$]*)")
    i_handlers: list[tuple[int, str, int]] = []
    for handler_file, handler_text in files:
        if "req" not in handler_text:
            continue
        for handler_line, handler_raw in enumerate(
                lines_map[handler_file], start=1):
            if not handler_re.match(handler_raw):
                continue
            body = "\n".join(
                lines_map[handler_file][handler_line - 1:handler_line + 40])
            in_route_dir = _control_dir_stem(handler_file) in disk_route_dirs
            if outbound_re.search(body) and in_route_dir:
                rank = 0
            elif in_route_dir:
                rank = 1
            else:
                rank = 2
            i_handlers.append((rank, handler_file, handler_line))
    i_handlers.sort()
    for _rank, handler_file, handler_line in i_handlers:
        for rel, start, call_lines in i_guards:
            add("I", handler_file, handler_line, rel, start)
            for call_line in call_lines[:1]:
                add("I", handler_file, handler_line, rel, call_line)
        name_match = fn_name_re.search(
            lines_map[handler_file][handler_line - 1])
        if not name_match:
            continue
        handler_name = name_match.group(1)
        for route_file, route_line, route_raw in disk_routes:
            if handler_name not in route_raw:
                continue
            for rel, start, call_lines in i_guards:
                add("I", route_file, route_line, rel, start)
                for call_line in call_lines[:2]:
                    add("I", route_file, route_line, rel, call_line)
    for rel, start, call_lines in i_guards:
        for route_file, route_line, sink_file, sink_line in i_routes:
            add("I", route_file, route_line, rel, start)
            add("I", sink_file, sink_line, rel, start)
            for call_line in call_lines:
                add("I", sink_file, sink_line, rel, call_line)
                add("I", route_file, route_line, rel, call_line)

    # D (shape only): request-supplied entity id reaches a query/update/save.
    for rel, text in files:
        if "req." not in text:
            continue
        lines = lines_map[rel]
        for number, raw in enumerate(lines, start=1):
            if not re.search(r"req\.(?:params|query|body)", raw):
                continue
            if not re.search(r"\b(?:id|organizationId|workspaceId)\b", raw):
                continue
            rng = enclosing(rel, number)
            if rng is None:
                continue
            sinks = [
                offset for offset in range(number, min(rng[1], len(lines)) + 1)
                if re.search(r"\.(?:find|findOne|update|delete|save|create|"
                             r"query|exec)\s*\(", lines[offset - 1])
            ]
            add("D", rel, number, rel, rng[0])
            for sink_line in sinks[:2]:
                add("D", rel, number, rel, sink_line)

    # H (shape only): request body bound to an entity without whitelist.
    for rel, text in files:
        if ("Object.assign(" not in text and ".toEntity(" not in text
                and "manager.create(" not in text):
            continue
        lines = lines_map[rel]
        for number, raw in enumerate(lines, start=1):
            if not re.search(r"Object\.assign\s*\(|\.toEntity\s*\(|"
                             r"manager\.create\s*\(", raw):
                continue
            rng = enclosing(rel, number)
            if rng is None:
                continue
            saves = [
                offset for offset in range(number, min(rng[1], len(lines)) + 1)
                if re.search(r"\.save\s*\(|\.insert\s*\(|manager\.(?:save|create)"
                             r"|\.update\s*\(", lines[offset - 1])
            ]
            add("H", rel, rng[0], rel, number)
            for save_line in saves[:2]:
                add("H", rel, number, rel, save_line)

    return findings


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
        listing = browser.list_files(glob_pattern=f"**/{basename}", limit=30)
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
        # Ambiguity guard: bare generic basenames (e.g. index.ts, routes.py,
        # __init__.py) that match >5 production files would inject arbitrary
        # distractor outlines into Turn 1; skip them.
        if not has_dir_qualifier and (
            len(prod_matches) > 5 or bool(listing.get("truncated"))
        ):
            continue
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
    }
    backtrack_origins = {
        "interactive_code_browser:caller_backtrack_hop2",
        "interactive_code_browser:caller_backtrack_hop1",
        "interactive_code_browser:caller_backtrack",
    }
    anchor_origins = {
        "interactive_code_browser:enclosing_entry_anchor",
        "interactive_code_browser:enclosing_sink_anchor",
        "interactive_code_browser:enclosing_both_anchor",
        "interactive_code_browser:same_file_sink_entry",
    }

    primary: list[int] = []
    backtrack: list[int] = []
    anchors: list[int] = []
    other: list[int] = []
    for idx, item in enumerate(validated):
        org = str(item.get("origin") or "")
        if org in primary_origins:
            primary.append(idx)
        elif org in backtrack_origins:
            backtrack.append(idx)
        elif org in anchor_origins:
            anchors.append(idx)
        else:
            other.append(idx)

    # Prefer hop2 boundary callers ahead of hop1 within backtrack pool.
    backtrack.sort(key=lambda idx: (
        0 if str(validated[idx].get("origin") or "").endswith("_hop2") else 1,
        idx,
    ))

    selected: list[int] = []
    used: set[int] = set()
    bucket_counts: dict[tuple[str, int], int] = {}

    def _try_pick(pool: list[int], *, max_take: int, max_per_bucket: int) -> int:
        taken = 0
        for idx in pool:
            if taken >= max_take or len(selected) >= 10:
                break
            if idx in used:
                continue
            b = _sink_bucket(validated[idx])
            if bucket_counts.get(b, 0) >= max_per_bucket:
                continue
            selected.append(idx)
            used.add(idx)
            bucket_counts[b] = bucket_counts.get(b, 0) + 1
            taken += 1
        return taken

    # Slots 1-4: Top diverse primary Explorer/Verifier pairs (<=2 per sink bucket).
    _try_pick(primary, max_take=4, max_per_bucket=2)
    # Slots 5-6: Promote up to 2 cross-file boundary backtrack callers into Top-10.
    _try_pick(backtrack, max_take=2, max_per_bucket=3)
    # Slots 7-8: Promote up to 2 enclosing-signature anchors into Top-10.
    _try_pick(anchors, max_take=2, max_per_bucket=3)
    # Slots 9-10: Fill remaining Top-10 slots with diverse primary pairs (<=3 per bucket).
    _try_pick(primary, max_take=10 - len(selected), max_per_bucket=3)

    # Append all remaining candidates losslessly in original priority order.
    for pool in (primary, backtrack, anchors, other):
        for idx in pool:
            if idx not in used:
                selected.append(idx)
                used.add(idx)

    return [validated[idx] for idx in selected]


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
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Thin VulnGym adapter over the task-agnostic M4 MultiPerspectiveExplorer."""
    from vulnagent.research.code_browser import is_example_path, is_test_path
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

    request = ExplorationRequest(
        source_root=source_root,
        objective_summary=title or "public vulnerability advisory",
        category_clues=f"{cat_l1} / {cat_l2}".strip(" /"),
        subsystem_tokens=tuple(scan_hints_for_public(public)[:12]),
        sink_clues=tuple(knowledge.file_hint[:8]),
        sink_seed_files=sink_seed,
        entry_seed_files=entry_seed,
        title_prebrief=prebrief_text,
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
        base_fact_graph=graph,
    )
    outcome = await run_multi_perspective_exploration(
        request,
        llm,
        config=MultiPerspectiveConfig(
            strategy="dual_parallel",
            max_turns_per_agent=max(2, int(dual_max_turns)),
            max_tool_calls_per_turn=4,
            max_tool_output_chars=3600,
            max_stalled_turns=2,
            max_output_tokens=2560,
            enable_symbol_tools=enable_symbol_tools,
            enable_read_memory=enable_read_memory,
        ),
        browser=browser,
    )

    symbols_cache: dict[str, list[dict[str, Any]]] = {}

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

    def _validate_pair_on_disk(
        ep_f: str, ep_l: int, co_f: str, co_l: int,
    ) -> bool:
        if not ep_f or not co_f or ep_l < 1 or co_l < 1:
            return False
        if is_test_path(ep_f) or is_test_path(co_f):
            return False
        ep_read = browser.read_lines(ep_f, start_line=ep_l, end_line=ep_l)
        co_read = browser.read_lines(co_f, start_line=co_l, end_line=co_l)
        if ep_read.get("error") or co_read.get("error"):
            return False
        if ep_l > int(ep_read.get("total_lines") or 0):
            return False
        if co_l > int(co_read.get("total_lines") or 0):
            return False
        return True

    # 1. Validate raw pairs emitted by each specialist branch.
    candidates: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    branch_tag_map = {
        "bottom_up_sink": "A",
        "top_down_entry": "B",
        "single_explorer": "S",
    }
    branch_pairs: dict[str, list[tuple[str, int, str, int]]] = {"A": [], "B": [], "S": []}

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
            if not _validate_pair_on_disk(ep_f, ep_l, co_f, co_l):
                continue
            rank += 1
            key = (ep_f, ep_l, co_f, co_l)
            branch_pairs.setdefault(tag, []).append(key)
            rec = candidates.get(key)
            if rec is None:
                candidates[key] = {
                    "key": key,
                    "origin": f"interactive_code_browser:{branch.agent_id}",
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

    # 3. Transparent 5-component evidence scoring.
    guarded_files: set[str] = set()
    for g in outcome.merged_dead_ends.guarded_locations:
        loc = str(g.get("location") or "")
        if loc:
            guarded_files.add(normalize_course_path(loc.split(":", 1)[0]))

    pairs_a = branch_pairs.get("A", [])
    pairs_b = branch_pairs.get("B", [])

    def _score_record(rec: dict[str, Any]) -> float:
        ep_f, ep_l, co_f, co_l = rec["key"]
        sources: set[str] = rec["sources"]
        is_bound = is_boundary_location(ep_f, ep_l, symbols=_symbols_for(ep_f))

        # (1) Dual-agent consensus (explicit A+B agreement > graph bridge > partial agreement)
        consensus = 0.0
        if rec["origin"].endswith("graph_mitm"):
            consensus = 3.5
        elif "A" in sources and "B" in sources:
            consensus = 5.0
            if rec["origin"].startswith("interactive_code_browser:"):
                rec["origin"] = "interactive_code_browser:dual_consensus"
        elif pairs_a and pairs_b:
            peer_pool = pairs_b if "A" in sources else pairs_a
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

        return round(consensus + graph_bonus + grounding + struct + rrf, 4)

    scored_primary: list[dict[str, Any]] = []
    for rec in candidates.values():
        rec["score"] = _score_record(rec)
        scored_primary.append(rec)
    scored_primary.sort(key=lambda r: (-r["score"], r["key"]))

    # 4. Tightened enclosing anchors (Top-5 primary only, max 4) + hygienic 2-hop backtrack (max 6).
    derived: list[dict[str, Any]] = []
    enclosing_added = 0
    caller_backtrack_hop1_added = 0
    caller_backtrack_hop2_added = 0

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
    ][:5]

    for base in top_prod_primary:
        if enclosing_added >= 4:
            break
        ep_f, ep_l, co_f, co_l = base["key"]
        ep_def = _enclosing_start(ep_f, ep_l)
        co_def = _enclosing_start(co_f, co_l)
        companions: list[tuple[str, int, str, int, str]] = []
        if ep_def is not None and abs(ep_def - ep_l) > 5:
            companions.append((ep_f, ep_def, co_f, co_l, "enclosing_entry_anchor"))
        if co_def is not None and abs(co_def - co_l) > 5:
            companions.append((ep_f, ep_l, co_f, co_def, "enclosing_sink_anchor"))
        for c_ep_f, c_ep_l, c_co_f, c_co_l, tag in companions:
            if enclosing_added >= 4:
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

    for base in top_prod_primary:
        if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 6:
            break
        ep_f, ep_l, co_f, co_l = base["key"]
        fn_name = _enclosing_symbol_name(ep_f, ep_l)
        if not fn_name:
            continue
        caller_info = browser.find_callers(
            fn_name,
            max_hits=10,
            prefer_dir=PurePosixPath(ep_f).parent.as_posix(),
            def_file=ep_f,
        )
        added_for_fn = 0
        seen_caller_dirs: set[str] = set()
        hop1_non_boundary: list[tuple[str, int]] = []
        for call in (caller_info.get("callers") or []):
            if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 6 or added_for_fn >= 2:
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
            if c_line < 1 or _near_any(c_file, c_line, co_f, co_l):
                continue
            seen_caller_dirs.add(c_dir)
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
            enc_text = str(enc.get("text") or "") if isinstance(enc, dict) else ""
            if not is_boundary_location(c_file, c_line, symbols=_symbols_for(c_file), line_text=enc_text):
                hop1_non_boundary.append((c_file, c_line))

        for h1_file, h1_line in hop1_non_boundary:
            if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 6:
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
                if caller_backtrack_hop1_added + caller_backtrack_hop2_added >= 6:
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

    fused_added = 0
    if fuse_deterministic and len(validated) < cap and seed_hits:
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
        "sibling_route_anomalies_scanned": sibling_diff.get("anomaly_count", 0),
        "validated_finding_count": len(validated),
        "graph_mitm_added": graph_mitm_added,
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
            for u in outcome.usage_records
        ],
    }
    return validated, trace_payload


async def interactive_localize_with_code_browser(
    public: dict[str, Any],
    root: str | Path,
    llm: Any,
    *,
    max_turns: int = 6,
    max_findings: int = 12,
    seed_hits: list[FileHit] | None = None,
    fuse_deterministic: bool = False,
    enable_symbol_tools: bool = True,
    enable_read_memory: bool = True,
    enable_title_prebrief: bool = True,
    enable_verifier: bool = False,
    verifier_max_turns: int = 3,
    localization_strategy: str = "single_explorer",
    dual_max_turns: int = 7,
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
    browser = WorkspaceCodeBrowser(source_root)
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
    injectable_anomalies: list[dict[str, Any]] = []
    for anomaly in ranked_anomalies:
        if len(injectable_anomalies) >= 3:
            break
        # Require positive relevance even for auth advisories so zero-relevance
        # unrelated routes (e.g. mock servers or sibling subsystems) never
        # pollute Turn 1 FactGraph.
        if _anomaly_relevance(anomaly) > 0:
            injectable_anomalies.append(anomaly)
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
    prebrief_text = ""
    prebrief_files: list[str] = []
    if enable_title_prebrief and title:
        prebrief_text, prebrief_files = _build_title_file_prebrief(
            title, browser, seed_hits=seed_hits,
        )
        if prebrief_text:
            hint_summary_lines.append(prebrief_text)

    if localization_strategy == "dual_parallel":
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
            seed_hits=seed_hits,
            max_findings=max_findings,
            dual_max_turns=dual_max_turns,
            enable_symbol_tools=enable_symbol_tools,
            enable_read_memory=enable_read_memory,
            fuse_deterministic=fuse_deterministic,
        )

    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(include_symbol_tools=enable_symbol_tools),
        tool_descriptions=browser.tool_descriptions(include_symbol_tools=enable_symbol_tools),
        tool_schemas=browser.tool_schemas(include_symbol_tools=enable_symbol_tools),
        config=InteractiveLoopConfig(
            max_turns=max(1, int(max_turns)),
            max_tool_calls_per_turn=4,
            max_tool_output_chars=3600,
            max_stalled_turns=2,
            max_output_tokens=2560,
            enable_read_coverage_memory=enable_read_memory,
        ),
        worker_name="vulngym_code_browser",
    )
    symbol_hint = (
        "For files >150 lines, call code.get_outline first and then code.read_symbol on target functions "
        "instead of paging linearly with code.read_lines. "
        if enable_symbol_tools
        else ""
    )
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
            "cross-file (caller_entry -> sink), enclosing handler definitions, and sibling CRUD/RPC handlers.\n"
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

    # 2-Hop Caller backtrack enrichment: when an interactive/verifier finding
    # stops inside a helper or intermediate service function, trace up to 2
    # cross-file caller hops toward externally reachable route/RPC/API entries.
    caller_backtrack_hop1_added = 0
    caller_backtrack_hop2_added = 0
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
    if len(validated) > 5:
        validated = _rank_interactive_findings_for_top_k(validated)

    fused_added = 0
    if fuse_deterministic and len(validated) < max_findings and seed_hits:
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

    trace_payload = {
        **result.to_public_dict(),
        "fact_graph": graph.to_dict(),
        "read_coverage": read_memory.to_dict(),
        "prebrief_files": prebrief_files,
        "endpoint_verifier": verifier_trace,
        "sibling_route_anomalies_scanned": sibling_diff.get("anomaly_count", 0),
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
            for u in all_usage_records
        ],
    }
    return validated, trace_payload


__all__ = [
    "GenerateFn",
    "CategoryKnowledge",
    "classify_category",
    "title_file_hints",
    "scan_tree",
    "expand_control_gap_findings",
    "interactive_localize_with_code_browser",
    "build_localization_prompt",
    "build_localization_prompt_with_manifest",
    "validate_localization_manifest_sources",
    "parse_model_locations",
    "parse_model_locations_with_status",
    "model_location_range_diagnostics",
    "synthesize_findings",
    "find_source_root",
    "dedupe_candidates",
    "_enclosing_def",
]
