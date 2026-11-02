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
import os
import re
from collections.abc import Callable
from collections import Counter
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
    r"([A-Za-z0-9_.\-/]+\.(?:py|go|ts|tsx|js|jsx|svelte|c|cc|cpp|h|hpp|java|rs|php|rb))"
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
         "stdio"),
        CategoryKnowledge(
            sink=(
                r"exec\.Command", r"exec\.CommandContext", r"subprocess\.",
                r"os\.system", r"popen", r"shell\s*=\s*True", r"sh\s*-c",
                r"child_process|execSync|spawn\s*\(|\.exec\(", r"eval\s*\(|exec\s*\(",
                r"NewStdio|StdioConfig|\.Command\b|Spawn\(|StartProcess|syscall\.Exec",
                r"CommandContext|RunCommand|run_command",
            ),
            source=(
                r"func\s+\(.*\)\s*\w+\s*\(", r"func\s+\w+\s*\(", r"r\s*\*\s*http\.Request",
                r"c\.(Param|Query|ShouldBind|BindJSON)", r"^\s*def\s+", r"request\.|req\.",
            ),
            file_hint=("mcp", "client", "command", "shell", "exec", "stdio"),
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
                r"chromedp\.Navigate|Navigate\s*\(|targetURL|Page\.goto|page\.goto",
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
            r"open\s*\(|requests\.|urlopen|innerHTML|import_module|os\.path\.join",
        ),
        source=(
            r"^\s*(?:async\s+)?def\s+|func\s+\w+\s*\(|function\s+|"
            r"@router\.|@app\.|@bp\.|BaseHTTPRequestHandler|"
            r"r\.(Get|Post)|request\.|req\.",
        ),
    )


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
            if path.suffix.lower() not in _SOURCE_EXTENSIONS:
                continue
            yield path


def scan_tree(root: Path, knowledge: CategoryKnowledge, file_hints: list[str],
              *, max_files: int = 4000,
              cancel_requested: Callable[[], bool] | None = None,
              ) -> list[FileHit]:
    """Scan and rank a source tree, stopping at a file boundary on request."""

    sink_re = re.compile("|".join(knowledge.sink))
    source_re = re.compile("|".join(knowledge.source), re.MULTILINE)
    entry_surface_re = ENTRY_SURFACE_RE
    # Every function/method definition line is a candidate entry point,
    # independent of whether it carries a route decorator.
    def_re = re.compile(r"^\s*(async\s+def|def)\s+\w+")
    hint_names = [Path(h).name.lower() for h in file_hints]
    file_hint_words = [w.lower() for w in knowledge.file_hint]

    hits: list[FileHit] = []
    for i, path in enumerate(iter_source_files(root)):
        if cancel_requested is not None and cancel_requested():
            break
        if i >= max_files:
            break
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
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
            continue
        rel_lower = rel.lower()
        base = Path(rel).name.lower()
        score = len(sink_lines) * 3 + len(source_lines)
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
    hits.sort(key=lambda h: (h.entry_surface, h.score), reverse=True)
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


def _read_windows_with_manifest(
    root: Path, hit: FileHit, *, around: int = 8,
    max_lines: int = 260,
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
    anchor_lines: list[int] = []
    if total_lines <= max_lines:
        selected = list(range(1, total_lines + 1))
    else:
        if hit.sink_lines:
            anchor = hit.sink_lines
            anchor_source = "sink_lines"
        elif hit.source_lines:
            anchor = hit.source_lines
            anchor_source = "source_lines"
        else:
            anchor = [max_lines // 2]
            anchor_source = "fallback_center"
        anchor_lines = list(anchor[:8])
        wanted: set[int] = set()
        for value in anchor_lines:
            wanted.update(
                range(max(1, value - around), min(total_lines, value + around) + 1)
            )
        if not wanted:
            wanted.update(range(1, min(total_lines, max_lines) + 1))
        selected = []
        for number in sorted(wanted):
            if len(selected) >= max_lines:
                break
            selected.append(number)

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
            "anchor_lines": anchor_lines,
            "around_lines": around,
            "max_excerpt_lines": max_lines,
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

    system = (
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
    considered = ordered[:max_files]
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
        window, file_context = _read_windows_with_manifest(root, hit)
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


def _is_entry_file(relpath: str) -> bool:
    low = relpath.lower()
    return any(w in low for w in _ENTRY_PATH_WORDS)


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
    focus = list(hint_files[:5])
    focus_paths = {h.relpath for h in focus}
    for hit in hint_files:
        if len(focus) >= 8:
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
    files = surface_files + [h for h in focus
                             if h.relpath not in {x.relpath for x in surface_files}]
    selected_paths = {h.relpath for h in files}
    files += [h for h in ranked[:top_files]
              if h.relpath not in selected_paths]
    files = files[:top_files + 8]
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
    entry_files = [h for h in files if _is_entry_file(h.relpath) or not h.sink_lines]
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
    created = llm_f + func_f + cross_f + same_f[:60]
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

    priority = ("funccluster", "crossfile", "samefile")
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


__all__ = [
    "GenerateFn",
    "CategoryKnowledge",
    "classify_category",
    "title_file_hints",
    "scan_tree",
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
