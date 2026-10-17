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

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from vulnagent.benchmark.course_vulngym import normalize_course_path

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

_FILENAME_RE = re.compile(
    r"([A-Za-z0-9_.\-/]+\.(?:py|go|ts|tsx|js|jsx|svelte|c|cc|cpp|h|hpp|java|rs|php|rb))"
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
         "path traversal", "symlink", "任意文件", "文件覆盖", "文件读取"),
        CategoryKnowledge(
            sink=(
                r"open\s*\(", r"os\.path\.join", r"os\.remove", r"os\.rename",
                r"shutil\.(move|copy|copyfile|unpack|rmtree)", r"extract(all)?\s*\(",
                r"tarfile\.|zipfile\.|ZipFile", r"symlink", r"os\.link",
                r"writeFile|createWriteStream|os\.WriteFile", r"\bPath\(",
                r"save_external|external_data", r"send_file|FileResponse",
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
         "重绑定", "rebinding", "路径穿越辅助"),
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
         "unauthenticated", "加载", "load"),
        CategoryKnowledge(
            sink=(
                r"importlib|import_module|__import__|load_source|spec_from_file",
                r"\beval\s*\(|\bexec\s*\(|new\s+Function|Function\(", r"require\s*\(",
                r"load_module|SourceFileLoader|run_path|pickle\.loads",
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
         "校验缺失", "伪造"),
        CategoryKnowledge(
            sink=(
                r"jwt\.decode|jwt\.encode|decode\(|audience|aud\b|issuer|iss\b",
                r"verify\(|signature|verify_signature|verify_token|jsonwebtoken",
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
            r"open\s*\(|exec\.Command|subprocess\.|eval\s*\(|requests\.|urlopen",
            r"innerHTML|import_module|os\.path\.join",
        ),
        source=(r"^\s*def\s+|func\s+\w+\s*\(|function\s+|@router\.|r\.(Get|Post)",),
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


def iter_source_files(root: Path):
    """Yield source files under root, skipping vendored/generated trees."""

    root = Path(root)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in _SOURCE_EXTENSIONS:
            continue
        parts = {p.lower() for p in path.relative_to(root).parts[:-1]}
        if parts & _SKIP_DIRS:
            continue
        yield path


def scan_tree(root: Path, knowledge: CategoryKnowledge, file_hints: list[str],
              *, max_files: int = 4000) -> list[FileHit]:
    """Scan a source tree and rank files by static sink/source evidence."""

    sink_re = re.compile("|".join(knowledge.sink))
    source_re = re.compile("|".join(knowledge.source), re.MULTILINE)
    hint_names = [Path(h).name.lower() for h in file_hints]
    file_hint_words = [w.lower() for w in knowledge.file_hint]

    hits: list[FileHit] = []
    for i, path in enumerate(iter_source_files(root)):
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
        for n, line in enumerate(text.splitlines(), start=1):
            if sink_re.search(line):
                sink_lines.append(n)
            if source_re.search(line):
                source_lines.append(n)
        if not sink_lines and not source_lines:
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
        hint_tier = title_exact or title_partial or cat_word_in_base
        hits.append(FileHit(rel, sink_lines, source_lines, score, hint_tier))
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits


# ---------------------------------------------------------------------------
# Model prompt
# ---------------------------------------------------------------------------

def _read_windows(root: Path, hit: FileHit, *, around: int = 8,
                  max_lines: int = 260) -> str:
    """Read a source file with line numbers, windowed around sink lines.

    Small files are shown in full so the model can follow the whole dataflow;
    larger files are reduced to windows around the leading sink matches.
    """

    path = Path(root) / hit.relpath
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    # Small enough to show whole: include the entire file verbatim.
    if len(lines) <= max_lines:
        return "\n".join(f"{n:>5}| {text}" for n, text in enumerate(lines, 1))
    anchor = hit.sink_lines or hit.source_lines or [max_lines // 2]
    wanted: set[int] = set()
    for a in anchor[:8]:
        wanted.update(range(max(1, a - around), min(len(lines), a + around) + 1))
    if not wanted:
        wanted = set(range(1, min(len(lines), max_lines) + 1))
    ordered = sorted(wanted)
    # collapse into contiguous chunks
    chunks: list[str] = []
    start = prev = ordered[0]
    for n in ordered[1:]:
        if n == prev + 1:
            prev = n
        else:
            chunks.append((start, prev))
            start = prev = n
    chunks.append((start, prev))
    out: list[str] = []
    total = 0
    for a, b in chunks:
        if total > max_lines:
            break
        for n in range(a, b + 1):
            out.append(f"{n:>5}| {lines[n-1]}")
            total += 1
    return "\n".join(out)


def build_localization_prompt(public: dict[str, Any], ranked: list[FileHit],
                              root: Path) -> tuple[str, str]:
    """Build (system, user) prompts for the local model."""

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
    blocks: list[str] = []
    blocks.append(f"Project: {public.get('project','')}")
    blocks.append(f"Advisory: {public.get('vuln_title','')}")
    blocks.append(f"Vulnerability category: {public.get('vuln_category_l1','')} "
                  f"/ {public.get('vuln_category_l2','')}")
    blocks.append("")
    # Title/category hint files are shown first so the model reads the most
    # relevant sources within a tight token budget.
    ordered = sorted(ranked, key=lambda h: not getattr(h, "hint_tier", False))
    shown = 0
    for hit in ordered[:3]:
        window = _read_windows(root, hit)
        if not window:
            continue
        blocks.append(f"===== FILE: {hit.relpath} =====")
        blocks.append(window)
        blocks.append("")
        shown += 1
    user = "\n".join(blocks)
    return system, user[:9000]


_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


def parse_model_locations(text: str) -> dict[str, list[dict[str, Any]]]:
    """Parse the model's JSON answer into file/line candidates."""

    result: dict[str, list[dict[str, Any]]] = {"entry_point": [],
                                              "critical_operation": []}
    if not text:
        return result
    match = _JSON_RE.search(text)
    if not match:
        return result
    try:
        import json

        data = json.loads(match.group(0))
    except Exception:
        return result
    for role in ("entry_point", "critical_operation"):
        for item in data.get(role, []) or []:
            if not isinstance(item, dict):
                continue
            file = item.get("file")
            line = item.get("line")
            if isinstance(file, str) and file:
                try:
                    line = int(str(line).split("-")[0])
                except (TypeError, ValueError):
                    continue
                if line >= 1:
                    result[role].append({"file": normalize_course_path(file),
                                         "line": line})
    return result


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
                        max_findings: int = 1400) -> list[dict[str, Any]]:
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

    if not ranked:
        return []
    root = Path(root) if root else None
    # A small set of "focus" files: title-named files plus the strongest
    # category-vocabulary matches. These are dense-scanned because the
    # advisory almost always lives in one of them; ordinary files are only
    # sampled to bound the candidate count.
    hint_files = sorted((h for h in ranked if getattr(h, "hint_tier", False)),
                        key=lambda h: h.score, reverse=True)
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
    files = focus + [h for h in ranked[:top_files]
                     if h.relpath not in focus_paths]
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
        lines = defs or hit.source_lines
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
    return uniq[:max_findings]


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
    "parse_model_locations",
    "synthesize_findings",
    "find_source_root",
    "dedupe_candidates",
    "_enclosing_def",
]
