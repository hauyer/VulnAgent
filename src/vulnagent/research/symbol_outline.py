"""Language-generic source symbol outline and enclosing-scope extraction.

Provides deterministic, zero-I/O symbol table extraction across Python,
TypeScript/JavaScript, Go, Java, C/C++, Rust, Ruby, PHP, and YAML workflows.
Shared by :class:`vulnagent.research.code_browser.WorkspaceCodeBrowser`,
formal agents, CyberGym whitebox seed synthesis, and VulnGym localization.

Design invariants:
- No repository-, product-, or advisory-specific logic.
- Imports and comment-only blocks are excluded from symbol definitions.
- Route decorators (e.g. ``@router.post``, ``@Get``, ``@RequestMapping``) are
  linked to their decorated handler's body span so enclosing-scope lookups work
  whether a line points to the decorator or inside the handler body.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

_LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "python",
    ".rb": "ruby",
    ".php": "php",
    ".go": "go",
    ".java": "java",
    ".ts": "ts",
    ".tsx": "ts",
    ".js": "ts",
    ".jsx": "ts",
    ".mjs": "ts",
    ".cjs": "ts",
    ".svelte": "ts",
    ".vue": "ts",
    ".c": "c",
    ".cc": "c",
    ".cpp": "c",
    ".cxx": "c",
    ".h": "c",
    ".hpp": "c",
    ".rs": "rust",
    ".yml": "yaml",
    ".yaml": "yaml",
}

_JS_RESERVED: frozenset[str] = frozenset({
    "if", "for", "while", "switch", "catch", "return", "function", "class",
    "constructor", "do", "else", "try", "finally", "with", "typeof", "await",
    "yield", "new", "delete", "void", "throw", "case", "default", "import",
    "export", "const", "let", "var", "async", "static", "public", "private",
    "protected", "readonly", "override", "get", "set", "of", "in",
})

_C_CONTROL_KEYWORDS: frozenset[str] = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "else",
    "do", "typedef", "struct", "union", "enum", "namespace", "template",
})

_GENERIC_SKIP_NAMES: frozenset[str] = frozenset({
    "constructor", "index", "main", "init", "handle",
})

_TS_DEFINITION_RE = re.compile(
    r"^(?P<indent>\s*)(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?P<kind>function|class)\s+(?P<name>[A-Za-z_$][\w$]*)"
)
_TS_ARROW_RE = re.compile(
    r"^(?P<indent>\s*)(?:export\s+)?(?:const|let|var)\s+"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?"
    r"(?:function\b|\()"
)
_TS_METHOD_RE = re.compile(
    r"^(?P<indent>\s+)(?:(?:public|private|protected|static|async|readonly|"
    r"override|get|set|abstract)\s+)*(?P<name>[A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\("
)
_TS_CLASS_PROPERTY_RE = re.compile(
    r"^(?P<indent>\s+)(?:(?:public|private|protected|static|readonly)\s+)+"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?\("
)
_PY_DEFINITION_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<kind>class)\s+(?P<name>\w+)"
    r"|^(?P<indent2>[ \t]*)(?:async\s+)?def\s+(?P<name2>\w+)\s*\("
)
_GO_DEFINITION_RE = re.compile(
    r"^(?P<indent>\s*)func\s+(?:\([^)]*\)\s*)?(?P<name>\w+)\s*\("
)
_GO_TYPE_RE = re.compile(
    r"^(?P<indent>\s*)type\s+(?P<name>\w+)\s+(?:struct|interface)\b"
)
_JAVA_CLASS_RE = re.compile(
    r"^(?P<indent>\s*)(?:(?:public|protected|private|static|final|abstract)\s+)*"
    r"(?:class|interface|enum)\s+(?P<name>\w+)"
)
_JAVA_METHOD_RE = re.compile(
    r"^(?P<indent>\s*)(?:public|protected|private|static|final|abstract|"
    r"synchronized|native)\s+[\w<>\[\], .]+\s+(?P<name>\w+)\s*\("
)
_C_FUNC_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:(?:static|inline|extern|virtual|explicit|constexpr|"
    r"unsigned|signed|const|struct|class)\s+)*"
    r"[A-Za-z_][\w:<>*&\s]{0,60}?\s+(?P<name>(?:[A-Za-z_]\w*::)?[A-Za-z_~]\w*)\s*\([^;]*$"
)
_RUST_ITEM_RE = re.compile(
    r"^(?P<indent>\s*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?P<kind>fn|struct|enum|trait|impl)\s+(?P<name>[A-Za-z_]\w*)"
)
_RUBY_DEF_RE = re.compile(
    r"^(?P<indent>\s*)(?P<kind>class|module|def)\s+(?P<name>[A-Za-z_][\w.:?!]*)"
)
_PHP_DEF_RE = re.compile(
    r"^(?P<indent>\s*)(?:(?:public|protected|private|static|final|abstract)\s+)*"
    r"(?P<kind>class|interface|trait|function)\s+(?P<name>[A-Za-z_]\w*)"
)

_PY_ROUTE_RE = re.compile(
    r"^\s*@[\w.]+\.(route|get|post|put|delete|patch|api_route|websocket|tool|resource|prompt)"
    r"\s*\(\s*(?:['\"]([^'\"]*)['\"]|\))?"
)
_TS_ROUTE_RE = re.compile(
    r"^\s*(?:(?:\w+)\.)*(?:app|router|server|route|api|fastify|hono)"
    r"\.(get|post|put|delete|patch|all|use|route)\s*\(\s*['\"`]([^'\"`]*?)/?['\"`]"
)
_TS_ROUTE_DECORATOR_RE = re.compile(
    r"^\s*@(Get|Post|Put|Delete|Patch|All|Options|Head)\s*\(\s*['\"`]?([^'\"`)]*)"
)
_GO_ROUTE_RE = re.compile(
    r"^\s*(?:\w+\.)?(?:HandleFunc|Handle|Get|Post|Put|Delete|Patch|Any|GET|POST|PUT|DELETE|PATCH|ANY)"
    r"\s*\(\s*\"([^\"]+)\""
)
_JAVA_ROUTE_RE = re.compile(
    r"^\s*@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|"
    r"RequestMapping)\s*\(\s*(?:value\s*=\s*)?\"([^\"]*)\""
)

_TS_BINDING_RE = re.compile(
    r"^(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\b"
)
_PY_BINDING_RE = re.compile(
    r"^(?P<name>[A-Za-z_]\w*)\s*(?::[^=]+)?=(?!=)"
)
_GO_BINDING_RE = re.compile(
    r"^(?:var|const)\s+(?P<name>\w+)\b"
)
_YAML_KEY_RE = re.compile(r"^(?P<indent>[ ]*)(?P<name>[A-Za-z0-9_.-]+)\s*:(?:\s|$)")


@dataclass(frozen=True, slots=True)
class SymbolSpan:
    """Structured representation of one symbol span in a source file."""

    name: str
    kind: str
    start_line: int
    end_line: int
    exported: bool = False
    decorator_start_line: int | None = None
    parent_name: str = ""

    @property
    def effective_start_line(self) -> int:
        if self.decorator_start_line is not None and 1 <= self.decorator_start_line <= self.start_line:
            return self.decorator_start_line
        return self.start_line

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "exported": self.exported,
        }
        if self.decorator_start_line is not None:
            payload["decorator_start_line"] = self.decorator_start_line
        if self.parent_name:
            payload["parent_name"] = self.parent_name
        return payload


def _language_for(relpath: str) -> str:
    return _LANGUAGE_BY_SUFFIX.get(PurePosixPath(relpath).suffix.lower(), "other")


def _mask_source_lines(
    lines: list[str], language: str,
) -> tuple[list[str], set[int]]:
    """Return brace-safe masked lines plus the set of comment-only lines.

    String/template/comment contents are removed so brace counting cannot be
    confused by ``${`` or a brace inside a string. Lines whose entire content
    is a comment are reported so the outline never treats them as structure.
    """
    hash_comments = language in {"python", "ruby", "php", "yaml"}
    masked_lines: list[str] = []
    comment_lines: set[int] = set()
    block = False
    template = False
    triple: str | None = None
    for number, line in enumerate(lines, start=1):
        out: list[str] = []
        i = 0
        size = len(line)
        while i < size:
            if triple is not None:
                end = line.find(triple, i)
                if end == -1:
                    i = size
                else:
                    i = end + 3
                    triple = None
                continue
            if block:
                end = line.find("*/", i)
                if end == -1:
                    i = size
                else:
                    i = end + 2
                    block = False
                continue
            if template:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == "`":
                    template = False
                i += 1
                continue
            char = line[i]
            nxt = line[i + 1] if i + 1 < size else ""
            if char == "/" and nxt == "/" and language != "yaml":
                break
            if char == "/" and nxt == "*" and language != "yaml":
                block = True
                i += 2
                continue
            if char == "#" and hash_comments:
                break
            if language == "python" and line.startswith(('"""', "'''"), i):
                triple = line[i:i + 3]
                i += 3
                continue
            if char in {'"', "'"} and language not in {"python", "yaml"}:
                quote = char
                i += 1
                while i < size:
                    if line[i] == "\\":
                        i += 2
                        continue
                    if line[i] == quote:
                        i += 1
                        break
                    i += 1
                out.append('""')
                continue
            if char == "`" and language in {"ts", "go"}:
                template = True
                i += 1
                continue
            out.append(char)
            i += 1
        masked = "".join(out)
        masked_lines.append(masked)
        if line.strip() and not masked.strip():
            comment_lines.add(number)
    return masked_lines, comment_lines


def _import_line_numbers(
    lines: list[str], masked: list[str], comment_lines: set[int],
    language: str,
) -> set[int]:
    """Line numbers belonging to import/include blocks."""
    numbers: set[int] = set()
    index = 0
    while index < len(lines):
        number = index + 1
        if number in comment_lines:
            index += 1
            continue
        stripped = masked[index].strip()
        starts = False
        block_until_paren = False
        paren_import_block = False
        if language == "python":
            starts = bool(re.match(r"^(?:from\s+[\w.]+\s+import\b|import\s+[\w.])", stripped))
            block_until_paren = True
        elif language == "go":
            if re.match(r"^import\s*\(", stripped):
                starts = True
                paren_import_block = True
            elif re.match(r"^import\s+", stripped):
                numbers.add(number)
        elif language == "ts":
            starts = bool(
                re.match(r"^import\b", stripped)
                or re.match(r"^export\s+(?:\*|\{[^}]*\})\s+from\b", stripped)
                or re.match(r"^(?:const|let|var)\s+\w+\s*=\s*require\s*\(", stripped)
            )
            block_until_paren = True
        elif language in {"java", "c", "rust"}:
            starts = bool(re.match(r"^#?\s*import\b|^#\s*include\b|^use\s+[\w:]+", stripped))
        if not starts:
            index += 1
            continue
        numbers.add(number)
        if block_until_paren:
            depth = (
                stripped.count("(") + stripped.count("{") + stripped.count("[")
                - stripped.count(")") - stripped.count("}") - stripped.count("]")
            )
            while depth > 0 and index + 1 < len(lines):
                index += 1
                numbers.add(index + 1)
                current = masked[index]
                depth += (
                    current.count("(") + current.count("{") + current.count("[")
                    - current.count(")") - current.count("}") - current.count("]")
                )
        elif language == "go" and paren_import_block:
            while index + 1 < len(lines) and ")" not in lines[index]:
                index += 1
                numbers.add(index + 1)
        index += 1
    return numbers


def _indent_width(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip())


def _python_block_end(
    lines: list[str],
    start_index: int,
    masked: list[str] | None = None,
) -> int:
    """Return 1-based end line of a Python/YAML block, handling multi-line signatures.

    Multi-line ``def foo(\\n    a: int,\\n) -> Ret:`` signatures have their closing
    ``):`` at the same indentation as ``def``; we finish the signature header
    (balanced ``()[]{}`` through the trailing ``:``) before testing body dedent.
    """
    base = _indent_width(lines[start_index])
    header_end = start_index
    paren_depth = 0
    header_scan_limit = min(len(lines), start_index + 60)
    for idx in range(start_index, header_scan_limit):
        src = masked[idx] if masked is not None else lines[idx].split("#", 1)[0]
        stripped = src.strip()
        if idx > start_index and paren_depth <= 0:
            if not stripped:
                continue
            if _indent_width(lines[idx]) <= base and not stripped.startswith((")", "]", "}", "->")):
                break
        paren_depth += (
            src.count("(") + src.count("[") + src.count("{")
            - src.count(")") - src.count("]") - src.count("}")
        )
        header_end = idx
        if paren_depth <= 0:
            if stripped.endswith(":"):
                break
            if idx == start_index and ":" in stripped and not stripped.endswith("\\"):
                break

    end = header_end + 1
    for index in range(header_end + 1, len(lines)):
        line = lines[index]
        if not line.strip():
            continue
        if _indent_width(line) <= base:
            break
        end = index + 1
    return end


def _brace_block_end(masked: list[str], start_index: int) -> int:
    """Return 1-based end line of a brace-delimited block.

    Ignores braces inside parameter lists ``(...)`` (e.g., TypeScript object
    type annotations or destructured params) and TypeScript object return types
    ``): { ... } {`` before tracking the body's opening ``{``.
    """
    brace_depth = 0
    paren_depth = 0
    type_brace_depth = 0
    seen_paren = False
    opened = False
    prev_nonspace = ""
    prev_pair = ""

    for index in range(start_index, len(masked)):
        line = masked[index]
        for char in line:
            if not opened:
                if type_brace_depth > 0:
                    if char == "{":
                        type_brace_depth += 1
                    elif char == "}":
                        type_brace_depth -= 1
                elif char == "{" and prev_pair == "=>":
                    # Arrow callback body (e.g. ``app.post('/x', async (req) => {``).
                    opened = True
                    brace_depth = 1
                elif char == "(":
                    paren_depth += 1
                    seen_paren = True
                elif char == ")":
                    paren_depth = max(0, paren_depth - 1)
                elif char == "{" and paren_depth == 0:
                    if seen_paren and prev_nonspace == ":":
                        type_brace_depth = 1
                    else:
                        opened = True
                        brace_depth = 1
                elif char == ";" and paren_depth == 0:
                    return start_index + 1
            else:
                if char == "{":
                    brace_depth += 1
                elif char == "}":
                    brace_depth -= 1
                    if brace_depth <= 0:
                        return index + 1
            if not char.isspace():
                prev_pair = (prev_nonspace + char)[-2:]
                prev_nonspace = char
        if not opened and index - start_index > 25:
            return start_index + 1
    return len(masked) if opened else start_index + 1


def _expression_end(masked: list[str], start_index: int) -> int:
    """End line of a multi-line initializer, or the declaration line."""
    depth = 0
    opened = False
    for index in range(start_index, min(len(masked), start_index + 60)):
        for char in masked[index]:
            if char in "([{":
                depth += 1
                opened = True
            elif char in ")]}":
                depth -= 1
        if not opened:
            return start_index + 1
        if depth <= 0:
            return index + 1
    return min(len(masked), start_index + 1)


def _exported_for(language: str, name: str, raw_line: str, kind: str) -> bool:
    if kind == "route":
        return True
    if language == "python":
        return not name.startswith("_")
    if language == "go":
        return bool(name) and name[0].isupper()
    if language == "java":
        return "public" in raw_line
    if language == "rust":
        return raw_line.lstrip().startswith("pub")
    if language == "ruby":
        return True
    if language == "c":
        return "static " not in raw_line
    return "export " in raw_line or raw_line.lstrip().startswith("export")


def _route_symbol(language: str, raw: str) -> dict[str, Any] | None:
    if language == "python":
        match = _PY_ROUTE_RE.match(raw)
        if match:
            verb = match.group(1).upper()
            path = match.group(2) or ""
            return {
                "name": f"{verb} {path}".strip(),
                "kind": "route",
                "start_line": 0,
                "end_line": 0,
                "exported": True,
            }
    elif language == "ts":
        match = _TS_ROUTE_RE.match(raw)
        if match:
            return {
                "name": f"{match.group(1).upper()} {match.group(2)}",
                "kind": "route",
                "start_line": 0,
                "end_line": 0,
                "exported": True,
            }
        match = _TS_ROUTE_DECORATOR_RE.match(raw)
        if match:
            return {
                "name": f"{match.group(1).upper()} {match.group(2)}".strip(),
                "kind": "route",
                "start_line": 0,
                "end_line": 0,
                "exported": True,
            }
    elif language == "go":
        match = _GO_ROUTE_RE.match(raw)
        if match:
            return {
                "name": f"ROUTE {match.group(1)}",
                "kind": "route",
                "start_line": 0,
                "end_line": 0,
                "exported": True,
            }
    elif language == "java":
        match = _JAVA_ROUTE_RE.match(raw)
        if match:
            return {
                "name": f"{match.group(1)} {match.group(2)}".strip(),
                "kind": "route",
                "start_line": 0,
                "end_line": 0,
                "exported": True,
            }
    return None


def _decorator_block_start(
    lines: list[str], masked: list[str], comment_lines: set[int],
    def_index: int, language: str,
) -> int | None:
    """Walk up from a function/method declaration to its earliest decorator."""
    if language not in {"python", "ts", "java"} or def_index <= 0:
        return None
    def_indent = _indent_width(lines[def_index])
    earliest: int | None = None
    paren_balance = 0
    cursor = def_index - 1
    steps = 0
    while cursor >= 0 and steps < 18:
        steps += 1
        number = cursor + 1
        raw = lines[cursor]
        stripped = raw.strip()
        if not stripped or number in comment_lines:
            cursor -= 1
            continue
        m_line = masked[cursor]
        # Track multi-line decorator arguments backwards (')' opens, '(' closes).
        paren_balance += m_line.count(")") - m_line.count("(")
        if stripped.startswith("@"):
            if abs(_indent_width(raw) - def_indent) <= 2:
                earliest = number
                paren_balance = 0
                cursor -= 1
                continue
            break
        if paren_balance > 0:
            cursor -= 1
            continue
        break
    return earliest


_YAML_STEP_RE = re.compile(
    r"^(?P<indent>[ ]*)-\s+(?P<field>name|uses|run|id)\s*:\s*(?P<val>.*)$"
)


def _yaml_block_end(lines: list[str], start_index: int, base_indent: int) -> int:
    """Return inclusive 1-based end line of a YAML block at ``base_indent``."""
    last = start_index + 1
    for idx in range(start_index + 1, len(lines)):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(lines[idx]) - len(lines[idx].lstrip(" "))
        if indent <= base_indent:
            break
        last = idx + 1
    return last


def _yaml_slug(raw_val: str, fallback: str) -> str:
    cleaned = raw_val.strip().strip("'\"")
    slug = re.sub(r"[^A-Za-z0-9_@.-]+", "_", cleaned).strip("_")[:48]
    return slug or fallback


def _extract_yaml_outline(
    lines: list[str], comment_lines: set[int],
) -> list[SymbolSpan]:
    """Extract workflow triggers, jobs, composite runs, and steps from YAML files."""
    spans: list[SymbolSpan] = []
    in_jobs = False
    jobs_indent = 0
    jobs_child_indent: int | None = None
    current_job = ""
    current_job_end = 0
    in_steps = False
    steps_indent = -1
    step_counter = 0

    for idx, raw in enumerate(lines):
        number = idx + 1
        if number in comment_lines or not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_steps and indent <= steps_indent and not raw.lstrip(" ").startswith("-"):
            in_steps = False
        if current_job and number > current_job_end:
            current_job = ""
            current_job_end = 0

        step_match = _YAML_STEP_RE.match(raw)
        if step_match and in_steps and indent >= steps_indent:
            step_counter += 1
            field = step_match.group("field")
            val = step_match.group("val")
            end = _yaml_block_end(lines, idx, indent)
            # For `- name:` lines, also check next line for `uses:` to aid reading.
            label = _yaml_slug(val, f"step_{step_counter}")
            prefix = "uses" if field == "uses" else "step"
            spans.append(SymbolSpan(
                name=f"{prefix}:{label}",
                kind="method",
                start_line=number,
                end_line=end,
                exported=True,
                parent_name=current_job or "steps",
            ))
            continue

        match = _YAML_KEY_RE.match(raw)
        if not match:
            continue
        name = match.group("name")
        if indent == 0:
            end = _yaml_block_end(lines, idx, 0)
            if name == "on":
                kind = "route"
            elif name in {"jobs", "runs", "services"}:
                kind = "class"
            else:
                kind = "binding"
            spans.append(SymbolSpan(
                name=name,
                kind=kind,
                start_line=number,
                end_line=end,
                exported=True,
            ))
            in_jobs = name == "jobs"
            jobs_indent = 0
            jobs_child_indent = None
            in_steps = name == "steps"
            steps_indent = 0 if in_steps else -1
            if name == "runs":
                current_job = "runs"
                current_job_end = end
        elif in_jobs and (
            (jobs_child_indent is None and indent > jobs_indent)
            or (jobs_child_indent is not None and indent == jobs_child_indent)
        ):
            jobs_child_indent = indent
            end = _yaml_block_end(lines, idx, indent)
            current_job = f"job:{name}"
            current_job_end = end
            in_steps = False
            spans.append(SymbolSpan(
                name=current_job,
                kind="function",
                start_line=number,
                end_line=end,
                exported=True,
                parent_name="jobs",
            ))
        elif name == "steps":
            in_steps = True
            steps_indent = indent
    return spans


def extract_symbol_spans(
    relpath: str, lines: list[str], *, max_symbols: int = 160,
) -> list[SymbolSpan]:
    """Extract structured :class:`SymbolSpan` entries with inclusive line ranges.

    Imports and comment blocks are excluded. Deterministic and language-generic;
    no advisory or repository-specific knowledge is used.
    """
    language = _language_for(relpath)
    if language == "other":
        return []
    if language == "python":
        from vulnagent.research.ast_index import extract_python_ast_spans

        py_spans = extract_python_ast_spans(lines, max_symbols=max_symbols)
        if py_spans is not None:
            return [
                SymbolSpan(
                    name=s.name,
                    kind=s.kind,
                    start_line=s.start_line,
                    end_line=s.end_line,
                    exported=s.exported,
                    decorator_start_line=s.decorator_start_line,
                    parent_name=s.parent_name,
                )
                for s in py_spans[:max_symbols]
            ]
    if language in {"c", "go"}:
        from vulnagent.research.ast_index import extract_treesitter_spans

        ts_spans = extract_treesitter_spans(relpath, lines, max_symbols=max_symbols)
        if ts_spans is not None and (ts_spans or not lines):
            out = [
                SymbolSpan(
                    name=s.name,
                    kind=s.kind,
                    start_line=s.start_line,
                    end_line=s.end_line,
                    exported=s.exported,
                    decorator_start_line=s.decorator_start_line,
                    parent_name=s.parent_name,
                )
                for s in ts_spans[:max_symbols]
            ]
            # Preserve Go route registrations (r.GET / http.HandleFunc) alongside Tree-sitter funcs.
            if language == "go" and len(out) < max_symbols:
                masked_go, comment_go = _mask_source_lines(lines, "go")
                seen_go = {(s.kind, s.start_line) for s in out}
                for idx_go, raw_go in enumerate(lines):
                    num_go = idx_go + 1
                    if num_go in comment_go:
                        continue
                    try:
                        route_go = _route_symbol("go", raw_go)
                    except (IndexError, re.error):
                        route_go = None
                    if route_go is not None and ("route", num_go) not in seen_go:
                        end_go = _brace_block_end(masked_go, idx_go) if "{" in masked_go[idx_go] else num_go
                        out.append(
                            SymbolSpan(
                                name=route_go["name"],
                                kind="route",
                                start_line=num_go,
                                end_line=max(num_go, end_go),
                                exported=True,
                            )
                        )
                        seen_go.add(("route", num_go))
                out.sort(key=lambda s: (s.start_line, s.end_line))
            return out[:max_symbols]

    masked, comment_lines = _mask_source_lines(lines, language)
    if language == "yaml":
        return _extract_yaml_outline(lines, comment_lines)[:max_symbols]

    imports = _import_line_numbers(lines, masked, comment_lines, language)
    raw_symbols: list[SymbolSpan] = []
    seen: set[tuple[str, str, int, int]] = set()
    active_classes: list[tuple[str, int, int, int]] = []  # (name, start, end, indent)

    def _enclosing_class(number: int, indent: int) -> str:
        for cls_name, c_start, c_end, c_indent in reversed(active_classes):
            if c_start <= number <= c_end and indent > c_indent:
                return cls_name
        return ""

    def add(
        name: str,
        kind: str,
        start: int,
        end: int,
        raw: str,
        *,
        decorator_start: int | None = None,
        parent_name: str = "",
    ) -> None:
        if not name or (kind != "route" and name.lower() in _JS_RESERVED):
            return
        safe_end = max(start, end)
        key = (name, kind, start, safe_end)
        if key in seen:
            return
        seen.add(key)
        raw_symbols.append(SymbolSpan(
            name=name,
            kind=kind,
            start_line=start,
            end_line=safe_end,
            exported=_exported_for(language, name, raw, kind),
            decorator_start_line=decorator_start,
            parent_name=parent_name,
        ))

    pending_route_indices: list[int] = []

    for index, raw in enumerate(lines):
        number = index + 1
        if number in comment_lines or number in imports:
            continue
        route_probe = raw
        if raw.rstrip().endswith("(") and index + 1 < len(lines):
            route_probe = raw.rstrip() + " " + lines[index + 1].strip()
        try:
            route = _route_symbol(language, route_probe)
        except (IndexError, re.error):
            route = None
        if route is not None:
            route_end = number
            if language in {"ts", "go"} and "{" in masked[index]:
                route_end = _brace_block_end(masked, index)
            elif language == "ts" and "(" in masked[index]:
                route_end = max(number, _brace_block_end(masked, index))
            add(route["name"], "route", number, route_end, raw)
            if route_end == number and raw.lstrip().startswith("@"):
                pending_route_indices.append(len(raw_symbols) - 1)
            continue

        if language == "python":
            match = _PY_DEFINITION_RE.match(raw)
            if match is not None:
                indent = _indent_width(raw)
                dec_start = _decorator_block_start(lines, masked, comment_lines, index, language)
                block_end = _python_block_end(lines, index, masked)
                if match.group("name"):
                    cls_name = match.group("name")
                    add(cls_name, "class", number, block_end, raw, decorator_start=dec_start)
                    active_classes.append((cls_name, number, block_end, indent))
                else:
                    fn_name = match.group("name2")
                    parent = _enclosing_class(number, indent)
                    kind = "method" if parent else "function"
                    add(
                        fn_name, kind, number, block_end, raw,
                        decorator_start=dec_start, parent_name=parent,
                    )
                    # Link any preceding route decorator in the same decorator block.
                    for r_idx in list(pending_route_indices):
                        r_sym = raw_symbols[r_idx]
                        if (
                            dec_start is not None
                            and dec_start <= r_sym.start_line < number
                        ) or (0 < number - r_sym.start_line <= 8):
                            raw_symbols[r_idx] = SymbolSpan(
                                name=r_sym.name,
                                kind=r_sym.kind,
                                start_line=r_sym.start_line,
                                end_line=max(r_sym.end_line, block_end),
                                exported=True,
                                decorator_start_line=dec_start,
                                parent_name=parent,
                            )
                            pending_route_indices.remove(r_idx)
                continue
            match = _PY_BINDING_RE.match(raw)
            if match and _indent_width(raw) == 0:
                name = match.group("name")
                end = _expression_end(masked, index)
                if name.isupper() or end > number:
                    add(name, "binding", number, end, raw)
            continue

        if language == "go":
            match = _GO_TYPE_RE.match(raw)
            if match:
                add(match.group("name"), "class", number, _brace_block_end(masked, index), raw)
                continue
            match = _GO_DEFINITION_RE.match(raw)
            if match:
                add(match.group("name"), "function", number, _brace_block_end(masked, index), raw)
                continue
            match = _GO_BINDING_RE.match(raw)
            if match:
                name = match.group("name")
                end = _expression_end(masked, index)
                if name[:1].isupper() or end > number:
                    add(name, "binding", number, end, raw)
            continue

        if language == "java":
            match = _JAVA_CLASS_RE.match(raw)
            if match:
                cls_name = match.group("name")
                block_end = _brace_block_end(masked, index)
                add(cls_name, "class", number, block_end, raw)
                active_classes.append((cls_name, number, block_end, _indent_width(raw)))
                continue
            match = _JAVA_METHOD_RE.match(raw)
            if match:
                dec_start = _decorator_block_start(lines, masked, comment_lines, index, language)
                block_end = _brace_block_end(masked, index)
                parent = _enclosing_class(number, _indent_width(raw))
                add(
                    match.group("name"), "method", number, block_end, raw,
                    decorator_start=dec_start, parent_name=parent,
                )
                for r_idx in list(pending_route_indices):
                    r_sym = raw_symbols[r_idx]
                    if 0 < number - r_sym.start_line <= 8:
                        raw_symbols[r_idx] = SymbolSpan(
                            name=r_sym.name,
                            kind=r_sym.kind,
                            start_line=r_sym.start_line,
                            end_line=max(r_sym.end_line, block_end),
                            exported=True,
                            decorator_start_line=dec_start,
                            parent_name=parent,
                        )
                        pending_route_indices.remove(r_idx)
            continue

        if language == "ts":
            match = _TS_DEFINITION_RE.match(raw)
            if match:
                block_end = _brace_block_end(masked, index)
                kind = match.group("kind")
                name = match.group("name")
                dec_start = _decorator_block_start(lines, masked, comment_lines, index, language)
                add(name, kind, number, block_end, raw, decorator_start=dec_start)
                if kind == "class":
                    active_classes.append((name, number, block_end, _indent_width(raw)))
                continue
            match = _TS_ARROW_RE.match(raw) or _TS_CLASS_PROPERTY_RE.match(raw)
            if match:
                parent = _enclosing_class(number, _indent_width(raw))
                add(
                    match.group("name"),
                    "method" if parent else "function",
                    number,
                    _brace_block_end(masked, index),
                    raw,
                    parent_name=parent,
                )
                continue
            match = _TS_METHOD_RE.match(raw)
            if match:
                name = match.group("name")
                if name.lower() in _JS_RESERVED:
                    continue
                block_end = _brace_block_end(masked, index)
                if block_end > number:
                    dec_start = _decorator_block_start(lines, masked, comment_lines, index, language)
                    parent = _enclosing_class(number, _indent_width(raw))
                    add(
                        name, "method", number, block_end, raw,
                        decorator_start=dec_start, parent_name=parent,
                    )
                    for r_idx in list(pending_route_indices):
                        r_sym = raw_symbols[r_idx]
                        if 0 < number - r_sym.start_line <= 8:
                            raw_symbols[r_idx] = SymbolSpan(
                                name=r_sym.name,
                                kind=r_sym.kind,
                                start_line=r_sym.start_line,
                                end_line=max(r_sym.end_line, block_end),
                                exported=True,
                                decorator_start_line=dec_start,
                                parent_name=parent,
                            )
                            pending_route_indices.remove(r_idx)
                    continue
            match = _TS_BINDING_RE.match(raw)
            if match and not raw[:1].isspace():
                name = match.group("name")
                end = _expression_end(masked, index)
                if raw.lstrip().startswith("export ") or name.isupper() or end > number:
                    add(name, "binding", number, end, raw)
            continue

        if language == "c":
            stripped = masked[index].strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = _C_FUNC_RE.match(masked[index])
            if match:
                name = match.group("name")
                short_name = name.rsplit("::", 1)[-1]
                if short_name in _C_CONTROL_KEYWORDS:
                    continue
                block_end = _brace_block_end(masked, index)
                if block_end > number:
                    parent = name.rsplit("::", 1)[0] if "::" in name else ""
                    add(
                        short_name,
                        "method" if parent else "function",
                        number,
                        block_end,
                        raw,
                        parent_name=parent,
                    )
            continue

        if language == "rust":
            match = _RUST_ITEM_RE.match(raw)
            if match:
                raw_kind = match.group("kind")
                kind = "function" if raw_kind == "fn" else "class"
                add(match.group("name"), kind, number, _brace_block_end(masked, index), raw)
            continue

        if language == "ruby":
            match = _RUBY_DEF_RE.match(raw)
            if match:
                raw_kind = match.group("kind")
                kind = "function" if raw_kind == "def" else "class"
                add(match.group("name"), kind, number, _python_block_end(lines, index), raw)
            continue

        if language == "php":
            match = _PHP_DEF_RE.match(raw)
            if match:
                raw_kind = match.group("kind")
                kind = "function" if raw_kind == "function" else "class"
                add(match.group("name"), kind, number, _brace_block_end(masked, index), raw)

    raw_symbols.sort(key=lambda item: (item.start_line, item.end_line))
    if len(raw_symbols) > max_symbols:
        primary = [item for item in raw_symbols if item.kind != "binding"]
        secondary = [item for item in raw_symbols if item.kind == "binding"]
        kept = primary[:max_symbols]
        if len(kept) < max_symbols:
            kept.extend(secondary[: max_symbols - len(kept)])
        raw_symbols = kept
    raw_symbols.sort(key=lambda item: (item.start_line, item.end_line))
    return raw_symbols


def extract_symbol_outline(
    relpath: str, lines: list[str], *, max_symbols: int = 160,
) -> list[dict[str, Any]]:
    """Backward-compatible dict-list symbol outline extractor."""
    return [
        span.to_dict()
        for span in extract_symbol_spans(relpath, lines, max_symbols=max_symbols)
    ]


def find_enclosing_symbol(
    symbols: Sequence[dict[str, Any] | SymbolSpan],
    lineno: int,
    *,
    kinds: tuple[str, ...] = ("function", "method"),
    decorator_lookahead: int = 5,
    skip_generic_names: bool = False,
) -> dict[str, Any] | None:
    """Return the innermost symbol enclosing ``lineno`` (1-based).

    Unlike naive first-match scans, this selects the smallest covering span so
    nested functions/methods win over outer wrappers, and optionally snaps from
    a decorator line down to its decorated function within ``decorator_lookahead``.
    """
    target_line = int(lineno)
    if target_line < 1:
        return None
    allowed = set(kinds)
    best: tuple[int, int, dict[str, Any]] | None = None
    decorator_snap: tuple[int, dict[str, Any]] | None = None

    for raw in symbols:
        sym = raw.to_dict() if isinstance(raw, SymbolSpan) else dict(raw)
        if str(sym.get("kind") or "") not in allowed:
            continue
        name = str(sym.get("name") or "").strip()
        if skip_generic_names and (len(name) < 4 or name in _GENERIC_SKIP_NAMES):
            continue
        s_line = int(sym.get("start_line") or 0)
        e_line = max(s_line, int(sym.get("end_line") or s_line))
        dec_raw = sym.get("decorator_start_line")
        eff_start = (
            int(dec_raw)
            if isinstance(dec_raw, int) and 1 <= dec_raw <= s_line
            else s_line
        )
        if eff_start >= 1 and eff_start <= target_line <= e_line:
            span = max(0, e_line - eff_start)
            rank = (span, -s_line)
            if best is None or rank < (best[0], best[1]):
                best = (rank[0], rank[1], sym)
        elif (
            decorator_lookahead > 0
            and s_line > target_line
            and s_line - target_line <= decorator_lookahead
        ):
            dist = s_line - target_line
            if decorator_snap is None or dist < decorator_snap[0]:
                decorator_snap = (dist, sym)

    if best is not None:
        return best[2]
    if decorator_snap is not None:
        return decorator_snap[1]
    return None


__all__ = [
    "SymbolSpan",
    "_LANGUAGE_BY_SUFFIX",
    "_JS_RESERVED",
    "_language_for",
    "_mask_source_lines",
    "_import_line_numbers",
    "_indent_width",
    "_python_block_end",
    "_brace_block_end",
    "_expression_end",
    "_exported_for",
    "_route_symbol",
    "extract_symbol_spans",
    "extract_symbol_outline",
    "find_enclosing_symbol",
]
