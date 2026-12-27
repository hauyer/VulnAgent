"""Source loading and lightweight function/context helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

LANGUAGE_BY_SUFFIX = {
    ".php": "php",
    ".java": "java",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".py": "python",
}

EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "third_party",
    "build",
    "target",
    "dist",
    "out",
    "bin",
    "obj",
    "coverage",
    "tests",
    "test",
    "fixtures",
}

MAX_FILE_BYTES = 2 * 1024 * 1024

_CONTROL_WORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "else",
    "return",
    "sizeof",
    "do",
    "try",
    "with",
}


@dataclass
class SourceFile:
    root: Path
    path: Path
    rel: str
    language: str
    lines: list[str]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def language_for(path: Path) -> str | None:
    return LANGUAGE_BY_SUFFIX.get(path.suffix.lower())


def iter_source_paths(root: Path) -> tuple[list[Path], list[str]]:
    paths: list[Path] = []
    errors: list[str] = []
    if not root.exists():
        return paths, [f"root does not exist: {root}"]
    for path in sorted(root.rglob("*")):
        try:
            if not path.is_file():
                continue
            if any(part.lower() in EXCLUDED_DIRS for part in path.relative_to(root).parts[:-1]):
                continue
            if language_for(path) is None:
                continue
            paths.append(path)
        except OSError as exc:  # pragma: no cover - defensive for locked files
            errors.append(f"{path}: {exc}")
    return paths, errors


def read_source_file(root: Path, path: Path) -> SourceFile | None:
    """Read a text source file, tolerating UTF-8 and GB18030 PHP/C sources."""

    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES:
        return None
    if b"\x00" in raw[:4096]:
        return None
    text: str | None = None
    for encoding in ("utf-8-sig", "gb18030", "latin-1"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        return None
    return SourceFile(
        root=root,
        path=path,
        rel=path.relative_to(root).as_posix(),
        language=language_for(path) or "unknown",
        lines=text.splitlines(),
    )


def window(lines: list[str], index: int, before: int = 4, after: int = 4) -> list[str]:
    start = max(0, index - before)
    end = min(len(lines), index + after + 1)
    return lines[start:end]


def context_text(lines: list[str], index: int, before: int = 4, after: int = 4) -> str:
    return "\n".join(window(lines, index, before, after))


def clip(line: str, limit: int = 260) -> str:
    stripped = line.strip()
    return stripped if len(stripped) <= limit else stripped[: limit - 3] + "..."


_JAVA_SIGNATURE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|native|default)\s+)*"
    r"[A-Za-z_][\w<>\[\],.?\s]*\s+([A-Za-z_]\w*)\s*\("
)


def _brace_pairs(lines: list[str]) -> list[tuple[int, int]]:
    """Return (open_line, close_line) pairs for every balanced ``{...}``."""

    stack: list[int] = []
    pairs: list[tuple[int, int]] = []
    for index, line in enumerate(lines):
        for char in line:
            if char == "{":
                stack.append(index)
            elif char == "}" and stack:
                pairs.append((stack.pop(), index))
    return pairs


def _java_enclosing(lines: list[str], index: int, pairs: list[tuple[int, int]]) -> str:
    """Java method whose body contains ``index``.

    A plain backwards regex scan mis-attributes multi-line signatures: the
    ``{`` may sit on the ``throws`` line, so the previous method wins.  Brace
    pairs make the containment check explicit.
    """

    best = "<module>"
    best_start = -1
    for cursor in range(index, -1, -1):
        match = _JAVA_SIGNATURE.match(lines[cursor])
        if not match or match.group(1) in _CONTROL_WORDS:
            continue
        open_line = None
        for probe in range(cursor, min(len(lines), cursor + 5)):
            if "{" in lines[probe]:
                open_line = probe
                break
            if probe > cursor and ";" in lines[probe]:
                break
        if open_line is None:
            continue
        for start, end in pairs:
            if start == open_line and end > index:
                if cursor > best_start:
                    best, best_start = match.group(1), cursor
                break
        if best_start >= 0:
            break
    return best


def function_at(lines: list[str], index: int, language: str) -> str:
    """Best-effort enclosing function/method name for a line index (0-based)."""

    if language == "java":
        return _java_enclosing(lines, index, _brace_pairs(lines))
    if language == "php":
        pattern = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")
    elif language == "python":
        pattern = re.compile(r"\b(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
    else:
        pattern = re.compile(
            r"^[A-Za-z_][\w\*\s:<>,&]*\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$"
        )

    for cursor in range(index, max(-1, index - 400), -1):
        line = lines[cursor]
        match = pattern.search(line)
        if match:
            name = match.group(1)
            if name not in _CONTROL_WORDS:
                return name
    return "<module>"


def declared_arrays(lines: list[str]) -> dict[str, int | None]:
    """Map ``char name[N]`` declarations to N (or None when non-literal)."""

    arrays: dict[str, int | None] = {}
    pattern = re.compile(r"\bchar\s+([A-Za-z_]\w*)\s*\[\s*([^\]]*)\s*\]")
    for line in lines:
        for match in pattern.finditer(line):
            name = match.group(1)
            size_text = match.group(2).strip()
            try:
                size = int(size_text, 0)
            except ValueError:
                size = None
            arrays[name] = size
    return arrays
