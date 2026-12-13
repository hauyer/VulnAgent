"""Zero-LLM monorepo attack-surface atlas (Wave L3, layer 2).

The atlas is a compressed orientation map, not a finding: it names subpackages,
entry points, middleware and sink-like calls so an explorer can lock the top
packages before reading files.  Every count comes from a literal scan of the
admitted tree; nothing is inferred from a package name.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

__all__ = ["PackageSurface", "RepoAtlas", "build_repo_atlas"]

_MANIFESTS = ("package.json", "pyproject.toml", "go.mod", "pom.xml")
_SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".kt",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".rs",
}
_ENTRY_PATTERNS = (
    re.compile(r"\b(?:app|router|server|r|api)\.(get|post|put|patch|delete|all)\s*\(\s*['\"]([^'\"]+)"),
    re.compile(r"@(?:app|router|bp)\.(?:get|post|put|patch|delete|route)\s*\(\s*['\"]([^'\"]+)"),
    re.compile(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*['\"]([^'\"]+)"),
    re.compile(r"\b(?:HandleFunc|Handle)\s*\(\s*['\"]([^'\"]+)"),
)
_MIDDLEWARE_PATTERNS = (
    re.compile(r"\b(?:app|router|r)\.use\s*\("),
    re.compile(r"@(?:app|router)\.middleware"),
    re.compile(r"\badd_middleware\s*\("),
    re.compile(r"\bUse\s*\("),
)
_SINK_PATTERNS = {
    "command": re.compile(r"\b(?:exec|execSync|spawn|spawnSync|system|popen|subprocess\.(?:run|call|Popen)|Runtime\.getRuntime\(\)\.exec)\b"),
    "path": re.compile(r"\b(?:readFile|readFileSync|sendFile|open|Path\.join|os\.path\.join|filepath\.Join)\b"),
    "ssrf": re.compile(r"\b(?:fetch|axios\.(?:get|post)|requests\.(?:get|post)|http\.Get|urlopen)\s*\("),
    "template": re.compile(r"\b(?:render_template_string|Template\(|eval|Function\(|jinja2\.Template)\b"),
    "deserialize": re.compile(r"\b(?:pickle\.loads|yaml\.load|unserialize|ObjectInputStream|readObject|JSON\.parse)\b"),
    "memory": re.compile(r"\b(?:memcpy|memmove|strcpy|strcat|sprintf|alloca|realloc)\b"),
}


@dataclass(slots=True)
class PackageSurface:
    name: str
    root: str
    manifests: tuple[str, ...] = ()
    files: int = 0
    entries: list[str] = field(default_factory=list)
    middleware: int = 0
    sinks: dict[str, int] = field(default_factory=dict)
    score: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "root": self.root,
            "manifests": list(self.manifests),
            "files": self.files,
            "entries": list(self.entries[:10]),
            "middleware": self.middleware,
            "sinks": dict(sorted(self.sinks.items())),
            "score": round(self.score, 3),
        }


@dataclass(slots=True)
class RepoAtlas:
    packages: list[PackageSurface]
    elapsed_ms: float
    total_files: int
    query: str = ""

    def top(self, n: int = 2) -> list[PackageSurface]:
        return self.packages[:max(1, min(int(n), len(self.packages) or 1))]

    def to_prompt(self, max_chars: int = 6000) -> str:
        lines = [
            f"REPO ATLAS (0 LLM, {len(self.packages)} packages, "
            f"{self.total_files} files, {self.elapsed_ms:.0f} ms)"
        ]
        if self.query:
            lines.append(f"query={self.query}")
        for pkg in self.top(8):
            sink_text = ",".join(f"{key}:{value}" for key, value in sorted(pkg.sinks.items())) or "-"
            lines.append(
                f"- {pkg.name} [{pkg.root}] files={pkg.files} "
                f"entries={len(pkg.entries)} mw={pkg.middleware} "
                f"sinks={sink_text} score={pkg.score:.1f}")
            for entry in pkg.entries[:5]:
                lines.append(f"    entry {entry}")
            lines.append(
                f"    locked={pkg in self.top(2)}")
        text = "\n".join(lines)
        if len(text) > max_chars:
            text = text[: max(0, max_chars - 24)].rstrip() + "\n... atlas truncated ..."
        return text


def _package_roots(root: Path, max_dirs: int = 4000) -> list[tuple[Path, str, tuple[str, ...]]]:
    found: dict[Path, list[str]] = {}
    seen_dirs = 0
    for manifest in root.rglob("*"):
        if seen_dirs > max_dirs:
            break
        if not manifest.is_file() or manifest.name not in _MANIFESTS:
            continue
        seen_dirs += 1
        parent = manifest.parent.resolve()
        if not parent.is_relative_to(root):
            continue
        found.setdefault(parent, []).append(manifest.name)
    if not found:
        found[root] = []
    return [
        (path, "" if path == root else path.relative_to(root).as_posix(),
         tuple(sorted(names)))
        for path, names in sorted(found.items())
    ]


def build_repo_atlas(
    root: str | Path,
    *,
    query: str = "",
    max_files: int = 5000,
    top_packages: int = 2,
) -> RepoAtlas:
    """Build a bounded package/entry/sink map in one deterministic pass."""
    started = time.perf_counter()
    root_path = Path(root).resolve()
    packages: list[PackageSurface] = []
    total_files = 0
    query_terms = [item.lower() for item in str(query).split() if item.strip()]
    package_roots = _package_roots(root_path)
    all_dirs = [directory for directory, _rel, _manifests in package_roots]
    for directory, rel, manifests in package_roots:
        child_dirs = [
            candidate for candidate in all_dirs
            if candidate != directory and candidate.is_relative_to(directory)
        ]
        pkg = PackageSurface(
            name=rel.rsplit("/", 1)[-1] if rel else root_path.name,
            root=rel or ".",
            manifests=manifests,
        )
        for path in sorted(directory.rglob("*")):
            if total_files >= max_files:
                break
            if any(path.is_relative_to(child) for child in child_dirs):
                continue
            if not path.is_file() or path.suffix.lower() not in _SOURCE_SUFFIXES:
                continue
            if any(part in {".git", "node_modules", "dist", "build", "vendor"} for part in path.parts):
                continue
            total_files += 1
            pkg.files += 1
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            file_rel = path.relative_to(root_path).as_posix()
            for pattern in _ENTRY_PATTERNS:
                for match in pattern.finditer(text):
                    route = match.group(match.lastindex or 0)
                    pkg.entries.append(f"{file_rel}:{route}")
                    if len(pkg.entries) >= 50:
                        break
            for pattern in _MIDDLEWARE_PATTERNS:
                pkg.middleware += len(pattern.findall(text))
            for kind, pattern in _SINK_PATTERNS.items():
                hits = len(pattern.findall(text))
                if hits:
                    pkg.sinks[kind] = pkg.sinks.get(kind, 0) + hits
            lowered = text.lower()
            pkg.score += sum(2.0 for term in query_terms if term in lowered)
        pkg.score += len(pkg.entries) * 1.5 + pkg.middleware * 0.5
        pkg.score += sum(pkg.sinks.values()) * 0.3
        packages.append(pkg)
    packages.sort(key=lambda item: (-item.score, item.root))
    return RepoAtlas(
        packages=packages,
        elapsed_ms=(time.perf_counter() - started) * 1000.0,
        total_files=total_files,
        query=query,
    )
