"""Stage 1: target ingestion / admission probe.

Given an authorized GitHub URL or a local tarball/directory, this module:

* downloads/copies the source into an isolated per-run workspace;
* probes the language (C vs C++) and build system (cmake / make / autotools);
* lists public entry APIs exported from the target's own public headers;
* registers every entry API as a :class:`~vulnagent.research.target_ref.TargetRef`
  in the shared :class:`~vulnagent.research.target_ref.CallSiteRegistry`, so the
  harness generator, the experiment spec and the verifier all resolve the same
  physical entry.

This is an *admission probe only*: it never configures, compiles or runs the
target. Downloads are permission-gated by caller intent (the caller must have
already confirmed authorization per project rule 10); this module only fetches
explicitly named sources.
"""

from __future__ import annotations

import logging
import re
import shutil
import tarfile
import urllib.request
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Callable, Iterable

from vulnagent.research.target_ref import (
    CallSiteRegistry,
    TargetRef,
    stable_callsite_id,
)

__all__ = [
    "EntryFunction",
    "TargetSpec",
    "TargetIngestResult",
    "TargetIngestor",
    "INGEST_PREFIX_LEN",
]

logger = logging.getLogger(__name__)

INGEST_PREFIX_LEN = 16

#: Words that look like return types in a naive header declaration scan but are
#: keywords / control flow, not functions.
_DECL_NON_FUNCTIONS = frozenset({
    "if", "for", "while", "switch", "return", "sizeof", "typedef",
    "struct", "enum", "union", "define", "include",
})

#: Heuristic C/C++ function declaration: optional qualifiers, a return type,
#: ``name(args);``, possibly spanning lines (matched with re.S on a
#: comment-stripped blob per header).
_DECL_RE = re.compile(
    r"^\s*(?:(?:static|extern|inline|VOID|void)\s+)?"
    r"(?:const\s+)?(?:[A-Za-z_][\w]*\s+)+[\*&]\s*"
    r"([A-Za-z_]\w*)\s*\(([^;{}]*?)\)\s*;",
    re.M,
)
_DECL_SIMPLE_RE = re.compile(
    r"^\s*(?:(?:static|extern|inline)\s+)?"
    r"(?:const\s+)?([A-Za-z_][\w]*)\s+([A-Za-z_]\w*)\s*\(([^;{}]*?)\)\s*;",
    re.M,
)

_GITHUB_URL_RE = re.compile(
    r"^https?://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"(?:\.git)?(?:/(?:tree|blob)/(?P<ref>[^/?#]+))?/?$"
)


@dataclass(frozen=True, slots=True)
class EntryFunction:
    """One public entry API discovered in a target header.

    Attributes:
        name: function name as declared.
        header: workspace-relative header path that declares it.
        signature: full declaration text (return type + name + args).
        return_type: best-effort return type token.
    """

    name: str
    header: str
    signature: str
    return_type: str


@dataclass(frozen=True, slots=True)
class TargetSpec:
    """Admission probe result for one target -- frozen, serializable, no I/O."""

    name: str
    source_url: str
    workspace: Path
    language: str  # "c" | "c++" | "unknown"
    build_system: str  # "cmake" | "make" | "autotools" | "unknown"
    header_files: tuple[str, ...]
    entry_functions: tuple[EntryFunction, ...]
    source_snapshot_id: str
    #: workspace-relative directories that directly contain public headers,
    #: e.g. ("source",) for lexbor or ("include",). build.sh consumes these
    #: as -I roots so the harness compile does not miss the public header tree.
    include_roots: tuple[str, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class TargetIngestResult:
    """What stage 1 hands to the harness generator: spec + registry."""

    spec: TargetSpec
    registry: CallSiteRegistry


def _sha256_prefix(path: Path, length: int = INGEST_PREFIX_LEN) -> str:
    h = sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:length]


def normalize_source(source: str) -> tuple[str, str]:
    """Split ``source`` into ``(kind, ref)``.

    kind is one of ``"github"`` (ref = codeload tarball URL), ``"tarball"`` or
    ``"directory"`` (ref = local path). Raising on anything else is deliberate:
    admission must be explicit, never a guessed mirror.
    """
    m = _GITHUB_URL_RE.match(source.strip())
    if m:
        ref = m.group("ref") or "HEAD"
        tarball = (
            f"https://codeload.github.com/{m.group('owner')}/"
            f"{m.group('repo')}/tar.gz/{ref}"
        )
        return "github", tarball
    p = Path(source)
    if p.is_dir():
        return "directory", str(p)
    if p.is_file() and source.lower().endswith((".tar.gz", ".tgz", ".tar")):
        return "tarball", str(p)
    raise ValueError(
        f"unsupported target source {source!r}: expected a GitHub URL, a "
        ".tar.gz/.tgz/.tar file, or an existing directory"
    )


def _detect_language(src_root: Path) -> str:
    cpp = sum(1 for _ in src_root.rglob("*.cpp")) + sum(1 for _ in src_root.rglob("*.cc"))
    c = sum(1 for _ in src_root.rglob("*.c"))
    if cpp and cpp >= c:
        return "c++"
    if c:
        return "c"
    return "unknown"


def _detect_build_system(src_root: Path) -> str:
    if (src_root / "CMakeLists.txt").is_file() or list(src_root.glob("**/CMakeLists.txt")):
        return "cmake"
    if (src_root / "configure").is_file() or (src_root / "autogen.sh").is_file():
        return "autotools"
    if (src_root / "Makefile").is_file() or list(src_root.glob("**/Makefile")):
        return "make"
    return "unknown"


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def parse_header_functions(header_path: Path) -> list[EntryFunction]:
    """Heuristically extract public function declarations from one header.

    Deliberately conservative admission probing: no AST, no preprocessor.
    Declarations are filtered against control-flow keywords so ``if (`` etc.
    never masquerade as APIs.
    """
    try:
        text = _strip_comments(header_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []
    found: list[EntryFunction] = []
    seen: set[str] = set()
    for m in _DECL_RE.finditer(text):
        name = m.group(1)
        if name in _DECL_NON_FUNCTIONS or name.startswith("_"):
            continue
        sig = " ".join(m.group(0).split())
        ret = sig[: sig.index(name)].strip()
        if name not in seen:
            seen.add(name)
            found.append(EntryFunction(name=name, header="", signature=sig, return_type=ret))
    for m in _DECL_SIMPLE_RE.finditer(text):
        ret, name, _args = m.group(1), m.group(2), m.group(3)
        if name in _DECL_NON_FUNCTIONS or name.startswith("_") or name in seen:
            continue
        sig = " ".join(m.group(0).split())
        if ret in ("struct", "enum", "union"):
            continue
        seen.add(name)
        found.append(EntryFunction(name=name, header="", signature=sig, return_type=ret))
    return found


class TargetIngestor:
    """Download/probe a target and register its entry APIs.

    Args:
        workspace_root: per-run isolated root, e.g. ``artifacts/auto_x/``.
        downloader: optional ``(url, dest_path) -> None`` for the tarball
            fetch; defaults to urllib. Injectable so tests never touch network.
    """

    def __init__(
        self,
        workspace_root: Path,
        downloader: Callable[[str, Path], None] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self._downloader = downloader or self._default_downloader

    @staticmethod
    def _default_downloader(url: str, dest: Path) -> None:
        logger.info("downloading target tarball %s -> %s", url, dest)
        req = urllib.request.Request(url, headers={"User-Agent": "VulnAgent-automation/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, dest.open("wb") as out:
            shutil.copyfileobj(resp, out)

    def ingest(self, source: str) -> TargetIngestResult:
        kind, ref = normalize_source(source)
        # Single canonical layout, host and container aligned:
        #   <workspace_root>/src           -- extracted source tree
        #   <workspace_root>/source.tar.gz -- the fetched tarball
        # The docker runner mounts <workspace_root> at /workspace, so the
        # container always sees /workspace/src -- no double nesting.
        workdir = self.workspace_root
        src_root = workdir / "src"
        workdir.mkdir(parents=True, exist_ok=True)
        src_root.mkdir(parents=True, exist_ok=True)

        tarball = workdir / "source.tar.gz"
        if kind == "github":
            self._downloader(ref, tarball)
            self._extract(tarball, src_root)
        elif kind == "tarball":
            shutil.copyfile(ref, tarball)
            self._extract(tarball, src_root)
        else:  # directory
            shutil.copytree(ref, src_root, dirs_exist_ok=True)

        # The extracted tarball usually nests a single top-level directory;
        # collapse it so /workspace/src contains the project root directly.
        top_level = [p for p in src_root.iterdir() if not p.name.startswith(".")]
        if len(top_level) == 1 and top_level[0].is_dir():
            inner = top_level[0]
            tmp = src_root.parent / "_src_tmp"
            shutil.move(str(inner), str(tmp))
            for child in tmp.iterdir():
                shutil.move(str(child), str(src_root / child.name))
            shutil.rmtree(tmp)

        name = Path(source).stem or "target"
        language = _detect_language(src_root)
        build_system = _detect_build_system(src_root)

        headers = sorted({
            p.relative_to(src_root).as_posix()
            for p in self._candidate_headers(src_root)
        })
        include_roots = self._detect_include_roots(src_root, headers)
        entries: list[EntryFunction] = []
        for rel in headers:
            for ef in parse_header_functions(src_root / rel):
                entries.append(EntryFunction(
                    name=ef.name, header=rel,
                    signature=ef.signature, return_type=ef.return_type,
                ))

        snapshot_id = f"snap-{sha256((source + str(workdir)).encode()).hexdigest()[:12]}"
        registry = self._register_entries(
            src_root, headers, entries, snapshot_id,
        )

        warnings: list[str] = []
        if build_system == "unknown":
            warnings.append("no CMakeLists/Makefile/configure detected; build.sh needs manual source list")
        if not entries:
            warnings.append("no public entry API discovered in headers; template harness falls back to generic calls")

        spec = TargetSpec(
            name=re.sub(r"[^A-Za-z0-9_.-]", "_", name),
            source_url=source,
            workspace=workdir,
            language=language,
            build_system=build_system,
            header_files=tuple(headers),
            entry_functions=tuple(entries),
            source_snapshot_id=snapshot_id,
            include_roots=include_roots,
            warnings=tuple(warnings),
        )
        logger.info(
            "ingested target %s: lang=%s build=%s headers=%d entries=%d",
            name, language, build_system, len(headers), len(entries),
        )
        return TargetIngestResult(spec=spec, registry=registry)

    @staticmethod
    def _candidate_headers(src_root: Path) -> Iterable[Path]:
        for ext in ("*.h", "*.hpp", "*.hh"):
            yield from src_root.rglob(ext)

    @staticmethod
    def _detect_include_roots(src_root: Path, headers: list[str]) -> tuple[str, ...]:
        """Pick the directory that is the root of the PUBLIC header tree.

        build.sh uses these as ``-I`` roots. The old shallow-depth heuristic
        picked incidental ``benchmarks/`` / ``test/unit`` dirs (headers at
        depth <=2) while missing the real public root for lexbor-style layouts
        where every public header lives several levels deep
        (``source/lexbor/html/html.h``).

        The public root is the top-level subtree that contains the BULK of the
        headers (the dominant header tree), e.g. ``source`` for lexbor (250 of
        299 headers) or ``include`` for a plain library. ``.`` (the src root)
        is always kept as a fallback. Incidental test/benchmark/example dirs
        that hold only a handful of headers are NOT added.
        """
        roots: set[str] = {"."}
        counts: dict[str, int] = {}
        for rel in headers:
            top = rel.split("/", 1)[0] if "/" in rel else ""
            if top:
                counts[top] = counts.get(top, 0) + 1
        if not counts:
            return tuple(sorted(roots))
        dominant = max(counts.values())
        # Keep any top-level subtree that holds a material share of the headers
        # (>= 60% of the dominant tree, but at least one header). For lexbor
        # only ``source`` (250) qualifies; ``benchmarks``/``test`` (1..9) do
        # not. For a small lib with a single public header, that header's
        # directory is still picked.
        for top, n in counts.items():
            if n >= max(1, dominant * 0.6):
                roots.add(top)
        return tuple(sorted(roots))

    @staticmethod
    def _extract(tarball: Path, dest: Path) -> None:
        logger.info("extracting %s -> %s", tarball, dest)
        with tarfile.open(tarball, "r:*") as tf:
            tf.extractall(dest, filter="data")

    @staticmethod
    def _register_entries(
        src_root: Path,
        headers: list[str],
        entries: list[EntryFunction],
        snapshot_id: str,
    ) -> CallSiteRegistry:
        registry = CallSiteRegistry()
        header_hash = {
            rel: _sha256_prefix(src_root / rel) for rel in headers
        }
        # WP2: a header *declaration* is NOT an executed call site and NOT a
        # vulnerability location. It is uniquely identified by
        # (snapshot, header file, header hash, declared name), so the stable
        # id must NOT depend on enumerate() order -- inserting another header
        # or reordering the scan must not shift later ids. line stays None,
        # so these entries are never returned by CallSiteRegistry.resolve
        # (file, line) and cannot be mistaken for a real AST call point.
        for ef in entries:
            sid = stable_callsite_id(
                source_snapshot_id=snapshot_id,
                file_path=ef.header or "unknown.h",
                file_hash=header_hash.get(ef.header, ""),
                enclosing_function="(public-entry)",
                callee_name=ef.name,
                line_start=0,
                line_end=0,
                column=-1,
                occurrence=0,
            )
            ref = TargetRef(
                source_location=f"{ef.header or 'unknown.h'}:0",
                stable_callsite_id=sid,
                enclosing_function="(public-entry)",
                callee_name=ef.name,
                file=ef.header or "unknown.h",
                line=None,
                column=None,
                file_hash=header_hash.get(ef.header, ""),
                source_snapshot_id=snapshot_id,
                entry_api=ef.name,
            )
            registry.register(ref)
        return registry
