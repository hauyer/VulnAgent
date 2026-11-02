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

from vulnagent.analyzers.source.parser import NativeSourceParseError, NativeSourceParser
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

#: Path segments that are build outputs / VCS / tool noise. A header directory
#: carrying one of these segments is never registered as an ``-I`` root (the
#: cmake build tree, for instance, contains copies of the public headers under
#: ``build/cmbuild``).
_BUILD_DIR_SEGMENTS = frozenset({
    "build", "cmbuild", "cmake-build", "out", "dist", ".git", ".venv",
    "__pycache__", "node_modules", "buildtree-fixed",
})

#: Words that look like return types in a naive header declaration scan but are
#: keywords / control flow, not functions.
_DECL_NON_FUNCTIONS = frozenset({
    "if", "for", "while", "switch", "return", "sizeof", "typedef",
    "struct", "enum", "union", "define", "include",
})

#: A captured *function name* that is actually a type keyword (e.g. leaked
#: from a ``typedef int (*foo)(...);`` line) is never a public entry.
_DECL_NAME_BLOCKLIST = frozenset({
    "int", "void", "char", "short", "long", "float", "double",
    "unsigned", "signed", "struct", "enum", "union", "const",
})

#: Heuristic C/C++ function declaration: optional qualifiers, a return type,
#: ``name(args);``, possibly spanning lines (matched with re.S on a
#: comment-stripped blob per header). The leading storage class is captured so
#: ``static`` (internal linkage helpers that can never be linked from a fuzz
#: harness) can be excluded from the public entry set.
_DECL_RE = re.compile(
    r"^\s*(?P<storage>(?:static|extern|inline|VOID|void)\s+)?"
    r"(?:const\s+)?(?:[A-Za-z_]\w*[*&]?\s+)+[*&]?\s*"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^;{}]*?)\)\s*;",
    re.M,
)
#: Fallback for non-pointer return types. The return type may carry several
#: tokens (``int ONIG_VARIADIC_FUNC_ATTR foo(...)``) so we consume a run of
#: type words and take the last identifier before ``(`` as the name.
_DECL_SIMPLE_RE = re.compile(
    r"^\s*(?P<storage>(?:static|extern|inline)\s+)*"
    r"(?:(?:const|ONIG_VARIADIC_FUNC_ATTR|DUK_EXTERNAL)\s+)*"
    r"(?:[A-Za-z_][\w]*\s+)+"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^;{}]*?)\)\s*;",
    re.M,
)

#: K&R prototyped-declaration macros used by some autotools projects
#: (oniguruma: ``int onig_new P_((args));``, ``PV_((...))`` for variadics).
#: In an ANSI compiler ``P_((a))`` expands to ``(a)``, so fold the macro away
#: before scanning -- otherwise the whole public API of such headers (the
#: pattern compiler, the regex matcher) is invisible to the admission probe.
_PROTO_MACRO_RE = re.compile(r"\b(?:PV_|P_)\s*\(\s*\(")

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
    #: Source definition for a self-contained translation unit with no header.
    #: Empty for APIs admitted from declarations in public headers.
    source_file: str = ""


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
    #: C implementation files relative to the admitted source root.
    source_files: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class TargetIngestResult:
    """What stage 1 hands to the harness generator: spec + registry."""

    spec: TargetSpec
    registry: CallSiteRegistry


def _derive_target_name(kind: str, source: str, ref: str) -> str:
    """Derive a stable, human-readable target name.

    The old ``Path(source).stem`` used the raw URL/path: for
    ``https://github.com/ccxvii/mujs/tree/1.3.7`` pathlib took the last path
    component ``1.3.7`` and stripped the ``.7`` suffix as an extension, so the
    target was ingested as ``"1.3"`` and every artifact (harness, dict, binary)
    was named after a version number.

    Rules:

    * GitHub sources -> the repository name (``mujs``), never the ref;
    * tarball sources -> the archive basename with ``.tar.gz``/``.zip`` and a
      trailing ``-<version>`` / ``-v<version>`` suffix stripped
      (``mujs-1.3.7.tar.gz`` -> ``mujs``);
    * directory sources -> the directory basename.
    """
    if kind == "github":
        m = _GITHUB_URL_RE.match(source.strip())
        if m and m.group("repo"):
            return m.group("repo")
    base = Path(ref).name
    stem = base
    for suffix in (".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar", ".zip"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    # mujs-1.3.7 / mujs-v1.3.7 -> mujs. Keep a name that itself ends in digits
    # when nothing version-like (separator + v?digits(.digits)*) follows.
    stripped = re.sub(r"[-_][vV]?\d+(?:\.\d+)*$", "", stem)
    return stripped or stem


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
    # Fold K&R prototyping macros (``P_((args))`` -> ``(args)``) so headers
    # written in that dialect expose the same declarations as plain ones.
    text = _PROTO_MACRO_RE.sub("(", text)
    found: list[EntryFunction] = []
    seen: set[str] = set()
    for m in _DECL_RE.finditer(text):
        name = m.group("name")
        # Internal linkage: a ``static`` helper can never be linked from a fuzz
        # harness, and flooding the entry set with it drowns the real public
        # symbols (observed on autotools layouts where src/*.h declares the
        # static inlined helpers next to the public API).
        if re.search(r"\bstatic\b", m.group(0).split("(")[0]):
            continue
        if name in _DECL_NON_FUNCTIONS or name.startswith("_") or name in _DECL_NAME_BLOCKLIST:
            continue
        sig = " ".join(m.group(0).split())
        if sig.startswith("typedef"):
            continue
        ret = sig[: sig.index(name)].strip()
        if name not in seen:
            seen.add(name)
            found.append(EntryFunction(name=name, header="", signature=sig, return_type=ret))
    for m in _DECL_SIMPLE_RE.finditer(text):
        name, _args = m.group("name"), m.group("args")
        sig = " ".join(m.group(0).split())
        if re.search(r"\bstatic\b", m.group(0).split("(")[0]):
            continue
        if name in _DECL_NON_FUNCTIONS or name.startswith("_") or name in seen:
            continue
        if name in _DECL_NAME_BLOCKLIST:
            continue
        if sig.startswith("typedef"):
            continue
        ret = sig[: sig.index(name)].strip()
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

        name = _derive_target_name(kind, source, ref)
        language = _detect_language(src_root)
        build_system = _detect_build_system(src_root)

        headers = sorted({
            p.relative_to(src_root).as_posix()
            for p in self._candidate_headers(src_root)
        })
        source_files = self._candidate_sources(src_root)
        include_roots = self._detect_include_roots(src_root, headers, build_system)
        entries: list[EntryFunction] = []
        for rel in headers:
            for ef in parse_header_functions(src_root / rel):
                entries.append(EntryFunction(
                    name=ef.name, header=rel,
                    signature=ef.signature, return_type=ef.return_type,
                ))

        # A small but important real-world shape is a single self-contained C
        # parser source with no build metadata and no public header. Reuse the
        # repository's bounded Tree-sitter parser to identify linkable
        # definitions; do not create a second regex-based source parser here.
        source_entry_warning = ""
        if not entries and language == "c" and len(source_files) == 1:
            rel = source_files[0]
            try:
                parsed = NativeSourceParser().parse_file(src_root / rel, rel, "c")
                if parsed.has_syntax_error:
                    source_entry_warning = f"single-source C parser found syntax errors in {rel}; source entry discovery skipped"
                else:
                    entries.extend(
                        EntryFunction(
                            name=function.name,
                            header="",
                            signature=function.signature,
                            return_type=function.return_type,
                            source_file=rel,
                        )
                        for function in parsed.functions
                        if function.name not in {"<anonymous>", "main"}
                        and not function.is_static
                        and "(" in function.signature
                    )
            except NativeSourceParseError as exc:
                source_entry_warning = f"single-source C parser unavailable for {rel}: {exc}"

        snapshot_id = f"snap-{sha256((source + str(workdir)).encode()).hexdigest()[:12]}"
        registry = self._register_entries(
            src_root, headers, entries, snapshot_id,
        )

        warnings: list[str] = []
        if build_system == "unknown":
            if language == "c" and len(source_files) == 1:
                warnings.append("no build metadata detected; one C translation unit can use the bounded direct-build path")
            else:
                warnings.append("no CMakeLists/Makefile/configure detected; automatic build is unsupported for this source layout")
        if source_entry_warning:
            warnings.append(source_entry_warning)
        if not entries:
            warnings.append("no usable public or source-defined entry API discovered; harness generation cannot target a parser entry")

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
            source_files=source_files,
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
    def _candidate_sources(src_root: Path) -> tuple[str, ...]:
        """List implementation C files, excluding known generated trees."""
        return tuple(sorted(
            path.relative_to(src_root).as_posix()
            for path in src_root.rglob("*.c")
            if not any(part.lower() in _BUILD_DIR_SEGMENTS for part in path.relative_to(src_root).parts[:-1])
        ))

    @staticmethod
    def _detect_include_roots(
        src_root: Path, headers: list[str], build_system: str = "",
    ) -> tuple[str, ...]:
        """Pick the directories build.sh passes as ``-I`` roots.

        Two layers:

        1. The dominant public header tree at top level (e.g. ``source`` for
           lexbor, ``include`` for a plain library). Incidental
           ``benchmarks/`` / ``test/`` subtrees with only a handful of headers
           are NOT added.
        2. Every nested directory UNDER a selected root that actually contains a
           header (e.g. ``source/decoder`` for ``source/decoder/uavs3d.h``).
           The harness may include the public header by bare basename, so the
           directory holding it must be on the include path. Build-output trees
           (``build/cmbuild``, …) are excluded by :data:`_BUILD_DIR_SEGMENTS`.

        Autotools projects frequently ship the public headers directly in
        ``src/`` (oniguruma: ``src/oniguruma.h``) instead of ``include/``. The
        dominant-tree threshold below can under-select ``src/`` when another
        incidental tree happens to hold more headers, so for autotools builds
        we seed ``src/`` explicitly whenever it holds headers.
        """
        roots: set[str] = {"."}
        counts: dict[str, int] = {}
        for rel in headers:
            top = rel.split("/", 1)[0] if "/" in rel else ""
            if top:
                counts[top] = counts.get(top, 0) + 1
        if build_system == "autotools" and any(h.startswith("src/") for h in headers):
            if "src" not in _BUILD_DIR_SEGMENTS:
                roots.add("src")
        if counts:
            dominant = max(counts.values())
            # Keep any top-level subtree that holds a material share of the
            # headers (>= 60% of the dominant tree, but at least one header).
            # Build-output / VCS segments are never include roots even if they
            # happen to hold header copies.
            for top, n in counts.items():
                if top in _BUILD_DIR_SEGMENTS:
                    continue
                if n >= max(1, dominant * 0.6):
                    roots.add(top)
        # Nested header directories inside a selected public root. A directory
        # whose top-level segment was never selected (incidental test/benchmark)
        # stays out even if it holds headers.
        for rel in headers:
            directory = str(Path(rel).parent).replace("\\", "/")
            if directory in ("", "."):
                continue
            if any(seg in _BUILD_DIR_SEGMENTS for seg in directory.split("/")):
                continue
            top = directory.split("/", 1)[0]
            if top in roots:
                roots.add(directory)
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
        file_hash = {rel: _sha256_prefix(src_root / rel) for rel in headers}
        file_hash.update({
            ef.source_file: _sha256_prefix(src_root / ef.source_file)
            for ef in entries if ef.source_file and ef.source_file not in file_hash
        })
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
                file_path=ef.header or ef.source_file or "unknown.h",
                file_hash=file_hash.get(ef.header or ef.source_file, ""),
                enclosing_function="(public-entry)",
                callee_name=ef.name,
                line_start=0,
                line_end=0,
                column=-1,
                occurrence=0,
            )
            ref = TargetRef(
                source_location=f"{ef.header or ef.source_file or 'unknown.h'}:0",
                stable_callsite_id=sid,
                enclosing_function="(public-entry)",
                callee_name=ef.name,
                file=ef.header or ef.source_file or "unknown.h",
                line=None,
                column=None,
                file_hash=file_hash.get(ef.header or ef.source_file, ""),
                source_snapshot_id=snapshot_id,
                entry_api=ef.name,
            )
            registry.register(ref)
        return registry
