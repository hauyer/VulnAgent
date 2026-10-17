"""Real-sample seed harvesting for long-running fuzz campaigns.

The production campaign previously bootstrapped its corpus from a 64-byte zero
block plus grammar/LLM-synthesized seeds only. Real open-source projects ship
the most valuable warm-up inputs inside their own trees: ``tests/data``,
``examples/``, ``fuzzing/corpus`` and ``regression`` suites contain files that
already reach deep parser paths. This module turns those on-disk samples into a
deterministic, deduplicated, provenance-labelled seed corpus the campaign can
feed libFuzzer as a *second* corpus directory (without touching the live
working corpus).

Design contract (this stage):

* **Pure.** No docker, no subprocess, no network unless a caller-injected
  ``downloader`` is explicitly provided. Container execution lives in the
  integration layer.
* **Honest.** Missing tests, empty dirs and unknown formats return empty lists
  / ``unavailable`` -- never fabricated seeds or silent network access.
* **Stable API.** ``discovery.py`` / ``episode_runner.py`` / ``target_ingest.py``
  are NOT modified here; wiring happens in a later integration step.
"""

from __future__ import annotations

import gzip
import io
import logging
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import Callable, Iterable, Sequence

__all__ = [
    "SeedDir",
    "HarvestedSeed",
    "CorpusSeed",
    "SeedVerdict",
    "PublicCorpusResult",
    "SeedCorpusAssembly",
    "CorpusSplit",
    "PUBLIC_SEED_SOURCES",
    "find_seed_dirs",
    "harvest_seeds",
    "classify_seed_file",
    "sniff_magic",
    "bundled_samples",
    "validate_seed_command",
    "classify_seed_run",
    "fetch_public_seed_corpus",
    "assemble_seed_corpus",
    "apply_verdicts",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants: directory layout, file filters, format identification.
# ---------------------------------------------------------------------------

#: Directory leaf names (or patterns) that hold real sample inputs.
_SEED_DIR_RULES: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("tests", re.compile(r"^(tests|test)$")),
    ("testdata", re.compile(r"^(testdata|testsdata)$")),
    ("examples", re.compile(r"^(examples|example)$")),
    ("demo", re.compile(r"^(demos|demo)$")),
    ("fuzz-corpus", re.compile(r"^(fuzzing|fuzz)$|^fuzz-")),
    ("corpus", re.compile(r"^(corpus)$|(-corpus$|_corpus$)")),
    ("samples", re.compile(r"^(samples|sample)$")),
    ("data", re.compile(r"^data$")),
    ("regression", re.compile(r"^(regression|regress)$")),
)

#: Path segments that are build / VCS / tool noise -- never a seed source.
_SKIP_DIR_SEGMENTS = frozenset({
    "build", "cmbuild", "cmake-build-debug", "cmake-build-release",
    "out", "dist", ".git", ".hg", ".svn", ".venv", "__pycache__",
    "node_modules", ".idea", ".vscode", ".tox", ".pytest_cache",
    "CMakeFiles", ".libs", "Debug", "Release", "x64", "x86", "install",
})

#: Source / build-artifact extensions that are NEVER corpus inputs (they are
#: harnesses, object files or compiler output, not samples to fuzz).
_EXCLUDED_EXT = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx",
    ".inc", ".def", ".py", ".pyc", ".sh", ".bash", ".bat", ".ps1",
    ".cmake", ".mak", ".o", ".obj", ".so", ".dylib", ".exe", ".com",
    ".dll", ".a", ".lib", ".lo", ".la", ".class", ".log", ".tmp",
    ".swp", ".gcno", ".gcda", ".gcov",
})

#: Extension -> format key (used only when magic-byte sniffing is inconclusive).
_EXT_FMT = {
    ".png": "png", ".jpg": "jpg", ".jpeg": "jpg", ".gif": "gif", ".bmp": "bmp",
    ".gz": "gz", ".tgz": "gz", ".zip": "zip", ".zlib": "zlib", ".zz": "zlib",
    ".json": "json", ".xml": "xml", ".svg": "xml", ".xhtml": "xml",
    ".html": "html", ".htm": "html",
    ".wav": "wav", ".pdf": "pdf",
    ".ini": "ini", ".conf": "ini", ".cfg": "ini",
    ".csv": "csv", ".txt": "txt", ".md": "txt",
    ".yaml": "yaml", ".yml": "yaml",
}

#: Formats that a format-pinned harvest still accepts as parser-agnostic extras
#: (plain text / config / CSV are harmless warm-up bytes for most parsers).
_GENERIC_FORMATS = frozenset({"txt", "ini", "csv", "plain", "binary"})

#: Conservative, convention-based public corpus locations. These are NEVER
#: touched by default: the caller must inject a ``downloader`` AND opt in.
#: The URLs follow the public OSS-Fuzz GCS corpus bucket convention and must be
#: verified at integration time; they are intentionally few and stale-safe.
PUBLIC_SEED_SOURCES: dict[str, tuple[str, ...]] = {
    "json": ("https://storage.googleapis.com/oss-fuzz-corpus/json/corpus.zip",),
    "xml": ("https://storage.googleapis.com/oss-fuzz-corpus/libxml2/corpus.zip",),
}


# ---------------------------------------------------------------------------
# Result DTOs (frozen, serializable, no I/O)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class SeedDir:
    """One on-disk directory that holds candidate sample inputs."""

    relpath: str          # src_root-relative posix path
    category: str         # tests / examples / fuzz-corpus / corpus / ...


@dataclass(frozen=True, slots=True)
class HarvestedSeed:
    """One real sample harvested from the target's own source tree."""

    relpath: str
    data: bytes
    sha256: str
    size: int
    source_category: str  # which SeedDir category it came from
    fmt: str              # classified format key


@dataclass(frozen=True, slots=True)
class CorpusSeed:
    """One final seed in the assembled warm-up corpus."""

    name: str             # suggested on-disk name (sha prefix)
    data: bytes
    sha256: str
    size: int
    fmt: str
    provenance: str       # harvested:<cat> | bundled | public


class SeedVerdict(str, Enum):
    """Outcome of single-seed harness re-run."""

    OK = "ok"
    CRASH = "crash"
    HARNESS_ERROR = "harness_error"
    TIMEOUT = "timeout"


@dataclass(frozen=True, slots=True)
class PublicCorpusResult:
    status: str           # unavailable | unsupported | fetched
    files: tuple[str, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class SeedCorpusAssembly:
    items: tuple[CorpusSeed, ...]
    total_candidates: int        # before dedup / filtering
    total_after_dedup: int       # actually kept
    by_provenance: dict[str, int]
    skipped: dict[str, int]      # reason -> count


@dataclass(frozen=True, slots=True)
class CorpusSplit:
    normal: tuple[CorpusSeed, ...]
    crash_seeds: tuple[CorpusSeed, ...]
    rejected: tuple[CorpusSeed, ...]


# ---------------------------------------------------------------------------
# Format identification
# ---------------------------------------------------------------------------

def sniff_magic(head: bytes) -> str | None:
    """Classify a file by its leading bytes; ``None`` when no known signature."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return "gif"
    if head.startswith(b"BM"):
        return "bmp"
    if head.startswith(b"\x1f\x8b"):
        return "gz"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "wav"
    return None


def classify_seed_file(path: Path) -> str:
    """Classify one candidate file: magic bytes win over extension, extension
    over a text/binary guess. Returns ``""`` when it cannot be recognized."""
    try:
        head = Path(path).read_bytes()[:16]
    except OSError:
        return ""
    magic = sniff_magic(head)
    if magic:
        return magic
    ext = Path(path).suffix.lower()
    if ext in _EXT_FMT:
        return _EXT_FMT[ext]
    # No known magic, no known extension: cheap text probe.
    try:
        head.decode("utf-8")
        return "txt"
    except UnicodeDecodeError:
        return ""


# ---------------------------------------------------------------------------
# Directory discovery + harvesting
# ---------------------------------------------------------------------------

def find_seed_dirs(src_root: str | Path) -> list[SeedDir]:
    """Locate every directory under ``src_root`` that plausibly holds samples.

    Build-output / VCS / tool segments are skipped entirely. Never raises on a
    missing root; returns an empty list instead.
    """
    root = Path(src_root)
    if not root.is_dir():
        return []
    found: list[SeedDir] = []
    for dirpath in root.rglob("*"):
        if not dirpath.is_dir() or dirpath.is_symlink():
            continue
        rel = dirpath.relative_to(root).as_posix()
        segs = rel.split("/") if rel != "." else []
        if any(seg in _SKIP_DIR_SEGMENTS for seg in segs):
            continue
        leaf = dirpath.name
        for category, pattern in _SEED_DIR_RULES:
            if pattern.match(leaf):
                found.append(SeedDir(relpath=rel, category=category))
                break
    found.sort(key=lambda d: d.relpath)
    return found


def harvest_seeds(
    src_root: str | Path,
    *,
    fmt: str | None = None,
    max_bytes: int = 2_000_000,
    max_files: int = 512,
    include_extensions: Sequence[str] | None = None,
) -> list[HarvestedSeed]:
    """Collect real sample files from the target's own tree.

    Args:
        src_root: extracted project source root.
        fmt: optional target format pin. When set, only files classified as
            ``fmt`` (plus parser-agnostic text/config) are kept.
        max_bytes: per-file size ceiling (keeps videos/CD-ROM images out).
        max_files: hard total count ceiling.
        include_extensions: optional allow-list of lower-cased extensions.
    """
    root = Path(src_root)
    dirs = find_seed_dirs(root)
    if not dirs:
        return []
    # Deepest dirs first: a sample under tests/data is provenanced as "data"
    # rather than the overlapping parent "tests". The sha256 seen-set below
    # then skips it when the parent dir is scanned.
    dirs = sorted(dirs, key=lambda d: (-d.relpath.count("/"), d.relpath))
    wanted = {e.lower() if e.startswith(".") else f".{e.lower()}"
              for e in (include_extensions or [])}
    seen: set[str] = set()
    out: list[HarvestedSeed] = []
    for d in dirs:
        base = root / d.relpath
        entries = sorted(p for p in base.rglob("*") if p.is_file())
        for p in entries:
            if len(out) >= max_files:
                return out
            if p.is_symlink():
                continue
            ext = p.suffix.lower()
            if ext in _EXCLUDED_EXT:
                continue
            if wanted and ext not in wanted:
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if size == 0 or size > max_bytes:
                continue
            file_fmt = classify_seed_file(p)
            if not file_fmt:
                # Extensionless raw blobs are legitimate only inside a fuzz
                # corpus directory; elsewhere they are unidentifiable noise.
                if ext == "" and d.category in ("fuzz-corpus", "corpus"):
                    file_fmt = "binary"
                else:
                    continue
            if fmt and file_fmt != fmt and file_fmt not in _GENERIC_FORMATS:
                continue
            try:
                data = p.read_bytes()
            except OSError:
                continue
            digest = sha256(data).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            out.append(HarvestedSeed(
                relpath=p.relative_to(root).as_posix(),
                data=data,
                sha256=digest,
                size=size,
                source_category=d.category,
                fmt=file_fmt,
            ))
    return out


# ---------------------------------------------------------------------------
# Built-in minimal-but-legal samples (fallback when the project ships none)
# ---------------------------------------------------------------------------

def _png_sample() -> bytes:
    """A genuine 1x1 RGBA PNG with correct chunk CRCs (inflatable IDAT)."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        return (struct.pack(">I", len(data)) + body
                + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    raw = b"\x00" + bytes((0, 0, 0, 255))  # filter byte + opaque black pixel
    idat = zlib.compress(raw)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", idat) + chunk(b"IEND", b""))


def _bmp_sample() -> bytes:
    """A genuine 1x1 24bpp BMP (valid BITMAPFILEHEADER + INFOHEADER)."""
    row = bytes((0, 0, 0, 0))  # B, G, pad rows to 4 bytes
    offset = 14 + 40
    fh = b"BM" + struct.pack("<IHHI", offset + len(row), 0, 0, offset)
    dib = struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 24, 0,
                      len(row), 0, 0, 0, 0)
    return fh + dib + row


def _gif_sample() -> bytes:
    """GIF89a signature + logical screen descriptor + global color table +
    trailer. NOTE: header-valid only (no image frame); parsers should treat it
    as a format probe, not a decodable picture."""
    return (b"GIF89a"
            + struct.pack("<HH", 1, 1)
            + bytes((0x80, 0, 0))            # GCT present, 2 entries
            + bytes((0, 0, 0, 255, 255, 255))
            + b"\x3b")


def _jpg_sample() -> bytes:
    """JPEG SOI + minimal JFIF APP0 + EOI. Header-valid only."""
    return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00"
            b"\x00\x01\x00\x01\x00\x00\xff\xd9")


def _wav_sample() -> bytes:
    """A valid 8-bit mono PCM WAVE chunk (chunk-length arithmetic intact)."""
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
    data = b"\x80" * 16
    riff = b"RIFF" + struct.pack("<I", 4 + len(fmt) + 8 + len(data)) + b"WAVE"
    return riff + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(data)) + data


def _zip_sample() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.txt", "seed")
    return buf.getvalue()


def _pdf_sample() -> bytes:
    return (b"%PDF-1.4\n1 0 obj\n<</Type/Catalog>>\nendobj\n"
            b"trailer\n<</Root 1 0 R>>\n%%EOF\n")


_BUNDLED_BUILDERS: dict[str, Callable[[], bytes]] = {
    "png": _png_sample,
    "bmp": _bmp_sample,
    "gif": _gif_sample,
    "jpg": _jpg_sample,
    "wav": _wav_sample,
    "zip": _zip_sample,
    "pdf": _pdf_sample,
    "gz": lambda: gzip.compress(b"vulnagent bundled seed"),
    "zlib": lambda: zlib.compress(b"vulnagent bundled seed"),
    "json": lambda: b'{"key":"value","n":1}',
    "xml": lambda: b'<?xml version="1.0"?><root><child/></root>',
    "html": lambda: b"<html><body><p>hi</p></body></html>",
    "ini": lambda: b"[main]\nkey=value\n",
    "csv": lambda: b"a,b,c\n1,2,3\n",
    "txt": lambda: b"plain text seed\n",
    "plain": lambda: b"\x00\x01\x02\x03 raw blob\n",
}


def bundled_samples(fmt: str) -> list[bytes]:
    """Return the tiny built-in warm-up bytes for ``fmt`` ([] if unsupported).

    Honesty note: png/bmp/gz/zip/zlib/json/xml/html/csv/ini/txt/wav are fully
    parseable by the Python standard library; gif/jpg/pdf are header-valid
    probes (correct signatures, no full object tree).
    """
    builder = _BUNDLED_BUILDERS.get(fmt)
    if builder is None:
        return []
    return [builder()]


# ---------------------------------------------------------------------------
# Single-seed validation command + result classification (pure; no execution)
# ---------------------------------------------------------------------------

def validate_seed_command(
    binary: str | Path,
    seed_path: str | Path,
    *,
    timeout_s: int = 10,
) -> list[str]:
    """Build the argv for running a libFuzzer harness once on one seed.

    libFuzzer treats a positional file as "run exactly this input and exit";
    ``-timeout`` bounds the run. The integration layer is responsible for
    actually executing this inside the isolated container.
    """
    return [str(binary), f"-timeout={int(timeout_s)}", str(seed_path)]


_CRASH_MARKERS = (
    "AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer",
    "heap-buffer-overflow", "stack-buffer-overflow",
    "global-buffer-overflow", "dynamic-stack-buffer-overflow",
    "use-after-free", "use-after-return", "SEGV", "SIGABRT",
    "runtime error",
)


def classify_seed_run(returncode: int, stdout: str, stderr: str) -> SeedVerdict:
    """Classify a single-seed harness run without re-executing anything.

    * CRASH  -- killed by signal (rc < 0) or any sanitizer/ASAN marker.
    * OK     -- rc == 0.
    * TIMEOUT-- non-zero, no sanitizer marker, output mentions timeout.
    * HARNESS_ERROR -- anything else (bad binary, undefined symbol, usage).
    """
    text = f"{stdout}\n{stderr}"
    if returncode < 0:
        return SeedVerdict.CRASH
    if any(marker in text for marker in _CRASH_MARKERS):
        return SeedVerdict.CRASH
    if returncode == 0:
        return SeedVerdict.OK
    if "timeout" in text.lower():
        return SeedVerdict.TIMEOUT
    return SeedVerdict.HARNESS_ERROR


# ---------------------------------------------------------------------------
# Optional public corpus fetch (default OFF, injectable downloader)
# ---------------------------------------------------------------------------

def fetch_public_seed_corpus(
    format_key: str,
    *,
    downloader: Callable[[str, Path], None] | None = None,
    dest: str | Path | None = None,
) -> PublicCorpusResult:
    """Fetch (or describe) a conservative public corpus for ``format_key``.

    No network is ever performed without an injected ``downloader``: with no
    downloader we return ``unavailable`` immediately. Tests pass a fake
    downloader; production wiring stays permission-gated.
    """
    urls = PUBLIC_SEED_SOURCES.get(format_key)
    if not urls:
        return PublicCorpusResult(
            status="unsupported", files=(),
            reason=f"no conservative public corpus mapped for format {format_key!r}",
        )
    if downloader is None:
        return PublicCorpusResult(
            status="unavailable", files=(),
            reason="no downloader injected; network access disabled by default",
        )
    dest_dir = Path(dest) if dest else Path(".")
    dest_dir.mkdir(parents=True, exist_ok=True)
    files: list[str] = []
    for i, url in enumerate(urls):
        out = dest_dir / f"public_{format_key}_{i}.bin"
        try:
            downloader(url, out)
        except Exception as exc:  # network must never kill the campaign
            logger.warning("public corpus download failed for %s: %s", url, exc)
            continue
        if out.is_file() and out.stat().st_size > 0:
            files.append(str(out))
    status = "fetched" if files else "unavailable"
    return PublicCorpusResult(
        status=status, files=tuple(files),
        reason=f"{len(files)} public source(s) written to {dest_dir}",
    )


# ---------------------------------------------------------------------------
# Corpus assembly: harvested + bundled + public, deduplicated, provenance-tagged
# ---------------------------------------------------------------------------

def assemble_seed_corpus(
    *,
    harvested: Iterable[HarvestedSeed] = (),
    bundled: Iterable[bytes] = (),
    public_seeds: Iterable[bytes] = (),
    fmt: str | None = None,
    max_files: int = 1024,
) -> SeedCorpusAssembly:
    """Merge every seed source into one deduplicated, provenance-tagged list.

    Precedence keeps the first occurrence (harvested real samples win over
    bundled fallbacks). Returns counts and skip-reason stats so the report can
    show exactly how many inputs each source contributed.
    """
    items: list[CorpusSeed] = []
    seen: set[str] = set()
    by_provenance: dict[str, int] = {}
    skipped = {"duplicate": 0, "fmt_filter": 0}
    candidates = 0

    def _add(data: bytes, provenance: str, item_fmt: str) -> None:
        nonlocal candidates
        candidates += 1
        digest = sha256(data).hexdigest()
        if digest in seen:
            skipped["duplicate"] += 1
            return
        if fmt and item_fmt != fmt and item_fmt not in _GENERIC_FORMATS:
            skipped["fmt_filter"] += 1
            return
        seen.add(digest)
        items.append(CorpusSeed(
            name=digest[:16], data=data, sha256=digest,
            size=len(data), fmt=item_fmt, provenance=provenance,
        ))
        by_provenance[provenance] = by_provenance.get(provenance, 0) + 1

    for seed in harvested:
        _add(seed.data, f"harvested:{seed.source_category}", seed.fmt)
    for data in bundled:
        _add(data, "bundled", fmt or "txt")
    for data in public_seeds:
        _add(data, "public", fmt or "binary")

    capped = items[:max_files]
    return SeedCorpusAssembly(
        items=tuple(capped),
        total_candidates=candidates,
        total_after_dedup=len(capped),
        by_provenance=dict(by_provenance),
        skipped=dict(skipped),
    )


def apply_verdicts(
    items: Iterable[CorpusSeed],
    verdicts: dict[str, SeedVerdict],
) -> CorpusSplit:
    """Split an assembled corpus by single-seed harness verdicts.

    Crashing seeds are quarantined for triage (never silently dropped);
    harness-error / timeout seeds are rejected; everything else enters the
    normal warm-up corpus.
    """
    normal: list[CorpusSeed] = []
    crash: list[CorpusSeed] = []
    rejected: list[CorpusSeed] = []
    for item in items:
        verdict = verdicts.get(item.sha256)
        if verdict is SeedVerdict.CRASH:
            crash.append(item)
        elif verdict is SeedVerdict.OK or verdict is None:
            normal.append(item)
        else:
            rejected.append(item)
    return CorpusSplit(
        normal=tuple(normal),
        crash_seeds=tuple(crash),
        rejected=tuple(rejected),
    )
