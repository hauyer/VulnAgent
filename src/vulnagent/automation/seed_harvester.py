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
import binascii
import io
import json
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
    "SeedSourceFetchReport",
    "HarvestEntry",
    "HarvestSelection",
    "PUBLIC_SEED_SOURCES",
    "HARVEST_SOURCE",
    "TEXT_FORMATS",
    "SAMPLE_SEGMENT_RE",
    "find_seed_dirs",
    "harvest_seeds",
    "classify_seed_file",
    "classify_seed_bytes",
    "sniff_magic",
    "bundled_samples",
    "validate_seed_command",
    "classify_seed_run",
    "fetch_public_seed_corpus",
    "assemble_seed_corpus",
    "apply_verdicts",
    "download_seed_sources",
    "format_family",
    "infer_expected_formats",
    "parse_harvest_report",
    "select_harvested",
    "dict_tokens",
    "harvest_script_body",
    "nul_terminated_twins",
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
    ".js": "js", ".mjs": "js", ".cjs": "js",
    ".wav": "wav", ".pdf": "pdf",
    ".ini": "ini", ".conf": "ini", ".cfg": "ini",
    ".csv": "csv", ".txt": "txt", ".md": "txt",
    ".yaml": "yaml", ".yml": "yaml",
    ".rar": "rar5", ".7z": "7z", ".xz": "xz",
}

#: Formats that a format-pinned harvest still accepts as parser-agnostic extras
#: (plain text / config / CSV are harmless warm-up bytes for most parsers).
_GENERIC_FORMATS = frozenset({"txt", "ini", "csv", "plain", "binary"})

#: Formats whose bytes are text a parser reads character-by-character. Used to
#: infer the target's expected input family from its own zip/dict evidence.
TEXT_FORMATS = frozenset({
    "txt", "js", "xml", "json", "html", "csv", "ini", "yaml", "svg", "plain",
})

#: ``seed_source`` channel for real samples harvested from the target's own
#: source tree inside the image. Distinct from the OSS seed ``zip`` and the
#: dictionary-token ``dict`` channels so reports can attribute coverage.
HARVEST_SOURCE = "harvest"

#: Generic path-segment pattern for directories that conventionally hold
#: sample inputs. It deliberately names *semantics* (test / example / corpus /
#: fixture / regression), never a concrete project or directory layout, so the
#: same rule applies to every target.
SAMPLE_SEGMENT_RE = re.compile(
    r"(?:^|[/_.-])"
    r"(?:tests?|testdata|testsdata|examples?|demos?|samples?|corpus|fuzz(?:ing)?|"
    r"regression|regress|fixtures?|testcases?)"
    r"(?:$|[/_.-])",
    re.IGNORECASE,
)

#: Extensions that are harness source / build output, never corpus input.
_HARVEST_EXCLUDED_EXT = _EXCLUDED_EXT | frozenset({
    ".m4", ".am", ".in", ".tmpl", ".rst", ".tex", ".1", ".3", ".html.in",
})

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


@dataclass(frozen=True, slots=True)
class HarvestEntry:
    """One candidate reported by the in-image generic harvest script.

    The script only copies bytes and reports identity + origin; classification
    and selection happen host-side so they stay pure and unit-testable.
    """

    sha256: str
    size: int
    relpath: str      # image-relative path under /src
    category: str     # sample-token segment name, or "referenced"


@dataclass(frozen=True, slots=True)
class HarvestSelection:
    """Result of applying the generic relevance + distribution quota rules."""

    selected: tuple[HarvestedSeed, ...]
    by_category: dict[str, int]
    by_size_bucket: dict[str, int]
    dropped: dict[str, int]
    total_candidates: int

    @property
    def kept(self) -> int:
        return len(self.selected)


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
    if head.startswith(b"Rar!\x1a\x07\x01\x00"):
        return "rar5"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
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
        head = Path(path).read_bytes()[:256]
    except OSError:
        return ""
    return classify_seed_bytes(head, name=Path(path).name)


def classify_seed_bytes(data: bytes, *, name: str = "") -> str:
    """Classify in-memory bytes; ``name`` supplies a usable extension hint."""
    magic = sniff_magic(data[:16])
    if magic:
        return magic
    ext = Path(name).suffix.lower() if name else ""
    if ext in _EXT_FMT:
        return _EXT_FMT[ext]
    try:
        data[:64].decode("utf-8")
        return "txt"
    except UnicodeDecodeError:
        return ""


def _decode_uuencoded_sample(data: bytes, *, max_bytes: int) -> bytes | None:
    """Decode a standard uuencoded test fixture without writing an output file."""
    lines = data.splitlines()
    if len(lines) < 3 or not lines[0].startswith(b"begin ") or lines[-1].strip() != b"end":
        return None
    decoded = bytearray()
    for line in lines[1:-1]:
        if not line:
            continue
        try:
            decoded.extend(binascii.a2b_uu(line))
        except (binascii.Error, ValueError):
            return None
        if len(decoded) > max_bytes:
            return None
    return bytes(decoded) if decoded else None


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
            try:
                raw_data = p.read_bytes()
            except OSError:
                continue
            data = raw_data
            if ext == ".uu":
                decoded = _decode_uuencoded_sample(raw_data, max_bytes=max_bytes)
                if decoded is None:
                    continue
                data = decoded
                file_fmt = sniff_magic(data[:16]) or _EXT_FMT.get(
                    Path(p.stem).suffix.lower(), ""
                )
            else:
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
            if len(data) > max_bytes:
                continue
            digest = sha256(data).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            out.append(HarvestedSeed(
                relpath=p.relative_to(root).as_posix(),
                data=data,
                sha256=digest,
                size=len(data),
                source_category=d.category,
                fmt=file_fmt,
            ))
    return out


# ---------------------------------------------------------------------------
# Generic in-image harvest: category derivation, report parsing, selection
# ---------------------------------------------------------------------------

def _entry_category(relpath: str) -> str:
    """Derive a provenance category from a path using the generic semantics
    pattern; paths that only matched a test-script reference fall back to
    ``referenced``."""
    for segment in relpath.replace("\\", "/").split("/"):
        if SAMPLE_SEGMENT_RE.fullmatch(segment):
            return segment.lower()
    return "referenced"


def parse_harvest_report(text: str) -> list[HarvestEntry]:
    """Parse the ``HARVEST<TAB>sha<TAB>size<TAB>relpath`` lines emitted by the
    in-image harvest script. Unknown/garbled lines are ignored, never guessed.
    """
    entries: list[HarvestEntry] = []
    seen: set[str] = set()
    for line in text.splitlines():
        parts = line.rstrip("\r").split("\t")
        if len(parts) != 4 or parts[0] != "HARVEST":
            continue
        digest, size_raw, relpath = parts[1], parts[2], parts[3]
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            continue
        try:
            size = int(size_raw)
        except ValueError:
            continue
        if size <= 0 or digest in seen or not relpath:
            continue
        seen.add(digest)
        entries.append(HarvestEntry(
            sha256=digest, size=size, relpath=relpath,
            category=_entry_category(relpath)))
    return entries


def format_family(fmt: str) -> str:
    """Map a concrete format key to ``text`` / ``binary`` / ``unknown``."""
    if fmt in TEXT_FORMATS:
        return "text"
    return "binary" if fmt else "unknown"


def infer_expected_formats(formats: Iterable[str]) -> frozenset[str]:
    """Infer the target's expected input family from its own seed evidence.

    The OSS seed zip and the shipped ``.dict`` are produced by the same project
    as the fuzzer, so their formats are a target-agnostic proxy for "what the
    entry point accepts". Returns concrete formats plus the family tags.
    """
    concrete = {f for f in formats if f}
    if not concrete:
        return frozenset()
    families = {format_family(f) for f in concrete}
    return frozenset(concrete | families)


def _matches_expected(fmt: str, expected: frozenset[str]) -> bool:
    if not expected:
        return True
    if fmt in expected:
        return True
    return format_family(fmt) in expected


def _size_bucket(size: int) -> str:
    """Log2 size bucket (1 B .. 256 KiB+), used to keep the corpus spread out
    instead of dominated by whichever directory ships the largest files."""
    return f"2^{min(18, max(0, size.bit_length() - 1))}"


def select_harvested(
    entries: Sequence[HarvestedSeed],
    *,
    expected_formats: Iterable[str] = (),
    max_files: int = 1024,
    per_category_cap: int = 320,
    per_size_bucket_cap: int = 320,
) -> HarvestSelection:
    """Filter + trim harvested samples with generic, testable rules.

    Rules, in order:
      1. drop unclassified bytes and files whose family contradicts the
         target's own evidence (``expected_formats``);
      2. interleave the log2 size buckets so small fixture files and a few
         larger documents both survive (reasonable size distribution);
      3. cap per category and per size bucket, then the global ``max_files``.

    Everything is deterministic: equal inputs always yield the same corpus.
    """
    expected = frozenset(expected_formats)
    dropped = {
        "unclassified": 0,
        "format_mismatch": 0,
        "category_cap": 0,
        "size_bucket_cap": 0,
        "max_files": 0,
    }
    candidates = [e for e in entries if e.size > 0]
    eligible: list[HarvestedSeed] = []
    for seed in candidates:
        if not seed.fmt:
            dropped["unclassified"] += 1
            continue
        if not _matches_expected(seed.fmt, expected):
            dropped["format_mismatch"] += 1
            continue
        eligible.append(seed)

    buckets: dict[str, list[HarvestedSeed]] = {}
    for seed in sorted(
            eligible, key=lambda s: (s.source_category, s.size, s.relpath)):
        buckets.setdefault(_size_bucket(seed.size), []).append(seed)
    cursors = {k: 0 for k in buckets}
    ordered: list[HarvestedSeed] = []
    while True:
        progressed = False
        for bucket in sorted(buckets):
            i = cursors[bucket]
            if i < len(buckets[bucket]):
                ordered.append(buckets[bucket][i])
                cursors[bucket] = i + 1
                progressed = True
        if not progressed:
            break

    selected: list[HarvestedSeed] = []
    by_category: dict[str, int] = {}
    by_bucket: dict[str, int] = {}
    seen: set[str] = set()
    for seed in ordered:
        if len(selected) >= max_files:
            dropped["max_files"] += 1
            continue
        category = seed.source_category
        bucket = _size_bucket(seed.size)
        if by_category.get(category, 0) >= per_category_cap:
            dropped["category_cap"] += 1
            continue
        if by_bucket.get(bucket, 0) >= per_size_bucket_cap:
            dropped["size_bucket_cap"] += 1
            continue
        if seed.sha256 in seen:
            continue
        seen.add(seed.sha256)
        by_category[category] = by_category.get(category, 0) + 1
        by_bucket[bucket] = by_bucket.get(bucket, 0) + 1
        selected.append(seed)

    return HarvestSelection(
        selected=tuple(selected),
        by_category=dict(sorted(by_category.items())),
        by_size_bucket=dict(sorted(by_bucket.items())),
        dropped=dropped,
        total_candidates=len(candidates),
    )


#: libFuzzer dictionary token parser (``name="token"`` / ``"token"`` lines).
_DICT_TOKEN_RE = re.compile(r'^\s*(?:[A-Za-z0-9_.-]+\s*=\s*)?"((?:[^"\\]|\\.)*)"\s*$')


def dict_tokens(text: str, *, limit: int = 256) -> list[str]:
    """Extract deterministic, deduplicated string tokens from a libFuzzer dict.

    Used as a low-cost grammar channel when an image ships a dictionary but no
    seed zip: tokens are legitimate warm-up bytes, not fabricated structure.
    """
    out: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _DICT_TOKEN_RE.match(line)
        if not m:
            continue
        token = m.group(1).encode("utf-8").decode("unicode_escape", "ignore")
        if not token or token in seen:
            continue
        seen.add(token)
        out.append(token)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# Generic in-image harvest script (pure text; executed by the campaign)
# ---------------------------------------------------------------------------

def harvest_script_body(
    *,
    src_root: str = "/src",
    raw_dir: str = "/ws/seed_raw",
    max_bytes: int = 262_144,
    max_candidates: int = 4_000,
    max_scripts: int = 300,
) -> list[str]:
    """Return the bash lines that harvest real inputs from an unpacked target.

    Selection is expressed only with portable, target-agnostic signals:

      * **semantic path segments** (tests / examples / corpus / fixtures /
        regression / ...) anywhere under the project roots -- no concrete
        project or directory name is ever referenced;
      * **test-script references**: data-file names that appear inside the
        project's own test drivers are kept even when they live outside a
        conventionally named directory;
      * **size window**: non-empty files up to ``max_bytes`` only.

    OSS-Fuzz runtime trees are excluded by role, not by target. Every copied
    file is named by its sha256 and reported as ``HARVEST<TAB>sha<TAB>bytes
    <TAB>path``; the caller performs classification, dedup and quota selection.
    """
    seg_pattern = (
        r".*/(tests?|testdata|testsdata|examples?|demos?|samples?|corpus|"
        r"fuzz(ing)?|regression|regress|fixtures?|testcases?)(/.*)?"
    )
    return [
        "set -u",
        f"RAW={raw_dir}",
        'HARV="$RAW/harvest"',
        'IDX="$RAW/harvest_index.tsv"',
        'mkdir -p "$HARV"',
        ': > "$IDX"',
        ': > "$RAW/harvest_dup.txt"',
        ': > "$RAW/harvest_candidates.txt"',
        f"MAXB={int(max_bytes)}",
        "ROOTS=''",
        f"for d in {src_root}/*/; do",
        '  [ -d "$d" ] || continue',
        '  base=$(basename "$d")',
        "  case \"$base\" in llvm-project|compiler-rt|libfuzzer|libfuzzer-*|"
        "aflplusplus|honggfuzz) continue;; esac",
        '  ROOTS="$ROOTS $d"',
        "done",
        f"[ -n \"$ROOTS\" ] || ROOTS={src_root}",
        'echo "SEED_ROOTS=$ROOTS"',
        "# signal A: conventionally named sample directories (generic semantics)",
        "find $ROOTS -type f -size -${MAXB}c -size +0c \\",
        "  -not -path '*/build/*' -not -path '*/CMakeFiles/*' \\",
        "  -not -path '*/.git/*' -not -path '*/node_modules/*' \\",
        "  -not -path '*/__pycache__/*' \\",
        '  -regextype posix-extended -regex "' + seg_pattern + '" \\',
        '  2>/dev/null > "$RAW/harvest_candidates.txt" || true',
        "# signal B: data files referenced by the project's own test drivers",
        'for d in $ROOTS; do',
        "  find \"$d\" -type f \\( -name '*.sh' -o -name 'Makefile*' -o "
        "-name '*.mk' -o -name 'test*.py' -o -name '*_test.py' -o "
        "-name '*.tcl' -o -name '*.pl' \\) -size -256k 2>/dev/null",
        f"done | head -{int(max_scripts)} > \"$RAW/harvest_scripts.txt\" || true",
        'if [ -s "$RAW/harvest_scripts.txt" ]; then',
        "  xargs -r grep -hoE '[A-Za-z0-9_.%+-]+\\.[A-Za-z0-9]{1,8}' "
        '< "$RAW/harvest_scripts.txt" 2>/dev/null | sort -u | '
        f'head -{int(max_scripts)} > "$RAW/harvest_refnames.txt" || true',
        "fi",
        'if [ -s "$RAW/harvest_refnames.txt" ]; then',
        '  while IFS= read -r n; do',
        '    case "$n" in *.c|*.cc|*.cpp|*.cxx|*.h|*.o|*.so|*.a|*.py|*.sh|'
        "*.pl|*.tcl|*.mk|*.cmake|*.log|*.md) continue;; esac",
        '    for d in $ROOTS; do',
        '      find "$d" -type f -size -${MAXB}c -size +0c -name "$n" '
        '2>/dev/null',
        "    done",
        '  done < "$RAW/harvest_refnames.txt" >> "$RAW/harvest_candidates.txt" '
        "|| true",
        "fi",
        "# dedupe by sha256 and copy into the staging pool",
        'sort -u "$RAW/harvest_candidates.txt" | '
        f'head -{int(max_candidates)} > "$RAW/harvest_pool.txt" || true',
        'while IFS= read -r f; do',
        '  [ -f "$f" ] || continue',
        '  case "$f" in */build/*|*/CMakeFiles/*|*/.git/*|*/node_modules/*|'
        "*/__pycache__/*|*.c|*.cc|*.cpp|*.cxx|*.h|*.hh|*.hpp|*.o|*.obj|*.so|"
        "*.a|*.la|*.lo|*.class|*.pyc|*.py|*.sh|*.pl|*.tcl|*.mk|*.cmake|"
        "*.bzl|*.in|*.am|*.ac|*.m4|*.md|*.rst|*BUILD|*BUILD.bazel|"
        "*CMakeLists.txt|*Makefile|*Makefile.*) continue;; esac",
        '  h=$(sha256sum "$f" 2>/dev/null) || continue',
        '  h=${h%% *}',
        '  [ -n "$h" ] || continue',
        '  if [ -e "$HARV/$h" ]; then echo "$h" >> "$RAW/harvest_dup.txt"; '
        "continue; fi",
        '  cp "$f" "$HARV/$h" 2>/dev/null || continue',
        '  sz=$(stat -c %s "$HARV/$h" 2>/dev/null || echo 0)',
        "  printf 'HARVEST\\t%s\\t%s\\t%s\\n' \"$h\" \"$sz\" \"${f#"
        + src_root.rstrip("/") + "/}\" >> \"$IDX\"",
        'done < "$RAW/harvest_pool.txt"',
        'echo "SEED_HARVEST_COUNT=$(wc -l < "$IDX")"',
        'echo "SEED_HARVEST_DUP=$(wc -l < "$RAW/harvest_dup.txt")"',
        'echo "SEED_HARVEST_CANDIDATES=$(wc -l < "$RAW/harvest_pool.txt")"',
        'cat "$IDX"',
    ]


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
    zip_seeds: Iterable[tuple[str, bytes]] = (),
    dict_seeds: Iterable[tuple[str, bytes]] = (),
    fmt: str | None = None,
    expected_formats: Iterable[str] = (),
    max_files: int = 1024,
) -> SeedCorpusAssembly:
    """Merge every seed source into one deduplicated, provenance-tagged list.

    Precedence keeps the first occurrence (harvested real samples win over
    bundled fallbacks; the shipped OSS ``zip`` wins over ``dict`` tokens).
    ``zip_seeds`` / ``dict_seeds`` are ``(name, bytes)`` pairs; the name is
    retained only for reporting. ``expected_formats`` accepts a concrete format
    or a family tag (``text`` / ``binary``) and is how the campaign keeps
    harvested samples aligned with the target's own evidence.

    The shipped OSS seed ``zip`` is *not* subject to ``expected_formats``: it is
    produced by the same project as the fuzzer, so it defines the accepted
    format rather than being filtered by a guess derived from other channels.
    Filtering it turned a 6-file ``.wv`` corpus into zero binary seeds on
    wavpack (coverage 967 -> 131 edges) because ``.wv`` is an unclassified
    binary format while the ``.dict`` tokens classify as text.
    """
    items: list[CorpusSeed] = []
    seen: set[str] = set()
    by_provenance: dict[str, int] = {}
    skipped = {"duplicate": 0, "fmt_filter": 0}
    candidates = 0
    expected = frozenset(expected_formats)

    def _add(data: bytes, provenance: str, item_fmt: str,
             honor_expected: bool = True) -> None:
        nonlocal candidates
        candidates += 1
        digest = sha256(data).hexdigest()
        if digest in seen:
            skipped["duplicate"] += 1
            return
        if fmt and item_fmt != fmt and item_fmt not in _GENERIC_FORMATS:
            skipped["fmt_filter"] += 1
            return
        if honor_expected and expected and not _matches_expected(item_fmt, expected):
            skipped["fmt_filter"] += 1
            return
        seen.add(digest)
        items.append(CorpusSeed(
            name=digest[:16], data=data, sha256=digest,
            size=len(data), fmt=item_fmt, provenance=provenance,
        ))
        by_provenance[provenance] = by_provenance.get(provenance, 0) + 1

    for name, data in zip_seeds:
        _add(data, "zip", classify_seed_bytes(data, name=name) or (fmt or "binary"),
             honor_expected=False)
    for seed in harvested:
        _add(seed.data, f"harvested:{seed.source_category}", seed.fmt)
    for name, data in dict_seeds:
        _add(data, "dict", classify_seed_bytes(data, name=name) or (fmt or "txt"))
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


def nul_terminated_twins(
    items: Iterable[CorpusSeed],
) -> tuple[list[CorpusSeed], dict[str, int]]:
    """Add a ``NUL``-terminated twin for every text seed lacking one.

    Many C/C++ fuzzing entry points consume ``const char *`` and silently
    ignore input unless the last byte is ``\\0`` (the target still sees the
    original buffer length). This does not fabricate content: it is a byte
    normalization of a real document, the raw seed is kept alongside it, and
    every twin carries ``+nul`` provenance so the manifest can attribute any
    coverage gain. Non-text seeds and already-terminated seeds are untouched.
    """
    original = list(items)
    seen = {item.sha256 for item in original}
    twins: list[CorpusSeed] = []
    by_source: dict[str, int] = {}
    for item in original:
        if format_family(item.fmt) != "text" or item.data.endswith(b"\x00"):
            continue
        data = item.data + b"\x00"
        digest = sha256(data).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        provenance = f"{item.provenance}+nul"
        twins.append(CorpusSeed(
            name=digest[:16], data=data, sha256=digest, size=len(data),
            fmt=item.fmt, provenance=provenance,
        ))
        by_source[provenance] = by_source.get(provenance, 0) + 1
    return twins, dict(sorted(by_source.items()))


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


# ---------------------------------------------------------------------------
# Stage B1: pull real seeds from the documented seed_sources manifest.
# ---------------------------------------------------------------------------

#: A downloader writes ``url`` bytes to ``dest_path``. Default (None) = no
#: network; tests inject a fake, production injects a urllib-backed downloader.
Downloader = Callable[[str, Path], None]


@dataclass(frozen=True, slots=True)
class SeedSourceEntryResult:
    """Outcome for one manifest entry."""

    name: str
    status: str  # downloaded | skipped:git | skipped:no_downloader | failed:<reason>
    out_file: str = ""
    sha256: str = ""
    bytes_written: int = 0


@dataclass(frozen=True, slots=True)
class SeedSourceFetchReport:
    """What ``download_seed_sources`` did, per entry and in total."""

    entries: tuple[SeedSourceEntryResult, ...]
    dest_dir: str
    downloaded_count: int
    skipped_count: int
    failed_count: int

    @property
    def downloaded_sha256s(self) -> tuple[str, ...]:
        return tuple(e.sha256 for e in self.entries
                     if e.status == "downloaded" and e.sha256)


def _extract_curl_url(fetch_command: str) -> str | None:
    """Pull the target URL out of a ``curl -L -o name URL`` fetch command.

    The manifest stores a ready-to-run ``fetch_command``; for HTTP entries the
    last whitespace token that starts with ``http`` is the URL we actually fetch.
    Returns None for git commands (no direct HTTP download).
    """
    if not fetch_command:
        return None
    if fetch_command.lstrip().startswith("git "):
        return None
    for tok in reversed(fetch_command.split()):
        tok = tok.strip("'\"")
        if tok.startswith("http://") or tok.startswith("https://"):
            return tok
    return None


def download_seed_sources(
    manifest_path: str | Path,
    dest_dir: str | Path,
    *,
    downloader: Downloader | None = None,
    target_filter: str | None = None,
) -> SeedSourceFetchReport:
    """Download seeds listed in ``docs/current/seed_sources_*.json``.

    Honest degradation (never fabricates success, never raises to the campaign):

      * no ``downloader`` injected  -> every entry is ``skipped:no_downloader``
        (network is OFF by default; tests inject a fake downloader).
      * ``vcs_or_http`` is git      -> ``skipped:git`` (a sparse git clone is a
        separate, heavier step; we record the entry rather than silently drop it).
      * the injected downloader raises -> ``failed:<reason>`` (classified, not
        a fake success).
      * an entry downloads to a non-empty file -> ``downloaded`` with its sha256.

    ``target_filter`` optionally keeps only entries whose ``target`` contains it
    (e.g. ``"ghostscript"``) so a run does not pull every listed project.
    """
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("seed source manifest unreadable: %s", exc)
        return SeedSourceFetchReport(
            entries=(), dest_dir=str(dest), downloaded_count=0,
            skipped_count=0, failed_count=1,
        )
    if not isinstance(data, list):
        data = []

    entries: list[SeedSourceEntryResult] = []
    seen_hashes: set[str] = set()
    downloaded = skipped = failed = 0
    for raw in data:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name", "unknown"))
        target = str(raw.get("target", ""))
        if target_filter and target_filter.lower() not in target.lower():
            continue
        fetch_cmd = str(raw.get("fetch_command", ""))
        vcs = str(raw.get("vcs_or_http", "")).lower()
        url = _extract_curl_url(fetch_cmd)
        if url is None:
            skipped += 1
            entries.append(SeedSourceEntryResult(
                name=name,
                status="skipped:git" if "git" in vcs or fetch_cmd.lstrip().startswith("git ")
                else "skipped:no_direct_http",
            ))
            continue
        if downloader is None:
            skipped += 1
            entries.append(SeedSourceEntryResult(
                name=name, status="skipped:no_downloader"))
            continue
        # Derive a stable output filename from the URL leaf.
        leaf = url.rstrip("/").split("/")[-1] or f"seed_{len(entries)}"
        out = dest / leaf
        try:
            downloader(url, out)
        except Exception as exc:  # network must never kill the campaign
            failed += 1
            entries.append(SeedSourceEntryResult(
                name=name, status=f"failed:{type(exc).__name__}"))
            continue
        if not out.is_file() or out.stat().st_size == 0:
            failed += 1
            entries.append(SeedSourceEntryResult(
                name=name, status="failed:empty_file", out_file=str(out)))
            continue
        digest = sha256(out.read_bytes()).hexdigest()
        if digest in seen_hashes:
            # Byte-identical to an earlier downloaded seed: drop the duplicate
            # file so the seed corpus stays sha-deduped.
            try:
                out.unlink()
            except OSError:
                pass
            skipped += 1
            entries.append(SeedSourceEntryResult(
                name=name, status="skipped:duplicate_sha256",
                out_file=str(out), sha256=digest))
            continue
        seen_hashes.add(digest)
        downloaded += 1
        entries.append(SeedSourceEntryResult(
            name=name, status="downloaded", out_file=str(out),
            sha256=digest, bytes_written=out.stat().st_size))

    return SeedSourceFetchReport(
        entries=tuple(entries), dest_dir=str(dest),
        downloaded_count=downloaded, skipped_count=skipped, failed_count=failed,
    )
