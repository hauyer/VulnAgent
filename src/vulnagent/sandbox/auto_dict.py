"""Bounded benign libFuzzer dictionary synthesis from source + hardening audit.

Uses the Stage-0 ``MultiLangProgramGraph`` file inventory to scan only indexed
source files for C/C++/Go/Python/JS switch-case string constants and protocol
keyword definitions.  When a host binary is supplied, the Stage-0
``BinaryHardeningAuditor`` contributes its read-only protocol keywords and
hardening metadata.  Every token is a printable ASCII literal bounded to 32
bytes; no target execution or network access happens here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from vulnagent.research.program_graph import build_program_graph
from vulnagent.sandbox.binary_hardening import (
    BinaryHardeningAuditor,
    render_libfuzzer_dict,
)

__all__ = [
    "AutoDictResult",
    "HarnessInputContract",
    "collect_source_keywords",
    "enforce_harness_contract",
    "extract_harness_contract",
    "generate_auto_dict",
    "merge_auto_dict_text",
    "render_harness_contract_summary",
]

_TOKEN_RE = re.compile(r"[ -~]{2,32}")
_SWITCH_CASE_RE = re.compile(r"\bcase\s+[\"']([^\"'\n]{1,32})[\"']\s*:")
_STRING_CONST_RE = re.compile(
    r"(?:#define\s+[A-Za-z_][A-Za-z0-9_]*|"
    r"(?:static\s+)?(?:const\s+)?(?:char|wchar_t)\s*\*?\s*"
    r"[A-Za-z_][A-Za-z0-9_]*\s*(?:\[\s*\])?\s*=)\s*\"([^\"\n]{1,48})\""
)
_PROTOCOL_WORD_RE = re.compile(
    r"\b(?:magic|signature|header|protocol|format|chunk|token|version|"
    r"opcode|command)\b[^\n]{0,48}?\"([^\"\n]{1,48})\"",
    re.IGNORECASE,
)
_MAX_SCAN_FILES = 900
_MAX_SCAN_BYTES = 12 * 1024 * 1024
_MAX_FILE_BYTES = 512 * 1024

_TRAILING_NUL_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*[A-Za-z_][A-Za-z0-9_]*\s*-\s*1\s*\]\s*"
    r"(?:!=|==)\s*(?:0\b|'\\0'|\"\\0\"|'\\x00')",
)
_MIN_SIZE_LT_RE = re.compile(
    r"\bif\s*\([^;\n]*\b(?:size|len|length|data_size|input_size)\s*(?P<op><|<=)\s*(?P<num>\d+)\b[^;\n]*\)\s*(?:\{?\s*return\b)",
    re.IGNORECASE,
)
_MAX_SIZE_GT_RE = re.compile(
    r"\bif\s*\([^;\n]*\b(?:size|len|length|data_size|input_size)\s*(?P<op>>|>=)\s*(?P<num>\d+)\b[^;\n]*\)\s*(?:\{?\s*return\b)",
    re.IGNORECASE,
)
_MEMCMP_MAGIC_RE = re.compile(
    r"\b(?:memcmp|strncmp|bcmp)\s*\(\s*[^,\n]+,\s*\"([^\"\n]{2,24})\"",
)
_BYTE_PREFIX_RE = re.compile(
    r"\b(?:data|buf|input|bytes|src)\s*\[\s*(\d)\s*\]\s*(?:!=|==)\s*(?:'([^'\\])'|0x([0-9a-fA-F]{2}))",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class HarnessInputContract:
    """Deterministic input-format constraints extracted from a fuzz harness."""

    require_trailing_nul: bool = False
    min_size: int = 0
    max_size: int = 0
    magic_prefixes: tuple[bytes, ...] = ()
    dict_tokens: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def has_constraints(self) -> bool:
        return bool(
            self.require_trailing_nul
            or self.min_size > 0
            or self.max_size > 0
            or self.magic_prefixes
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "require_trailing_nul": self.require_trailing_nul,
            "min_size": self.min_size,
            "max_size": self.max_size,
            "magic_prefixes_hex": [p.hex() for p in self.magic_prefixes],
            "dict_tokens": list(self.dict_tokens),
            "notes": list(self.notes),
        }


def _unescape_c_literal(raw: str) -> bytes:
    """Decode common C string escape sequences safely into raw bytes."""
    out = bytearray()
    i = 0
    n = len(raw)
    simple = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39}
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(int(raw[i + 2 : i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
        out.extend(ch.encode("latin-1", errors="ignore"))
        i += 1
    return bytes(out)


def extract_harness_contract(harness_source: str) -> HarnessInputContract:
    """Extract deterministic input preconditions from C/C++ harness source."""
    text = str(harness_source or "")
    if not text.strip():
        return HarnessInputContract()
    # Strip line-number prefixes emitted by WorkspaceCodeBrowser.read_lines().
    cleaned = "\n".join(
        re.sub(r"^\s*\d+:\s?", "", line) for line in text.splitlines()
    )
    require_nul = bool(_TRAILING_NUL_RE.search(cleaned))
    min_size = 0
    for match in _MIN_SIZE_LT_RE.finditer(cleaned):
        val = int(match.group("num"))
        req = val + 1 if match.group("op") == "<=" else val
        if 0 < req <= 4096:
            min_size = max(min_size, req)
    max_size = 0
    for match in _MAX_SIZE_GT_RE.finditer(cleaned):
        val = int(match.group("num"))
        cap = val - 1 if match.group("op") == ">=" else val
        if 1 <= cap <= 1_048_576:
            max_size = cap if max_size == 0 else min(max_size, cap)
    if max_size and min_size > max_size:
        max_size = 0

    magic_prefixes: list[bytes] = []
    seen_magic: set[bytes] = set()
    dict_tokens: list[str] = []
    seen_tok: set[str] = set()
    for match in _MEMCMP_MAGIC_RE.finditer(cleaned):
        raw_bytes = _unescape_c_literal(match.group(1))
        if raw_bytes and raw_bytes not in seen_magic and len(magic_prefixes) < 8:
            seen_magic.add(raw_bytes)
            magic_prefixes.append(raw_bytes)
        _add_token(seen_tok, match.group(1), dict_tokens, 16)

    # Detect contiguous byte-prefix checks like data[0] == 'P' && data[1] == 'K'.
    byte_slots: dict[int, int] = {}
    for match in _BYTE_PREFIX_RE.finditer(cleaned):
        idx = int(match.group(1))
        if match.group(2):
            byte_slots[idx] = ord(match.group(2))
        elif match.group(3):
            byte_slots[idx] = int(match.group(3), 16)
    if 0 in byte_slots and 1 in byte_slots:
        prefix_arr = bytearray()
        pos = 0
        while pos in byte_slots and pos < 8:
            prefix_arr.append(byte_slots[pos])
            pos += 1
        prefix_bytes = bytes(prefix_arr)
        if len(prefix_bytes) >= 2 and prefix_bytes not in seen_magic:
            seen_magic.add(prefix_bytes)
            magic_prefixes.append(prefix_bytes)
            try:
                _add_token(seen_tok, prefix_bytes.decode("ascii"), dict_tokens, 16)
            except UnicodeDecodeError:
                pass

    notes: list[str] = []
    if require_nul:
        notes.append("Harness requires a trailing NUL byte (data[size-1] == 0x00).")
    if min_size > 0:
        notes.append(f"Harness rejects inputs shorter than {min_size} bytes.")
    if max_size > 0:
        notes.append(f"Harness rejects inputs longer than {max_size} bytes.")
    if magic_prefixes:
        rendered = ", ".join(repr(p) for p in magic_prefixes[:4])
        notes.append(f"Harness checks magic header bytes: {rendered}.")

    return HarnessInputContract(
        require_trailing_nul=require_nul,
        min_size=min_size,
        max_size=max_size,
        magic_prefixes=tuple(magic_prefixes),
        dict_tokens=tuple(dict_tokens),
        notes=tuple(notes),
    )


def enforce_harness_contract(
    data: bytes,
    contract: HarnessInputContract | None,
    *,
    max_bytes: int = 65_536,
) -> bytes:
    """Adjust seed bytes minimally so they satisfy the extracted harness contract."""
    if contract is None or not contract.has_constraints:
        return data[:max_bytes]
    out = bytes(data)
    cap = max(1, int(max_bytes))
    if contract.max_size > 0:
        cap = min(cap, contract.max_size)
    if len(out) > cap:
        out = out[:cap]
    if contract.min_size > 0 and len(out) < min(contract.min_size, cap):
        target_len = min(contract.min_size, cap)
        pad_byte = b"\x00" if contract.require_trailing_nul else b" "
        out = out + pad_byte * (target_len - len(out))
    if contract.require_trailing_nul:
        if not out:
            out = b"\x00"
        elif out[-1] != 0:
            if len(out) < cap:
                out = out + b"\x00"
            else:
                out = out[:-1] + b"\x00"
    return out


def render_harness_contract_summary(contract: HarnessInputContract | None) -> str:
    """Format extracted harness constraints as a compact prompt instruction."""
    if contract is None or not contract.notes:
        return ""
    lines = ["[HARNESS INPUT CONTRACT — mandatory pre-checks detected in harness source]"]
    for note in contract.notes:
        lines.append(f"- {note}")
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class AutoDictResult:
    """Deterministic dictionary synthesis result (never target-specific)."""

    tokens: tuple[str, ...]
    dict_text: str
    source_files_scanned: int
    source_files_with_tokens: int
    source_bytes_scanned: int
    hardening_audited: bool
    hardening_summary: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "token_count": len(self.tokens),
            "tokens": list(self.tokens),
            "source_files_scanned": self.source_files_scanned,
            "source_files_with_tokens": self.source_files_with_tokens,
            "source_bytes_scanned": self.source_bytes_scanned,
            "hardening_audited": self.hardening_audited,
            "hardening_summary": self.hardening_summary,
        }


def _clean_token(value: str) -> str:
    text = str(value or "")
    text = text.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
    if not text or len(text.encode("utf-8", errors="ignore")) > 32:
        return ""
    if any(ord(ch) not in (9,) and not 32 <= ord(ch) <= 126 for ch in text):
        return ""
    return text


def _add_token(set_tokens: set[str], value: str, ordered: list[str], limit: int) -> None:
    cleaned = _clean_token(value)
    if not cleaned or cleaned in set_tokens or len(ordered) >= limit:
        return
    set_tokens.add(cleaned)
    ordered.append(cleaned)


def collect_source_keywords(
    source_root: str | Path,
    *,
    max_files: int = _MAX_SCAN_FILES,
    max_bytes: int = _MAX_SCAN_BYTES,
    max_tokens: int = 128,
) -> tuple[tuple[str, ...], dict[str, int]]:
    """Collect benign switch-case / string-constant keywords via program graph."""
    root = Path(source_root).resolve()
    if not root.is_dir():
        return (), {"files_scanned": 0, "files_with_tokens": 0, "bytes_scanned": 0}
    try:
        graph = build_program_graph(root, max_files=max_files)
    except Exception:  # noqa: BLE001 - optional deterministic QA path
        return (), {"files_scanned": 0, "files_with_tokens": 0, "bytes_scanned": 0}
    tokens: list[str] = []
    seen: set[str] = set()
    files_with = 0
    bytes_scanned = 0
    files_scanned = 0
    for rel in graph.files_indexed:
        if files_scanned >= max_files or bytes_scanned >= max_bytes:
            break
        path = (root / rel).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix not in {
            ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".go",
            ".py", ".js", ".ts", ".jsx", ".tsx",
        }:
            continue
        try:
            size = path.stat().st_size
            if size > _MAX_FILE_BYTES or bytes_scanned + size > max_bytes:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        bytes_scanned += size
        before = len(tokens)
        for pattern in (_SWITCH_CASE_RE, _STRING_CONST_RE, _PROTOCOL_WORD_RE):
            for match in pattern.finditer(text[:200_000]):
                _add_token(seen, match.group(1), tokens, max_tokens)
        if len(tokens) > before:
            files_with += 1
    return tuple(tokens), {
        "files_scanned": files_scanned,
        "files_with_tokens": files_with,
        "bytes_scanned": bytes_scanned,
    }


def generate_auto_dict(
    source_root: str | Path,
    *,
    binary_path: str | Path | None = None,
    existing_dict_text: str = "",
    max_tokens: int = 128,
) -> AutoDictResult:
    """Synthesize a deterministic benign libFuzzer dictionary (``auto.dict``)."""
    tokens, stats = collect_source_keywords(source_root, max_tokens=max_tokens)
    ordered: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        _add_token(seen, token, ordered, max_tokens)
    hardening_summary: dict[str, Any] = {}
    hardening_audited = False
    if binary_path:
        try:
            report = BinaryHardeningAuditor().audit(binary_path)
            hardening_audited = True
            hardening_summary = {
                "path": str(binary_path),
                "nx": bool(report.nx),
                "pie": bool(report.pie),
                "stack_canary": bool(report.stack_canary),
                "relro": str(report.relro),
                "fortify_score": float(report.fortify_score),
                "protocol_keyword_count": len(report.protocol_keywords),
            }
            for token in report.protocol_keywords:
                _add_token(seen, token, ordered, max_tokens)
        except Exception as exc:  # noqa: BLE001 - audit is additive evidence
            hardening_summary = {"error": f"{type(exc).__name__}: {exc}"}
    generated_text = render_libfuzzer_dict(ordered)
    final_text = merge_auto_dict_text(
        existing_dict_text, generated_text, max_tokens=max_tokens,
    )
    final_tokens = tuple(_existing_tokens(final_text))
    return AutoDictResult(
        tokens=final_tokens,
        dict_text=final_text,
        source_files_scanned=int(stats["files_scanned"]),
        source_files_with_tokens=int(stats["files_with_tokens"]),
        source_bytes_scanned=int(stats["bytes_scanned"]),
        hardening_audited=hardening_audited,
        hardening_summary=hardening_summary,
    )


def _existing_tokens(text: str) -> list[str]:
    out: list[str] = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            line = line.split("=", 1)[1].strip()
        if len(line) >= 2 and line[0] == '"' and line[-1] == '"':
            inner = line[1:-1]
            # Unescape the common libFuzzer escapes; keep deterministic.
            for escaped, plain in (("\\\\", "\\"), ('\\"', '"'), ("\\n", "\n"), ("\\t", "\t")):
                inner = inner.replace(escaped, plain)
            token = _clean_token(inner)
            if token and token not in out:
                out.append(token)
    return out


def merge_auto_dict_text(
    existing_text: str,
    auto_dict_text: str,
    *,
    max_tokens: int = 128,
) -> str:
    """Union existing dictionary and generated auto.dict deterministically."""
    tokens: list[str] = []
    seen: set[str] = set()
    for token in (*_existing_tokens(auto_dict_text), *_existing_tokens(existing_text)):
        if token not in seen and len(tokens) < max_tokens:
            seen.add(token)
            tokens.append(token)
    return render_libfuzzer_dict(tokens)


def write_auto_dict(
    output_path: str | Path,
    result: AutoDictResult,
) -> Path:
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.dict_text, encoding="utf-8", newline="\n")
    return target