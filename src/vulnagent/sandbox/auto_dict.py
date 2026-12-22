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
    "collect_source_keywords",
    "generate_auto_dict",
    "merge_auto_dict_text",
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