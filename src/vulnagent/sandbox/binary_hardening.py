"""Zero-external-command ELF hardening and symbol auditor.

This module parses ELF binaries directly through ``pyelftools`` (installed in
the offline ``.venv``) instead of scraping ``readelf``/``objdump`` text.  It
reports a deterministic defensive hardening matrix, immutable file/build-id and
section digests, bounded symbol information, and benign protocol keywords from
read-only tables for libFuzzer coverage QA.  It never executes the binary and
never produces exploit or payload material.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from io import BytesIO
from pathlib import Path
import re
import struct
from typing import Any, Iterable, Mapping

try:  # pyelftools is an existing offline dependency.
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
except Exception:  # pragma: no cover - explicit unavailable report path
    ELFError = Exception  # type: ignore[assignment,misc]
    ELFFile = None  # type: ignore[assignment,misc]

__all__ = [
    "BinaryHardeningAuditor",
    "HardeningReport",
    "HardeningRecommendation",
    "ElfSymbol",
    "render_libfuzzer_dict",
]

_MAX_SYMBOL_RECORDS = 5000
_MAX_SYMBOL_NAMES = 5000
_MAX_KEYWORDS = 256
_MAX_SECTION_SCAN_BYTES = 4 * 1024 * 1024
_CANARY_SYMBOLS = frozenset({
    "__stack_chk_fail",
    "__stack_chk_guard",
    "__intel_security_cookie",
})
_FORTIFY_RE = re.compile(r"^__[A-Za-z0-9_]+_chk$")
_SAFE_KEYWORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 _./:+%-]{1,47}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,47}$")
_PROTOCOL_HINTS: tuple[str, ...] = (
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
    "HTTP/", "Content-", "Accept", "Authorization", "Cookie", "Host",
    "User-Agent", "Connection", "Cache-Control", "application/",
    "multipart/", "text/", "image/", "<?xml", "<html", "<script",
    "{\"", "[", "true", "false", "null",
)
_VALID_SEGMENT_TYPES = {
    1: "PT_LOAD",
    2: "PT_DYNAMIC",
    3: "PT_INTERP",
    4: "PT_NOTE",
    6: "PT_PHDR",
    7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO",
}
_VALID_ELF_TYPES = {
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}


@dataclass(frozen=True, slots=True)
class ElfSymbol:
    """One bounded symbol table record."""

    name: str
    type: str
    bind: str
    defined: bool
    source: str
    value: int = 0
    size: int = 0
    section_index: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type,
            "bind": self.bind,
            "defined": self.defined,
            "source": self.source,
            "value": self.value,
            "size": self.size,
            "section_index": self.section_index,
        }


@dataclass(frozen=True, slots=True)
class HardeningRecommendation:
    """One actionable defensive hardening recommendation."""

    key: str
    status: str
    priority: str
    action: str
    compiler_flag: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "status": self.status,
            "priority": self.priority,
            "action": self.action,
            "compiler_flag": self.compiler_flag,
        }


@dataclass(frozen=True, slots=True)
class HardeningReport:
    """Structured, deterministic ELF hardening audit result."""

    status: str
    path: str
    error: str = ""
    file_sha256: str = ""
    arch: str = ""
    bits: int = 0
    endianness: str = ""
    elf_type: str = ""
    build_id: str = ""
    nx: str = "unknown"
    pie: str = "unknown"
    stack_canary: str = "unknown"
    relro: str = "unknown"
    bind_now: str = "unknown"
    fortify: str = "unknown"
    section_sha256: dict[str, str] = field(default_factory=dict)
    segment_sha256: dict[str, str] = field(default_factory=dict)
    symbol_count_total: int = 0
    symbols: tuple[ElfSymbol, ...] = ()
    imported_symbols: tuple[str, ...] = ()
    exported_symbols: tuple[str, ...] = ()
    protocol_keywords: tuple[str, ...] = ()
    recommendations: tuple[HardeningRecommendation, ...] = ()

    @property
    def available(self) -> bool:
        return self.status == "ok"

    def hardening_matrix(self) -> dict[str, str]:
        return {
            "nx": self.nx,
            "pie": self.pie,
            "stack_canary": self.stack_canary,
            "relro": self.relro,
            "fortify": self.fortify,
        }

    def libfuzzer_dict_text(self) -> str:
        return render_libfuzzer_dict(self.protocol_keywords)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "path": self.path,
            "error": self.error,
            "file_sha256": self.file_sha256,
            "arch": self.arch,
            "bits": self.bits,
            "endianness": self.endianness,
            "elf_type": self.elf_type,
            "build_id": self.build_id,
            "hardening": self.hardening_matrix(),
            "nx": self.nx,
            "pie": self.pie,
            "stack_canary": self.stack_canary,
            "relro": self.relro,
            "bind_now": self.bind_now,
            "fortify": self.fortify,
            "section_sha256": dict(self.section_sha256),
            "segment_sha256": dict(self.segment_sha256),
            "symbol_count_total": self.symbol_count_total,
            "symbols": [item.as_dict() for item in self.symbols],
            "imported_symbols": list(self.imported_symbols),
            "exported_symbols": list(self.exported_symbols),
            "protocol_keywords": list(self.protocol_keywords),
            "recommendations": [item.as_dict() for item in self.recommendations],
            "libfuzzer_dict": self.libfuzzer_dict_text(),
        }


def render_libfuzzer_dict(keywords: Iterable[str]) -> str:
    """Render benign keywords as a deterministic libFuzzer ``-dict`` file."""
    clean: list[str] = []
    seen: set[str] = set()
    for raw in keywords:
        token = str(raw or "").strip()
        if not token or token in seen:
            continue
        if any(ord(char) < 32 or ord(char) > 126 for char in token):
            continue
        seen.add(token)
        clean.append(token)
    lines: list[str] = []
    for token in clean:
        escaped = token.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'"{escaped}"')
    return "\n".join(lines) + ("\n" if lines else "")


def _segment_type(segment: Any) -> str:
    value = segment["p_type"]
    if isinstance(value, str):
        return value
    return _VALID_SEGMENT_TYPES.get(int(value), str(value))


def _elf_type(header: Any) -> str:
    value = header["e_type"]
    if isinstance(value, str):
        return value
    return _VALID_ELF_TYPES.get(int(value), str(value))


def _dynamic_tags(elf: Any) -> dict[str, list[int]]:
    result: dict[str, list[int]] = {}
    try:
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic is None:
            for segment in elf.iter_segments():
                if _segment_type(segment) == "PT_DYNAMIC":
                    dynamic = segment
                    break
        if dynamic is None:
            return result
        for tag in dynamic.iter_tags():
            entry = getattr(tag, "entry", {})
            name = str(getattr(entry, "d_tag", ""))
            try:
                value = int(getattr(entry, "d_val", 0) or 0)
            except (TypeError, ValueError):
                value = 0
            result.setdefault(name, []).append(value)
    except Exception:  # noqa: BLE001 - malformed dynamic table is unknown
        return result
    return result


def _parse_build_id(section_data: bytes, little_endian: bool) -> str:
    endian = "<" if little_endian else ">"
    offset = 0
    while offset + 12 <= len(section_data):
        namesz, descsz, note_type = struct.unpack_from(endian + "III", section_data, offset)
        offset += 12
        if namesz > len(section_data) or descsz > len(section_data):
            break
        name = section_data[offset : offset + namesz].rstrip(b"\x00")
        offset += namesz + ((-namesz) % 4)
        desc = section_data[offset : offset + descsz]
        offset += descsz + ((-descsz) % 4)
        if note_type == 3 and name == b"GNU" and desc:
            return desc.hex()
    return ""


def _iter_protocol_tokens(data: bytes) -> Iterable[str]:
    for chunk in data.split(b"\x00"):
        if not (2 <= len(chunk) <= 64):
            continue
        if any(byte < 32 or byte > 126 for byte in chunk):
            continue
        text = chunk.decode("ascii", errors="ignore").strip()
        if not text:
            continue
        if len(text) > 48:
            continue
        if _SAFE_KEYWORD_RE.match(text):
            yield text
        elif text in _PROTOCOL_HINTS:
            yield text
        elif text.startswith(('{"', "[{", "<?xml", "<html", "<script")) and len(text) <= 48:
            yield text
        if ": " in text:
            head = text.split(": ", 1)[0].strip()
            if _IDENTIFIER_RE.match(head):
                yield head


class BinaryHardeningAuditor:
    """Parse ELF security posture without external tools."""

    def __init__(self, *, max_symbol_records: int = _MAX_SYMBOL_RECORDS) -> None:
        self.max_symbol_records = max(1, int(max_symbol_records))

    def audit(self, path: str | Path) -> HardeningReport:
        target = Path(path)
        try:
            data = target.read_bytes()
        except OSError as exc:
            return HardeningReport(
                status="io_error",
                path=str(target),
                error=f"{type(exc).__name__}: {exc}",
            )
        return self.audit_bytes(data, label=str(target))

    def audit_bytes(self, data: bytes, *, label: str = "<bytes>") -> HardeningReport:
        raw = bytes(data or b"")
        digest = hashlib.sha256(raw).hexdigest()
        if ELFFile is None:
            return HardeningReport(
                status="unavailable",
                path=label,
                error="pyelftools is not available",
                file_sha256=digest,
            )
        try:
            elf = ELFFile(BytesIO(raw))
            return self._audit_elf(elf, raw, label=label, digest=digest)
        except (ELFError, ValueError, KeyError, IndexError, TypeError, struct.error) as exc:
            return HardeningReport(
                status="invalid_elf",
                path=label,
                error=f"{type(exc).__name__}: {exc}",
                file_sha256=digest,
            )

    def _audit_elf(
        self,
        elf: Any,
        raw: bytes,
        *,
        label: str,
        digest: str,
    ) -> HardeningReport:
        header = elf.header
        elf_type = _elf_type(header)
        bits = int(getattr(elf, "elfclass", 0) or 0)
        little = bool(getattr(elf, "little_endian", True))
        endianness = "little" if little else "big"
        arch = str(elf.get_machine_arch())

        segments = list(elf.iter_segments())
        seg_types = [_segment_type(segment) for segment in segments]
        has_interp = "PT_INTERP" in seg_types
        has_relro = "PT_GNU_RELRO" in seg_types
        stack_segment = next(
            (seg for seg, name in zip(segments, seg_types) if name == "PT_GNU_STACK"),
            None,
        )
        if stack_segment is None:
            nx = "unknown"
        else:
            flags = int(stack_segment["p_flags"])
            nx = "enabled" if not (flags & 0x1) else "disabled"

        dynamic = _dynamic_tags(elf)
        flags_values = dynamic.get("DT_FLAGS", []) + dynamic.get("30", [])
        flags1_values = dynamic.get("DT_FLAGS_1", []) + dynamic.get("0x6ffffffb", [])
        bind_now_enabled = (
            "DT_BIND_NOW" in dynamic
            or any(value & 0x8 for value in flags_values)
            or any(value & 0x1 for value in flags1_values)
        )
        if not has_relro:
            relro = "none"
        else:
            relro = "full" if bind_now_enabled else "partial"
        bind_now = "enabled" if bind_now_enabled else "disabled"

        df_1_pie = any(value & 0x08000000 for value in flags1_values)
        if elf_type == "ET_EXEC":
            pie = "disabled"
        elif elf_type == "ET_DYN":
            pie = "enabled" if (has_interp or df_1_pie or int(header["e_entry"] or 0) != 0) else "not_applicable"
        elif elf_type == "ET_REL":
            pie = "not_applicable"
        else:
            pie = "unknown"

        # Immutable section and segment digests.
        section_sha256: dict[str, str] = {}
        try:
            sections = list(elf.iter_sections())
        except Exception:  # noqa: BLE001
            sections = []
        for index, section in enumerate(sections):
            try:
                name = str(section.name or "")
                if not name:
                    continue
                section_data = section.data()
            except Exception:  # noqa: BLE001
                continue
            if not section_data:
                continue
            key = name if name not in section_sha256 else f"{name}#{index}"
            section_sha256[key] = hashlib.sha256(section_data).hexdigest()
        section_sha256 = dict(sorted(section_sha256.items()))

        segment_sha256: dict[str, str] = {}
        for index, (segment, seg_name) in enumerate(zip(segments, seg_types)):
            try:
                seg_data = segment.data()
            except Exception:  # noqa: BLE001
                continue
            if not seg_data:
                continue
            key = f"{seg_name}#{index}"
            segment_sha256[key] = hashlib.sha256(seg_data).hexdigest()
        segment_sha256 = dict(sorted(segment_sha256.items()))

        build_id = ""
        try:
            note_section = elf.get_section_by_name(".note.gnu.build-id")
            if note_section is not None:
                build_id = _parse_build_id(note_section.data(), little)
        except Exception:  # noqa: BLE001
            build_id = ""

        # Bounded symbol table parsing (dynsym + symtab).
        all_names: set[str] = set()
        imported_names: set[str] = set()
        exported_names: set[str] = set()
        records: list[ElfSymbol] = []
        record_dedupe: set[tuple[str, str, bool, str]] = set()
        symbol_total = 0
        has_symbol_section = False
        for source_name in (".dynsym", ".symtab"):
            section = elf.get_section_by_name(source_name)
            if section is None:
                continue
            has_symbol_section = True
            try:
                iterator = section.iter_symbols()
            except Exception:  # noqa: BLE001
                continue
            for symbol in iterator:
                symbol_total += 1
                name = str(getattr(symbol, "name", "") or "")
                if not name:
                    continue
                entry = getattr(symbol, "entry", {})
                try:
                    info = entry["st_info"]
                    st_type = str(info["type"])
                    st_bind = str(info["bind"])
                except Exception:  # noqa: BLE001
                    st_type, st_bind = "", ""
                try:
                    shndx_raw = entry["st_shndx"]
                    section_index = int(shndx_raw) if not isinstance(shndx_raw, str) else 0
                    defined = not (
                        isinstance(shndx_raw, str)
                        and shndx_raw in {"SHN_UNDEF", "SHN_ABS"}
                    ) and section_index != 0
                except Exception:  # noqa: BLE001
                    section_index, defined = 0, False
                all_names.add(name)
                if not defined:
                    imported_names.add(name)
                elif st_bind in {"STB_GLOBAL", "STB_WEAK", "STB_GNU_UNIQUE"} or st_type in {"STT_FUNC", "STT_OBJECT"}:
                    exported_names.add(name)
                if len(records) < self.max_symbol_records:
                    dedupe = (source_name, name, defined, st_type)
                    if dedupe not in record_dedupe:
                        record_dedupe.add(dedupe)
                        try:
                            value = int(entry["st_value"] or 0)
                            size = int(entry["st_size"] or 0)
                        except Exception:  # noqa: BLE001
                            value, size = 0, 0
                        records.append(ElfSymbol(
                            name=name,
                            type=st_type,
                            bind=st_bind,
                            defined=defined,
                            source=source_name,
                            value=value,
                            size=size,
                            section_index=section_index,
                        ))

        if any(name in _CANARY_SYMBOLS for name in all_names) or b"__stack_chk_fail" in raw:
            stack_canary = "enabled"
        elif has_symbol_section:
            stack_canary = "disabled"
        else:
            stack_canary = "unknown"

        fortify_names = sorted(name for name in all_names if _FORTIFY_RE.match(name))
        if fortify_names or re.search(rb"__[A-Za-z0-9_]+_chk", raw):
            fortify = "enabled"
        elif has_symbol_section:
            fortify = "disabled"
        else:
            fortify = "unknown"

        keywords = self._extract_keywords(sections)
        recommendations = self._recommendations(
            nx=nx, pie=pie, stack_canary=stack_canary, relro=relro, fortify=fortify,
        )
        records.sort(key=lambda item: (item.name, not item.defined, item.source, item.type, item.value))
        return HardeningReport(
            status="ok",
            path=label,
            file_sha256=digest,
            arch=arch,
            bits=bits,
            endianness=endianness,
            elf_type=elf_type,
            build_id=build_id,
            nx=nx,
            pie=pie,
            stack_canary=stack_canary,
            relro=relro,
            bind_now=bind_now,
            fortify=fortify,
            section_sha256=section_sha256,
            segment_sha256=segment_sha256,
            symbol_count_total=symbol_total,
            symbols=tuple(records[: self.max_symbol_records]),
            imported_symbols=tuple(sorted(imported_names)[:_MAX_SYMBOL_NAMES]),
            exported_symbols=tuple(sorted(exported_names)[:_MAX_SYMBOL_NAMES]),
            protocol_keywords=keywords,
            recommendations=recommendations,
        )

    @staticmethod
    def _extract_keywords(sections: Iterable[Any]) -> tuple[str, ...]:
        found: set[str] = set()
        for section in sections:
            try:
                name = str(section.name or "")
            except Exception:  # noqa: BLE001
                continue
            if not (name.startswith(".rodata") or name.startswith(".data.rel.ro")):
                continue
            try:
                data = section.data()
            except Exception:  # noqa: BLE001
                continue
            if not data:
                continue
            for token in _iter_protocol_tokens(data[:_MAX_SECTION_SCAN_BYTES]):
                found.add(token)
                if len(found) >= _MAX_KEYWORDS:
                    break
            if len(found) >= _MAX_KEYWORDS:
                break

        def _priority(token: str) -> tuple[int, str]:
            for index, hint in enumerate(_PROTOCOL_HINTS):
                if token == hint or token.startswith(hint):
                    return index, token
            return len(_PROTOCOL_HINTS), token

        ordered = sorted(found, key=_priority)
        return tuple(ordered[:_MAX_KEYWORDS])

    @staticmethod
    def _recommendations(
        *,
        nx: str,
        pie: str,
        stack_canary: str,
        relro: str,
        fortify: str,
    ) -> tuple[HardeningRecommendation, ...]:
        items: list[HardeningRecommendation] = []
        if nx != "enabled":
            items.append(HardeningRecommendation(
                key="nx",
                status=nx,
                priority="high",
                action="Mark the GNU stack segment non-executable and keep writable data non-executable.",
                compiler_flag="-Wl,-z,noexecstack",
            ))
        if pie == "disabled" or pie == "unknown":
            items.append(HardeningRecommendation(
                key="pie",
                status=pie,
                priority="high",
                action="Build the executable as position-independent code linked as PIE.",
                compiler_flag="-fPIE -pie",
            ))
        if stack_canary != "enabled":
            items.append(HardeningRecommendation(
                key="stack_canary",
                status=stack_canary,
                priority="high",
                action="Enable compiler stack-protector instrumentation and retain its runtime symbol.",
                compiler_flag="-fstack-protector-strong",
            ))
        if relro != "full":
            flag = "-Wl,-z,now" if relro == "partial" else "-Wl,-z,relro,-z,now"
            items.append(HardeningRecommendation(
                key="relro",
                status=relro,
                priority="high" if relro == "none" else "medium",
                action="Enable GNU RELRO and resolve dynamic relocations eagerly (BIND_NOW).",
                compiler_flag=flag,
            ))
        if fortify != "enabled":
            items.append(HardeningRecommendation(
                key="fortify",
                status=fortify,
                priority="medium",
                action="Enable fortified libc wrappers with an optimizing compiler build.",
                compiler_flag="-O2 -D_FORTIFY_SOURCE=2",
            ))
        return tuple(items)

    def write_libfuzzer_dict(
        self,
        report: HardeningReport,
        path: str | Path,
    ) -> Path:
        """Write the report's benign protocol keywords as a libFuzzer dict."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(report.libfuzzer_dict_text(), encoding="utf-8", newline="\n")
        return target