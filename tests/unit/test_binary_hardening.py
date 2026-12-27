"""Offline tests for the pyelftools-based ELF hardening auditor."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct

from vulnagent.sandbox.binary_hardening import (
    BinaryHardeningAuditor,
    render_libfuzzer_dict,
)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _build_elf(
    *,
    e_type: int = 3,
    nx: bool = True,
    pie: bool = True,
    canary: bool = True,
    relro: str = "full",
    fortify: bool = True,
    build_id: bytes = bytes(range(20)),
    rodata: bytes = b"POST\x00Content-Type: application/json\x00GET\x00{\"id\":\x00",
    text: bytes = b"\x90" * 16,
) -> bytes:
    """Build a small valid ELF64 LSB file with controllable hardening traits."""
    section_names = [
        "", ".shstrtab", ".text", ".rodata", ".dynstr", ".dynsym",
        ".dynamic", ".note.gnu.build-id", ".interp", ".strtab", ".symtab",
    ]
    shstrtab = b"\x00" + b"".join(name.encode() + b"\x00" for name in section_names[1:])
    name_offsets: dict[str, int] = {}
    cursor = 1
    for name in section_names[1:]:
        name_offsets[name] = cursor
        cursor += len(name.encode()) + 1

    dynstr = bytearray(b"\x00")
    dyn_offsets: dict[str, int] = {}

    def _add_dyn(name: str) -> int:
        if name in dyn_offsets:
            return dyn_offsets[name]
        offset = len(dynstr)
        dynstr.extend(name.encode() + b"\x00")
        dyn_offsets[name] = offset
        return offset

    imported = ["puts"]
    if canary:
        imported.append("__stack_chk_fail")
    if fortify:
        imported.append("__printf_chk")
    dynsym = bytearray(24)  # null symbol
    for name in imported:
        dynsym.extend(struct.pack(
            "<IBBHQQ", _add_dyn(name), 0x12, 0, 0, 0, 0,
        ))

    strtab = b"\x00entry_main\x00"
    symtab = bytearray(24) + struct.pack(
        "<IBBHQQ", 1, 0x12, 0, 2, 0x1000, 16,
    )

    dynamic_entries: list[tuple[int, int]] = []
    if relro == "full":
        dynamic_entries.append((24, 0))  # DT_BIND_NOW
        dynamic_entries.append((30, 0x8))  # DT_FLAGS DF_BIND_NOW
    if e_type == 3 and pie:
        dynamic_entries.append((0x6FFFFFFB, 0x08000000))  # DF_1_PIE
    dynamic_entries.append((0, 0))
    dynamic = b"".join(struct.pack("<qQ", tag, value) for tag, value in dynamic_entries)

    namesz, descsz = 4, len(build_id)
    note = struct.pack("<III", namesz, descsz, 3) + b"GNU\x00" + build_id
    interp = b"/lib64/ld-linux-x86-64.so.2\x00"

    payloads: dict[str, tuple[int, int, int, int, int, int, int]] = {
        ".shstrtab": (3, 0, 0, len(shstrtab), 0, 0, 1),
        ".text": (1, 6, 0x1000, len(text), 0, 16, 0),
        ".rodata": (1, 2, 0, len(rodata), 0, 4, 0),
        ".dynstr": (3, 2, 0, len(dynstr), 0, 1, 0),
        ".dynsym": (11, 2, 0, len(dynsym), 4, 8, 24),
        ".dynamic": (6, 3, 0, len(dynamic), 4, 8, 16),
        ".note.gnu.build-id": (7, 2, 0, len(note), 0, 4, 0),
        ".interp": (1, 2, 0, len(interp), 0, 1, 0),
        ".strtab": (3, 0, 0, len(strtab), 0, 1, 0),
        ".symtab": (2, 0, 0, len(symtab), 9, 8, 24),
    }
    blob_for = {
        ".shstrtab": shstrtab,
        ".text": text,
        ".rodata": rodata,
        ".dynstr": bytes(dynstr),
        ".dynsym": bytes(dynsym),
        ".dynamic": dynamic,
        ".note.gnu.build-id": note,
        ".interp": interp,
        ".strtab": strtab,
        ".symtab": bytes(symtab),
    }

    ph_types: list[tuple[int, int, str]] = [(1, 4, ".text")]
    if pie and e_type == 3:
        ph_types.append((3, 4, ".interp"))
    ph_types.append((2, 6, ".dynamic"))
    ph_types.append((0x6474E551, 6 if nx else 7, ""))  # PT_GNU_STACK
    if relro != "none":
        ph_types.append((0x6474E552, 4, ".dynamic"))

    phoff = 64
    payload_start = _align(phoff + 56 * len(ph_types), 16)
    offsets: dict[str, int] = {}
    cursor = payload_start
    for name in section_names[1:]:
        cursor = _align(cursor, max(1, payloads[name][5]))
        offsets[name] = cursor
        cursor += payloads[name][3]
    shoff = _align(cursor, 8)

    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    ]
    for name in section_names[1:]:
        sh_type, flags, addr, size, link, align, entsize = payloads[name]
        shdrs.append(struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[name], sh_type, flags, addr, offsets[name], size,
            link, 0, align, entsize,
        ))

    phdrs: list[bytes] = []
    for index, (p_type, p_flags, target) in enumerate(ph_types):
        if target:
            offset = offsets[target]
            size = payloads[target][3]
        else:
            offset, size = 0, 0
        phdrs.append(struct.pack(
            "<IIQQQQQQ", p_type, p_flags, offset, 0x1000 + index * 0x100,
            0x1000 + index * 0x100, size, size, 0x10,
        ))

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, e_type, 62, 1, 0x1000 if e_type == 3 else 0x401000,
        phoff, shoff, 0, 64, 56, len(phdrs), 64, len(shdrs), 1,
    )
    data = bytearray(header)
    data.extend(b"".join(phdrs))
    data.extend(b"\x00" * (payload_start - len(data)))
    for name in section_names[1:]:
        data.extend(b"\x00" * (offsets[name] - len(data)))
        data.extend(blob_for[name])
    data.extend(b"\x00" * (shoff - len(data)))
    data.extend(b"".join(shdrs))
    return bytes(data)


def test_full_hardening_matrix_build_id_hashes_symbols_and_keywords(tmp_path: Path) -> None:
    binary = tmp_path / "hardened.elf"
    data = _build_elf()
    binary.write_bytes(data)
    auditor = BinaryHardeningAuditor()
    report = auditor.audit(binary)

    assert report.status == "ok"
    assert report.available is True
    assert report.elf_type == "ET_DYN"
    assert report.bits == 64
    assert report.endianness == "little"
    assert report.file_sha256 == hashlib.sha256(data).hexdigest()
    assert report.build_id == bytes(range(20)).hex()
    assert report.nx == "enabled"
    assert report.pie == "enabled"
    assert report.stack_canary == "enabled"
    assert report.relro == "full"
    assert report.bind_now == "enabled"
    assert report.fortify == "enabled"
    assert report.recommendations == ()
    assert ".text" in report.section_sha256
    assert ".rodata" in report.section_sha256
    assert report.section_sha256[".text"] == hashlib.sha256(b"\x90" * 16).hexdigest()
    assert any(key.startswith("PT_LOAD") for key in report.segment_sha256)
    assert "__stack_chk_fail" in report.imported_symbols
    assert "__printf_chk" in report.imported_symbols
    assert "entry_main" in report.exported_symbols
    assert any(symbol.name == "entry_main" and symbol.defined for symbol in report.symbols)
    assert "POST" in report.protocol_keywords
    assert "GET" in report.protocol_keywords
    assert "Content-Type" in report.protocol_keywords
    assert any(token.startswith("Content-Type") for token in report.protocol_keywords)
    assert '{"id":' in report.protocol_keywords

    report_path = auditor.write_libfuzzer_dict(report, tmp_path / "auto.dict")
    rendered = report_path.read_text(encoding="utf-8")
    assert '"POST"' in rendered
    assert '"Content-Type"' in rendered
    assert render_libfuzzer_dict(['a"b', "c\\d", "a\"b"]) == '"a\\"b"\n"c\\\\d"\n'


def test_weak_executable_reports_missing_hardening_and_flags(tmp_path: Path) -> None:
    binary = tmp_path / "weak.elf"
    binary.write_bytes(_build_elf(
        e_type=2, nx=False, pie=False, canary=False, relro="none", fortify=False,
    ))
    report = BinaryHardeningAuditor().audit(binary)

    assert report.status == "ok"
    assert report.elf_type == "ET_EXEC"
    assert report.nx == "disabled"
    assert report.pie == "disabled"
    assert report.stack_canary == "disabled"
    assert report.relro == "none"
    assert report.bind_now == "disabled"
    assert report.fortify == "disabled"
    recs = {item.key: item for item in report.recommendations}
    assert set(recs) == {"nx", "pie", "stack_canary", "relro", "fortify"}
    assert "-Wl,-z,noexecstack" in recs["nx"].compiler_flag
    assert "-fPIE -pie" in recs["pie"].compiler_flag
    assert "-fstack-protector-strong" in recs["stack_canary"].compiler_flag
    assert "-Wl,-z,relro,-z,now" in recs["relro"].compiler_flag
    assert "FORTIFY_SOURCE" in recs["fortify"].compiler_flag
    assert '"POST"' in report.libfuzzer_dict_text()


def test_partial_relro_and_tamper_change_section_digest(tmp_path: Path) -> None:
    first = tmp_path / "partial.elf"
    first.write_bytes(_build_elf(relro="partial"))
    report = BinaryHardeningAuditor().audit(first)
    assert report.relro == "partial"
    assert report.bind_now == "disabled"
    relro_rec = next(item for item in report.recommendations if item.key == "relro")
    assert relro_rec.compiler_flag == "-Wl,-z,now"

    second = tmp_path / "tampered.elf"
    second.write_bytes(_build_elf(relro="partial", text=b"\xcc" * 16))
    tampered = BinaryHardeningAuditor().audit(second)
    assert tampered.section_sha256[".text"] != report.section_sha256[".text"]
    assert tampered.section_sha256[".rodata"] == report.section_sha256[".rodata"]


def test_invalid_bytes_and_missing_path_are_reported_honestly(tmp_path: Path) -> None:
    auditor = BinaryHardeningAuditor()
    invalid = auditor.audit_bytes(b"not an elf")
    assert invalid.status == "invalid_elf"
    assert invalid.available is False
    assert invalid.hardening_matrix() == {
        "nx": "unknown",
        "pie": "unknown",
        "stack_canary": "unknown",
        "relro": "unknown",
        "fortify": "unknown",
    }
    missing = auditor.audit(tmp_path / "missing.elf")
    assert missing.status == "io_error"
    assert missing.available is False