"""automation/custom_mutator.py tests -- deterministic, no Docker, no clang, no net.

Pins the acceptance properties:

  1. emit_custom_mutator_c emits, for png/gzip/zip/riff/generic, a C source that
     passes the structural self-check (both callbacks, balanced braces, includes,
     no unclosed string/comment);
  2. the emitted C carries the format magic, the embedded dict tokens, and the
     format-specific length-repair helper;
  3. the Python length-repair mirrors actually fix header fields to match the
     real byte layout (the "mutated payload must stay parseable" invariant);
  4. should_use_custom_mutator enables for structured binary containers and
     disables for grammar-covered text formats;
  5. the LLM ingest adapter accepts structurally-good LLM bytes into the shared
     CorpusStore and degrades (never raises) on missing/raising/dropped-magic/
     duplicate LLM output.
"""

from __future__ import annotations

import re
import struct

import pytest

from vulnagent.automation.custom_mutator import (
    check_llm_structure,
    decide_custom_mutator,
    emit_custom_mutator_c,
    expected_magic,
    llm_mutate_into_corpus,
    repair_png_chunk_lengths,
    repair_riff_lengths,
    should_use_custom_mutator,
    validate_custom_mutator_c,
)
from vulnagent.research.mutator_corpus import CorpusStore


# ---------------------------------------------------------------------------
# C-source emission + structural self-check
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fmt", ["png", "gzip", "zip", "riff", "wav", "gif", "generic"])
def test_emitted_c_self_checks_for_all_formats(fmt: str) -> None:
    text = emit_custom_mutator_c(fmt, dict_tokens=["RIFF", "IDAT", "data"])
    ok, errors = validate_custom_mutator_c(text)
    assert ok, f"self-check failed for {fmt}: {errors}"


@pytest.mark.parametrize("fmt", ["png", "gzip", "zip", "riff", "generic"])
def test_custom_mutator_copies_mutated_bytes_before_return(fmt: str) -> None:
    text = emit_custom_mutator_c(fmt)
    callback = text.split("size_t LLVMFuzzerCustomMutator", 1)[1].split(
        "size_t LLVMFuzzerCustomCrossOver", 1
    )[0]
    assert callback.index("memcpy(data, buf, n)") < callback.rindex("return n;")
    ok, errors = validate_custom_mutator_c(text)
    assert ok, errors


def test_both_callbacks_are_defined() -> None:
    text = emit_custom_mutator_c("png")
    assert text.count("LLVMFuzzerCustomMutator") >= 1
    assert text.count("LLVMFuzzerCustomCrossOver") >= 1
    # No C++-only linkage: this .c file compiles in C mode.
    assert 'extern "C"' not in text


def test_emitted_c_carries_magic_for_binary_formats() -> None:
    png = emit_custom_mutator_c("png")
    # 0x89 'P' 'N' 'G' CR LF SUB LF
    assert "0x89" in png and "0x50" in png and "0x4E" in png and "0x47" in png
    gz = emit_custom_mutator_c("gzip")
    assert "0x1F" in gz and "0x8B" in gz


def test_byte_mutator_skips_only_known_magic_and_restores_it_after_mutation() -> None:
    generic = emit_custom_mutator_c("generic")
    png = emit_custom_mutator_c("png")

    assert "size_t head = 0u;" in generic
    assert "size_t head = 8u;" in png
    generic_callback = generic.split("size_t LLVMFuzzerCustomMutator", 1)[1].split(
        "size_t LLVMFuzzerCustomCrossOver", 1
    )[0]
    assert generic_callback.rindex("restore_magic(buf, n);") < generic_callback.index(
        "memcpy(data, buf, n)"
    )


@pytest.mark.parametrize(
    "fmt", ["png", "gzip", "zip", "riff", "wav", "gif", "bmp", "glb", "generic", "pdf"]
)
def test_crossover_calls_only_defined_format_repairs(fmt: str) -> None:
    text = emit_custom_mutator_c(fmt)
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.DOTALL)
    definitions = set(re.findall(r"static void (repair_[a-z_]+)\s*\(", text))
    calls = set(re.findall(r"(?<!void )\b(repair_[a-z_]+)\s*\(", text))

    assert calls <= definitions


def test_emitted_c_embeds_dict_tokens() -> None:
    text = emit_custom_mutator_c("zip", dict_tokens=["PK", "local"])
    # Tokens are emitted as C hex-escape string literals: 'P'=\x50 'K'=\x4b.
    assert "\\x50" in text and "\\x4b" in text
    assert "kDictCount = 2" in text


def test_validate_rejects_broken_sources() -> None:
    good = emit_custom_mutator_c("png")
    ok, _ = validate_custom_mutator_c(good)
    assert ok
    # Missing one callback.
    no_cross = good.replace("LLVMFuzzerCustomCrossOver", "LLVMFuzzerCustomCross")
    ok, errs = validate_custom_mutator_c(no_cross)
    assert not ok and any("CrossOver" in e for e in errs)
    # Unbalanced braces.
    ok, errs = validate_custom_mutator_c(good + " {")
    assert not ok and any("braces" in e for e in errs)
    # Unclosed string literal.
    ok, errs = validate_custom_mutator_c(good + '  const char *x = "unterminated;')
    assert not ok and any("unclosed string" in e for e in errs)


# ---------------------------------------------------------------------------
# Length-field repair mirrors: header fields must match the real byte layout
# ---------------------------------------------------------------------------

def _make_riff(fmt_payload: bytes, data_payload: bytes) -> bytes:
    fmt = b"fmt " + struct.pack("<I", len(fmt_payload)) + fmt_payload
    data = b"data" + struct.pack("<I", len(data_payload)) + data_payload
    riff = b"RIFF" + struct.pack("<I", 4 + len(fmt) + len(data)) + b"WAVE"
    return riff + fmt + data


def test_repair_riff_lengths_fixes_header_to_bytes() -> None:
    blob = _make_riff(b"\x01\x00\x01\x00" + b"\x00" * 12, b"\xAA" * 32)
    # Corrupt the recorded sizes: outer and both chunk sizes garbage.
    bad = bytearray(blob)
    bad[4:8] = struct.pack("<I", 0xDEADBEEF)       # outer RIFF size
    bad[16:20] = struct.pack("<I", 0x1234)          # fmt chunk size
    bad[40:44] = struct.pack("<I", 0x99)            # data chunk size
    fixed = repair_riff_lengths(bytes(bad))
    # Outer RIFF size == file size - 8.
    assert struct.unpack("<I", fixed[4:8])[0] == len(fixed) - 8
    # fmt chunk size == its real payload (16 bytes).
    assert struct.unpack("<I", fixed[16:20])[0] == 16
    # data chunk size == its real payload (32 bytes).
    data_off = 12 + 8 + 16 + (16 % 2)
    assert fixed[data_off : data_off + 4] == b"data"
    assert struct.unpack("<I", fixed[data_off + 4 : data_off + 8])[0] == 32


def _make_png() -> bytes:
    sig = expected_magic("png")
    ihdr_payload = b"\x00" * 13
    ihdr = struct.pack(">I", 13) + b"IHDR" + ihdr_payload + b"\x00" * 4
    idat_payload = b"\xAB" * 50
    idat = struct.pack(">I", 50) + b"IDAT" + idat_payload + b"\x00" * 4
    return sig + ihdr + idat


def test_repair_png_chunk_lengths_fixes_last_chunk() -> None:
    blob = _make_png()
    idat_len_off = 8 + 8 + 13 + 4  # after sig + IHDR chunk
    bad = bytearray(blob)
    bad[idat_len_off : idat_len_off + 4] = struct.pack(">I", 999)  # corrupt IDAT len
    fixed = repair_png_chunk_lengths(bytes(bad))
    # IHDR stays 13, IDAT is repaired to its real 50-byte payload.
    assert struct.unpack(">I", fixed[8:12])[0] == 13
    assert struct.unpack(">I", fixed[idat_len_off : idat_len_off + 4])[0] == 50


# ---------------------------------------------------------------------------
# Decision: when to emit the C custom mutator
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "fmt,has_dict,expected",
    [
        ("png", True, True),
        ("gzip", False, True),
        ("zip", False, True),
        ("wav", False, True),
        ("json", False, False),   # grammar generator already covers it
        ("xml", True, False),      # dictionary does NOT justify a C mutator on JSON
        ("yaml", False, False),
        ("", False, False),       # unknown format, no dict -> no structure to exploit
        ("mystery", True, True),  # unknown format but dict tokens available
    ],
)
def test_should_use_custom_mutator(fmt: str, has_dict: bool, expected: bool) -> None:
    assert should_use_custom_mutator(fmt, has_dict=has_dict) is expected
    d = decide_custom_mutator(fmt, has_dict=has_dict)
    assert d.use is expected
    assert d.reasons  # a human-readable reason is always recorded


# ---------------------------------------------------------------------------
# LLM-guided mutation ingest into the shared corpus
# ---------------------------------------------------------------------------

def test_llm_ingest_accepts_structurally_good_output() -> None:
    store = CorpusStore()
    parent = expected_magic("png") + b"\x00" * 40
    good_child = expected_magic("png") + b"\x01" * 40  # different bytes, magic kept

    def llm(parent_bytes: bytes, hint: str) -> bytes:
        return good_child

    out = llm_mutate_into_corpus(llm, parent=parent, store=store, fmt="png")
    assert out.status == "llm_accepted"
    assert out.candidate == good_child
    assert len(store) == 1


def test_llm_ingest_degrades_when_missing() -> None:
    store = CorpusStore()
    parent = expected_magic("png") + b"\x00" * 40
    out = llm_mutate_into_corpus(None, parent=parent, store=store, fmt="png")
    assert out.status == "builtin_fallback"
    assert any("llm_unavailable" in r for r in out.reasons)


def test_llm_ingest_degrades_on_exception() -> None:
    store = CorpusStore()
    parent = b"\x00" * 40

    def bad_llm(p: bytes, hint: str) -> bytes:
        raise RuntimeError("ollama down")

    out = llm_mutate_into_corpus(bad_llm, parent=parent, store=store, fmt="generic")
    assert out.status == "builtin_fallback"
    assert any("llm_exception" in r for r in out.reasons)


def test_llm_ingest_rejects_dropped_magic() -> None:
    store = CorpusStore()
    parent = expected_magic("png") + b"\x00" * 40
    dropped = b"\x99\x88" + b"\x00" * 40  # LLM threw away the PNG magic

    def llm(p: bytes, hint: str) -> bytes:
        return dropped

    out = llm_mutate_into_corpus(llm, parent=parent, store=store, fmt="png")
    assert out.status == "builtin_fallback"
    assert any("llm_dropped_magic" in r for r in out.reasons)
    assert len(store) == 0  # nothing accepted


def test_llm_ingest_rejects_no_change() -> None:
    store = CorpusStore()
    parent = expected_magic("png") + b"\x00" * 40

    def llm(p: bytes, hint: str) -> bytes:
        return p  # byte-for-byte parent: zero structural change

    out = llm_mutate_into_corpus(llm, parent=parent, store=store, fmt="png")
    assert out.status == "builtin_fallback"
    assert any("no_change" in r for r in out.reasons)


def test_llm_ingest_dedup_is_fallback_not_success() -> None:
    store = CorpusStore()
    parent = expected_magic("png") + b"\x00" * 40
    child = expected_magic("png") + b"\x02" * 40

    def llm(p: bytes, hint: str) -> bytes:
        return child

    first = llm_mutate_into_corpus(llm, parent=parent, store=store, fmt="png")
    assert first.status == "llm_accepted"
    # Second identical LLM output is already in the corpus: honest fallback.
    second = llm_mutate_into_corpus(llm, parent=parent, store=store, fmt="png")
    assert second.status == "builtin_fallback"
    assert any("duplicate_sha256" in r for r in second.reasons)


def test_check_llm_structure_gate() -> None:
    parent = expected_magic("gzip") + b"\x00" * 20
    ok, why = check_llm_structure("gzip", parent, expected_magic("gzip") + b"\x01" * 20)
    assert ok and why == "ok"
    ok, why = check_llm_structure("gzip", parent, b"")
    assert not ok and why == "empty_input"
    ok, why = check_llm_structure("gzip", parent, parent)
    assert not ok and why == "no_change"
    ok, why = check_llm_structure("gzip", parent, b"\x99\x99" + b"\x00" * 20)
    assert not ok and why == "llm_dropped_magic"
