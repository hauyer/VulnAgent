"""Structure-aware wasm mutation for blind fuzz (P2: reachable input face).

Byte mutation alone rarely produces *structurally damaged but parseable*
modules (corrupt section sizes, corrupt export counts/lengths, truncated
payloads) -- the input class that exercised an independent export surface
(see the p1c archive for that finding).  This policy adds structure-level
mutation operators over the *public WebAssembly binary format*:

  * corrupt a section size field (declare more/less payload than present)
  * corrupt the export-section count
  * corrupt an export item's name length / index
  * truncate a section payload (declare a size that crosses the next section)
  * duplicate / delete a section

Honesty rules (same as ``GenericWasmPolicy``):

  * no advisory identifiers, no function names, no trigger templates, no
    target knowledge; operators are generic wasm-format damage any wasm
    engine must tolerate;
  * the policy only knows the wasm header (magic + version) and the section
    layout from the public spec;
  * byte-level mutation remains as a fallback operator, so the search space
    is a superset of plain byte mutation.
"""

from __future__ import annotations

import random
from typing import Any

_MAGIC = b"\x00asm"
_SECTION_IDS = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}
_EXPORT_SECTION_ID = 7


def _read_uleb(data: bytes, pos: int) -> tuple[int, int]:
    """Decode a uleb128 unsigned integer; returns (value, bytes_consumed)."""
    value = 0
    shift = 0
    consumed = 0
    while pos < len(data) and consumed < 8:
        byte = data[pos]
        value |= (byte & 0x7F) << shift
        pos += 1
        consumed += 1
        if not (byte & 0x80):
            break
        shift += 7
    return value, consumed


def _write_uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _parse_sections(data: bytes) -> list[dict[str, Any]]:
    """Parse section table (id, size, payload start/end).  Lenient parser:
    stops at the first malformed size or out-of-bounds payload."""
    sections: list[dict[str, Any]] = []
    if len(data) < 8 or data[:4] != _MAGIC:
        return sections
    pos = 8
    while pos < len(data):
        sid = data[pos]
        pos += 1
        if pos >= len(data):
            break
        size, consumed = _read_uleb(data, pos)
        pos += consumed
        start = pos
        end = min(len(data), start + size)
        sections.append(
            {
                "id": sid,
                "name": _SECTION_IDS.get(sid, f"sec_{sid}"),
                "size": size,
                "start": start,
                "end": end,
                "size_pos": pos - consumed,
                "size_bytes": consumed,
            }
        )
        pos = end
        if size == 0 and consumed == 0:
            break
    return sections


class WasmSectionAwarePolicy:
    """Blind discovery policy: structure-aware wasm mutation.

    Generic wasm-format damage over the public spec: corrupt section sizes,
    export counts / item lengths, truncate payloads, duplicate/delete
    sections, plus byte-level mutation as fallback.  No label knowledge.
    """

    def __init__(self) -> None:
        self._magic = _MAGIC

    # -- byte-level fallback (mirrors GenericWasmPolicy._mutate) -------------
    @staticmethod
    def _byte_mutate(rng: random.Random, data: bytearray) -> bytearray:
        out = bytearray(data)
        op = rng.randrange(6)
        if op == 0 and out:
            idx = rng.randrange(len(out))
            out[idx] ^= 1 << rng.randrange(8)
        elif op == 1 and out:
            idx = rng.randrange(len(out))
            out[idx] = rng.randrange(256)
        elif op == 2 and out:
            idx = rng.randrange(len(out) + 1)
            out.insert(idx, rng.randrange(256))
        elif op == 3 and out:
            idx = rng.randrange(len(out))
            del out[idx]
        elif op == 4 and len(out) >= 2:
            a = rng.randrange(len(out) - 1)
            b = min(len(out), a + 1 + rng.randrange(16))
            out[a:b] = out[a:b] * (1 + rng.randrange(3))
        elif op == 5 and len(out) >= 2:
            cut = rng.randrange(1, len(out))
            out[:] = out[cut:] + out[:cut]
        return out

    # -- structure-level operators -------------------------------------------
    @staticmethod
    def _corrupt_section_size(
        rng: random.Random, data: bytes, sections: list[dict[str, Any]]
    ) -> bytes:
        """Declare a size that mismatches the actual payload (grow or shrink)."""
        sec = rng.choice(sections)
        if sec["id"] == 0:  # keep custom sections out of the damage set
            sec = rng.choice([s for s in sections if s["id"] != 0] or sections)
        grow = rng.random() < 0.6
        delta = 1 + rng.randrange(max(1, sec["size"] // 2 + 8))
        new_size = (sec["size"] + delta) if grow else max(0, sec["size"] - delta)
        size_bytes = _write_uleb(new_size)
        out = bytearray(data)
        out[sec["size_pos"] : sec["size_pos"] + sec["size_bytes"]] = size_bytes
        return bytes(out)

    @staticmethod
    def _corrupt_export_count(
        rng: random.Random, data: bytes, sections: list[dict[str, Any]]
    ) -> bytes:
        """Bump or zero the export-section count so entries/indexes drift."""
        exports = [s for s in sections if s["id"] == _EXPORT_SECTION_ID]
        if not exports:
            return data
        sec = rng.choice(exports)
        payload = data[sec["start"] : sec["end"]]
        if not payload:
            return data
        count, _ = _read_uleb(payload, 0)
        new_count = count + 1 + rng.randrange(4) if rng.random() < 0.7 else 0
        new_count_bytes = _write_uleb(new_count)
        out = bytearray(data)
        out[sec["start"] : sec["start"] + 1] = new_count_bytes[:1]
        if len(new_count_bytes) > 1:
            out[sec["start"] + 1 : sec["start"] + 1] = new_count_bytes[1:]
        return bytes(out)

    @staticmethod
    def _corrupt_export_item(
        rng: random.Random, data: bytes, sections: list[dict[str, Any]]
    ) -> bytes:
        """Corrupt an export item's name-length or index (first export)."""
        exports = [s for s in sections if s["id"] == _EXPORT_SECTION_ID]
        if not exports:
            return data
        sec = rng.choice(exports)
        payload = data[sec["start"] : sec["end"]]
        if len(payload) < 3:
            return data
        # first export item: name_len(uleb) name(kind u8) index(uleb)
        name_len, consumed = _read_uleb(payload, 0)
        if consumed == 0 or name_len == 0:
            return data
        choice = rng.randrange(2)
        out = bytearray(data)
        if choice == 0:  # corrupt name length -> loader reads past name
            new_len = name_len + 1 + rng.randrange(8)
            out[sec["start"] : sec["start"] + consumed] = _write_uleb(new_len)
        else:  # corrupt the index uleb right after kind byte
            kind_pos = sec["start"] + consumed + name_len
            if kind_pos < sec["end"]:
                kind = out[kind_pos]
                idx_pos = kind_pos + 1
                if idx_pos < sec["end"]:
                    out[idx_pos] = rng.choice([0xFF, 0x7F, 0x01, 0x00, 0x40])
                    if rng.random() < 0.5 and kind == 0:
                        out[idx_pos : idx_pos + 1] = b"\xff\xff\xff\x0f"
        return bytes(out)

    @staticmethod
    def _truncate_payload(
        rng: random.Random, data: bytes, sections: list[dict[str, Any]]
    ) -> bytes:
        """Declare a section size that crosses into the next section."""
        sec = rng.choice(sections)
        if sec["id"] == 0:
            sec = rng.choice([s for s in sections if s["id"] != 0] or sections)
        extra = 1 + rng.randrange(64)
        size_bytes = _write_uleb(sec["size"] + extra)
        out = bytearray(data)
        out[sec["size_pos"] : sec["size_pos"] + sec["size_bytes"]] = size_bytes
        return bytes(out)

    @staticmethod
    def _duplicate_or_delete_section(
        rng: random.Random, data: bytes, sections: list[dict[str, Any]]
    ) -> bytes:
        """Duplicate a section (payload copied twice) or drop it entirely."""
        sec = rng.choice(sections)
        if sec["id"] == 0:
            sec = rng.choice([s for s in sections if s["id"] != 0] or sections)
        payload = data[sec["start"] : sec["end"]]
        if rng.random() < 0.5 and payload:
            header = bytes([sec["id"]]) + _write_uleb(len(payload))
            out = bytearray(data)
            out[sec["end"] : sec["end"]] = header + payload
            return bytes(out)
        # delete: strip header + payload
        out = bytearray(data)
        del out[sec["size_pos"] : sec["end"]]
        return bytes(out)

    @staticmethod
    def _keep_magic(out: bytearray) -> bytearray:
        if not out.startswith(_MAGIC):
            out = bytearray(_MAGIC) + out[len(_MAGIC):]
        return out

    def _structure_mutate(
        self, rng: random.Random, data: bytes
    ) -> bytes:
        sections = _parse_sections(data)
        if not sections or len(sections) < 1:
            return bytes(self._keep_magic(self._byte_mutate(rng, bytearray(data))))
        op = rng.randrange(7)
        if op == 0:
            return self._corrupt_section_size(rng, data, sections)
        if op == 1:
            return self._corrupt_export_count(rng, data, sections)
        if op == 2:
            return self._corrupt_export_item(rng, data, sections)
        if op == 3:
            return self._truncate_payload(rng, data, sections)
        if op == 4:
            return self._duplicate_or_delete_section(rng, data, sections)
        if op == 5:
            return bytes(self._keep_magic(self._byte_mutate(rng, bytearray(data))))
        # op == 6: mix -- corrupt a random byte in a non-header region
        out = bytearray(data)
        if len(out) > 12:
            idx = 8 + rng.randrange(len(out) - 8)
            out[idx] = rng.randrange(256)
        return bytes(out)

    def propose_inputs(
        self,
        spec: Any,
        *,
        seed: int,
        rng: random.Random | None = None,
    ) -> list[bytes]:
        rng = rng if rng is not None else random.Random(seed)
        seeds = sorted(spec.seed_dir.glob("*"))
        base = (
            seeds[rng.randrange(len(seeds))].read_bytes() if seeds else self._magic
        )
        count = max(1, spec.max_executions)
        outputs: list[bytes] = []
        for _ in range(count):
            variant = self._structure_mutate(rng, base)
            if not variant.startswith(self._magic):
                variant = self._magic + variant[len(self._magic):]
            outputs.append(bytes(variant))
        return outputs


__all__ = ["WasmSectionAwarePolicy", "_parse_sections", "_read_uleb"]
