"""Hypothesis-guided seed generation (M3 round 8, plan section 6.1).

The Lead's hypothesis (cwe_id + falsification_criteria) is turned into a
small set of *patterned, format-aware* seeds that stress the boundary
values the hypothesis names. This is the piece that lets the LLM steer
fuzzing instead of relying on pure random mutation.

ISOLATION CONTRACT (enforced by experiments/research/leak_audit.py and
the run-side no-answer rule): generation consumes ONLY (a) the CWE id,
(b) the target's data format (json/zip/xml), and (c) numeric boundary
values extracted from the falsification text. It never names functions,
CVE ids, trigger shapes, or target internals — seeds are generic format
patterns that any parser of that format sees.
"""

from __future__ import annotations

import re
from pathlib import Path

# Boundary literals commonly named by hypothesis falsification criteria;
# matching is done on the plain decimal form so extraction stays dumb.
_NUMBER_RE = re.compile(r"(?:\b|0x)(0x[0-9a-fA-F]+|\d+)")
_EDGE_ALIASES = {
    "0x7fffffff": 0x7FFFFFFF,
    "2147483647": 0x7FFFFFFF,
    "0xffffffff": 0xFFFFFFFF,
    "4294967295": 0xFFFFFFFF,
}


def extract_boundaries(falsification_criteria: list[str]) -> list[int]:
    """Dumb numeric-boundary extraction from falsification text."""
    found: list[int] = []
    seen: set[int] = set()
    for text in falsification_criteria:
        for m in _NUMBER_RE.findall(text or ""):
            raw = m
            value = int(raw, 0) if raw.lower().startswith("0x") else int(raw)
            value = _EDGE_ALIASES.get(raw, value)
            if value not in seen and value > 0:
                seen.add(value)
                found.append(value)
    if not found:
        found = [0x7FFFFFFF, 65536, 4096, 256, 0]
    return found


def _json_seeds(boundaries: list[int]) -> list[tuple[str, bytes]]:
    seeds: list[tuple[str, bytes]] = []
    b = max(boundaries)
    seeds.append(("json_str_long", f'{{"a":"{"A" * min(b, 65536)}"}}'.encode()))
    seeds.append(("json_num_big", f'{{"a":{b}}}'.encode()))
    seeds.append(("json_num_neg", b'{"a":-1}'))
    seeds.append(("json_nested", (b"[" * 64) + (b"0" * 64) + (b"]" * 64)))
    seeds.append(("json_esc_seq", ('{"a":"' + "\\u0041" * min(b, 8192) + '"}').encode()))
    seeds.append(("json_unicode_surrogate", '{"a":"\\ud800\\udc00"}'.encode()))
    seeds.append(("json_float_exp", ('{"a":1e' + str(min(b, 300)) + '}').encode()))
    seeds.append(("json_dup_key", b'{"a":1,"a":' + str(b).encode() + b"}"))
    seeds.append(("json_array_of_strings", ('{"a":["' + '","'.join(["x" * 1024] * 64) + '"]}').encode()))
    return seeds


def _zip_seeds(boundaries: list[int]) -> list[tuple[str, bytes]]:
    seeds: list[tuple[str, bytes]] = []
    b = max(boundaries)
    # Local file header with a wildly large compressed-size field.
    lfh = bytes([0x50, 0x4B, 0x03, 0x04]) + b"\x14\x00" + b"\x00\x00" + b"\x08\x00" + b"\x00" * 8
    lfh += (0).to_bytes(4, "little") + (0).to_bytes(4, "little")
    lfh += (b & 0xFFFFFFFF).to_bytes(4, "little")  # compressed size
    lfh += (b & 0xFFFFFFFF).to_bytes(4, "little")  # uncompressed size
    lfh += (1).to_bytes(2, "little") + b"A" + b"DATA" * 16
    seeds.append(("zip_big_sizes", lfh))
    # Deflate fixed-Huffman stream: a raw stored block of large length.
    seeds.append(("deflate_stored_big", b"\x01" + (min(b, 0xFFFF) - 1).to_bytes(2, "little") + (0xFFFF ^ (min(b, 0xFFFF) - 1)).to_bytes(2, "little") + b"\x00" * 512))
    # Dynamic Huffman block with implausible code-length counts.
    seeds.append(("deflate_dyn_huge_counts", b"\x1d" + (min(b, 0x1F)).to_bytes(5, "little") + b"\x00" * 128))
    seeds.append(("deflate_truncated", b"\x03\x00\x00"))
    seeds.append(("zip_central_dir_fake", bytes([0x50, 0x4B, 0x01, 0x02]) + b"\x00" * 42 + (b & 0xFFFF).to_bytes(4, "little") * 2))
    seeds.append(("zip_eocd_fake", bytes([0x50, 0x4B, 0x05, 0x06]) + b"\x00" * 16 + (b & 0xFFFF).to_bytes(4, "little")))
    return seeds


def _xml_seeds(boundaries: list[int]) -> list[tuple[str, bytes]]:
    seeds: list[tuple[str, bytes]] = []
    b = max(boundaries)
    n = min(b, 65536)
    seeds.append(("xml_attr_long", f'<a b="{"x" * n}"/>'.encode()))
    seeds.append(("xml_text_long", f'<a>{"x" * n}</a>'.encode()))
    seeds.append(("xml_entity_recursive", (b"<!DOCTYPE a [<!ENTITY x '&x;&x;'>]><a>&x;</a>")))
    seeds.append(("xml_cdata_open", b"<a><![CDATA[" + b"x" * 1024))
    seeds.append(("xml_comment_unclosed", b"<a><!--" + b"x" * 1024))
    seeds.append(("xml_deep_nesting", (b"<a>" * 128) + (b"</a>" * 128)))
    seeds.append(("xml_attr_many", b"<a " + b' b="x" ' * 256 + b"/>"))
    seeds.append(("xml_doctype_entities", b"<!DOCTYPE a [<!ENTITY x 'y" + b"z" * 1024 + b"'>]><a>&x;</a>"))
    return seeds


def generate_seeds(*, cwe_id: str, kind: str,
                   falsification_criteria: list[str] | None = None) -> list[tuple[str, bytes]]:
    """Return [(name, bytes)] patterned seeds for the hypothesis."""
    boundaries = extract_boundaries(falsification_criteria or [])
    if kind == "zip":
        return _zip_seeds(boundaries)
    if kind == "xml":
        return _xml_seeds(boundaries)
    return _json_seeds(boundaries)


def write_seeds(*, work_dir: Path, cwe_id: str, kind: str,
                falsification_criteria: list[str] | None = None,
                label: str = "guided") -> Path:
    """Write guided seeds under work_dir/<label>_seeds/; return the dir."""
    out = work_dir / f"{label}_seeds"
    out.mkdir(parents=True, exist_ok=True)
    for name, data in generate_seeds(
        cwe_id=cwe_id, kind=kind, falsification_criteria=falsification_criteria
    ):
        (out / f"{name}.seed").write_bytes(data)
    return out
