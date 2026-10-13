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


def _cwe_seeds(kind: str, cwe_id: str | None) -> list[tuple[str, bytes]]:
    """CWE-directed seeds that are still generic to the data format.

    The CWE id (the only answer-free signal the run side may consume) picks
    the *class* of malformed structure to stress. No function names,
    versions or trigger shapes are used, preserving the isolation contract.
    """
    cwe = (cwe_id or "").upper()
    out: list[tuple[str, bytes]] = []

    def add(name: str, data: bytes) -> None:
        out.append((f"{kind}_{name}", data))

    # Resource exhaustion / improper cleanup (CWE-400/404) and unbounded
    # recursion (CWE-617): the yajl-class failure-path leaks are reached by
    # deeply nested / abruptly-terminated structures that allocate many
    # parser frames before erroring.
    if cwe in ("CWE-400", "CWE-404", "CWE-770", "CWE-617"):
        if kind == "json":
            add("cwe_deep_array", (b"[") * 4096 + b"0")
            add("cwe_deep_object", (b'{"a":') * 4096 + b"1")
            add("cwe_many_keys", b"{" + b",".join(
                [f'"k{i}":1'.encode() for i in range(2048)]) + b"}")
            add("cwe_unclosed_array", b"[" + b"[1,2]," * 4096)
            add("cwe_mixed_open", b'{"a":1,"b":[true,{"c":[1,2,3]')
        elif kind == "xml":
            add("cwe_deep_tags", (b"<a>") * 2048 + (b"</a>" * 2048))
            add("cwe_many_entities",
                b"<!DOCTYPE a [" + b"".join(
                    [f"<!ENTITY x{i} 'v'>".encode() for i in range(1024)])
                + b"]><a>")
            add("cwe_unclosed_nested", b"<a><b><c>" * 1024)
        else:  # zip / binary container
            add("cwe_many_local_headers",
                bytes([0x50, 0x4B, 0x03, 0x04]) * 4096)
            add("cwe_repeated_zip_end",
                bytes([0x50, 0x4B, 0x05, 0x06]) * 256)

    # Out-of-bounds / classic memory-corruption: boundary length fields and
    # truncated structural payloads.
    if cwe in ("CWE-120", "CWE-121", "CWE-122", "CWE-787", "CWE-788",
               "CWE-125", "CWE-190", "CWE-191"):
        if kind == "json":
            add("cwe_truncated_long",
                b'{"a":"' + b"A" * 65535)
            add("cwe_big_len_escape", b'{"a":"' + b"\\u0041" * 8192 + b'"}')
            add("cwe_neg_index", b'{"a":[-1,-2147483648,4294967295]}')
        elif kind == "xml":
            add("cwe_decl_long", b"<?xml version='1.0'?><a b='" + b"x" * 65535)
            add("cwe_entity_long", b"<!DOCTYPE a [<!ENTITY x '" + b"y" * 65535
                + b"'>]><a>&x;</a>")
        else:
            add("cwe_zip_huge_comp",
                bytes([0x50, 0x4B, 0x03, 0x04]) + b"\x00" * 14
                + (0xFFFFFFFF).to_bytes(4, "little") + b"\x00" * 32)

    # Use-after-free / double-free / null-deref: repeated or aliased
    # references that share/release one object.
    if cwe in ("CWE-416", "CWE-415", "CWE-476"):
        if kind == "json":
            add("cwe_dup_keys", b'{"a":1,"a":null,"a":2}')
            add("cwe_null_nested", b'{"a":null,"b":[null,{"c":null}]}')
        elif kind == "xml":
            add("cwe_repeat_entity",
                b"<!DOCTYPE a [<!ENTITY x 'y'>]><a>&x;&x;&x;</a>")
            add("cwe_empty_refs", b"<a>&;&x;&null;</a>")
        else:
            add("cwe_zip_dup_names",
                bytes([0x50, 0x4B, 0x03, 0x04]) * 8 + b"AA" * 64)

    # Divide-by-zero / zero-size edge cases.
    if cwe in ("CWE-369", "CWE-682"):
        if kind == "json":
            add("cwe_zero", b'{"a":0,"b":0.0,"c":-0,"d":[]}')
        elif kind == "xml":
            add("cwe_empty", b"<a b=''/>")
        else:
            add("cwe_zip_zero_len",
                bytes([0x50, 0x4B, 0x03, 0x04]) + b"\x00" * 18)
    return out


# Format token dictionaries for libFuzzer -dict (ASCII tokens, \xNN escapes
# allowed). Generic syntax only — never target internals.
_DICT_TOKENS: dict[str, list[str]] = {
    "json": [
        "{", "}", "[", "]", ":", ",", '"', "\\", "\\u0000", "\\uffff",
        "null", "true", "false", "-", "0", "1e10", "\n", "\t",
    ],
    "yaml": [
        "---", "...", ": ", "- ", "|", ">", "#", "%", "&", "*", "!",
        "[", "]", "{", "}", ",", "'", '"', "null", "true", "false",
        "yes", "no", "anchor", "alias",
    ],
    "xml": [
        "<", ">", "</", "/>", "=", '"', "'", "?", "!", "<!--", "-->",
        "<![CDATA[", "]]>", "&", ";", "<?xml", "DOCTYPE", "ENTITY",
        "PUBLIC", "SYSTEM", "#PCDATA",
    ],
}


def build_dictionary(kind: str, cwe_id: str | None = None) -> dict[str, str]:
    """Map of token name -> raw token for a libFuzzer dictionary file."""
    tokens = _DICT_TOKENS.get(kind, _DICT_TOKENS["json"])
    if kind == "zip":
        # Binary container tokens as escaped bytes (PK signatures + flags).
        tokens = [r"\x50\x4b\x03\x04", r"\x50\x4b\x01\x02",
                  r"\x50\x4b\x05\x06", r"\x08\x00", r"\x00\x00",
                  r"\x01\x02\x03\x04", "deflate", "PK\x03\x04"]
    # CWE-directed extra tokens are generic format words, not answers.
    cwe = (cwe_id or "").upper()
    if cwe in ("CWE-400", "CWE-404", "CWE-617") and kind == "json":
        tokens = tokens + ["[", "]", "{", "}", ","]
    return {f"tok_{i:02d}": t for i, t in enumerate(tokens)}


def _dict_escape(token: str) -> str:
    """Escape a raw token for a libFuzzer dictionary value line."""
    out = []
    for ch in token:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 32 or ord(ch) > 126:
            out.append("\\x%02x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def write_dictionary(*, work_dir: Path, kind: str,
                     cwe_id: str | None = None,
                     label: str = "tokens") -> Path:
    """Write a libFuzzer -dict file; return its path."""
    out = work_dir / f"{label}.dict"
    lines = []
    for name, token in build_dictionary(kind, cwe_id).items():
        lines.append(f'{name}="{_dict_escape(token)}"')
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def generate_seeds(*, cwe_id: str, kind: str,
                   falsification_criteria: list[str] | None = None) -> list[tuple[str, bytes]]:
    """Return [(name, bytes)] patterned seeds for the hypothesis.

    Base format seeds come first; CWE-directed generic seeds (keyed on the
    hypothesis CWE id) are appended, with names de-duplicated.
    """
    boundaries = extract_boundaries(falsification_criteria or [])
    if kind == "zip":
        seeds = _zip_seeds(boundaries)
    elif kind == "xml":
        seeds = _xml_seeds(boundaries)
    else:
        seeds = _json_seeds(boundaries)
    names = {n for n, _ in seeds}
    for name, data in _cwe_seeds(kind, cwe_id):
        if name not in names:
            seeds.append((name, data))
            names.add(name)
    return seeds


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
