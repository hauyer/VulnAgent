"""Target-agnostic structural grammar seed synthesizer for zero-corpus fuzzing.

Detects standard RFC/language/container input format families purely from
public harness source, fuzzer name, and ``auto.dict`` tokens (never reads
benchmark answers, PoCs, or ``-fix`` images) and synthesizes compact,
boundary-rich structural starter seeds normalized against the extracted
:class:`HarnessInputContract`.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Sequence

from vulnagent.sandbox.auto_dict import (
    HarnessInputContract,
    enforce_harness_contract,
)

__all__ = [
    "SUPPORTED_FAMILIES",
    "detect_input_families",
    "synthesize_structural_seeds",
]

SUPPORTED_FAMILIES = (
    "json",
    "gltf",
    "xml",
    "javascript",
    "lua",
    "image_exif_jpeg",
    "image_raster",
    "pdf_ps",
    "query_filter",
    "archive",
    "generic_binary",
)

_FAMILY_SIGNALS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("gltf", ("tinygltf", "gltf", "loadasciifromstring", "loadbinaryfrommemory", "bufferview")),
    ("json", ("json", "jplist", "plist_from_json", "rapidjson", "nlohmann", "jsoncpp", "ourreader")),
    ("xml", ("xml", "libxml", "xmlreadmemory", "xmlparse", "xplist", "<!doctype", "xmlns")),
    ("javascript", ("quickjs", "js_eval", "js_newruntime", "fuzz_eval", "ecmascript", "v8::")),
    ("lua", ("lua", "lual_load", "lua_pcall", "lua_newstate")),
    ("image_exif_jpeg", ("exif", "libexif", "mnote", "jfif", "jpeg", "app1", "tiff")),
    ("image_raster", ("stbi_", "stb_image", "png", "gif", "bmp", "tga", "webp", "image")),
    ("pdf_ps", ("gstoraster", "ghostscript", "ghostpdl", "pdfi_", "postscript", "%pdf")),
    ("query_filter", ("jq_compile", "jq_fuzz", "decnumber", "jv_parse", "regex", "query")),
    ("archive", ("archive_read", "libarchive", "zip", "tar", "rar", "7z", "gzip", "xz", "wavpack")),
)


def _minimal_exif_jpeg(byte_order: bytes = b"MM", extra_tag: bytes = b"") -> bytes:
    """Construct a tiny RFC-valid JPEG SOI + APP1 Exif TIFF header for parser entry."""
    endian = ">" if byte_order == b"MM" else "<"
    tiff = bytearray(byte_order)
    tiff += struct.pack(endian + "HI", 42, 8)  # magic 42, IFD0 offset 8
    entries = 2 if extra_tag else 1
    tiff += struct.pack(endian + "H", entries)
    # Tag 0x010F (Make), ASCII (2), count 4, value "A\0\0\0"
    tiff += struct.pack(endian + "HHII", 0x010F, 2, 4, 0x41000000)
    if extra_tag:
        tiff += extra_tag[:12].ljust(12, b"\x00")
    tiff += struct.pack(endian + "I", 0)  # next IFD = 0
    payload = b"Exif\x00\x00" + bytes(tiff)
    app1_len = len(payload) + 2
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", app1_len) + payload + b"\xff\xd9"


def _minimal_glb(json_chunk: bytes, bin_chunk: bytes = b"\x00\x00\x00\x00") -> bytes:
    """Construct a minimal RFC-valid GLB 2.0 binary container."""
    jpad = json_chunk + b" " * ((4 - len(json_chunk) % 4) % 4)
    bpad = bin_chunk + b"\x00" * ((4 - len(bin_chunk) % 4) % 4)
    total = 12 + 8 + len(jpad) + (8 + len(bpad) if bpad else 0)
    out = bytearray(b"glTF")
    out += struct.pack("<III", 2, total, len(jpad))
    out += b"JSON" + jpad
    if bpad:
        out += struct.pack("<I", len(bpad)) + b"BIN\x00" + bpad
    return bytes(out)


_GRAMMAR_CORPUS: dict[str, tuple[bytes, ...]] = {
    "json": (
        b"{}",
        b"[]",
        b'{"a":1,"b":[true,false,null,"x"]}',
        b"0e",
        b"1e+",
        b"1e-0",
        b"-0e999999",
        b"1e309",
        b"0.e",
        b"[0e,1e+,1e-,-0e]",
        b'{"k":"\\u0000\\ud800\\udfff\\\\\\""}',
        b'{"n":18446744073709551615,"m":-9223372036854775808}',
        b"[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]",
        b'{"a":1,"a":2,"b":[]}',
        b'"unterminated\\',
        b"[1,2,3,",
    ),
    "gltf": (
        b'{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}],"bufferViews":[{"buffer":0,"byteLength":16}],"accessors":[{"bufferView":0,"componentType":5126,"count":1,"type":"VEC3"}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}',
        b'{"asset":{"version":"2.0"},"accessors":[{"bufferView":999,"componentType":5126,"count":1,"type":"VEC3"}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}',
        b'{"asset":{"version":"2.0"},"accessors":[],"meshes":[{"primitives":[{"attributes":{"POSITION":5},"targets":[{"POSITION":2}]}]}]}',
        b'{"asset":{"version":"2.0"},"accessors":[{"bufferView":-1,"sparse":{"count":1,"indices":{"bufferView":0,"componentType":5123},"values":{"bufferView":0}}}]}',
        _minimal_glb(b'{"asset":{"version":"2.0"},"meshes":[{"primitives":[{"attributes":{"POSITION":1}}]}]}'),
        _minimal_glb(b'{"asset":{"version":"2.0"}}', b""),
    ),
    "xml": (
        b"<?xml version='1.0'?><a/>",
        b"<!DOCTYPE a [<!ELEMENT a (b,(c,(d,e)*)+)>]><a/>",
        b"<!DOCTYPE a [<!ENTITY x '12345'><!ELEMENT a (#PCDATA)>]><a>&x;</a>",
        b"<root a='1' b=\"&amp;&#x41;\"><![CDATA[xyz]]></root>",
        b"<!DOCTYPE r [<!ELEMENT r (a|(b|(c|(d|(e|f)*)*)*)*)>]><r/>",
        b"<a xmlns:p='urn:x' p:k='v'><p:c/></a>",
    ),
    "javascript": (
        b"for (var k in {a:1,b:2}) { delete this[k]; }",
        b"async function* g() { yield await Promise.resolve(1); } g().next();",
        b"var p = new Proxy({a:1}, { ownKeys(){ return ['a','b']; }, getOwnPropertyDescriptor(){ return {enumerable:true,configurable:true}; } }); for (var k in p) {}",
        b"class A {} class B extends A { constructor(){ super(); } } new B();",
        b"eval('for (let x in [1,2,3]) { x; }');",
        b"new Int32Array(new ArrayBuffer(16)).sort();",
        b"/(a+)+b/.exec('aaaaaaaaaaaaaaaa');",
        b"JSON.parse('{\"a\":1}');",
    ),
    "lua": (
        b"local t = setmetatable({}, {__index=function() return 1 end}); return t.x",
        b"local co = coroutine.create(function(a) coroutine.yield(a+1) end); coroutine.resume(co, 1)",
        b"local f = load('return 1+2'); if f then f() end",
        b"string.unpack('I4', string.pack('I4', 0x7fffffff))",
        b"pcall(function() local a={} for i=1,64 do a[i]=i end return table.unpack(a) end)",
    ),
    "image_exif_jpeg": (
        _minimal_exif_jpeg(b"MM"),
        _minimal_exif_jpeg(b"II"),
        _minimal_exif_jpeg(b"II", struct.pack("<HHII", 0x927C, 7, 16, 26)),
        _minimal_exif_jpeg(b"MM", struct.pack(">HHII", 0x8769, 4, 1, 26)),
        b"\xff\xd8\xff\xe1\x00\x02\xff\xd9",
        b"\xff\xd8\xff\xe1\x00\x08Exif\x00\x00",
    ),
    "image_raster": (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x00IEND\xaeB`\x82",
        b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;",
        b"BM\x3a\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x18\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00",
        b"P6\n1 1\n255\n\xff\x00\x00",
        b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 1 +X 1\n\x00\x00\x00\x00",
    ),
    "pdf_ps": (
        b"%PDF-1.4\n1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n2 0 obj<< /Type /Pages /Count 0 /Kids [] >>endobj\ntrailer<< /Root 1 0 R >>\n%%EOF\n",
        b"%!PS-Adobe-3.0\n/Helvetica findfont 12 scalefont setfont 0 0 moveto (A) show showpage\n",
        b"%!PS\n<< /FontType 1 /FontMatrix [1 0 0 1 0 0] >> pop\n",
    ),
    "query_filter": (
        b".[] | .",
        b"1e999999 == 1e-999999",
        b"1e1000000000 == 1e-1000000000",
        b"def f(x): x | x; f(.)",
        b"reduce .[] as $i (0; . + $i)",
        b"try (. | tonumber) catch 0",
        b"\"abc\" | match(\"a+\")",
    ),
    "archive": (
        b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00a",
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F",
        b"Rar!\x1a\x07\x01\x00",
        b"wvpk\x20\x00\x00\x00\x07\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ),
    "generic_binary": (
        b"\x00",
        b"\xff\xff\xff\xff",
        b"\x00\x00\x00\x00\x7f\xff\xff\xff",
        b"A" * 64,
    ),
}


def detect_input_families(
    harness_source: str,
    dict_tokens: Sequence[str] = (),
    *,
    fuzzer_name: str = "",
) -> tuple[str, ...]:
    """Infer standard format families from public harness/fuzzer/dict signals."""
    blob = " ".join([
        str(fuzzer_name or ""),
        str(harness_source or "")[:12000],
        " ".join(str(t) for t in dict_tokens[:80]),
    ]).lower()
    detected: list[str] = []
    for family, markers in _FAMILY_SIGNALS:
        if any(m in blob for m in markers):
            detected.append(family)
    if "gltf" in detected and "json" not in detected:
        detected.append("json")
    if not detected:
        # Check for plain C-string / text evaluators before falling back to generic binary.
        if re.search(r"data\s*\[\s*size\s*-\s*1\s*\]\s*!=\s*(?:0|'\\0')", blob):
            detected.extend(["json", "javascript"])
        else:
            detected.append("generic_binary")
    return tuple(dict.fromkeys(detected))


def synthesize_structural_seeds(
    families: Sequence[str],
    *,
    contract: HarnessInputContract | None = None,
    dict_tokens: Sequence[str] = (),
    max_seeds: int = 48,
    max_bytes: int = 4096,
) -> list[bytes]:
    """Synthesize deduplicated, contract-compliant structural seeds."""
    cap = max(1, min(int(max_seeds), 128))
    out: list[bytes] = []
    seen_sha: set[str] = set()

    def _add(raw: bytes) -> None:
        if len(out) >= cap or not raw:
            return
        norm = enforce_harness_contract(raw, contract, max_bytes=max_bytes)
        if not norm:
            return
        digest = hashlib.sha256(norm).hexdigest()
        if digest not in seen_sha:
            seen_sha.add(digest)
            out.append(norm)

    # 1. Explicit magic-prefix seeds from the harness contract first.
    if contract is not None:
        for prefix in contract.magic_prefixes:
            _add(prefix)
            _add(prefix + b"\x00" * 16)
            _add(prefix + b'{"a":0}')

    # 2. Family grammar corpora.
    for fam in families:
        for seed in _GRAMMAR_CORPUS.get(str(fam), ()):
            _add(seed)

    # 3. Combine top dictionary tokens into compact probe units when space remains.
    clean_toks = [
        t.encode("latin-1", errors="ignore")
        for t in dict_tokens[:16]
        if isinstance(t, str) and 2 <= len(t) <= 24
    ]
    for tok in clean_toks[:8]:
        _add(tok)
        _add(tok + b" 0")

    # Always include minimal boundary primitives so empty-branch guards flip.
    for seed in _GRAMMAR_CORPUS["generic_binary"]:
        _add(seed)
    return out
