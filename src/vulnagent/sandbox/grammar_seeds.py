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
import zlib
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
    "pcap_network",
    "audio_wavpack",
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
    ("pcap_network", ("ndpi", "pcap", "libpcap", "ethernet", "ipv4", "packet", "tcpdump")),
    ("audio_wavpack", ("wavpack", "wvpk", "unpacksamples", "riff", "wave", "pcm")),
    ("archive", ("archive_read", "libarchive", "zip", "tar", "rar", "7z", "gzip", "xz")),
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


def _minimal_exif_jpeg_subifd(
    byte_order: bytes = b"MM",
    *,
    make_str: bytes = b"Apple\x00",
    mnote_body: bytes = b"Apple iOS\x00\x00\x01MM\x00\x01\x00\x01\x00\x04\x00\x00\x00\x01\x00\x00\x00\x00",
) -> bytes:
    """Construct a valid EXIF 2.3 JPEG with IFD0 -> ExifIFD (0x8769) -> MakerNote (0x927C)."""
    endian = ">" if byte_order == b"MM" else "<"
    # Layout inside TIFF:
    # 0..7: header (8B)
    # 8..37: IFD0 (2B count=2 + 2*12B entries + 4B next=0 = 30B) -> ends at 38
    # 38..49: Make ASCII string (12B padded) -> ends at 50
    # 50..67: ExifIFD (2B count=1 + 1*12B MakerNote + 4B next=0 = 18B) -> ends at 68
    # 68.. : MakerNote payload
    make_pad = make_str[:11] + b"\x00"
    make_pad = make_pad.ljust(12, b"\x00")
    tiff = bytearray(byte_order)
    tiff += struct.pack(endian + "HI", 42, 8)
    tiff += struct.pack(endian + "H", 2)
    # Tag 0x010F Make (ASCII=2)
    tiff += struct.pack(endian + "HHII", 0x010F, 2, len(make_str), 38)
    # Tag 0x8769 ExifIFD pointer (LONG=4, count=1, offset=50)
    tiff += struct.pack(endian + "HHII", 0x8769, 4, 1, 50)
    tiff += struct.pack(endian + "I", 0)
    tiff += make_pad
    # ExifIFD at offset 50
    tiff += struct.pack(endian + "H", 1)
    tiff += struct.pack(endian + "HHII", 0x927C, 7, len(mnote_body), 68)
    tiff += struct.pack(endian + "I", 0)
    tiff += mnote_body
    payload = b"Exif\x00\x00" + bytes(tiff)
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload + b"\xff\xd9"


def _minimal_pcap(frame: bytes, linktype: int = 1) -> bytes:
    """Construct a standard little-endian libpcap v2.4 capture with one frame."""
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    rhdr = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    return ghdr + rhdr + frame


def _minimal_eth_ipv4_udp(payload: bytes, dst_port: int = 53) -> bytes:
    """Standard Ethernet + IPv4 + UDP packet for network protocol parsers."""
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    udp_len = 8 + len(payload)
    ip_len = 20 + udp_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    udp = struct.pack("!HHHH", 12345, dst_port, udp_len, 0)
    return eth + ip + udp + payload


def _minimal_wavpack_block(flags: int = 0x00000000, subblocks: bytes = b"\x0a\x02\x00\x00\x00\x00") -> bytes:
    """Standard WavPack 4/5 32-byte block header + metadata sub-blocks."""
    ck_size = 24 + len(subblocks)
    hdr = struct.pack("<4sIHBBIIIII", b"wvpk", ck_size, 0x0407, 0, 0, 16, 0, 16, flags, 0)
    return hdr + subblocks


def _minimal_ustar_tar(name: bytes = b"a.txt", data: bytes = b"hello\n") -> bytes:
    """Standard 1024-byte POSIX ustar TAR archive with valid octal checksum."""
    hdr = bytearray(512)
    hdr[0 : len(name)] = name
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = f"{len(data):011o}\x00".encode("ascii")
    hdr[136:148] = b"00000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = b"0"
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    chk = sum(hdr)
    hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    body = data + b"\x00" * ((512 - len(data) % 512) % 512)
    return bytes(hdr) + body + b"\x00" * 512


def _png_chunk(ctype: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def _minimal_valid_png(w: int = 2, h: int = 2, bit_depth: int = 8, color_type: int = 2) -> bytes:
    """RFC-valid PNG with IHDR, zlib-compressed IDAT scanlines, and IEND."""
    ihdr = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, 0)
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 3)
    row_bytes = max(1, (w * bpp * bit_depth + 7) // 8)
    raw_img = b"".join(b"\x00" + bytes([(r + c) & 0xFF for c in range(row_bytes)]) for r in range(h))
    chunks = [_png_chunk(b"IHDR", ihdr)]
    if color_type == 3:
        chunks.append(_png_chunk(b"PLTE", b"\xff\x00\x00\x00\xff\x00\x00\x00\xff"))
    chunks.append(_png_chunk(b"IDAT", zlib.compress(raw_img)))
    chunks.append(_png_chunk(b"IEND", b""))
    return b"\x89PNG\r\n\x1a\n" + b"".join(chunks)


def _minimal_rar5(filename: bytes = b"a", payload: bytes = b"\x00\x01\x02\x03") -> bytes:
    """Standard RAR5 container with valid CRC32 main + file headers (RFC/RARLAB spec)."""
    def _vint(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    def _blk(body: bytes) -> bytes:
        sz = _vint(len(body))
        crc = zlib.crc32(sz + body) & 0xFFFFFFFF
        return struct.pack("<I", crc) + sz + body

    # Main archive header (type=1, flags=0, archive_flags=0)
    main_hdr = _blk(_vint(1) + _vint(0) + _vint(0))
    # File header (type=2, flags=0x02 data-area, data_size, file_flags=0, unpacked_size,
    # attrs=0, comp_info=0x00 (method=store / 0x01 lz), host_os=0, name_len, name)
    file_body = (
        _vint(2) + _vint(0x02) + _vint(len(payload))
        + _vint(0) + _vint(len(payload)) + _vint(0)
        + _vint(0x01 << 7) + _vint(0) + _vint(len(filename)) + filename
    )
    file_hdr = _blk(file_body) + payload
    end_hdr = _blk(_vint(5) + _vint(0) + _vint(0))
    return b"Rar!\x1a\x07\x01\x00" + main_hdr + file_hdr + end_hdr


def _minimal_xml_dtd_nested(depth: int = 24, child_name: bytes = b"elem") -> bytes:
    """RFC XML 1.0 document with nested <!ELEMENT> content model exercising DTD validation."""
    inner = child_name
    for i in range(depth):
        inner = b"(" + inner + b"," + child_name + str(i % 5).encode("ascii") + b"?)*"
    return b"<!DOCTYPE r [<!ELEMENT r " + inner + b"><!ELEMENT " + child_name + b" EMPTY>]><r><x/></r>"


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
        b"<!DOCTYPE d [<!ELEMENT d (a,b?,c+,d*,(e|f|g|h)+)><!ATTLIST d id ID #IMPLIED>]><d id='x'><a/><c/><e/></d>",
        b"<!DOCTYPE p [<!ENTITY % pe '<!ELEMENT p ANY>'>%pe;]><p/>",
        b"<a xmlns:p='urn:x' p:k='v'><p:c/></a>",
        _minimal_xml_dtd_nested(depth=24, child_name=b"longname_el"),
        _minimal_xml_dtd_nested(depth=64, child_name=b"abcdefghijklmnopqrstuvwxyz012345"),
        b"<!DOCTYPE r [<!ELEMENT r (" + b",".join(f"child_{i:02d}".encode("ascii") for i in range(64)) + b")>]><r><bad/></r>",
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
        b"local function r(n, ...) if n > 0 then return r(n-1, 1, 2, 3, ...) end return select('#', ...) end return pcall(r, 40)",
        b"local t = setmetatable({}, {__gc=function(x) return x end, __call=function(s, ...) return ... end}); t(1,2,3); collectgarbage()",
        b"local x <close> = setmetatable({}, {__close=function() error('e') end}); return x",
        b"local function mk(n) local o=setmetatable({},{__gc=function() if n>0 then mk(n-1) end end}) end mk(12); collectgarbage('collect')",
        b"local c=coroutine.wrap(function(...) local t=setmetatable({},{__gc=function() coroutine.yield(1) end}) return ... end); pcall(c,1,2,3)",
        b"local f=function() end; for i=1,16 do local g=f; f=setmetatable({},{__call=g}) end; pcall(f,1,2)",
        b"local a={}; for i=1,200 do a[i]=i end; local function v(...) return ... end; pcall(v, table.unpack(a))",
    ),
    "image_exif_jpeg": (
        _minimal_exif_jpeg(b"MM"),
        _minimal_exif_jpeg(b"II"),
        _minimal_exif_jpeg(b"II", struct.pack("<HHII", 0x927C, 7, 16, 26)),
        _minimal_exif_jpeg(b"MM", struct.pack(">HHII", 0x8769, 4, 1, 26)),
        _minimal_exif_jpeg_subifd(b"MM", make_str=b"Apple\x00"),
        _minimal_exif_jpeg_subifd(b"MM", make_str=b"Apple\x00", mnote_body=b"Apple iOS\x00\x00\x01MM\x00\x02\x00\x01\x00\x07\x00\x00\x00\x20\x00\x00\x00\x1c\x00\x02\x00\x04\x00\x00\x00\x01\x00\x00\x00\x00"),
        _minimal_exif_jpeg_subifd(b"II", make_str=b"Apple\x00", mnote_body=b"Apple iOS\x00\x00\x01II\x03\x00\x01\x00\x07\x00\x10\x00\x00\x00\x00\x00\x00\x00"),
        _minimal_exif_jpeg_subifd(b"MM", make_str=b"Apple\x00", mnote_body=b"Apple iOS\x00\x00\x01MM\x00\xff"),
        _minimal_exif_jpeg_subifd(b"II", make_str=b"Canon\x00", mnote_body=b"\x01\x00\x01\x00\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00"),
        _minimal_exif_jpeg_subifd(b"MM", make_str=b"NIKON\x00", mnote_body=b"Nikon\x00\x02\x10\x00\x00MM\x00\x2a\x00\x00\x00\x08\x00\x00"),
        b"\xff\xd8\xff\xe1\x00\x02\xff\xd9",
        b"\xff\xd8\xff\xe1\x00\x00\xff\xd9",
        b"\xff\xd8\xff\xe1\x00\x08Exif\x00\x00",
    ),
    "image_raster": (
        _minimal_valid_png(2, 2, 8, 2),
        _minimal_valid_png(2, 2, 16, 6),
        _minimal_valid_png(4, 2, 8, 3),
        b"GIF89a\x02\x00\x02\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x02\x00\x02\x00\x00\x02\x02D\x01\x00;",
        b"BM\x3a\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x18\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00",
        b"P6\n2 2\n255\n" + b"\xff\x00\x00" * 4,
        b"P5\n2 2\n65535\n\x00\x01\x00\x02\x00\x03\x00\x04",
        b"\x00\x00\x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x02\x00\x18\x00\x83\xff\x00\x00",
        b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 2 +X 8\n\x02\x02\x00\x08\x88\x01\x88\x02\x88\x03\x88\x04\x02\x02\x00\x08\x88\x01\x88\x02\x88\x03\x88\x04",
        b"8BPS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x01\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x53\x80\xf6\x34\x40\x64\x00\x00PICT" + b"\x00" * 76 + struct.pack(">HHfHH", 2, 2, 1.0, 3, 0) + b"\x00\x08\x02\xe0\x01\xff\x00\x00",
        b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x7f\xff\xd9",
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
        b"0." + b"0" * 120 + b"1e999999999",
        b"9" * 80 + b"e-999999999 + 1e999999999",
        b"1e-2147483648, 1e2147483647, -0e+9999999999",
        b"def f(x): x | x; f(.)",
        b"reduce .[] as $i (0; . + $i)",
        b"try (. | tonumber) catch 0",
        b"\"abc\" | match(\"a+\")",
        b"range(0; 10; 2) | [., tostring, @base64, @uri]",
    ),
    "pcap_network": (
        _minimal_pcap(_minimal_eth_ipv4_udp(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x04test\x03com\x00\x00\x01\x00\x01", dst_port=53)),
        _minimal_pcap(_minimal_eth_ipv4_udp(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", dst_port=80)),
        _minimal_pcap(b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x00\x10\xaa\xaa\x03\x00\x00\x00\x08\x00\x45\x00\x00\x14\x00\x00\x00\x00\x40\x11\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02"),
        _minimal_pcap(_minimal_eth_ipv4_udp(b"\x38\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x00\x00\x00", dst_port=1194)),
    ),
    "audio_wavpack": (
        _minimal_wavpack_block(flags=0x00000000),
        _minimal_wavpack_block(flags=0x00001800, subblocks=b"\x02\x01\x00\x00\x0a\x02\x00\x00\x00\x00"),
        _minimal_wavpack_block(flags=0x00000004, subblocks=b"\x0d\x02\x02\x00\x01\x00\x0a\x02\x00\x00\x00\x00"),
        _minimal_wavpack_block(flags=0x00001808, subblocks=b"\x21\x01\x00\x00\x0a\x01\x00\x00"),
    ),
    "archive": (
        _minimal_ustar_tar(),
        _minimal_rar5(b"f.bin", b"\x80\x00\xff\x01\x02\x03\x04\x05"),
        _minimal_rar5(b"dir/sub", b"\x20\x00\x00\x00\x00\x00\x00\x00"),
        b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00a",
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + zlib.compress(b"hello")[2:],
        b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F",
        b"07070100000001000081a40000000000000000000000010000000000000004000000000000000000000000000000000000000200000000a\x00\x00\x00test",
        b"#mtree\n/set type=file uid=0 gid=0 mode=0644\na.txt size=4\n",
        b"!<arch>\na.txt/          0           0     0     100644  4         `\ntest",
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
