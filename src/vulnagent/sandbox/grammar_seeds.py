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
    "compression_zstd",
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
    ("compression_zstd", ("zstd", "zstd_decompress", "simple_decompress", "zstd_frame", "zstd_create")),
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


def _minimal_zstd_frame(payload: bytes = b"hello", *, rle: bool = False, checksum: bool = False) -> bytes:
    """RFC 8878 Zstandard frame (magic 0xFD2FB528 + FHD + 3-byte block header)."""
    magic = b"\x28\xb5\x2f\xfd"
    fhd = 0x20 | (0x04 if checksum else 0x00)  # Single_Segment_flag=1, 1-byte FCS
    fcs = bytes([min(255, len(payload))])
    if rle:
        # Last_Block=1, Block_Type=1 (RLE), Block_Size=len(payload)
        bh = (1) | (1 << 1) | ((len(payload) & 0x1FFFFF) << 3)
        blk = struct.pack("<I", bh)[:3] + payload[:1]
    else:
        # Last_Block=1, Block_Type=0 (Raw), Block_Size=len(payload)
        bh = (1) | (0 << 1) | ((len(payload) & 0x1FFFFF) << 3)
        blk = struct.pack("<I", bh)[:3] + payload
    trailer = b"\x00\x00\x00\x00" if checksum else b""
    return magic + bytes([fhd]) + fcs + blk + trailer


def _minimal_zstd_legacy_frame(version: int = 5, body: bytes = b"\x00\x00\x00\x00") -> bytes:
    """Standard Zstd legacy v0.1-v0.7 frame magic (0xFD2FB521..0xFD2FB527) + body."""
    v = max(1, min(7, int(version)))
    return bytes([0x20 + v, 0xB5, 0x2F, 0xFD]) + body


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


def _minimal_valid_png(
    w: int = 2, h: int = 2, bit_depth: int = 8, color_type: int = 2, *, interlace: int = 0, add_trns: bool = False,
) -> bytes:
    """RFC-valid PNG with IHDR, optional PLTE/tRNS, zlib-compressed IDAT scanlines, and IEND."""
    ihdr = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, interlace)
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 3)
    row_bytes = max(1, (w * bpp * bit_depth + 7) // 8)
    raw_img = b"".join(b"\x00" + bytes([(r + c) & 0xFF for c in range(row_bytes)]) for r in range(h))
    chunks = [_png_chunk(b"IHDR", ihdr)]
    if color_type == 3:
        chunks.append(_png_chunk(b"PLTE", b"\xff\x00\x00\x00\xff\x00\x00\x00\xff"))
        if add_trns:
            chunks.append(_png_chunk(b"tRNS", b"\x80\x00"))
    elif add_trns and color_type == 2:
        chunks.append(_png_chunk(b"tRNS", struct.pack(">HHH", 0, 0, 0)))
    chunks.append(_png_chunk(b"IDAT", zlib.compress(raw_img)))
    chunks.append(_png_chunk(b"IEND", b""))
    return b"\x89PNG\r\n\x1a\n" + b"".join(chunks)


def _minimal_bmp(w: int = 2, h: int = 2, bpp: int = 24, compression: int = 0, body: bytes = b"") -> bytes:
    """Standard Windows BITMAPINFOHEADER BMP (supports BI_RGB=0, BI_RLE8=1, BI_RLE4=2, BI_BITFIELDS=3)."""
    pal = (b"\x00\x00\x00\x00\xff\xff\xff\x00" * 2) if bpp <= 8 else (
        struct.pack("<III", 0xF800, 0x07E0, 0x001F) if compression == 3 else b""
    )
    if not body:
        body = b"\x00\x01" if compression in (1, 2) else (b"\xff\x00\x00\x00" * max(1, abs(w * h)))
    off = 14 + 40 + len(pal)
    fsize = off + len(body)
    fhdr = struct.pack("<2sIHHI", b"BM", fsize, 0, 0, off)
    ihdr = struct.pack("<IiiHHIIiiII", 40, w, h, 1, bpp, compression, len(body), 0, 0, len(pal) // 4, 0)
    return fhdr + ihdr + pal + body


def _minimal_rar5(
    filename: bytes = b"a",
    payload: bytes = b"\x00\x01\x02\x03",
    *,
    method: int = 1,
    unpacked_size: int | None = None,
    with_lz_block: bool = False,
    lz_table_body: bytes = b"",
) -> bytes:
    """Standard RAR5 container with valid CRC32 headers and optional spec-valid LZ block checksum."""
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

    if with_lz_block:
        # RAR5 LZ block header: flags (bit7=table_present, bit6=last, bits3..4=0 -> 1B size, bits0..2=7 -> 8 bits),
        # checksum = 0x5A ^ flags ^ size_byte (per public RAR5 archive format spec).
        tbody = lz_table_body or (b"\x11" * 10 + b"\x00" * 16)
        bflags = 0x80 | 0x40 | 0x07  # table_present + last_block + 8-bit tail + 1-byte size
        bsz = min(255, max(1, len(tbody)))
        bchk = (0x5A ^ bflags ^ bsz) & 0xFF
        payload = bytes([bflags, bchk, bsz]) + tbody[:bsz]

    unp = len(payload) if unpacked_size is None else unpacked_size
    comp_info = ((method & 0x07) << 7) | (0 << 10)  # method + 128KB dict
    main_hdr = _blk(_vint(1) + _vint(0) + _vint(0))
    file_body = (
        _vint(2) + _vint(0x02) + _vint(len(payload))
        + _vint(0) + _vint(unp) + _vint(0)
        + _vint(comp_info) + _vint(0) + _vint(len(filename)) + filename
    )
    file_hdr = _blk(file_body) + payload
    end_hdr = _blk(_vint(5) + _vint(0) + _vint(0))
    return b"Rar!\x1a\x07\x01\x00" + main_hdr + file_hdr + end_hdr


def _minimal_png_custom(
    width: int,
    height: int,
    bit_depth: int,
    color_type: int,
    *,
    interlace: int = 0,
    plte_bytes: bytes = b"",
    trns_bytes: bytes = b"",
    filter_byte: int = 0,
    raw_scanlines: bytes | None = None,
) -> bytes:
    """RFC 2083 PNG constructor with exact chunk CRC32 & zlib Adler32 for edge-case testing."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, interlace)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    out += _chunk(b"IHDR", ihdr)
    if plte_bytes:
        out += _chunk(b"PLTE", plte_bytes)
    if trns_bytes:
        out += _chunk(b"tRNS", trns_bytes)
    if raw_scanlines is None:
        channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 3)
        bpr = max(1, (width * channels * bit_depth + 7) // 8)
        row = bytes([filter_byte & 0xFF]) + bytes((i * 37) & 0xFF for i in range(bpr))
        raw_scanlines = row * max(1, min(height, 16))
    out += _chunk(b"IDAT", zlib.compress(raw_scanlines))
    out += _chunk(b"IEND", b"")
    return bytes(out)


def repair_format_checksums(raw: bytes) -> bytes:
    """Recompute standard container checksums (PNG chunk CRC32, RAR5 header CRC32 & LZ XOR)
    after structure/byte mutations so mutants bypass trivial checksum gates and penetrate
    deep codec/parser state machines.
    """
    if len(raw) >= 16 and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        out = bytearray(raw[:8])
        pos = 8
        n = len(raw)
        while pos + 12 <= n:
            clen = struct.unpack(">I", raw[pos : pos + 4])[0]
            ctype = raw[pos + 4 : pos + 8]
            if pos + 12 + clen > n or clen > 1_000_000:
                out += raw[pos:]
                break
            body = raw[pos + 8 : pos + 8 + clen]
            crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
            out += struct.pack(">I", clen) + ctype + body + struct.pack(">I", crc)
            pos += 12 + clen
        return bytes(out)
    if len(raw) >= 16 and raw.startswith(b"Rar!\x1a\x07\x01\x00"):
        out = bytearray(raw)
        pos = 8
        n = len(out)
        while pos + 5 <= n:
            # Parse RAR5 header size vint starting at pos+4
            vpos = pos + 4
            hsize = 0
            shift = 0
            while vpos < n and shift < 28:
                b = out[vpos]
                vpos += 1
                hsize |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            if hsize == 0 or vpos + hsize > n:
                break
            htype = out[vpos] if vpos < n else 0
            crc = zlib.crc32(bytes(out[pos + 4 : vpos + hsize])) & 0xFFFFFFFF
            out[pos : pos + 4] = struct.pack("<I", crc)
            pos = vpos + hsize
            # Immediately after a RAR5 File Header (htype == 2), repair the inline
            # LZ block XOR checksum (`0x5A ^ bflags ^ bsz`) when table_present is set.
            if htype == 2 and pos + 3 <= n and (out[pos] & 0x80):
                bflags = out[pos]
                bsz = out[pos + 2]
                out[pos + 1] = (0x5A ^ bflags ^ bsz) & 0xFF
                break
        return bytes(out)
    return raw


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
        _minimal_xml_dtd_nested(depth=96, child_name=b"el_" + b"x" * 40),
        b"<!DOCTYPE r [<!ELEMENT r (" + b",".join(f"child_{i:02d}".encode("ascii") for i in range(64)) + b")>]><r><bad/></r>",
        b"<!DOCTYPE r [<!ELEMENT r (" + b"|".join(f"n_{i:03d}_abcdef".encode("ascii") for i in range(96)) + b")+>]><r><mismatch/></r>",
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
        # Pure core Lua 5.4 VM templates (zero stdlib dependency — run fast even when luaL_openlibs is omitted!)
        b"local function f(n, ...) if n > 0 then return f(n-1, 1, 2, 3, 4, ...) end return ... end return f(16, 1, 2)",
        b"local function t(n) if n > 0 then return t(n-1) end return n end return t(120)",
        b"local function r(n) if n > 0 then local a,b,c,d = r(n-1) return a,b,c,d,n end return 1,2,3,4 end return r(48)",
        b"local function v(...) return ..., ..., ... end local a,b,c,d,e,f = v(v(v(1,2,3,4,5,6,7,8))) return a,f",
        b"local t = {}; for i=1,32 do t[i] = {i, [i+1]=function(x) return x + i end} end return t[16][17](1)",
        b"local x = 1; local function mk(n) local y = n; if n > 0 then return mk(n-1) end return function() x = x + y; return x end end return mk(24)()",
        (b"local " + b",".join(f"v{i}".encode("ascii") for i in range(180)) + b" = 1; return v0, v179"),
        b"local a <const> = 42; local function g(x) if x > 0 then goto lbl end ::lbl:: return a ~ x << 2 >> 1 // 3 end return g(7)",
        b"local s = 'a'; for i=1,8 do s = s .. s end; local t = {[s]=1, 1, 2, 3}; return #s, #t",
        b"local function m() return 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 end local t = {m(), m(), m()}; return #t",
        b"local _ENV = {a=1, b=2}; local function f() return a + b end return f()",
        b"local a <close> = nil; local function g(n) local b <close> = nil; if n > 0 then return g(n-1) end end return g(32)",
        b"local function f(a,b,c) return a and b or c end local t={}; for i=1,24 do t[i]=function(...) return f(...,i,t) end end return t[24](1,2,3)",
        b"local function e(n) if n==0 then return 1/0 + ({})[1] end return e(n-1) end return e(24)",
        b"local function u() local x=1; return function() local y=x; return function() x=y+1; return x end end end local f=u()(); return f(), f()",
        b"local t = {1,2,3}; for i=1,8 do t = {t, t, [i]=t} end; return #t",
        # Lua 5.4 pure-core compiler/parser/VM edge coverage: <close>+goto, VARARGPREP, MULTRET, hex floats, UTF-8 escapes, long strings, upvalue closing
        b"local function f(n, ...) if n > 0 then return f(n-1, ..., ...) end return ... end return f(10, 1, 2)",
        b"local function g(n, ...) if n <= 0 then return ... end local a,b,c,d,e,f,x,y = ...; return g(n-1, 1,2,3,4,5,6,7,8, ...) end return g(36, 1)",
        b"local function h(n) if n > 0 then return h(n-1), 1, 2, 3, 4, 5, 6, 7, 8 end return 0 end return h(48)",
        b"local function tc(n, ...) if n > 0 then local x <close> = nil; return tc(n-1, 1, 2, ...) end return ... end return tc(48, 1)",
        b"local function cgoto(n) ::top:: do local x <close> = nil; if n > 0 then n = n - 1; goto top end end return n end return cgoto(16)",
        b"local x = 0x1.fp+10; local y = '\\u{41}\\z\n  \\x42'; local z = [==[nested [=[str]=]]==]; return x, #y, #z",
        b"local a, b, c = 1, 2, 3; for k = 1, 10, 2 do a, b, c = b, c, a + k end; return a, b, c",
        b"local function m(...) return ..., ..., ..., ... end local function rec(n, ...) if n > 0 then return rec(n-1, m(...)) end return ... end return rec(6, 1, 2)",
        b"local function up(n) local a = n; local function c() a = a + 1; if n > 0 then return up(n-1) end return a end return c() end return up(40)",
        (b"local function big(" + b",".join(f"p{i}".encode("ascii") for i in range(190)) + b", ...) return p0, p189, ... end return big(1,2,3)"),
        b"local a = {}; for i=1,64 do a[i] = i end; local function f(n, ...) if n > 0 then return f(n-1, a, ...) end return ... end return f(32, 1)",
        # Stdlib-enabled Lua 5.4 templates (for harnesses that open standard libraries)
        b"local t = setmetatable({}, {__index=function() return 1 end}); return t.x",
        b"local co = coroutine.create(function(a) coroutine.yield(a+1) end); coroutine.resume(co, 1)",
        b"local t = setmetatable({}, {__gc=function(x) return x end, __call=function(s, ...) return ... end}); t(1,2,3); collectgarbage()",
        b"local x <close> = setmetatable({}, {__close=function() error('e') end}); return x",
        b"local c=coroutine.wrap(function(...) local t=setmetatable({},{__gc=function() coroutine.yield(1) end}) return ... end); pcall(c,1,2,3)",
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
        # One representative per raster family first so even max_seeds=12 covers every codec.
        _minimal_valid_png(2, 2, 8, 2),
        _minimal_bmp(2, 2, 24, 0),
        b"GIF89a\x02\x00\x02\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x02\x00\x02\x00\x00\x02\x02D\x01\x00;",
        b"P6\n2 2\n255\n" + b"\xff\x00\x00" * 4,
        b"\x00\x00\x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x02\x00\x18\x00\x83\xff\x00\x00",
        b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 2 +X 8\n\x02\x02\x00\x08\x88\x01\x88\x02\x88\x03\x88\x04\x02\x02\x00\x08\x88\x01\x88\x02\x88\x03\x88\x04",
        b"8BPS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x02\x00\x00\x00\x02\x00\x08\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x02\x00\x02\x00\x02\x00\x02\x00\x02\x00\x02\xff\x01\xff\x01\xff\x01\xff\x01\xff\x01\xff\x01",
        b"\x53\x80\xf6\x34\x40\x64\x00\x00PICT" + b"\x00" * 76 + struct.pack(">HHfHH", 2, 2, 1.0, 3, 0) + b"\x00\x08\x02\xe0\x01\xff\x00\x00",
        b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x7f\xff\xd9",
        # Extended codec variants (16-bit, palette tRNS, Adam7, BMP RLE8/RLE4/bitfields, interlaced GIF, progressive JPEG, P5 16-bit, colormap TGA)
        _minimal_valid_png(2, 2, 16, 6),
        _minimal_valid_png(4, 2, 8, 3, add_trns=True),
        _minimal_valid_png(8, 8, 8, 2, interlace=1, add_trns=True),
        _minimal_png_custom(1, 1, 1, 0, interlace=1, filter_byte=1),
        _minimal_png_custom(3, 3, 2, 3, plte_bytes=b"\xff\x00\x00\x00\xff\x00\x00\x00\xff", trns_bytes=b"\x80\x40\x20\x10\x00", interlace=1),
        _minimal_png_custom(5, 5, 4, 3, plte_bytes=b"\x11\x22\x33" * 4, trns_bytes=b"\xff" * 20, filter_byte=2),
        _minimal_png_custom(2, 2, 16, 0, trns_bytes=b"\x00\x01", filter_byte=3),
        _minimal_png_custom(2, 2, 16, 2, trns_bytes=b"\x00\x01\x00\x02\x00\x03", filter_byte=4),
        _minimal_png_custom(3, 2, 16, 4, interlace=1, filter_byte=4),
        _minimal_png_custom(7, 5, 8, 6, interlace=1, filter_byte=4),
        _minimal_png_custom(4, 4, 8, 3, plte_bytes=b"\x00\x00\x00", trns_bytes=b"\x00" * 256),
        _minimal_bmp(4, -4, 32, 3),
        _minimal_bmp(8, 4, 8, 1, body=b"\x08\x01\x00\x00\x00\x02\x04\x04\x04\x01\x00\x01"),
        _minimal_bmp(8, 4, 4, 2, body=b"\x08\x12\x00\x00\x00\x02\x10\x10\x00\x01"),
        b"GIF89a\x04\x00\x04\x00\x91\x00\x00\x00\x00\x00\xff\x00\x00\x00\xff\x00\x00\x00\xff,\x00\x00\x00\x00\x04\x00\x04\x00\x40\x02\x04\x84\x8f\xa9\x0b\x00;",
        b"P5\n2 2\n65535\n\x00\x01\x00\x02\x00\x03\x00\x04",
        b"P6\n1 1\n65535\n\x00\x01\x00\x02\x00\x03",
        b"\x00\x01\x09\x00\x00\x02\x00\x18\x00\x00\x00\x00\x04\x00\x02\x00\x08\x00\xff\x00\x00\x00\xff\x00\x87\x00",
        b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 1 +X 16\n\x02\x02\x00\x10\x90\x01\x90\x02\x90\x03\x90\x04",
        b"\xff\xd8\xff\xc2\x00\x0b\x08\x00\x02\x00\x02\x01\x01\x11\x00\xff\xc4\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\xff\xda\x00\x08\x01\x01\x00\x00\x00\x00\x7f\xff\xd9",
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
        _minimal_rar5(b"f.bin", method=0, payload=b"hello"),
        _minimal_rar5(b"lz1.bin", method=1, unpacked_size=64, with_lz_block=True, lz_table_body=b"\x11" * 10 + b"\x00" * 24),
        _minimal_rar5(b"lz2.bin", method=3, unpacked_size=256, with_lz_block=True, lz_table_body=b"\xf0" * 10 + b"\xff" * 24),
        _minimal_rar5(b"lz3.bin", method=5, unpacked_size=1024, with_lz_block=True, lz_table_body=b"\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + b"\x55" * 32),
        _minimal_rar5(b"lz4.bin", method=1, unpacked_size=32, with_lz_block=True, lz_table_body=b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"),
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\x05\x00\x00\x00\x01\x00\x00\x00a" + zlib.compress(b"hello")[2:-4],
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + zlib.compress(b"hello")[2:],
        b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F",
        b"07070100000001000081a40000000000000000000000010000000000000004000000000000000000000000000000000000000200000000a\x00\x00\x00test",
        b"#mtree\n/set type=file uid=0 gid=0 mode=0644\na.txt size=4\n",
        b"!<arch>\na.txt/          0           0     0     100644  4         `\ntest",
    ),
    "compression_zstd": (
        # RFC 8878 standard Zstd frames (raw, RLE, checksummed, multi-frame, skippable, compressed-block header)
        _minimal_zstd_frame(b"hello world", rle=False, checksum=False),
        _minimal_zstd_frame(b"A" * 64, rle=True, checksum=False),
        _minimal_zstd_frame(b"checksum", rle=False, checksum=True),
        _minimal_zstd_frame(b"a") + _minimal_zstd_frame(b"b"),
        # RFC 8878 skippable frame (magic 0x184D2A50 + 4B size + payload) + Zstd frame
        b"\x50\x2a\x4d\x18\x04\x00\x00\x00skip" + _minimal_zstd_frame(b"after"),
        # Compressed block header (Last=1, Type=2 Compressed, size=12) + raw literals + sequences
        b"\x28\xb5\x2f\xfd\x20\x08\x65\x00\x00\x20hello\x01\x00\x00\x00\x00\x00",
        # Frame with Dict_ID_Flag=3 (4-byte dict ID) + Window_Descriptor
        b"\x28\xb5\x2f\xfd\x03\x20\x01\x00\x00\x00\x09\x00\x00x",
        # Standard Zstd legacy v0.1..v0.7 frames (0xFD2FB521..0xFD2FB527)
        _minimal_zstd_legacy_frame(1, b"\x00\x00\x00\x00\x01\x00\x00\x00"),
        _minimal_zstd_legacy_frame(2, b"\x00\x00\x00\x00\x02\x00\x00\x00"),
        _minimal_zstd_legacy_frame(3, b"\x00\x00\x00\x00\x03\x00\x00\x00"),
        _minimal_zstd_legacy_frame(4, b"\x00\x00\x00\x00\x04\x00\x00\x00"),
        _minimal_zstd_legacy_frame(5, b"\x20\x00\x00\x00\x05\x00\x00\x00"),
        _minimal_zstd_legacy_frame(6, b"\x20\x00\x00\x00\x06\x00\x00\x00"),
        _minimal_zstd_legacy_frame(7, b"\x20\x00\x00\x00\x07\x00\x00\x00"),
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


_INTERESTING_U8 = (0x00, 0x01, 0x7F, 0x80, 0xFF)
_INTERESTING_U16_BE = (b"\x00\x00", b"\x00\x01", b"\x7f\xff", b"\x80\x00", b"\xff\xff")
_INTERESTING_U32_BE = (b"\x00\x00\x00\x00", b"\x00\x00\x00\x01", b"\x7f\xff\xff\xff", b"\x80\x00\x00\x00", b"\xff\xff\xff\xff")


def generate_per_file_mutations(
    seeds: Sequence[bytes],
    *,
    max_mutants: int = 320,
    rng_seed: int = 1,
    max_bytes: int = 8192,
) -> list[bytes]:
    """Deterministic, 0-token boundary/structure mutator for ``per_file_afl`` drivers.

    Produces deduplicated bit-flip, interesting-integer (8/16/32-bit), truncation,
    duplication, and cross-seed splice variants suitable for batch execution via
    ``afl_driver.cpp`` ``ExecuteFilesOnyByOne`` (no libFuzzer directory mode needed).
    """
    import random

    rng = random.Random(int(rng_seed))
    out: list[bytes] = []
    seen: set[str] = set()

    def _push(raw: bytes) -> None:
        if not raw or len(out) >= max_mutants:
            return
        clipped = raw[:max_bytes]
        h = hashlib.sha256(clipped).hexdigest()
        if h not in seen:
            seen.add(h)
            out.append(clipped)

    base = [bytes(s) for s in seeds if s]
    for s in base:
        _push(s)
    if not base:
        return out

    # Pass 1: systematic truncations and duplications of each grammar seed.
    for s in base:
        n = len(s)
        if n > 8:
            _push(s[: n // 2])
            _push(s[: max(4, n - 4)])
        _push(s + s)
        _push(s + b"\x00" * 16)
        _push(s + b"\xff" * 16)

    # Pass 2: deterministic interesting-integer, bit-flip, and splice mutations.
    guard = max_mutants * 6
    steps = 0
    while len(out) < max_mutants and steps < guard:
        steps += 1
        src = bytearray(rng.choice(base))
        n = len(src)
        op = steps % 6
        if op == 0 and n >= 1:
            pos = rng.randrange(n)
            src[pos] ^= 1 << rng.randrange(8)
        elif op == 1 and n >= 1:
            pos = rng.randrange(n)
            src[pos] = rng.choice(_INTERESTING_U8)
        elif op == 2 and n >= 2:
            pos = rng.randrange(n - 1)
            src[pos : pos + 2] = rng.choice(_INTERESTING_U16_BE)
        elif op == 3 and n >= 4:
            pos = rng.randrange(n - 3)
            src[pos : pos + 4] = rng.choice(_INTERESTING_U32_BE)
        elif op == 4 and n >= 4:
            cut = rng.randrange(1, n)
            chunk = bytes(src[cut : min(n, cut + rng.randrange(1, 32))])
            ins = rng.randrange(n)
            src[ins:ins] = chunk * rng.randrange(1, 5)
        elif len(base) >= 2:
            other = rng.choice(base)
            c1 = rng.randrange(1, max(2, n))
            c2 = rng.randrange(0, max(1, len(other)))
            src = bytearray(bytes(src[:c1]) + other[c2:])
        mutated = repair_format_checksums(bytes(src))
        _push(mutated)
    return out


_LANGUAGE_DICTS: dict[str, tuple[str, ...]] = {
    "lua": (
        "local ", "function ", "return ", "end", "if ", "then ", "elseif ", "else ",
        "for ", "in ", "while ", "repeat ", "until ", "do ", "goto ", "::lbl::",
        "...", "<const>", "<close>", "_ENV", "nil", "true", "false", "and ", "or ",
        "not ", "..", "//", "<<", ">>", "==", "~=", "<=", ">=", "()", "{}", "[]",
        "0x1p10", "\\\\u{41}", "[=[", "]=]", "setmetatable", "__gc", "__close",
        "__call", "__index", "__tostring", "pcall", "xpcall", "coroutine",
        "collectgarbage", "error", "select",
    ),
    "compression_zstd": (
        "\\x28\\xb5\\x2f\\xfd",
        "\\x50\\x2a\\x4d\\x18",
        "\\x21\\xb5\\x2f\\xfd",
        "\\x22\\xb5\\x2f\\xfd",
        "\\x23\\xb5\\x2f\\xfd",
        "\\x24\\xb5\\x2f\\xfd",
        "\\x25\\xb5\\x2f\\xfd",
        "\\x26\\xb5\\x2f\\xfd",
        "\\x27\\xb5\\x2f\\xfd",
        "\\x37\\xa4\\x30\\xec",
    ),
    "xml": (
        "<?xml version='1.0'?>", "<!DOCTYPE ", "<!ELEMENT ", "<!ATTLIST ", "<!ENTITY ",
        "#PCDATA", "EMPTY", "ANY", "#IMPLIED", "#REQUIRED", "<![CDATA[", "]]>",
        "xmlns:", "&amp;", "&#x41;", "%pe;", "(", ")", "|", ",", "*", "+", "?",
    ),
    "image_exif_jpeg": (
        "Exif\\x00\\x00", "MM\\x00*", "II*\\x00", "Apple\\x00", "Apple iOS\\x00",
        "Canon\\x00", "Nikon\\x00", "OLYMP\\x00", "FUJIFILM", "\\xff\\xd8", "\\xff\\xe1", "\\xff\\xd9",
    ),
}


def synthesize_language_dictionary(families: Sequence[str]) -> str:
    """Emit a standard libFuzzer/AFL dictionary (quoted lines) for target format families."""
    lines: list[str] = []
    seen: set[str] = set()
    for fam in families:
        for tok in _LANGUAGE_DICTS.get(str(fam), ()):
            if tok in seen:
                continue
            seen.add(tok)
            escaped = tok.replace('"', '\\"')
            lines.append(f'"{escaped}"')
    return "\n".join(lines) + ("\n" if lines else "")
