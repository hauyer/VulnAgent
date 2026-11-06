"""Duplicate the RAR5 compressed-data stream of the ARM fixture (offline)."""
from __future__ import annotations

import pathlib
import sys
import zlib


def read_var(data: bytes, off: int):
    value = 0
    shift = 0
    start = off
    while True:
        b = data[off]
        off += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            break
    return value, off, off - start


def put_var(value: int) -> bytes:
    out = []
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def dump_blocks(data: bytes, start: int, size: int):
    off = start
    end = start + size
    idx = 0
    while off < end:
        flags = data[off]
        cksum = data[off + 1]
        byte_count = (flags >> 3) & 0x7
        n = byte_count + 1
        block_size = int.from_bytes(data[off + 2:off + 2 + n], "little")
        hdr_len = 2 + n
        table = (flags >> 7) & 1
        last = (flags >> 6) & 1
        bitsz = flags & 0x7
        print(
            f"  cblock[{idx}] off={off} flags=0x{flags:02x} table={table} last={last} "
            f"bit_size={bitsz} cksum=0x{cksum:02x} block_size={block_size} "
            f"payload={off + hdr_len}..{off + hdr_len + block_size}"
        )
        off += hdr_len + block_size
        idx += 1
    print(f"  blocks={idx} covered={off - start} expected={size} tail_exact={off == end}")
    return off == end


def main(src: pathlib.Path, dst: pathlib.Path) -> None:
    data = bytearray(src.read_bytes())
    assert data[:8] == b"Rar!\x1a\x07\x01\x00", "not RAR5"
    # Walk base blocks to find the FILE block.
    off = 8
    file_off = None
    info = {}
    while off + 4 <= len(data):
        hdr_crc = int.from_bytes(data[off:off + 4], "little")
        raw, off2, raw_len = read_var(data, off + 4)
        body_start = off2
        body_end = off2 + raw
        htype = data[body_start]
        flags, cur, _ = read_var(data, body_start + 1)
        extra = 0
        dsize = 0
        if flags & 0x0001:
            extra, cur, _ = read_var(data, cur)
        if flags & 0x0002:
            dsize, cur, _ = read_var(data, cur)
        if htype == 0x02:
            file_off = off
            info = dict(
                hdr_crc=hdr_crc, raw=raw, raw_len=raw_len, body_start=body_start,
                body_end=body_end, flags=flags, extra=extra, dsize=dsize, cur=cur,
            )
            break
        off = body_end + dsize

    assert file_off is not None, "no FILE block"
    print(f"FILE block at {file_off}: crc={info['hdr_crc']:08x} raw={info['raw']} "
          f"body={info['body_start']}..{info['body_end']} dsize={info['dsize']}")

    cur = info["cur"]  # first field after flags/extra/data size
    file_flags, cur, fl_len = read_var(data, cur)
    unpack_pos = cur
    unpacked_size, cur, us_len = read_var(data, cur)
    print(f"  file_flags=0x{file_flags:x} unpacked_size={unpacked_size} "
          f"at={unpack_pos} varint_len={us_len}")
    # attribute / optional fields need not be parsed further.

    data_start = info["body_end"]
    data_end = data_start + info["dsize"]
    assert data_end <= len(data)
    print(f"  data area {data_start}..{data_end} ({info['dsize']} bytes)")
    ok = dump_blocks(data, data_start, info["dsize"])
    assert ok, "compressed blocks do not exactly cover the data area"

    new_unpacked = unpacked_size * 2
    new_dsize = info["dsize"] * 2
    print(f"  new unpacked_size={new_unpacked} new data_size={new_dsize}")

    assert len(put_var(new_unpacked)) == us_len, "varint length drift (unpacked)"
    assert len(put_var(new_dsize)) == len(put_var(info["dsize"])) or True

    hdr = bytearray(data[file_off:info["body_end"]])
    hdr_off = info["body_start"] - file_off
    # recompute layout of flags varints inside hdr
    p = hdr_off + 1
    flags_val, p, _ = read_var(hdr, p)
    if flags_val & 0x0001:
        _, p, _ = read_var(hdr, p)
    ds_pos = p
    ds_len = len(put_var(info["dsize"]))
    assert len(put_var(new_dsize)) == ds_len, "data_size varint length drift"
    hdr[ds_pos:ds_pos + ds_len] = put_var(new_dsize)
    us_pos = unpack_pos - file_off
    hdr[us_pos:us_pos + us_len] = put_var(new_unpacked)
    # libarchive computes the header CRC starting at the size varint itself
    hdr[0:4] = zlib.crc32(bytes(hdr[hdr_off - info["raw_len"]:])).to_bytes(4, "little")

    out = bytearray()
    out += data[:file_off]
    out += hdr
    out += data[data_start:data_end]
    out += data[data_start:data_end]
    out += data[data_end:]
    dst.write_bytes(bytes(out))
    print(f"wrote {dst} size={len(out)}")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
