#!/usr/bin/env python3
"""Dump 7z folder/coder structure (MainStreamsInfo) for inspection."""
import sys
from pathlib import Path

K_END = 0x00
K_HEADER = 0x01
K_MAIN = 0x04
K_PACK = 0x06
K_UNPACK = 0x07
K_SUB = 0x08
K_SIZE = 0x09
K_FOLDER = 0x0B
K_CODERS_SIZE = 0x0C
K_NUM_UNPACK = 0x0D
K_CRC = 0x0A
K_ENCODED = 0x17


class R:
    def __init__(self, b, i):
        self.b = b
        self.i = i

    def num(self):
        b = self.b[self.i]
        self.i += 1
        mask = 0x80
        value = 0
        for k in range(8):
            if (b & mask) == 0:
                value |= (b & (mask - 1)) << (8 * k)
                return value
            value |= self.b[self.i] << (8 * k)
            self.i += 1
            mask >>= 1
        return value

    def byte(self):
        v = self.b[self.i]
        self.i += 1
        return v

    def peek(self):
        return self.b[self.i]


def parse_folder(r):
    first = r.byte()
    num = first & 0xF
    complex_ = (first & 0x20) != 0
    coders = []
    total_in = total_out = 0
    for _ in range(num):
        flags = r.byte()
        idsize = flags & 0xF
        codec = int.from_bytes(r.b[r.i:r.i + idsize], "little")
        r.i += idsize
        nin = nout = 1
        props = b""
        if (flags & 0x10) != 0:
            nin = r.num()
            nout = r.num()
        if (flags & 0x20) != 0:
            psize = r.num()
            props = r.b[r.i:r.i + psize]
            r.i += psize
        coders.append({"codec": hex(codec), "in": nin, "out": nout})
        total_in += nin
        total_out += nout
    bind = []
    for _ in range(total_out - 1):
        a = r.num()
        b = r.num()
        bind.append((a, b))
    npack = total_in - len(bind)
    packed = list(range(npack))
    if npack > 1:
        packed = [r.num() for _ in range(npack)]
    return {"coders": coders, "bind": bind, "packed": packed,
            "numIn": total_in, "numOut": total_out}


def main(path):
    b = Path(path).read_bytes()
    off = int.from_bytes(b[12:20], "little")
    size = int.from_bytes(b[20:28], "little")
    h = b[32 + off:32 + off + size]
    r = R(h, 0)
    t = r.byte()
    print(f"{Path(path).name}: header_type=0x{t:02x} size={size} first_bytes={h[:8].hex()}")
    if t != K_HEADER:
        return
    type_ = r.byte()
    if type_ != K_MAIN:
        print(f"  second_type=0x{type_:02x} (not MainStreamsInfo)")
        return
    # MainStreamsInfo: PackInfo first
    subs = r.num()
    if subs == K_PACK:
        packpos = r.num()
        npack = r.num()
        tag = r.num()
        sizes = []
        if tag == K_SIZE:
            for _ in range(npack):
                sizes.append(r.num())
            print(f"  packSizes={sizes}")
            tag = r.num()
        if tag == K_CRC:
            r.byte()
            for _ in range(npack):
                r.i += 4
            tag = r.num()
        if tag != K_END:
            print(f"  packinfo trailing tag=0x{tag:02x}")
            return
        subs = r.num()
    if subs != K_UNPACK:
        print(f"  first sub=0x{subs:02x}")
        return
    tag = r.num()
    if tag != K_FOLDER:
        print(f"  unpack tag=0x{tag:02x}")
        return
    nf = r.num()
    ext = r.byte()
    print(f"  numFolders={nf} external={ext}")
    for fi in range(nf):
        f = parse_folder(r)
        print(f"  folder[{fi}] numCoders={len(f['coders'])} coders={f['coders']} "
              f"bind={f['bind']} packed={f['packed']} in={f['numIn']} out={f['numOut']}")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        main(p)
