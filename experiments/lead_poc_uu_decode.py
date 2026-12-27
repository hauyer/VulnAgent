"""Decode a uuencoded libarchive test fixture (no network, stdlib only)."""
from __future__ import annotations

import pathlib
import sys


def _val(ch: str) -> int:
    return (ord(ch) - 0x20) & 0x3F


def decode(src: pathlib.Path, dst: pathlib.Path) -> int:
    lines = src.read_text(encoding="ascii").splitlines()
    if not lines or not lines[0].startswith("begin "):
        raise ValueError(f"not a uuencoded file: {src}")
    out = bytearray()
    for line in lines[1:]:
        if line == "end" or line == "`":
            break
        if not line:
            continue
        length = _val(line[0])
        payload = line[1:]
        for i in range(0, length, 3):
            chunk = payload[(i // 3) * 4:(i // 3) * 4 + 4]
            if len(chunk) < 4:
                break
            a, b, c, d = (_val(x) for x in chunk)
            out.append((a << 2) | (b >> 4))
            if i + 1 < length:
                out.append(((b & 0x0F) << 4) | (c >> 2))
            if i + 2 < length:
                out.append(((c & 0x03) << 6) | d)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(bytes(out))
    return len(out)


if __name__ == "__main__":
    src = pathlib.Path(sys.argv[1])
    dst = pathlib.Path(sys.argv[2])
    print(decode(src, dst))
