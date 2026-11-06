"""Decode selected non-7z/rar5 fixtures for G3/G5/G6/G7/G8/G9 probes."""
import base64
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src_dir = Path(
    r"d:\课程设计小学期\VulnAgent\artifacts\research\workspaces\515ae4e24e994a3ca75f"
    r"\workspace\src\libarchive\test"
)
out_dir = root / "media" / "corpus_extra"
out_dir.mkdir(parents=True, exist_ok=True)

PATTERNS = [
    r"test_read_format_7zip_sfx_.*\.uu",
    r"test_read_format_rar5_multiarchive.*\.uu",
    r"test_read_format_rar5_owner.*\.uu",
    r"test_read_format_rar5_redir.*\.uu",
    r"test_read_format_rar5_sfx\.exe\.uu",
    r"test_read_format_rar5_block_size_is_too_small\.rar\.uu",
    r"test_compat_lzip_.*\.uu",
]


def uudecode(text: str) -> bytes:
    lines = [ln.rstrip("\r\n") for ln in text.splitlines()]
    begin = next((i for i, ln in enumerate(lines) if ln.startswith("begin")), None)
    if begin is None:
        raise ValueError("no begin line")
    base64_mode = lines[begin].startswith("begin-base64")
    body = []
    for ln in lines[begin + 1:]:
        if ln.strip() in ("end", "===="):
            break
        if ln.strip():
            body.append(ln)
    if base64_mode:
        return base64.b64decode("".join(body))
    out = bytearray()
    for ln in body:
        if not ln or ln[0] == "`":
            continue
        n = (ord(ln[0]) - 0x20) & 0x3F
        raw = bytes((ord(c) - 0x20) & 0x3F for c in ln[1:])
        chunk = bytearray()
        for i in range(0, len(raw) - 3, 4):
            a, b, c, d = raw[i:i + 4]
            chunk.append(((a << 2) | (b >> 4)) & 0xFF)
            chunk.append(((b << 4) | (c >> 2)) & 0xFF)
            chunk.append(((c << 6) | d) & 0xFF)
        out.extend(chunk[:n])
    return bytes(out)


ok = 0
fail = []
for p in sorted(src_dir.glob("*.uu")):
    if not any(re.fullmatch(pat, p.name) for pat in PATTERNS):
        continue
    out = out_dir / p.name[:-3]
    try:
        data = uudecode(p.read_text(encoding="latin-1"))
        if not data:
            raise ValueError("empty payload")
        out.write_bytes(data)
        ok += 1
    except Exception as exc:  # noqa: BLE001
        fail.append((p.name, str(exc)))
print(f"decoded={ok} failed={len(fail)} out={out_dir}")
for n, e in fail:
    print("FAIL", n, e)
sys.exit(0 if not fail else 1)
