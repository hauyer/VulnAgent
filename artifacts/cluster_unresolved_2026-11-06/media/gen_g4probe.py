"""gdb probe for G4 (#83/#85) and G2 x86-mask (#36/#40)."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = [1169, 3560, 4351, 4373]
out = [
    "set pagination off",
    "set confirm off",
    "set breakpoint pending on",
]
for line in lines:
    out += [
        f"tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:{line}",
        "commands",
        "  silent",
        f'  printf "HIT 7z:{line}\\n"',
        "  bt 2",
        "  continue",
        "end",
    ]
out += ["run", 'printf "DONE\\n"', ""]
(root / "media" / "round2_g4.gdb").write_text("\n".join(out), encoding="utf-8")
print(len(lines))
