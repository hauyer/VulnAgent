"""Generate gdb probe for G8 lzip lines (xz filter)."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = [358, 363, 543, 551, 556]
out = [
    "set pagination off",
    "set confirm off",
    "set breakpoint pending on",
]
for line in lines:
    out += [
        f"tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:{line}",
        "commands",
        "  silent",
        f'  printf "HIT xz:{line}\\n"',
        "  bt 2",
        "  continue",
        "end",
    ]
out += ["run", 'printf "DONE\\n"', ""]
(root / "media" / "round2_xz.gdb").write_text("\n".join(out), encoding="utf-8")
print(len(lines))
