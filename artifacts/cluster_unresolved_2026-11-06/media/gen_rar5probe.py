"""gdb probe for G7 (#109) and G9 (#180)."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = [3112, 3577]
out = [
    "set pagination off",
    "set confirm off",
    "set breakpoint pending on",
]
for line in lines:
    out += [
        f"tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:{line}",
        "commands",
        "  silent",
        f'  printf "HIT rar5:{line}\\n"',
        "  bt 2",
        "  continue",
        "end",
    ]
out += ["run", 'printf "DONE\\n"', ""]
(root / "media" / "round2_rar5.gdb").write_text("\n".join(out), encoding="utf-8")
print(len(lines))
