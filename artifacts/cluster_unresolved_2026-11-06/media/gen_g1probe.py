"""gdb probe for G1 remaining lines (#2/#34/#47/#70/#71/#112/#162/#174-177)."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = [690, 1758, 2767, 3714, 4108, 4109, 4110, 4111, 4112, 4113, 4981]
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
(root / "media" / "round2_g1.gdb").write_text("\n".join(out), encoding="utf-8")
print(len(lines))
