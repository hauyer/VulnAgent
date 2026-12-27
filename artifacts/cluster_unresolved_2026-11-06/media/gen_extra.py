"""Generate gdb probe for G3/G5/G6/G7/G8/G9 lines."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = [
    ("archive_read_support_format_7zip.c", 570),   # G3 #189
    ("archive_read_support_format_7zip.c", 630),   # G3 #75
    ("archive_read_support_format_7zip.c", 673),   # G3 #182
    ("archive_read_support_format_7zip.c", 690),   # G3 #183
    ("archive_read_support_format_7zip.c", 772),   # G3 #185
    ("archive_read_support_format_7zip.c", 773),   # G3 #186
    ("archive_read_support_format_rar5.c", 1560),  # G6 #153
    ("archive_read_support_format_rar5.c", 1639),  # G6 #151
    ("archive_read_support_format_rar5.c", 1670),  # G6 #152
    ("archive_read_support_format_rar5.c", 3112),  # G7 #109
    ("archive_read_support_format_rar5.c", 3577),  # G9 #180
    ("archive_read_support_format_rar5.c", 3720),  # G5 #26
    ("archive_read_support_format_rar5.c", 3764),  # G5 #27
    ("archive_read_support_filter_xz.c", 358),     # G8 #181
    ("archive_read_support_filter_xz.c", 363),     # G8 #184
    ("archive_read_support_filter_xz.c", 543),     # G8 #192
    ("archive_read_support_filter_xz.c", 551),     # G8 #193
    ("archive_read_support_filter_xz.c", 556),     # G8 #194
]
out = [
    "set pagination off",
    "set confirm off",
    "set breakpoint pending on",
    "set environment ASAN_OPTIONS=detect_leaks=0",
    "set environment LSAN_OPTIONS=detect_leaks=0",
]
for fname, line in lines:
    out += [
        f"tbreak /tmp/vulnagent-build/src-full/libarchive/{fname}:{line}",
        "commands",
        "  silent",
        f'  printf "HIT {fname}:{line}\\n"',
        "  bt 2",
        "  continue",
        "end",
    ]
out += ["run", 'printf "DONE\\n"', ""]
(root / "media" / "round2_extra.gdb").write_text("\n".join(out), encoding="utf-8")
print(len(lines))
