"""Generate gdb batch-5 probe for PRIORITY rows 87-194 (no_capacity_fact_for_container)."""
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = (root / "PRIORITY.md").read_text(encoding="utf-8").splitlines()

rows = []
for ln in lines:
    m = re.match(r"\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|", ln)
    if not m:
        continue
    num = int(m.group(1))
    if not (87 <= num <= 194):
        continue
    fn = m.group(2).strip()
    line = int(m.group(3))
    if "format_rar5" in fn:
        fname = "archive_read_support_format_rar5.c"
    elif "filter_xz" in fn:
        fname = "archive_read_support_filter_xz.c"
    else:
        fname = "archive_read_support_format_7zip.c"
    rows.append((fname, line))

seen = []
for item in rows:
    if item not in seen:
        seen.append(item)

out = [
    "set pagination off",
    "set confirm off",
    "set breakpoint pending on",
    "set environment ASAN_OPTIONS=detect_leaks=0",
    "set environment LSAN_OPTIONS=detect_leaks=0",
    "",
]
for fname, line in seen:
    tag = "rar5" if "rar5" in fname else ("xz" if "xz" in fname else "7z")
    out += [
        f"tbreak /tmp/vulnagent-build/src-full/libarchive/{fname}:{line}",
        "commands",
        "  silent",
        f'  printf "HIT {tag}:{line}\\n"',
        "  bt 2",
        "  continue",
        "end",
        "",
    ]
out += ["run", 'printf "DONE\\n"', ""]

(root / "gdb" / "round2_b5.gdb").write_text("\n".join(out), encoding="utf-8")
print(f"wrote {len(seen)} breakpoints")
