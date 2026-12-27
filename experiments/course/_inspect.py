"""Inspect failed cases: print sources and fuzz logs."""
import sys
from pathlib import Path

ROOT = Path(r"D:\课程设计小学期\VulnAgent")

def show(path: Path, head: int = 200):
    print(f"\n===== {path} =====")
    try:
        txt = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print("(missing)")
        return
    print(txt[: head * 200] if head else txt)

targets = sys.argv[1] if len(sys.argv) > 1 else "c404_leak"
show(ROOT / "benchmarks" / "course_cases" / targets / "vuln.c")

# find latest round dir
case_dirs = sorted((ROOT / "artifacts" / "course_autonomous" / targets).iterdir())
for cd in case_dirs:
    print(f"\n----- run dir: {cd.name} -----")
    for f in sorted(cd.rglob("*")):
        if f.is_file():
            print(f"  {f.relative_to(cd)}  ({f.stat().st_size}b)")
    for logname in ("round-0/vuln.fuzz.log", "round-0/vuln.replay.log"):
        p = cd / logname
        if p.is_file():
            show(p, head=80)
