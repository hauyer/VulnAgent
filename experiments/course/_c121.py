from pathlib import Path

root = Path("artifacts/course_autonomous/c121_stack_frame")
runs = sorted(p for p in root.iterdir() if p.is_dir())
latest = runs[-1]
print("latest run:", latest.name)
for f in sorted((latest / "seed_corpus").iterdir()):
    print(f"  seed {f.name}: {f.read_bytes().hex()} ({f.stat().st_size}b)")
for r in sorted(latest.glob("round-*")):
    arts = list((r / "fuzz" / "artifacts").glob("*")) if (r / "fuzz" / "artifacts").exists() else []
    print(r.name, "artifacts:", [a.name for a in arts])
    # what signature did fuzz log show?
    log = r / "fuzz" / "fuzz.stdout.log"
    if log.is_file():
        txt = log.read_text(encoding="utf-8", errors="replace")
        for line in txt.splitlines():
            if "ERROR" in line or "SUMMARY" in line:
                print("   log:", line.strip()[:160])
