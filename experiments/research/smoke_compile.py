"""Compile smoke test for a target (host-side subprocess wrapper).

Maps repo paths to the container-side /repo prefix so clang-18 inside
research-base:m1 can see them.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

TARGET = sys.argv[1] if len(sys.argv) > 1 else "yajl-2.1.0"

SRC_REL = f"artifacts/cve_repro/src/{TARGET}"
HARNESS_REL = {
    "yajl-2.1.0": "experiments/research/harness/fuzz_yajl.c",
}[TARGET]
LINK = {
    "yajl-2.1.0": [
        "yajl.c", "yajl_alloc.c", "yajl_buf.c", "yajl_encode.c",
        "yajl_gen.c", "yajl_lex.c", "yajl_parser.c", "yajl_tree.c",
    ],
}[TARGET]

cmd = [
    "docker", "run", "--rm", "--network", "none",
    "--entrypoint", "clang-18",
    "-v", f"{REPO}:/repo", "-w", "/repo",
    "research-base:m1",
    "-g", "-O1", "-fsanitize=address,undefined",
    "-I", f"/repo/{SRC_REL}", "-I", f"/repo/{SRC_REL}/api",
    f"/repo/{HARNESS_REL}",
    *[f"/repo/{SRC_REL}/{s}" for s in LINK],
    "-o", "/tmp/yajl_smoke", "-std=c11", "-fsanitize=fuzzer",
]

proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
print("rc=", proc.returncode)
if proc.stdout:
    print("stdout:\n", proc.stdout[-2000:])
if proc.stderr:
    print("stderr:\n", proc.stderr[-3000:])
sys.exit(proc.returncode)
