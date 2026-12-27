"""Compile smoke test for a registered target (host-side subprocess wrapper).

Reads the target entry from configs/research/holdout_targets.yaml (the
answer-free registry) and compiles harness + link_sources inside
research-base:m1 with the registry compiler flags, mapping repo paths to
the container-side /repo prefix.

Usage: python experiments/research/smoke_compile.py <target-key>
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

try:
    import yaml  # noqa: PLC0415
except ImportError:  # pragma: no cover
    yaml = None

REPO = Path(__file__).resolve().parents[2]

from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402

TARGET = sys.argv[1] if len(sys.argv) > 1 else "yajl-2.1.0"
REGISTRY = REPO / "configs" / "research" / "holdout_targets.yaml"


def main() -> int:
    if yaml is None:
        print("PyYAML not installed", file=sys.stderr)
        return 2
    raw = yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))
    cfg = raw[TARGET]
    src_rel = f"artifacts/cve_repro/src/{TARGET}"
    harness_rel = cfg["harness"]
    include_args: list[str] = []
    for d in cfg["include_dirs"]:
        include_args += ["-I", f"/repo/{src_rel}/{d}"]
    link = [f"/repo/{src_rel}/{s}" for s in cfg["link_sources"]]
    is_cpp = harness_rel.endswith(".cpp") or any(
        s.endswith(".cpp") for s in cfg["link_sources"])
    std_args = ["-std=c++11", "-lstdc++"] if is_cpp else ["-std=c11"]
    compiler_flags = cfg["compiler"].split()[1:]  # entrypoint supplies the binary
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "clang++-18" if is_cpp else "clang-18",
        "-v", f"{REPO}:/repo", "-w", "/repo",
        DEFAULT_RESEARCH_IMAGE,
        *compiler_flags,
        *include_args,
        f"/repo/{harness_rel}",
        *link,
        "-o", f"/tmp/{TARGET}_smoke",
        *std_args,
        "-fsanitize=fuzzer",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    print("rc=", proc.returncode)
    if proc.stdout:
        print("stdout:\n", proc.stdout[-1500:])
    if proc.stderr:
        print("stderr:\n", proc.stderr[-3000:])
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
