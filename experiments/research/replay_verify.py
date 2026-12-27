"""WP8 evidence-loop verification: replay a crash artifact on vulnerable vs
fixed build of yajl-2.1.0.

Host-side wrapper: compiles both builds inside research-base:m1 (clang-18,
ASan+UBSan+libFuzzer), replays the artifact on each, and reports
exit-code + leak verdict per build. This is the "fixed build stays clean"
leg of the falsification criteria.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE

REPO = Path(__file__).resolve().parents[2]

IMAGE = DEFAULT_RESEARCH_IMAGE
SRC_VULN = "artifacts/cve_repro/src/yajl-2.1.0"
SRC_FIXED = "artifacts/cve_repro/src/yajl-2.1.0-fixed"
HARNESS = "experiments/research/harness/fuzz_yajl.c"
LINK = [
    "yajl.c", "yajl_alloc.c", "yajl_buf.c", "yajl_encode.c",
    "yajl_gen.c", "yajl_lex.c", "yajl_parser.c", "yajl_tree.c",
]


def _default_artifact() -> str:
    """Auto-discover the latest leak artifact under the holdout work dir.

    Never hardcodes a concrete crash fingerprint here; it globs the run
    artifacts and picks the most recently modified one, so the run-side code
    stays answer-free (isolation contract, AGENTS.md §14).
    """
    work = REPO / "artifacts" / "holdout" / "work" / "yajl-2.1.0"
    candidates = sorted(
        work.glob("ep-runs/**/artifacts-leak-*"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise SystemExit(
            "no leak artifact found; pass one explicitly as argv[1] or set "
            "VULNAGENT_REPLAY_ARTIFACT"
        )
    return str(candidates[0].relative_to(REPO))


ARTIFACT = (
    sys.argv[1]
    if len(sys.argv) > 1
    else __import__("os").environ.get("VULNAGENT_REPLAY_ARTIFACT")
    or _default_artifact()
)
OUT_DIR = REPO / "artifacts" / "wp8"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def compile_build(src_rel: str, out_name: str) -> None:
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "clang-18",
        "-v", f"{REPO}:/repo", "-w", "/repo",
        IMAGE,
        "-g", "-O1", "-fsanitize=address,undefined",
        "-I", f"/repo/{src_rel}", "-I", f"/repo/{src_rel}/api",
        f"/repo/{HARNESS}",
        *[f"/repo/{src_rel}/{s}" for s in LINK],
        "-o", f"/repo/artifacts/wp8/{out_name}",
        "-std=c11", "-fsanitize=fuzzer",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError(
            f"compile {out_name} failed: {proc.stderr[-2000:]}")
    if not (REPO / "artifacts" / "wp8" / out_name).is_file():
        raise RuntimeError(f"binary missing after compile: {out_name}")


def replay(bin_rel: str, artifact_rel: str, runs: int = 1) -> dict:
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "-v", f"{REPO}:/repo", "-w", "/repo",
        "--entrypoint", f"/repo/artifacts/wp8/{bin_rel}",
        IMAGE,
        f"-runs={runs}",
        f"/repo/{artifact_rel}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    return {
        "rc": proc.returncode,
        "stdout_tail": proc.stdout[-1500:],
        "stderr_tail": proc.stderr[-1500:],
    }


def main() -> int:
    compile_build(SRC_VULN, "yajl_vuln")
    compile_build(SRC_FIXED, "yajl_fixed")
    vuln = replay("yajl_vuln", ARTIFACT)
    fixed = replay("yajl_fixed", ARTIFACT)
    report = {
        "artifact": ARTIFACT,
        "artifact_sha256": None,
        "vuln_build": {"rc": vuln["rc"], "verdict": "LEAKED" if vuln["rc"] != 0 else "clean"},
        "fixed_build": {"rc": fixed["rc"], "verdict": "clean" if fixed["rc"] == 0 else "LEAKED"},
        "vuln_tail": vuln["stdout_tail"],
        "fixed_tail": fixed["stdout_tail"],
    }
    out = OUT_DIR / "replay_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    ok = vuln["rc"] != 0 and fixed["rc"] == 0
    print("REPLAY_VERDICT:", "PASS (vuln leaks, fixed clean)" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
