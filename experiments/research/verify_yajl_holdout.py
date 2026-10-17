"""Independent verification of the yajl holdout crash (Stage 5).

Same crash input, replayed twice independently:
  1. on the fuzzed vulnerable build (yajl-2.1.0)        -> expect abort
  2. on the fixed build (yajl-2.1.0-fixed)               -> expect no abort
Plus build fingerprints for both binaries, mirroring the P0-3 /
ReplayVerifier posture (second execution + fix contrast).
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.sandbox.compiler import locate_clang, _stage_asan_runtime  # noqa: E402

VULN_SRC = REPO_ROOT / "artifacts" / "cve_repro" / "src" / "yajl-2.1.0"
FIXED_SRC = REPO_ROOT / "artifacts" / "cve_repro" / "src" / "yajl-2.1.0-fixed"
HARNESS = REPO_ROOT / "experiments" / "research" / "harness" / "fuzz_yajl.c"
CRASH_IN = (REPO_ROOT / "artifacts" / "holdout" / "local" / "yajl-2.1.0"
            / "artifacts-crash-e1e0269f8830d414b5cdd1f384fa912bd22675b9")
OUT_DIR = REPO_ROOT / "artifacts" / "holdout" / "verify-yajl"
LINK_SOURCES = [
    "yajl.c", "yajl_alloc.c", "yajl_buf.c", "yajl_encode.c", "yajl_gen.c",
    "yajl_lex.c", "yajl_parser.c", "yajl_tree.c",
]


def _sha16_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _sha16_srcs(src: Path) -> str:
    h = hashlib.sha256()
    for name in LINK_SOURCES:
        h.update((src / name).read_bytes())
    return h.hexdigest()[:16]


def build(src: Path, tag: str) -> Path:
    clang = locate_clang()
    out = OUT_DIR / f"yajl_{tag}.exe"
    cmd = [
        str(clang), "-g", "-O0",
        "-fsanitize=fuzzer,address,undefined",
        f"-I{src}", f"-I{src / 'api'}",
        str(HARNESS),
    ]
    cmd += [str(src / s) for s in LINK_SOURCES]
    cmd += ["-o", str(out)]
    r = subprocess.run(cmd, capture_output=True, timeout=420)
    if not out.is_file():
        err = (r.stderr or b"").decode("utf-8", errors="replace")
        raise RuntimeError(f"{tag} build failed: {err[-1500:]}")
    _stage_asan_runtime(out.parent)
    return out


def replay(binary: Path, inp: Path) -> dict:
    r = subprocess.run([str(binary), "-runs=1", str(inp)],
                       capture_output=True, timeout=60)
    text = ((r.stderr or b"") + (r.stdout or b"")).decode(
        "utf-8", errors="replace")
    log = OUT_DIR / f"replay_{binary.stem}.log"
    log.write_text(text, encoding="utf-8")
    return {"rc": r.returncode, "abort": "Assertion failed" in text,
            "asan_sig": ("heap-buffer-overflow" in text or
                         "use-after-free" in text or
                         "stack-buffer-overflow" in text),
            "log": log.name}


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if not CRASH_IN.is_file():
        print(json.dumps({"ok": False, "reason": "crash input missing"}))
        return 2

    vuln_bin = build(VULN_SRC, "vuln")
    fixed_bin = build(FIXED_SRC, "fixed")

    r1 = replay(vuln_bin, CRASH_IN)
    r2 = replay(fixed_bin, CRASH_IN)

    report = {
        "target": "yajl-2.1.0",
        "crash_input": CRASH_IN.name,
        "crash_input_sha256_16": _sha16_file(CRASH_IN),
        "vuln_build": {
            "binary": vuln_bin.name,
            "binary_sha256_16": _sha16_file(vuln_bin),
            "srcs_sha256_16": _sha16_srcs(VULN_SRC),
        },
        "fixed_build": {
            "binary": fixed_bin.name,
            "binary_sha256_16": _sha16_file(fixed_bin),
            "srcs_sha256_16": _sha16_srcs(FIXED_SRC),
        },
        "replay_vuln": r1,
        "replay_fixed": r2,
        "verdict": "fix_confirmed" if (r1["abort"] and not r2["abort"])
                   else "needs_review",
        "classification_note": (
            "assert abort in yajl_encode.c (library code) on invalid UTF-8; "
            "DoS/robustness class, NOT memory corruption; assert is compiled "
            "out with NDEBUG in release builds -- severity honest"
        ),
    }
    (OUT_DIR / "verification_result.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
