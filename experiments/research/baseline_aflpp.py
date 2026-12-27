"""AFL++ baseline track (M3, plan section 10.2 B0).

Same holdout target, same harness BODY, same CPU budget as the libFuzzer
track (run_holdout_track.py): the difference is only the driver — AFL++
(file-input mode + ASan instrumentation) instead of libFuzzer. Answering
"does the bare mutational engine discover anything the vulnagent track
does not" is the B0 question.

Implementation notes:
  * harness bodies are libFuzzer-entry (LLVMFuzzerTestOneInput); AFL++
    cannot link against that entry, so we compile the SAME harness source
    plus a tiny file-input main wrapper (reads argv[1] -> forwards bytes).
    Both tracks therefore execute identical harness logic.
  * AFL_USE_ASAN=1 enables ASan inside afl-clang-fast builds.
  * afl-fuzz runs headless with -V <seconds> (time-boxed, protocol 10.1.5);
    crashes land in out/default/crashes and are re-run on the binary to
    capture stacks, then grouped by stack-hash (same key as vulnagent track).

ISOLATION: same contract as run_holdout_track.py — zero answers in this
script; whether a crash is known/novel is graded only after unfreezing.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

try:
    import yaml  # noqa: PLC0415
except ImportError:  # pragma: no cover
    yaml = None

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TARGETS = REPO_ROOT / "configs" / "research" / "holdout_targets.yaml"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_holdout_track as holdout  # noqa: E402
import run_cve_repro as base  # noqa: E402


class BaselineError(RuntimeError):
    """AFL++ baseline step failed."""


def write_file_main(work_dir: Path, cpp: bool = False) -> Path:
    """File-input main wrapper so the libFuzzer-entry harness runs under AFL.

    ``cpp=True`` emits a .cpp source declaring the entry with ``extern "C"``
    so a C++ harness linked through afl-clang-fast++ resolves the unmangled
    symbol (libFuzzer entry points are conventionally extern "C").
    """
    path = work_dir / ("file_main.cpp" if cpp else "file_main.c")
    guard = 'extern "C" ' if cpp else ""
    path.write_text(
        textwrap.dedent(
            f"""\
            #include <stdint.h>
            #include <stdio.h>
            #include <stdlib.h>

            {guard}int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

            int main(int argc, char** argv) {{
              if (argc != 2) return 2;
              FILE* f = fopen(argv[1], "rb");
              if (!f) return 3;
              fseek(f, 0, SEEK_END);
              long n = ftell(f);
              fseek(f, 0, SEEK_SET);
              if (n < 0 || n > (1 << 20)) {{ fclose(f); return 4; }}
              unsigned char* buf = (unsigned char*)malloc((size_t)n + 1);
              if (!buf) {{ fclose(f); return 5; }}
              size_t got = fread(buf, 1, (size_t)n, f);
              fclose(f);
              int rc = LLVMFuzzerTestOneInput(buf, got);
              free(buf);
              return rc;
            }}
            """
        ),
        encoding="utf-8",
    )
    return path


def build_afl_binary(*, src_dir: Path, work_dir: Path, cfg: dict,
                     harness: Path) -> Path:
    work_dir.mkdir(parents=True, exist_ok=True)
    is_cpp = harness.suffix == ".cpp"
    file_main = write_file_main(work_dir, cpp=is_cpp)
    out = work_dir / "fuzz_afl_target"
    compiler = cfg["compiler"].split()[0]  # clang-18 / clang++-18
    env = dict(os.environ)
    env["AFL_USE_ASAN"] = "1"
    include_args = [f"-I{src_dir / d}" for d in cfg["include_dirs"]]
    link_args = [str(src_dir / s) for s in cfg["link_sources"]]
    # C++ harnesses must link through the C++ driver (libstdc++ + personality).
    afl_cc = "afl-clang-fast++" if is_cpp else "afl-clang-fast"
    cmd = [afl_cc, "-g", "-O1", *include_args,
           str(harness), str(file_main), *link_args, "-o", str(out)]
    result = subprocess.run(cmd, cwd=str(src_dir), env=env, capture_output=True,
                            text=True, check=False)
    if not out.is_file():
        raise BaselineError(
            f"afl build failed for {harness.name}\n"
            f"{' '.join(cmd)}\nstdout: {result.stdout[-1500:]}\n"
            f"stderr: {result.stderr[-1500:]}"
        )
    return out


def run_aflpp(*, binary: Path, seed_dir: Path, work_dir: Path,
              seconds: int) -> dict:
    in_dir = work_dir / "afl-in"
    out_dir = work_dir / "afl-out"
    if in_dir.exists():
        for p in in_dir.iterdir():
            p.unlink()
    else:
        in_dir.mkdir(parents=True)
    added = 0
    for seed in seed_dir.glob("*"):
        if seed.is_file():
            import shutil

            shutil.copy2(seed, in_dir / seed.name)
            added += 1
    if added == 0:
        raise BaselineError(f"no seeds under {seed_dir}")
    env = dict(os.environ)
    env["AFL_SKIP_CPUFREQ"] = "1"  # headless container: skip cpu freq check
    env["AFL_NO_UI"] = "1"
    # Container inherits the host's '|'-prefixed core_pattern; AFL++ aborts
    # unless told we accept missing core dumps (crashes still detected via
    # ASan exit codes + waitpid).
    env["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"] = "1"
    cmd = ["afl-fuzz", "-i", str(in_dir), "-o", str(out_dir),
           "-V", str(seconds), "--", str(binary), "@@"]
    result = subprocess.run(cmd, cwd=str(work_dir), env=env,
                            capture_output=True, text=True, timeout=seconds + 120)
    (work_dir / "afl-fuzz.log").write_text(
        result.stdout + "\n" + result.stderr, encoding="utf-8"
    )
    return {"exit_code": result.returncode, "seconds": seconds}


def collect_afl_crashes(*, binary: Path, work_dir: Path) -> list[dict]:
    crash_dir = work_dir / "afl-out" / "default" / "crashes"
    records: list[dict] = []
    if not crash_dir.is_dir():
        return records
    for path in sorted(crash_dir.glob("id:*")):
        result = subprocess.run(
            [str(binary), str(path)], cwd=str(work_dir),
            capture_output=True, text=True, timeout=30,
        )
        log = result.stderr + result.stdout
        stack = base.extract_stack_frames(log)
        records.append({
            "file": path.name,
            "stack_head": stack or ["(no stack captured)"],
            "classified": base.classify_crash(log),
            "size": path.stat().st_size,
            "stack_hash": holdout.stack_hash(stack or ["(no stack)"]),
        })
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--workdir", default="artifacts/holdout/work")
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--targets-file", default=str(DEFAULT_TARGETS))
    args = parser.parse_args(argv)

    targets = holdout.load_holdout_targets(Path(args.targets_file))
    if args.target not in targets:
        raise BaselineError(f"unknown target {args.target!r}")
    cfg = targets[args.target]
    work_dir = REPO_ROOT / args.workdir / args.target
    src_dir = REPO_ROOT / "artifacts" / "cve_repro" / "src" / args.target
    harness = REPO_ROOT / cfg["harness"]
    seed_dir = REPO_ROOT / cfg["seed_dir"]
    if not harness.is_file():
        raise BaselineError(f"harness missing: {harness}")

    binary = build_afl_binary(src_dir=src_dir, work_dir=work_dir, cfg=cfg,
                              harness=harness)
    fuzz_stats = run_aflpp(binary=binary, seed_dir=seed_dir, work_dir=work_dir,
                           seconds=args.seconds)
    crashes = collect_afl_crashes(binary=binary, work_dir=work_dir)
    groups: dict[str, list[dict]] = {}
    for c in crashes:
        groups.setdefault(c["stack_hash"], []).append(c)
    unique = [
        {"stack_hash": h, "class": members[0]["classified"],
         "count": len(members), "files": [m["file"] for m in members],
         "stack_head": members[0]["stack_head"][:3]}
        for h, members in sorted(groups.items())
    ]
    report = {
        "target": args.target,
        "track": "aflpp+asan (file-input, same harness body)",
        "budget_seconds": args.seconds,
        "fuzz": fuzz_stats,
        "crash_artifacts": len(crashes),
        "unique_crashes": len(unique),
        "unique_groups": unique,
        "honest_note": (
            "B0 AFL++ baseline: no-answer run; known/novel graded only after "
            "unfreezing. Compare unique_crashes/stack-hashes against the "
            "libFuzzer track manifest of the same target."
        ),
    }
    manifest_path = work_dir / "aflpp_manifest.json"
    manifest_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
