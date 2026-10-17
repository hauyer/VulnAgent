"""Stage 5: local (Windows) holdout fuzz on authorized open-source targets.

Generic multi-target version of the container track (run_holdout_track.py):
reads build/provenance fields from configs/research/holdout_targets.yaml
(no answer fields), compiles harness + target sources with the verified
local toolchain (llvm-mingw clang/clang++), runs libFuzzer under a fixed
budget, replays artifacts on the same binary and emits an honest
manifest (crash artifacts + ASan signatures; no known/novel judgement).

Track label states what was actually fed in (guided seeds / dict usage),
so a bare baseline (B0) run is distinguishable from a guided run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import yaml  # noqa: E402
from vulnagent.sandbox.compiler import locate_clang, _stage_asan_runtime  # noqa: E402

_ASAN_RE = re.compile(
    r"(heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|"
    r"use-after-free|double-free|heap-use-after-free|SEGV|ABRT|"
    r"AddressSanitizer: (?:DEADLYSIGNAL|stack-overflow|out-of-memory)|"
    r"Assertion failed)"
)


def _sig(text: str) -> str:
    m = _ASAN_RE.search(text)
    if not m:
        return "none"
    sig = m.group(1)
    if sig == "AddressSanitizer: DEADLYSIGNAL":
        return "SEGV"
    return sig


def _sha16(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _runner(*, harness: Path, link_sources: list[str]) -> Path:
    """Pick clang (C) or clang++ (C++ target), in the same toolchain dir."""
    base = locate_clang()
    if base is None:
        raise RuntimeError("clang not found")
    if harness.suffix == ".cpp" or any(s.endswith(".cpp")
                                       for s in link_sources):
        return base.with_name("clang++.exe")
    return base


_EXTRA_DEFINES: dict[str, list[str]] = {
    # libyaml: Windows UCRT needs YAML_DECLARE_STATIC (dllimport is illegal on
    # a definition), the version string as a quoted literal, and no CRT
    # deprecation warnings-as-errors for strdup.
    "libyaml-0.2.5": [
        "-D_GNU_SOURCE",
        "-DYAML_VERSION_MAJOR=0",
        "-DYAML_VERSION_MINOR=2",
        "-DYAML_VERSION_PATCH=5",
        '-DYAML_VERSION_STRING="0.2.5"',
        "-DYAML_DECLARE_STATIC",
        "-D_CRT_NONSTDC_NO_WARNINGS",
    ],
}


def compile_target(
    *, runner: Path, src_dir: Path, harness: Path, work_dir: Path,
    include_dirs: list[str], link_sources: list[str],
    max_len: int, out_name: str = "fuzz_target.exe",
) -> Path:
    out = work_dir / out_name
    cmd = [
        str(runner), "-g", "-O0",
        "-fsanitize=fuzzer,address,undefined",
        "-D_LIBCPP_HARDENING_MODE=0",
    ]
    cmd += _EXTRA_DEFINES.get(src_dir.name, [])
    for d in include_dirs:
        cmd.append(f"-I{src_dir / d}")
    cmd += [str(harness)]
    cmd += [str(src_dir / s) for s in link_sources]
    cmd += ["-o", str(out)]
    r = subprocess.run(cmd, cwd=str(src_dir), capture_output=True,
                       timeout=420)
    if not out.is_file():
        err = (r.stderr or b"").decode("utf-8", errors="replace")
        raise RuntimeError(f"build failed rc={r.returncode}\n{err[-2500:]}")
    _stage_asan_runtime(out.parent)
    return out


def write_dictionary(kind: str, work_dir: Path) -> Path:
    """Answer-free token dictionary for structured inputs.

    libFuzzer dict format: one quoted token per line, no header; non
    printable bytes are escaped as \\xHH (e.g. ZIP magic bytes).
    """
    tokens = {
        "json": ['{', '}', '[', ']', '"', ':', ',', 'true', 'false',
                 'null', '\\u', '0.', '-', '+', 'e', 'E'],
        "xml": ['<', '>', '/', '=', '"', "'", '<?', '?>', '<!', '&',
                '<!--', '-->', 'CDATA', '!DOCTYPE'],
        "yaml": [':', '-', ' ', '\t', '|', '>', '&', '*', '!', '%',
                 '---', '...', '#'],
        "zip": ['PK', '\x03\x04', '\x01\x02', '\x05\x06', '0', '1',
                '\x00', '\xff'],
    }[kind]

    def esc(tok: str) -> str:
        out = []
        for ch in tok:
            o = ord(ch)
            if o == 92:        # backslash: libFuzzer needs "\\" for a literal
                out.append("\\\\")
            elif 32 <= o < 127:
                out.append(ch)
            else:
                out.append(f"\\x{o:02x}")
        return ''.join(out)

    path = work_dir / "tokens.dict"
    path.write_text(''.join(f'"{esc(t)}"\n' for t in tokens),
                    encoding="utf-8")
    return path


def run_fuzz(*, binary: Path, corpus: Path, work_dir: Path, seconds: int,
             max_len: int, dict_path: Path | None) -> dict:
    out_dir = work_dir / "fuzz-out"
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        f"-max_total_time={seconds}",
        f"-max_len={max_len}",
        "-print_final_stats=1",
        f"-artifact_prefix={work_dir / 'artifacts-'}",
    ]
    if dict_path is not None and dict_path.is_file():
        cmd.append("-dict=" + str(dict_path))
    cmd += [str(out_dir), str(corpus)]
    r = subprocess.run(cmd, cwd=str(work_dir), capture_output=True,
                       timeout=seconds + 150)
    out = (r.stdout or b"").decode("utf-8", errors="replace")
    err = (r.stderr or b"").decode("utf-8", errors="replace")
    text = out + err
    (work_dir / "fuzz.log").write_text(text, encoding="utf-8")
    stats: dict = {"exit_code": r.returncode}
    ft = re.search(r"\bft:\s*(\d+)", text)
    if ft:
        stats["ft"] = int(ft.group(1))
    runs = re.search(r"stat::number_of_executed_units:\s*(\d+)", text)
    if runs:
        stats["runs"] = int(runs.group(1))
    corp = re.search(r"stat::corpus_size:\s*(\d+)", text)
    if corp:
        stats["corpus_size"] = int(corp.group(1))
    return stats


def replay_crashes(*, binary: Path, work_dir: Path) -> list[dict]:
    records: list[dict] = []
    for path in sorted(work_dir.glob("artifacts-*")):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith("timeout-"):
            records.append({"file": name, "sig": "timeout",
                            "size": path.stat().st_size,
                            "hash": _sha16(path)})
            continue
        r = subprocess.run(
            [str(binary), "-runs=1", str(path)],
            cwd=str(work_dir), capture_output=True, timeout=60,
        )
        out = (r.stdout or b"").decode("utf-8", errors="replace")
        err = (r.stderr or b"").decode("utf-8", errors="replace")
        log = out + err
        records.append({
            "file": name,
            "sig": _sig(log),
            "size": path.stat().st_size,
            "hash": _sha16(path),
            "rc": r.returncode,
        })
    return records


def _dict_kind(target_key: str) -> str:
    key = target_key.casefold()
    if "yaml" in key:
        return "yaml"
    if "pugixml" in key or "xml" in key:
        return "xml"
    if "miniz" in key or "zip" in key:
        return "zip"
    return "json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="cjson-1.7.18")
    parser.add_argument("--seconds", type=int, default=None)
    parser.add_argument("--workdir", default="artifacts/holdout/local")
    parser.add_argument("--targets-file",
                        default=str(REPO_ROOT / "configs" / "research"
                                    / "holdout_targets.yaml"))
    parser.add_argument("--no-dict", action="store_true",
                        help="bare baseline (B0): no token dictionary")
    args = parser.parse_args(argv)

    registry = yaml.safe_load(Path(args.targets_file).read_text(
        encoding="utf-8"))
    if args.target not in registry:
        print(json.dumps({"ok": False,
                          "reason": f"unknown target {args.target}"}))
        return 2
    cfg = registry[args.target]

    src_dir = REPO_ROOT / "artifacts" / "cve_repro" / "src" / args.target
    if not src_dir.is_dir():
        print(json.dumps({"ok": False,
                          "reason": f"sources missing at {src_dir}"}))
        return 2
    harness = REPO_ROOT / cfg["harness"]
    if not harness.is_file():
        print(json.dumps({"ok": False,
                          "reason": f"harness missing {harness}"}))
        return 2
    seed_dir = REPO_ROOT / cfg["seed_dir"]
    work_dir = REPO_ROOT / args.workdir / args.target
    work_dir.mkdir(parents=True, exist_ok=True)
    seconds = args.seconds or int(cfg.get("fuzz_budget_seconds", 180))
    max_len = int(cfg.get("fuzz_max_len", 65536))

    runner = _runner(harness=harness,
                     link_sources=cfg.get("link_sources", []))
    binary = compile_target(
        runner=runner, src_dir=src_dir, harness=harness, work_dir=work_dir,
        include_dirs=cfg.get("include_dirs", ["."]),
        link_sources=cfg.get("link_sources", []), max_len=max_len,
    )

    corpus = work_dir / "seeds"
    corpus.mkdir(parents=True, exist_ok=True)
    copied = 0
    if seed_dir.is_dir():
        for seed in seed_dir.glob("*"):
            if seed.is_file() and seed.stat().st_size <= max_len:
                dest = corpus / seed.name
                dest.write_bytes(seed.read_bytes())
                copied += 1

    dict_path = None
    if not args.no_dict:
        dict_path = write_dictionary(_dict_kind(args.target), work_dir)

    stats = run_fuzz(binary=binary, corpus=corpus, work_dir=work_dir,
                     seconds=seconds, max_len=max_len, dict_path=dict_path)
    crashes = replay_crashes(binary=binary, work_dir=work_dir)

    groups: dict[str, dict] = {}
    for c in crashes:
        if c["sig"] == "none":
            continue
        key = f"{c['sig']}|{c['hash'][:8]}"
        groups.setdefault(key, {"sig": c["sig"], "count": 0, "files": []})
        groups[key]["count"] += 1
        groups[key]["files"].append(c["file"])

    report = {
        "target": args.target,
        "version": cfg.get("version"),
        "toolchain": runner.name,
        "track": "libfuzzer+asan+ubsan"
                 + (" (bare B0)" if args.no_dict else " (+tokens dict)"),
        "budget_seconds": seconds,
        "max_len": max_len,
        "seeds": copied,
        "fuzz": stats,
        "artifacts": len(crashes),
        "crashes": crashes,
        "unique_groups": list(groups.values()),
        "honest_note": (
            "no-answer run: crash artifacts + ASan signatures only; "
            "harness-vs-target origin and known/novel status are graded "
            "separately by verification, never here"
        ),
    }
    manifest = work_dir / "manifest.json"
    manifest.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
