"""Run-side CVE reproduction experiment (plan section 8.4.7).

Executes the full discovery loop for a registered practice target:
compile (vulnerable) -> seed -> fuzz -> collect crashes -> triage ->
compile (fixed) -> replay crash inputs on the fixed build -> manifest.

ISOLATION CONTRACT: this script never reads or emits vulnerability
answers (no CVE id, no function name, no trigger shape). It is safe to
feed its logs and manifest to the research loop. Verification against
known answers happens only in verify_cve_repro.py.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:
    import yaml  # noqa: PLC0415
except ImportError:  # pragma: no cover - execution image without PyYAML
    yaml = None

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TARGETS = REPO_ROOT / "configs" / "research" / "repro_targets.yaml"

# Built-in default mirrors configs/research/repro_targets.yaml so the script
# runs even when PyYAML is not installed in the execution image.
_BUILTIN_TARGETS: dict[str, dict] = {
    "tinyxml2-character-ref": {
        "name": "tinyxml2-character-ref",
        "language": "cpp",
        "vuln_src": "artifacts/cve_repro/src/tinyxml2-10.0.0",
        "fixed_src": "artifacts/cve_repro/src/tinyxml2-fixed",
        "api_hint": "parse the XML buffer and walk the document",
        "harness": "experiments/research/harness/fuzz_xml.cpp",
        "compiler": "clang++-18 -g -O1 -DTINYXML2_DEBUG -fsanitize=address,undefined,fuzzer",
        "include_dirs": ["."],
        "link_sources": ["tinyxml2.cpp"],
        "seed_dir": "experiments/research/seeds/xml",
        "fuzz_max_len": 2048,
        "note": "hand-written deterministic harness; LLM synthesis success-rate is a separate M2 metric",
    },
}


class ReproError(RuntimeError):
    """Experiment step failed."""


def load_targets(path: Path = DEFAULT_TARGETS) -> dict:
    if path and path.is_file() and yaml is not None:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        targets = raw.get("targets", {}) if isinstance(raw, dict) else {}
        if isinstance(targets, dict) and targets:
            return targets
    return dict(_BUILTIN_TARGETS)


@dataclass(slots=True)
class CrashRecord:
    file: str
    stack_head: list[str] = field(default_factory=list)
    classified: str = "unknown"  # assertion | asan_overflow | segv | timeout | unknown
    size: int = 0


@dataclass(slots=True)
class Manifest:
    target: str
    vuln_src: str
    fixed_src: str
    fuzz: dict[str, int] = field(default_factory=dict)
    crashes: list[CrashRecord] = field(default_factory=list)
    fixed_compare: dict[str, object] = field(default_factory=dict)
    evidence_paths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["crashes"] = [asdict(c) for c in self.crashes]
        return data


def load_targets(path: Path = DEFAULT_TARGETS) -> dict:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    targets = raw.get("targets", {})
    if not isinstance(targets, dict) or not targets:
        raise ReproError(f"no targets in {path}")
    return targets


def _run(cmd: list[str], *, cwd: Path, timeout_s: int = 600,
         env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(
        cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout_s,
        env=env,
    )
    # 0 = clean exit; 1 = libFuzzer "found crash" on replay; 77 = libFuzzer
    # deadly signal during fuzzing (the crash artifact is the deliverable).
    if result.returncode not in (0, 1, 77):
        raise ReproError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout: {result.stdout[-2000:]}\nstderr: {result.stderr[-2000:]}"
        )
    return result


def classify_crash(stderr: str) -> str:
    """Classify a crash log into a sanitizer/fault class.

    Order matters: LeakSanitizer and ASan are checked before generic
    markers, and specific ASan fault names are distinguished so resource
    exhaustion (CWE-404 leak, DoS-only) is never miscounted as memory
    corruption.
    """
    low = stderr
    # LeakSanitizer (LSan) runs as part of ASan and reports memory leaks on
    # exit — a resource-exhaustion/DoS defect, not memory corruption.
    if "LeakSanitizer" in stderr or "detected memory leaks" in stderr:
        return "leak"
    if "heap-use-after-free" in stderr:
        return "asan_uaf"
    if "stack-buffer-overflow" in stderr:
        return "asan_stack_overflow"
    if "double-free" in stderr or "double free" in stderr:
        return "double_free"
    if "null-deref" in stderr or "SEGV on unknown address" in stderr:
        return "segv"
    if "runtime error:" in stderr or "UndefinedBehaviorSanitizer" in stderr:
        return "ubsan"
    if "AddressSanitizer" in stderr and "overflow" in stderr:
        return "asan_overflow"
    if "assert" in stderr.casefold() or "Assertion" in stderr:
        return "assertion"
    if "SEGV" in stderr or "Segmentation" in stderr:
        return "segv"
    if "timeout" in stderr.casefold():
        return "timeout"
    return "unknown"


# A source file reference inside a sanitizer stack frame, e.g.
# "parser.c:339" or "/repo/.../src/parse.c:120:42".
_SRC_FILE_RE = re.compile(r"([\w./-]+\.(?:c|cc|cpp|cxx|h|hpp)):\d+")


def crash_origin(
    log: str,
    *,
    harness_files: set[str] | None = None,
    target_files: set[str] | None = None,
) -> str:
    """Decide whether a fault lands in the harness, the target, or unknown.

    Uses the *first* source-file reference in the crash stack (the top /
    faulting frame) — sanitizer frames built with ``-g`` carry file:line.
    The harness basename(s) and target source basename(s) are compared
    case-insensitively. A leak whose allocation frame is inside the target
    still counts as a target fault. This is the honest way to keep
    harness-self-crashes (a.k.a. false crashes) out of the target's
    unique-crash count.
    """
    harness_files = {Path(p).name.casefold() for p in (harness_files or set())}
    target_files = {Path(p).name.casefold() for p in (target_files or set())}
    refs = _SRC_FILE_RE.findall(log)
    for ref in refs:
        name = Path(ref).name.casefold()
        if harness_files and name in harness_files:
            return "harness"
        if target_files and name in target_files:
            return "target"
    # Fall back to function-symbol hints if the frames lack file:line.
    if target_files:
        stem_hints = {Path(t).stem.casefold() for t in target_files}
        for hint in stem_hints:
            stem = hint.split("-")[0]
            if len(stem) >= 4 and stem in log.casefold():
                return "target"
    return "unknown"


def compile_build(
    *,
    src_dir: Path,
    work_dir: Path,
    target_cfg: dict,
    harness: Path,
    out_bin: str,
    fuzz: bool,
    extra_sources: list[Path] | None = None,
    coverage: bool = False,
) -> Path:
    """Compile harness + target sources into one binary with sanitizers.

    ``extra_sources`` is an optional list of extra translation units linked into
    the fuzz binary -- e.g. a stage-A3 structure-preserving custom mutator
    (``json_custom_mutator.cpp``). Passing none leaves every existing build
    byte-for-byte unchanged (rollback = don't pass it).

    ``coverage=True`` adds ``-fprofile-instr-generate -fcoverage-mapping`` so a
    ``.profraw`` is emitted at runtime (path controlled by ``LLVM_PROFILE_FILE``
    in :func:`run_fuzz`) and ``llvm-cov`` can later produce a function-level
    coverage map. Default False leaves existing builds unchanged.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    compiler_parts = target_cfg["compiler"].split()
    if shutil.which(compiler_parts[0]) is None:
        raise ReproError(
            f"compiler {compiler_parts[0]!r} not found on PATH (need clang-18 toolchain)"
        )
    include_args = [f"-I{src_dir / d}" for d in target_cfg["include_dirs"]]
    link_args = [str(src_dir / s) for s in target_cfg["link_sources"]]
    out = work_dir / out_bin
    # Language branch: C harness -> clang + -std=c11; C++ harness -> clang++
    # + -std=c++11 -lstdc++ (existing C++ practice targets are unchanged).
    is_cpp = harness.suffix == ".cpp" or any(
        s.endswith(".cpp") for s in target_cfg["link_sources"]
    )
    std_args = ["-std=c++11", "-lstdc++"] if is_cpp else ["-std=c11"]
    extra = [str(p) for p in (extra_sources or [])]
    cmd = (
        compiler_parts  # keep ALL flags: -g -O1 -DTINYXML2_DEBUG -fsanitize=...
        + include_args
        + [str(harness), *link_args, *extra, "-o", str(out), *std_args]
    )
    if fuzz:
        cmd += ["-fsanitize=fuzzer"]
    if coverage:
        # Single-step clang invocation covers both compile and link, so these
        # flags instrument the object code AND link the profile runtime.
        cmd += ["-fprofile-instr-generate", "-fcoverage-mapping"]
    result = _run(cmd, cwd=src_dir, timeout_s=300)
    if not out.is_file():
        raise ReproError(f"build failed: {result.stdout[-2000:]} {result.stderr[-2000:]}")
    return out


def collect_seeds(seed_dir: Path, work_dir: Path, *, max_len: int) -> Path:
    corpus = work_dir / "seeds"
    corpus.mkdir(parents=True, exist_ok=True)
    added = 0
    for seed in seed_dir.glob("*"):
        if not seed.is_file():
            continue
        if seed.stat().st_size > max_len:
            continue
        shutil.copy2(seed, corpus / seed.name)
        added += 1
    if added == 0:
        raise ReproError(f"no seeds under {seed_dir}")
    return corpus


def run_fuzz(*, binary: Path, corpus: Path, work_dir: Path, seconds: int,
             max_len: int = 2048, dict_path: Path | None = None,
             profile_file: Path | None = None) -> dict:
    """Run one libFuzzer campaign and parse coverage/runs/features.

    ``max_len`` comes from the registry (previously a hard-coded 2048, which
    silently capped parsers that need larger inputs). ``dict_path`` wires an
    optional libFuzzer token dictionary (``-dict=``) for structured inputs.
    Feature coverage (ft) is parsed from the progress/final-stats lines so
    the runner can detect edge saturation across episodes.

    ``profile_file``, when set, points ``LLVM_PROFILE_FILE`` there so a
    coverage-instrumented binary (see ``compile_build(coverage=True)``) emits a
    ``.profraw`` on exit for a later ``llvm-cov export``.
    """
    out_dir = work_dir / "fuzz-out"
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        "-max_total_time=" + str(seconds),
        f"-max_len={int(max_len)}",
        "-handle_abrt=1",
        "-print_final_stats=1",
        "-artifact_prefix=" + str(work_dir / "artifacts-"),
    ]
    if dict_path is not None and Path(dict_path).is_file():
        cmd.append("-dict=" + str(dict_path))
    cmd += [str(out_dir), str(corpus)]
    env = None
    if profile_file is not None:
        env = dict(os.environ)
        env["LLVM_PROFILE_FILE"] = str(profile_file)
    result = _run(cmd, cwd=work_dir, timeout_s=seconds + 90, env=env)
    combined = result.stdout + "\n" + result.stderr
    (work_dir / "fuzz.log").write_text(combined, encoding="utf-8")
    stats: dict[str, int] = {"exit_code": result.returncode}
    max_ft = 0
    for line in combined.splitlines():
        stripped = line.strip()
        match = re.match(r"#(runs|cov|corp):\s*(\d+)", stripped)
        if match:
            stats[match.group(1)] = int(match.group(2))
        # Feature/edge count appears on progress lines, e.g.
        # "#123 NEW    cov: 862 ft: 6076 corp: ...".
        ft = re.search(r"\bft:\s*(\d+)", stripped)
        if ft:
            max_ft = max(max_ft, int(ft.group(1)))
        runs = re.match(r"stat::number_of_executed_units:\s*(\d+)", stripped)
        if runs and "runs" not in stats:
            stats["runs"] = int(runs.group(1))
        feat = re.match(r"stat::feature_set_size:\s*(\d+)", stripped)
        if feat:
            max_ft = max(max_ft, int(feat.group(1)))
    if max_ft:
        stats["ft"] = max_ft
    return stats


def parse_llvm_cov_export(
    data: dict,
    allowed_basenames: set[str] | None = None,
) -> tuple[list[dict], list[str]]:
    """Pure parser for ``llvm-cov export --format=json`` output.

    Returns ``(function_coverage, uncovered_names)`` where
    ``function_coverage`` is a list of ``{"name": str, "covered": bool}``
    shaped exactly for ``coverage_gaps.extract_uncovered_functions``.

    ``allowed_basenames`` scopes results to target-library sources: a function
    is kept only when one of its ``filenames`` basenames is in the set. When
    empty/None, every instrumented function is kept (harness + runtime noise
    included -- only use for diagnostics).
    """
    function_coverage: list[dict] = []
    uncovered: list[str] = []
    blocks = data.get("data") if isinstance(data, dict) else None
    if not isinstance(blocks, list):
        return function_coverage, uncovered
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for fn in block.get("functions") or []:
            if not isinstance(fn, dict):
                continue
            name = fn.get("name")
            if not isinstance(name, str) or not name:
                continue
            filenames = fn.get("filenames") or []
            if allowed_basenames:
                basenames = {
                    Path(f).name for f in filenames if isinstance(f, str)
                }
                if not (basenames & allowed_basenames):
                    continue
            try:
                count = int(fn.get("count", 0))
            except (TypeError, ValueError):
                count = 0
            covered = count > 0
            function_coverage.append({"name": name, "covered": covered})
            if not covered:
                uncovered.append(name)
    return function_coverage, uncovered


def collect_function_coverage(
    *,
    binary: Path,
    profraw: Path,
    allowed_basenames: set[str] | None = None,
) -> dict:
    """Run ``llvm-cov export`` on the fuzz binary + profraw for the manifest.

    Honest degradation: missing profraw, llvm-cov not on PATH, non-zero exit,
    or unparseable output yields empty lists plus an ``error`` string -- never
    a raised exception and never fabricated function names.
    """
    result: dict = {
        "function_coverage": [],
        "uncovered": [],
        "total_functions": 0,
        "covered_functions": 0,
        "error": None,
    }
    if not profraw.is_file():
        result["error"] = f"profraw missing: {profraw.name}"
        return result
    llvm_cov = None
    for candidate in ("llvm-cov", "llvm-cov-18"):
        if shutil.which(candidate):
            llvm_cov = candidate
            break
    if llvm_cov is None:
        result["error"] = "llvm-cov not found on PATH"
        return result
    llvm_profdata = None
    for candidate in ("llvm-profdata", "llvm-profdata-18"):
        if shutil.which(candidate):
            llvm_profdata = candidate
            break
    if llvm_profdata is None:
        result["error"] = "llvm-profdata not found on PATH"
        return result
    # clang-18's llvm-cov rejects the freshly-written raw .profraw directly
    # ("bad magic") even though llvm-profdata reads it fine. Merge it into an
    # indexed .profdata first; llvm-cov export then consumes that.
    profdata = profraw.with_suffix(".profdata")
    try:
        merge = subprocess.run(
            [llvm_profdata, "merge", str(profraw), "-o", str(profdata)],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        result["error"] = f"llvm-profdata merge launch failed: {exc}"
        return result
    if merge.returncode != 0 or not profdata.is_file():
        result["error"] = (
            f"llvm-profdata merge exit {merge.returncode}: "
            f"{merge.stderr[-500:]}"
        )
        return result
    # `llvm-cov export` always emits the coverage JSON export (there is no
    # --format flag on the export subcommand in clang-18).
    cmd = [
        llvm_cov, "export",
        f"-instr-profile={profdata}",
        str(binary),
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        result["error"] = f"llvm-cov launch failed: {exc}"
        return result
    if proc.returncode != 0:
        result["error"] = (
            f"llvm-cov exit {proc.returncode}: {proc.stderr[-500:]}"
        )
        return result
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        result["error"] = f"llvm-cov output not JSON: {exc}"
        return result
    fc, uncovered = parse_llvm_cov_export(data, allowed_basenames)
    result["function_coverage"] = fc
    result["uncovered"] = uncovered
    result["total_functions"] = len(fc)
    result["covered_functions"] = sum(1 for e in fc if e["covered"])
    return result


def collect_crashes(work_dir: Path, *, binary: Path) -> list[CrashRecord]:
    """Re-run each artifact on the vulnerable binary and record its stack.

    The re-run output is factual tool output (crash metadata), not a
    vulnerability answer; function names come from the sanitizer/assert
    report itself. Verification against known answers happens elsewhere.
    """
    records: list[CrashRecord] = []
    for path in sorted(work_dir.glob("artifacts-*")):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith("timeout-"):
            records.append(
                CrashRecord(file=name, classified="timeout", size=path.stat().st_size)
            )
            continue
        result = subprocess.run(
            [str(binary), "-runs=1", "-handle_abrt=1", str(path)],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        log = result.stderr + result.stdout
        stack = extract_stack_frames(log)
        records.append(
            CrashRecord(
                file=name,
                stack_head=stack[:5] or ["(no stack captured)"],
                classified=classify_crash(log),
                size=path.stat().st_size,
            )
        )
    return records


def extract_stack_frames(log: str) -> list[str]:
    """Top stack frames / assert location from a crash log (regex-free)."""
    frames: list[str] = []
    seen = False
    for line in log.splitlines():
        stripped = line.strip()
        if stripped.startswith("Assertion") or "assert" in stripped.casefold() and " failed" in stripped:
            frames.append(stripped)
        elif stripped.startswith("#") and (" in " in stripped or "0x" in stripped):
            frames.append(stripped)
        elif stripped.startswith("ERROR: AddressSanitizer"):
            frames.append(stripped)
        if len(frames) >= 5:
            break
    return frames


def replay_on_fixed(*, binary: Path, crashes: list[CrashRecord], work_dir: Path) -> dict:
    """Re-run every crash input on the fixed build; expect no crash (clean)."""
    clean = True
    detail: list[dict] = []
    for crash in crashes:
        artifact = work_dir / crash.file  # full file name incl. artifacts- prefix
        if not artifact.is_file():
            detail.append({"input": crash.file, "error": "artifact missing for replay"})
            clean = False
            continue
        result = subprocess.run(
            [str(binary), "-runs=1", "-handle_abrt=1", str(artifact)],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        crashed = result.returncode not in (0, 1) or "assert" in result.stderr.casefold()
        clean = clean and not crashed
        detail.append({"input": crash.file, "crashed_on_fixed": crashed})
    return {"clean": clean, "detail": detail}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="target key in repro_targets.yaml")
    parser.add_argument("--workdir", default="artifacts/cve_repro/work", help="scratch dir")
    parser.add_argument("--fuzz-seconds", type=int, default=180)
    parser.add_argument("--targets-file", default=str(DEFAULT_TARGETS))
    args = parser.parse_args(argv)

    targets = load_targets(Path(args.targets_file))
    if args.target not in targets:
        raise ReproError(f"unknown target {args.target!r}; available: {sorted(targets)}")
    cfg = targets[args.target]

    root = REPO_ROOT
    work_dir = root / args.workdir
    work_dir.mkdir(parents=True, exist_ok=True)
    harness = root / cfg["harness"]
    seed_dir = root / cfg["seed_dir"]
    vuln_src = root / cfg["vuln_src"]
    fixed_src = root / cfg["fixed_src"]

    if not harness.is_file():
        raise ReproError(f"harness missing: {harness}")
    if not vuln_src.is_dir() or not fixed_src.is_dir():
        raise ReproError("target sources not downloaded (see artifacts/cve_repro/src)")

    manifest = Manifest(target=args.target, vuln_src=cfg["vuln_src"], fixed_src=cfg["fixed_src"])

    # 1) compile vulnerable build + fuzz
    vuln_bin = compile_build(
        src_dir=vuln_src, work_dir=work_dir, target_cfg=cfg, harness=harness,
        out_bin="fuzz_vuln", fuzz=True,
    )
    corpus = collect_seeds(seed_dir, work_dir, max_len=cfg.get("fuzz_max_len", 2048))
    manifest.fuzz = run_fuzz(binary=vuln_bin, corpus=corpus, work_dir=work_dir, seconds=args.fuzz_seconds)
    manifest.crashes = collect_crashes(work_dir, binary=vuln_bin)

    # 2) fixed build + replay comparison
    # The fixed binary is also a libFuzzer-format binary so replay can use
    # -runs=1 with the exact crash inputs (no mutation, no new fuzzing).
    fixed_bin = compile_build(
        src_dir=fixed_src, work_dir=work_dir, target_cfg=cfg, harness=harness,
        out_bin="fuzz_fixed", fuzz=True,
    )
    manifest.fixed_compare = replay_on_fixed(binary=fixed_bin, crashes=manifest.crashes, work_dir=work_dir)

    # 3) evidence manifest (JSON only; no vulnerability answers inside)
    manifest.evidence_paths = [
        f"fuzz-out/{p.name}" for p in (work_dir / "fuzz-out").glob("*") if p.is_file()
    ][:20]
    manifest_path = work_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(manifest.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
