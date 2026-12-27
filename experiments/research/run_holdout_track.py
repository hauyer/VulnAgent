"""Run-side holdout discovery track (M3, plan sections 8.5 + 10).

For a registered holdout target: compile (sanitizer build) -> seed ->
fuzz within a fixed wall-clock budget -> collect crashes -> stack-hash
unique crash grouping -> honest report.

ISOLATION CONTRACT (enforced by leak_audit.py):
  * This script NEVER reads or emits vulnerability answers: no CVE ids,
    no "expected function", no trigger shape, no "is this a known bug"
    judgement. Everything below "we found N unique crash stacks of class X
    under M fuzz execs" is the answer-holder side's job (verify_holdout.py,
    run only AFTER unfreezing).
  * Fixed-build comparison and novelty checks are deliberately NOT here:
    they happen after the holdout set is unfrozen.

The libFuzzer track doubles as the B0 baseline (plan section 10.2 allows
"afl++/libFuzzer bare run + ASan, same CPU time").
"""

from __future__ import annotations

import argparse
import hashlib
import json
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
DEFAULT_TARGETS = REPO_ROOT / "configs" / "research" / "holdout_targets.yaml"

# Reuse the hardened building blocks from the M2-7 practice track (same
# isolation posture: they carry no answers).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_cve_repro as base  # noqa: E402

# The answer-free format token dictionary / seed generator lives in the
# package; add src to the path so this script also works inside the
# research-base container (where it is invoked as a plain file).
sys.path.insert(0, str(REPO_ROOT / "src"))

_ADDR = re.compile(r"0x[0-9a-fA-F]+")
_OFFSET = re.compile(r"\+0x[0-9a-fA-F]+")


class HoldoutError(RuntimeError):
    """Holdout track step failed."""


def load_holdout_targets(path: Path = DEFAULT_TARGETS) -> dict:
    if not path.is_file():
        raise HoldoutError(f"holdout registry missing: {path}")
    if yaml is None:
        raise HoldoutError("PyYAML not installed in execution image")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not raw:
        raise HoldoutError(f"no targets in {path}")
    return raw


@dataclass(slots=True)
class CrashRecord:
    file: str
    stack_head: list[str] = field(default_factory=list)
    classified: str = "unknown"
    origin: str = "unknown"  # harness | target | unknown
    size: int = 0
    stack_hash: str = ""


def normalize_frame(frame: str) -> str:
    """Normalize one stack frame for hashing: strip addresses/offsets."""
    frame = _ADDR.sub("ADDR", frame)
    frame = _OFFSET.sub("+OFF", frame)
    return " ".join(frame.split()).strip()


def stack_hash(stack_head: list[str]) -> str:
    """unique_crashes key: fault class + first 5 normalized frames."""
    key = "\n".join(normalize_frame(f) for f in stack_head[:5])
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def collect_crashes(
    work_dir: Path,
    *,
    binary: Path,
    harness_files: set[str] | None = None,
    target_files: set[str] | None = None,
) -> list[CrashRecord]:
    """Re-run each artifact on the fuzz binary and record stack + hash.

    Each crash is classified twice: a sanitizer/fault class (``classified``)
    and an *origin* (harness vs target). Harness self-crashes (the harness
    itself is buggy — a false crash) are kept as records but reported
    separately so they never inflate the target's unique-crash count.
    """
    records: list[CrashRecord] = []
    for path in sorted(work_dir.glob("artifacts-*")):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith("timeout-"):
            records.append(
                CrashRecord(
                    file=name, classified="timeout", origin="unknown",
                    size=path.stat().st_size,
                    stack_hash=stack_hash(["<timeout>"]),
                )
            )
            continue
        result = subprocess.run(
            [str(binary), "-runs=1", "-handle_abrt=1", str(path)],
            cwd=str(work_dir), capture_output=True, text=True, timeout=30,
        )
        log = result.stderr + result.stdout
        stack = base.extract_stack_frames(log)
        cls = base.classify_crash(log)
        origin = base.crash_origin(
            log, harness_files=harness_files, target_files=target_files
        )
        records.append(
            CrashRecord(
                file=name, stack_head=stack or ["(no stack captured)"],
                classified=cls, origin=origin, size=path.stat().st_size,
                stack_hash=stack_hash(stack or ["(no stack)"]),
            )
        )
    return records


def _dict_kind(target_key: str) -> str:
    """Derive the input format (for token dictionary) from target key."""
    key = target_key.casefold()
    if "yaml" in key:
        return "yaml"
    if "pugixml" in key or "xml" in key:
        return "xml"
    if "miniz" in key or "zip" in key:
        return "zip"
    return "json"


def run_track(*, target_key: str, cfg: dict, work_dir: Path, seconds: int,
              extra_seeds: list[Path] | None = None,
              extra_dict: Path | None = None) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    src_dir = REPO_ROOT / "artifacts" / "cve_repro" / "src" / target_key
    if not src_dir.is_dir():
        raise HoldoutError(
            f"target sources missing at {src_dir} (download per holdout registry)"
        )
    harness = REPO_ROOT / cfg["harness"]
    seed_dir = REPO_ROOT / cfg["seed_dir"]
    if not harness.is_file():
        raise HoldoutError(f"harness missing: {harness}")

    # Origin-classification inputs (answer-free): harness basename vs the
    # target's own linked source basenames, so harness self-crashes can be
    # separated from target faults.
    harness_files = {Path(cfg["harness"]).name}
    target_files = {Path(s).name for s in cfg.get("link_sources", [])}

    # Stage-A3 custom mutator (optional, rollback = omit the field in the
    # registry). When a target registers a ``mutator:`` source, link it into the
    # fuzz binary so libFuzzer uses structure-preserving JSON mutations.
    # A .cpp custom mutator can only be linked into a C++ build (harness .cpp,
    # clang++ driver). C targets (.c harness, clang driver) cannot one-shot
    # compile C sources under clang++, so the mutator is skipped there until a
    # two-stage .o link exists -- this round's LLM seed loop does not depend on
    # the structure mutator.
    extra_sources: list[Path] = []
    mutator_cfg = cfg.get("mutator")
    if mutator_cfg and harness.suffix == ".cpp":
        mutator_path = REPO_ROOT / mutator_cfg
        if not mutator_path.is_file():
            raise HoldoutError(f"mutator source missing: {mutator_path}")
        extra_sources.append(mutator_path)
    elif mutator_cfg:
        print(f"[holdout] note: skipping .cpp mutator for C harness "
              f"{harness.name} (mutator needs C++ build)", file=sys.stderr)

    binary = base.compile_build(
        src_dir=src_dir, work_dir=work_dir, target_cfg=cfg, harness=harness,
        out_bin="fuzz_target", fuzz=True, extra_sources=extra_sources,
        coverage=True,
    )
    # llvm-cov function-level coverage: the instrumented binary writes its raw
    # profile here on exit; llvm-cov export below turns it into a per-function
    # map consumed by coverage_gaps.extract_uncovered_functions.
    profraw = work_dir / "fuzz.profraw"
    corpus = base.collect_seeds(seed_dir, work_dir, max_len=cfg["fuzz_max_len"])
    # Extra (hypothesis-guided) seeds are merged into the corpus; the
    # track label stays truthful about what was fed in.
    extra_used: list[str] = []
    for extra in extra_seeds or []:
        for seed in extra.glob("*"):
            if not seed.is_file():
                continue
            if seed.stat().st_size > cfg["fuzz_max_len"]:
                continue
            shutil.copy2(seed, corpus / f"guided-{seed.name}")
            extra_used.append(seed.name)

    # A generic format token dictionary (answer-free) improves structured
    # input coverage. Prefer a host-supplied dict; otherwise build one.
    dict_path = extra_dict
    if dict_path is None:
        from vulnagent.research.guided_seeds import write_dictionary

        dict_path = write_dictionary(
            work_dir=work_dir, kind=_dict_kind(target_key),
            cwe_id=None, label="holdout_tokens",
        )

    fuzz_stats = base.run_fuzz(
        binary=binary, corpus=corpus, work_dir=work_dir, seconds=seconds,
        max_len=cfg.get("fuzz_max_len", 2048), dict_path=dict_path,
        profile_file=profraw,
    )
    # Function-level coverage from llvm-cov. Any failure degrades to empty
    # lists + an error string in the manifest (never fabricated names).
    coverage_block = base.collect_function_coverage(
        binary=binary, profraw=profraw, allowed_basenames=target_files,
    )
    crashes = collect_crashes(
        work_dir, binary=binary,
        harness_files=harness_files, target_files=target_files,
    )

    # Group by normalized stack, but keep harness self-crashes (false
    # crashes) out of the target's unique-crash count.
    groups: dict[str, list[CrashRecord]] = {}
    harness_self = 0
    for c in crashes:
        if c.origin == "harness" and c.classified != "timeout":
            harness_self += 1
            continue
        groups.setdefault(c.stack_hash, []).append(c)
    unique = []
    for h, members in sorted(groups.items()):
        head = next(c.stack_head[:3] for c in members)
        origins = sorted({c.origin for c in members})
        unique.append({
            "stack_hash": h,
            "class": members[0].classified,
            "origin": origins[0] if len(origins) == 1 else "mixed",
            "count": len(members),
            "files": [c.file for c in members],
            # First 3 normalized frames of the first crash: factual tool
            # output, needed later by the answer-holder side to grade
            # known/novel against the sealed GT. Not an answer itself.
            "stack_head": head,
        })

    report = {
        "target": target_key,
        "version": cfg.get("version"),
        "track": "libfuzzer+asan+ubsan"
                + (f"+guided[{len(extra_used)}]" if extra_used else ""),
        "budget_seconds": seconds,
        "fuzz": fuzz_stats,
        "function_coverage": coverage_block["function_coverage"],
        "llvm_cov": {
            "uncovered": coverage_block["uncovered"],
            "total_functions": coverage_block["total_functions"],
            "covered_functions": coverage_block["covered_functions"],
            "error": coverage_block["error"],
        },
        "crash_artifacts": len(crashes),
        "harness_self_crashes": harness_self,
        "unique_crashes": len(unique),
        "unique_groups": unique,
        "guided_seeds": extra_used,
        "dictionary": str(Path(dict_path).name) if dict_path else None,
        "honest_note": (
            "no-answer run: N unique target crash stacks found; harness "
            "self-crashes are reported separately and excluded; whether any "
            "target crash is a known or novel defect is determined ONLY "
            "after unfreezing (verify_holdout.py), never here"
        ),
    }
    manifest_path = work_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True,
                        help="target key in holdout_targets.yaml")
    parser.add_argument("--workdir", default="artifacts/holdout/work",
                        help="scratch dir (git-ignored)")
    parser.add_argument("--seconds", type=int, default=180,
                        help="wall-clock fuzz budget per target (time-box, sec 10.1.5)")
    parser.add_argument("--extra-seeds", action="append", default=None,
                        help="extra corpus dir(s) merged into the seed corpus "
                             "(hypothesis-guided seeds from the full track)")
    parser.add_argument("--targets-file", default=str(DEFAULT_TARGETS))
    args = parser.parse_args(argv)

    targets = load_holdout_targets(Path(args.targets_file))
    if args.target not in targets:
        raise HoldoutError(
            f"unknown target {args.target!r}; available: {sorted(targets)}"
        )
    cfg = targets[args.target]
    extra = [Path(p) for p in (args.extra_seeds or [])]
    run_track(
        target_key=args.target, cfg=cfg,
        work_dir=REPO_ROOT / args.workdir / args.target,
        seconds=args.seconds,
        extra_seeds=extra,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
