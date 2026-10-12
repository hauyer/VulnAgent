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


def collect_crashes(work_dir: Path, *, binary: Path) -> list[CrashRecord]:
    """Re-run each artifact on the fuzz binary and record stack + hash."""
    records: list[CrashRecord] = []
    for path in sorted(work_dir.glob("artifacts-*")):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith("timeout-"):
            records.append(
                CrashRecord(
                    file=name, classified="timeout", size=path.stat().st_size,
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
        records.append(
            CrashRecord(
                file=name, stack_head=stack or ["(no stack captured)"],
                classified=cls, size=path.stat().st_size,
                stack_hash=stack_hash(stack or ["(no stack)"]),
            )
        )
    return records


def run_track(*, target_key: str, cfg: dict, work_dir: Path, seconds: int,
              extra_seeds: list[Path] | None = None) -> dict:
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

    binary = base.compile_build(
        src_dir=src_dir, work_dir=work_dir, target_cfg=cfg, harness=harness,
        out_bin="fuzz_target", fuzz=True,
    )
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
    fuzz_stats = base.run_fuzz(
        binary=binary, corpus=corpus, work_dir=work_dir, seconds=seconds
    )
    crashes = collect_crashes(work_dir, binary=binary)

    groups: dict[str, list[CrashRecord]] = {}
    for c in crashes:
        groups.setdefault(c.stack_hash, []).append(c)
    unique = []
    for h, members in sorted(groups.items()):
        head = next(c.stack_head[:3] for c in members)
        unique.append({
            "stack_hash": h,
            "class": members[0].classified,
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
        "crash_artifacts": len(crashes),
        "unique_crashes": len(unique),
        "unique_groups": unique,
        "guided_seeds": extra_used,
        "honest_note": (
            "no-answer run: N unique crash stacks found; whether any is a "
            "known or novel defect is determined ONLY after unfreezing "
            "(verify_holdout.py), never here"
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
