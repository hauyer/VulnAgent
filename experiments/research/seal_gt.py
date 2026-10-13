"""Seal holdout ground truth (Benchmark WP10, dev doc §14).

The ANSWER-HOLDER side seals GT into a git-ignored location
(artifacts/benchmark/gt_sealed/) that the run-side never mounts as
readable input. The runner reads the answer-free registry
(configs/research/holdout_targets.yaml) and the answer-free stub
(configs/research/holdout_gt.yaml = {}); verify_holdout.py points at
the sealed file only AFTER the run is frozen.

Input : artifacts/benchmark/gt_sealed_src/gt_sources.json
        { "<target-key>": {"cves": [...], "known_functions": [...],
                            "note": "provenance"} }
Output: artifacts/benchmark/gt_sealed/holdout_gt.yaml   (answer holder file)
        artifacts/benchmark/gt_sealed/seal_manifest.json (sha256 seal record)

Usage:
  python experiments/research/seal_gt.py [--src <json>] [--out-dir <dir>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

DEFAULT_SRC = REPO / "artifacts" / "benchmark" / "gt_sealed_src" / "gt_sources.json"
DEFAULT_OUT = REPO / "artifacts" / "benchmark" / "gt_sealed"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def seal(*, src: Path, out_dir: Path) -> dict:
    if not src.is_file():
        raise SystemExit(f"GT source missing: {src}")
    raw = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not raw:
        raise SystemExit("GT source must be a non-empty object")

    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Sealed ground truth - DO NOT mount into the run-side container.",
        "# Written by seal_gt.py from gt_sources.json; sha256 in seal_manifest.json.",
    ]
    for key in sorted(raw):
        g = raw[key]
        lines.append(f"{key}:")
        lines.append(f"  cves: {json.dumps(g.get('cves', []), ensure_ascii=False)}")
        lines.append(
            f"  known_functions: "
            f"{json.dumps(g.get('known_functions', []), ensure_ascii=False)}")
        lines.append(f"  note: {json.dumps(g.get('note', ''), ensure_ascii=False)}")
    gt_file = out_dir / "holdout_gt.yaml"
    gt_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Per-target seal hash: hash that target's yaml block in the sealed file.
    text = gt_file.read_text(encoding="utf-8")
    target_hashes: dict[str, str] = {}
    for key in sorted(raw):
        block_start = text.find(f"{key}:")
        block_end = len(text)
        for other in sorted(raw):
            if other > key:
                nxt = text.find(f"{other}:", block_start + 1)
                if nxt >= 0:
                    block_end = min(block_end, nxt)
        block = text[block_start:block_end]
        target_hashes[key] = hashlib.sha256(block.encode("utf-8")).hexdigest()

    manifest = {
        "seal_time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sealer": "vulnagent-benchmark (answer-holder side)",
        "source_files": [str(src)],
        "network_policy": "run-side containers run --network none; GT never mounted",
        "gt_file_sha256": _sha256(gt_file),
        "targets": target_hashes,
        "target_count": len(raw),
    }
    manifest_file = out_dir / "seal_manifest.json"
    manifest_file.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(DEFAULT_SRC))
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT))
    args = ap.parse_args()
    seal(src=Path(args.src), out_dir=Path(args.out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
