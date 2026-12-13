"""Real-container T0-T4 acceptance for one patch + behavior receipt.

This is the executable entry behind the 42123/40617 acceptance certificates:
it applies the patch inside the ARVO image, rebuilds, replays the PoC, runs the
legal regression corpus, and--when ``--behavior-tree`` is supplied--opens the
pre-registered T0-T3 receipt with the read-only T4 reader before the validator
may mark the fix verified.

Example::

    python experiments/run_t0_t4_container_acceptance.py \
      --image n132/arvo:42123-vul --fuzzer fuzz_gltf --project tinygltf \
      --poc artifacts/.../poc.bin --corpus artifacts/.../corpus \
      --patch _external/arvo_patch_42123/tinygltf_fix.patch \
      --candidate arvo-42123 --task t0t4-real-42123 \
      --behavior-tree artifacts/experiments/behavior_42123_real_20261213/tree \
      --producer vulnagent-container-producer \
      --out artifacts/experiments/t0t4_script_42123
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnagent.verification.behavior_receipts import (  # noqa: E402
    ReadOnlyBehaviorReceipts,
)
from vulnagent.verification.container_patch_validator import (  # noqa: E402
    ContainerPatchValidator,
)


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--poc", required=True, type=Path)
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--patch", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--candidate", default="patch")
    parser.add_argument("--task", default="")
    parser.add_argument("--behavior-tree", type=Path, default=None)
    parser.add_argument("--producer", action="append", default=[])
    parser.add_argument("--require-observation-bundle", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse(sys.argv[1:] if argv is None else argv)
    behavior = None
    if args.behavior_tree is not None:
        if not args.producer:
            raise SystemExit("--behavior-tree requires at least one --producer")
        behavior = ReadOnlyBehaviorReceipts(
            args.behavior_tree, policy_producer_ids=tuple(args.producer))
    validator = ContainerPatchValidator(
        behavior_reader=behavior,
        require_observation_bundle=bool(args.require_observation_bundle),
    )
    outcome = validator.validate(
        image=args.image,
        fuzzer=args.fuzzer,
        poc=args.poc,
        corpus_dir=args.corpus,
        patch_text=args.patch.read_text(encoding="utf-8"),
        out_dir=args.out,
        project=args.project,
        candidate_id=args.candidate,
        task_id=args.task,
    )
    cert = outcome.certificate
    behavior_block = cert.get("behavior_regression") or {}
    behavior_status = (
        behavior_block.get("status")
        or (behavior_block.get("acceptance") or {}).get("status")
    )
    summary = {
        "image": args.image,
        "fuzzer": args.fuzzer,
        "project": args.project,
        "candidate_id": args.candidate,
        "task_id": args.task,
        "verified": bool(cert.get("verified")),
        "fix_validated": bool(cert.get("fix_validated")),
        "applies_cleanly": outcome.applies_cleanly,
        "patched_build_sha256": cert.get("patched_build_sha256"),
        "behavior_status": behavior_status,
        "certificate": str((args.out / "patch_certificate.json").resolve()),
        "notes": outcome.notes,
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "run_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8", newline="\n",
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
