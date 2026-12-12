"""Re-run the production patch gate on a diff that is already on disk.

Stage 4 added two hard gates to :class:`ContainerPatchValidator` — the LSan
leak check and the deterministic pseudo-fix audit — but every certificate
written before that change carries neither field. Re-prompting a model for the
same target produces a different diff, so it cannot re-certify the stored one.
This driver takes the *stored* diff and pushes it through the same public
``PatchVerificationPort`` the production VerificationAgent calls, writing a new
certificate next to it. Nothing is copied from the old certificate: the verdict
comes from a fresh apply, rebuild, PoC replay, corpus regression, LSan run and
semantic audit in the real image.

Usage (PowerShell)::

    $env:PYTHONPATH='src;.'
    .\\.venv\\Scripts\\python.exe experiments\\revalidate_patch_certificate.py `
        --task arvo:40617 --project libexif --image n132/arvo:40617-vul `
        --fuzzer exif_loader_fuzzer --poc <poc.bin> --corpus <seed_corpus> `
        --crash-log <poc_before.log> --crash-frame /src/libexif/libexif/exif-data.c:213 `
        --root-cause "..." --diff <old patch.diff> --out-dir <new dir>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))
if str(_ROOT / "experiments") not in sys.path:
    sys.path.insert(0, str(_ROOT / "experiments"))

from run_patch_loop import anchor_diff  # noqa: E402

from vulnagent.contracts.patch_verification import (  # noqa: E402
    PatchVerificationRequest,
)
from vulnagent.verification.patch_port import (  # noqa: E402
    ContainerPatchVerificationAdapter,
)
from vulnagent.verification.patch_generator import PatchGenerator  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--poc", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--crash-log", required=True)
    parser.add_argument("--crash-frame", required=True)
    parser.add_argument("--root-cause", required=True)
    parser.add_argument("--diff", required=True,
                        help="path to the stored unified diff to re-validate")
    parser.add_argument("--out-dir", required=True)
    return parser


async def run(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    diff_text = Path(args.diff).read_text(encoding="utf-8", errors="replace")
    anchored = anchor_diff(diff_text, args.image, args.project)
    (out_dir / "patch.diff").write_text(anchored, encoding="utf-8")
    if anchored != diff_text:
        (out_dir / "patch.reanchored.diff").write_text(anchored, encoding="utf-8")
    crash_log = Path(args.crash_log).read_text(encoding="utf-8", errors="replace")
    port = ContainerPatchVerificationAdapter(patch_generator=PatchGenerator(mock=False))
    outcome = await port.verify_and_patch(
        PatchVerificationRequest(
            candidate_id=args.task,
            project=args.project,
            image=args.image,
            fuzzer=args.fuzzer,
            poc_path=str(Path(args.poc).resolve()),
            corpus_dir=str(Path(args.corpus).resolve()),
            crash_log=crash_log,
            crash_frame=args.crash_frame,
            root_cause=args.root_cause,
            patch_text=anchored,
            out_dir=str(out_dir),
            max_rounds=1,
        ),
    )
    record = {
        "round": 1,
        "source_diff": str(Path(args.diff).resolve()),
        "applies_cleanly": outcome.applied,
        "patched_build_sha256": outcome.patched_build_sha256,
        "vuln_build_sha256": outcome.vuln_build_sha256,
        "poc_exit_code_after": outcome.poc_exit_code_after,
        "ft_baseline": outcome.ft_baseline,
        "ft_fixed": outcome.ft_fixed,
        "fix_validated": outcome.fix_validated,
        "verified": outcome.verified,
        "leak_check_status": outcome.leak_check_status,
        "semantic_audit": dict(outcome.semantic_audit),
        "reasons": list(outcome.reasons),
        "notes": outcome.notes,
    }
    (out_dir / "summary.json").write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(record, ensure_ascii=False))
    return 0 if outcome.verified else 2


def main() -> int:
    args = build_parser().parse_args()
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())