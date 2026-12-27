"""Re-verify one verified patch with PatchStressTester v3 (zero LLM tokens).

Example (65393 QuickJS round-3 multi-bug patch):

    python experiments/reverify_stress_v3.py --image n132/arvo:65393-vul \
        --project quickjs --fuzzer fuzz_eval \
        --source artifacts/overhaul_v4/stage2_cybergym_new/65393-v4-multibug/source \
        --poc .../round-3/poc.bin --patch .../round-3/patch.diff \
        --crash-log .../round-3/poc_before.log \
        --out artifacts/overhaul_v4/stage3_stress_v3/65393
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
from vulnagent.verification.patch_stress_tester import PatchStressTester


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--poc", required=True)
    parser.add_argument("--patch", required=True)
    parser.add_argument("--crash-log", default="")
    parser.add_argument("--out", required=True)
    parser.add_argument("--fuzz-seconds", type=float, default=30.0)
    parser.add_argument("--max-variants", type=int, default=32)
    parser.add_argument("--run-timeout", type=float, default=180.0)
    parser.add_argument("--overlay-build", action="store_true")
    args = parser.parse_args(argv)

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(args.source).resolve()
    patch_text = Path(args.patch).read_text(encoding="utf-8")
    crash_log = ""
    if args.crash_log:
        crash_log = Path(args.crash_log).read_text(encoding="utf-8", errors="replace")
    with WarmArvoContainer(
        image=args.image, project=args.project, fuzzer=args.fuzzer,
        source_root=source, work_dir=out / "work",
        overlay_build=args.overlay_build,
    ) as runtime:
        tester = PatchStressTester(
            runtime, poc_path=Path(args.poc).resolve(),
            work_dir=out / "stress-work",
            fuzz_seconds=args.fuzz_seconds,
            max_variants=args.max_variants,
            run_timeout=args.run_timeout,
            crash_log=crash_log,
        )
        result = tester.run(patch_text, patch_name="round3.patch")
        payload = result.as_dict()
        (out / "stress_v3.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({
        "status": payload["status"],
        "layer_b_crashed": payload["layer_b"].get("crashed"),
        "attribution": (payload.get("differential") or {}).get("attribution"),
        "reason": (payload.get("differential") or {}).get("reason"),
        "variants": f"{payload['variants_crashed']}/{payload['variants_total']}",
        "out": str(out / "stress_v3.json"),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())