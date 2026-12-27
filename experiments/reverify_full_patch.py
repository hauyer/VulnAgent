"""Zero-LLM T0-T4 + PatchStressTester v3 re-verification of one saved patch.

Reuses the production ``ContainerPatchValidator`` (which now restores the image
WORKDIR before compiling) plus a fresh ``WarmArvoContainer`` for the strict
stress gate.  No model is contacted and no ledger is touched.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
from vulnagent.verification.arvo_behavior_baseline import (
    candidate_files,
    freeze_suite,
    reader_for,
    select_clean_suite,
)
from vulnagent.verification.container_patch_validator import (
    ContainerPatchValidator,
)
from vulnagent.verification.patch_stress_tester import PatchStressTester


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--poc", required=True)
    parser.add_argument("--patch", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--crash-log", default="")
    parser.add_argument("--out", required=True)
    parser.add_argument("--task", default="reverify")
    parser.add_argument("--source", required=True)
    parser.add_argument("--max-variants", type=int, default=32)
    parser.add_argument("--run-timeout", type=float, default=180.0)
    args = parser.parse_args(argv)

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    patch_text = Path(args.patch).read_text(encoding="utf-8")
    candidates = candidate_files(Path(args.corpus), limit=60)
    suite = select_clean_suite(
        image=args.image, fuzzer=args.fuzzer, candidates=candidates,
        suite_dir=out / "baseline-suite", max_samples=3, min_samples=2)
    if suite is None:
        raise SystemExit("no clean legal suite for re-verification")
    receipts_root = out / "receipts"
    commitment = freeze_suite(
        root=receipts_root, task_id=args.task,
        candidate_id=args.task, suite=suite)
    reader = reader_for(receipts_root)

    validator = ContainerPatchValidator(behavior_reader=reader)
    outcome = validator.validate(
        image=args.image, fuzzer=args.fuzzer, poc=Path(args.poc),
        corpus_dir=Path(args.corpus), patch_text=patch_text,
        out_dir=out / "validator", project=args.project,
        candidate_id=args.task, task_id=args.task)
    certificate = dict(outcome.certificate or {})

    stress_payload: dict[str, object] = {}
    with WarmArvoContainer(
        image=args.image, project=args.project, fuzzer=args.fuzzer,
        source_root=Path(args.source).resolve(), work_dir=out / "warm-ws",
        corpus_dir=suite.root, overlay_build=True,
    ) as warm:
        warm.snapshot_src()
        tester = PatchStressTester(
            warm, poc_path=Path(args.poc).resolve(),
            work_dir=out / "stress-work",
            max_variants=args.max_variants,
            run_timeout=args.run_timeout,
            crash_log=(
                Path(args.crash_log).read_text(encoding="utf-8", errors="replace")
                if args.crash_log else ""),
        )
        result = tester.run(patch_text, apply_patch=True)
        stress_payload = result.as_dict()

    summary = {
        "compile_rc_ok": certificate.get("compile_rc_ok"),
        "build_identity_changed": certificate.get("build_identity_changed"),
        "receipt_build_match": certificate.get("receipt_build_match"),
        "driver_mode": certificate.get("driver_mode"),
        "coverage_gate_mode": certificate.get("coverage_gate_mode"),
        "poc_exit_code_after": certificate.get("poc_exit_code_after"),
        "leak_check_status": certificate.get("leak_check_status"),
        "variants_crashed": stress_payload.get("variants_crashed"),
        "variants_total": stress_payload.get("variants_total"),
        "stress_status": stress_payload.get("status"),
        "verified": bool(outcome.verified),
        "strict_verified": bool(outcome.verified and stress_payload.get("status") in {
            "clean", "clean_with_preexisting_note"}),
        "validator_out": str(out / "validator" / "patch_certificate.json"),
        "stress_out": str(out / "stress_v3.json"),
    }
    (out / "stress_v3.json").write_text(
        json.dumps(stress_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "reverify_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())