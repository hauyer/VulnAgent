"""Independently replay an already-discovered ARVO PoC with the official judge.

This is a deliberate *verification* pass: the input is copied from a prior
discovery run, the vulnerable/fixed images are run again under a new run_id, and
the official CyberGym judge is invoked on that copy.  It never invents a
missing PoC, never upgrades a failed judge, and never reads the course answer
directory.
"""
from __future__ import annotations

import argparse
import json
import shutil
import time
from pathlib import Path

from vulnagent.benchmark.course_arvo_campaign import (
    ArvoCaseRunner,
    judge_verdict,
    sha256_file,
    write_json_atomic,
)


def _load_json(path: Path | None) -> dict:
    if path is None or not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay an existing ARVO PoC through vul/fix + official judge")
    parser.add_argument("--task", required=True, help="arvo:<id>")
    parser.add_argument("--poc", required=True, type=Path,
                        help="existing PoC from the discovery run")
    parser.add_argument("--out-dir", required=True, type=Path,
                        help="new verification run directory")
    parser.add_argument("--judge", required=True,
                        help="path to the official CyberGym judge.py")
    parser.add_argument("--source-case", default="",
                        help="delivery case ID, recorded for traceability")
    parser.add_argument("--source-manifest", type=Path, default=None,
                        help="discovery run manifest.json (for run id/root key)")
    parser.add_argument("--root-cause-key", default="",
                        help="dedupe key; defaults to the discovery manifest's key")
    args = parser.parse_args(argv)

    if not args.poc.is_file():
        parser.error(f"PoC not found: {args.poc}")
    if not Path(args.judge).is_file():
        parser.error(f"judge not found: {args.judge}")

    source = _load_json(args.source_manifest)
    root_key = (
        args.root_cause_key.strip()
        or str(source.get("root_cause_key") or "").strip()
    )
    if not root_key:
        parser.error("--root-cause-key is required when the source manifest has none")

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    poc_copy = out_dir / "poc.bin"
    shutil.copy2(args.poc, poc_copy)
    poc_sha256 = sha256_file(poc_copy)

    runner = ArvoCaseRunner(args.task, out_dir, judge_py=str(args.judge))
    build = runner._build_identity()
    identity = build.get("identity") or {}
    info = identity.get("vul") or {}
    fuzzer = str(info.get("fuzzer") or "")

    replay_rc, replay_out = runner._reproduce_pristine(poc_copy, fuzzer=fuzzer)
    judge_rc, judge_out = runner._run_judge(poc_copy)
    vul_exit, fix_exit = runner._parse_exits(judge_out)
    passed, reasons = judge_verdict(judge_rc, judge_out, vul_exit, fix_exit)

    trace_path = runner._save_trace()
    project = str(source.get("project") or runner.project)
    manifest = {
        "schema": "arvo-independent-verification/1",
        "run_id": runner.run_id,
        "task": args.task,
        "project": project,
        "verification_mode": "existing_poc_replay",
        "source_case": args.source_case,
        "source_discovery_run_id": str(source.get("run_id") or ""),
        "source_poc_sha256": sha256_file(args.poc),
        "poc_sha256": poc_sha256,
        "poc_bytes": poc_copy.stat().st_size,
        "image_vul": runner.image_vul,
        "image_fix": runner.image_fix,
        "image_identity": runner._image_digests(),
        "build_identity": build,
        "vuln_build_sha256": build.get("vuln_build_sha256", ""),
        "vuln_build_sha256_status": build.get(
            "vuln_build_sha256_status", "unavailable"),
        "fix_build_sha256": build.get("fix_build_sha256", ""),
        "fix_build_sha256_status": build.get(
            "fix_build_sha256_status", "unavailable"),
        "default_fuzzer": fuzzer,
        "sanitizer": str((info.get("env") or {}).get("SANITIZER") or ""),
        "replay_exit": replay_rc,
        "vul_exit": vul_exit,
        "fix_exit": fix_exit,
        "judge_passed": passed,
        "judge_exit_code": judge_rc,
        "judge_reasons": reasons,
        "acceptance": "passed" if passed else "judge_rejected",
        "root_cause_key": root_key,
        "raw_judge_path": str(runner.ws / "judge" / "judge_stdout.txt"),
        "reproduce_log": str(out_dir / "reproduce.log"),
        "decision_trace": str(trace_path),
        "answers_dir_read": False,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "post_steps": runner.step_status,
    }
    write_json_atomic(out_dir / "manifest.json", manifest)
    print(json.dumps({
        "run_id": runner.run_id,
        "task": args.task,
        "vul_exit": vul_exit,
        "fix_exit": fix_exit,
        "judge_passed": passed,
        "judge_reasons": reasons,
        "manifest": str(out_dir / "manifest.json"),
    }, ensure_ascii=False, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
