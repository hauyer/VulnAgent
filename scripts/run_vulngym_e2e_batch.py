"""Repeatable end-to-end VulnGym batch: per-entry isolated job directories.

For every sampled entry the batch runs the same default configuration and
records one row with stage timings and the first stage that stopped the job:

    localization -> harness -> judge -> environment

- localization: ``python -m vulnagent.benchmark.course_vulngym_batch`` for the
  entry's advisory (default config; no per-entry tuning).
- harness: the official 01-vulngym dynamic oracle is only wired for the course
  task that ships a target image.  A job without ``dynamic_task_dir`` is
  recorded as ``harness`` (NOT RUN), never as a pass.
- judge: official ``vendor/VulnGym/examples/evaluate.py`` scoped to the
  advisory (same denominator narrowing the official judge performs).
- environment: missing module/Docker/network/timeout.

The script never reads ``benchmark/answers/``, never edits defaults, and only
touches Docker when ``--execute`` is given *and* a job declares a harness.

Usage:
    # plan only (no subprocess, no Docker)
    python scripts/run_vulngym_e2e_batch.py --sample <sample.json>

    # real run (waits for Docker confirmation)
    python scripts/run_vulngym_e2e_batch.py --sample <sample.json> --execute
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SAMPLE = ROOT / "artifacts" / "vulngym_e2e_2026-11-27" / "sample.json"
DEFAULT_CACHE = (ROOT / "artifacts" / "course_exam" /
                  "2026-11-14-vulngym-big20" / "source_cache")
VENDOR = ROOT / "vendor" / "VulnGym"

ENV_HINTS = ("connection", "timeout", "timed out", "401", "403", "unauthorized",
             "api key", "modulenotfounderror", "importerror", "no such file",
             "docker", "network", "proxy")


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _find_findings(out_dir: Path) -> Path | None:
    for candidate in (out_dir / "findings.jsonl",
                      out_dir / "export" / "findings.jsonl"):
        if candidate.is_file():
            return candidate
    return None


def _scoped_entries(report_id: str, path: Path) -> int:
    """Write only this advisory's ground-truth rows (judge.py does the same)."""

    source = VENDOR / "data" / "entries.jsonl"
    count = 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with source.open(encoding="utf-8") as fin, path.open("w", encoding="utf-8") as fout:
        for line in fin:
            if not line.strip():
                continue
            if json.loads(line).get("report_id") == report_id:
                fout.write(line if line.endswith("\n") else line + "\n")
                count += 1
    return count


def _run(cmd: list[str], cwd: Path, timeout: float, log_dir: Path,
         stem: str) -> dict:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
        rc, stdout, stderr, timed_out = (
            completed.returncode, completed.stdout, completed.stderr, False)
    except subprocess.TimeoutExpired as exc:
        rc, stdout, stderr, timed_out = None, exc.stdout or "", exc.stderr or "", True
    except OSError as exc:
        rc, stdout, stderr, timed_out = None, "", str(exc), False
    elapsed = round(time.perf_counter() - started, 2)
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / f"{stem}.stdout.txt").write_text(stdout, encoding="utf-8")
    (log_dir / f"{stem}.stderr.txt").write_text(stderr, encoding="utf-8")
    return {"cmd": cmd, "rc": rc, "elapsed_s": elapsed, "timed_out": timed_out,
            "stdout_path": str(log_dir / f"{stem}.stdout.txt"),
            "stderr_path": str(log_dir / f"{stem}.stderr.txt")}


def _env_like(result: dict) -> bool:
    text = ""
    for key in ("stderr_path", "stdout_path"):
        path = Path(result.get(key) or "")
        if path.is_file():
            text += path.read_text(encoding="utf-8", errors="replace").lower()
    return result.get("timed_out") or result.get("rc") is None or any(
        hint in text for hint in ENV_HINTS)


def _parse_dynamic(stdout_path: str | None) -> dict:
    if not stdout_path:
        return {}
    text = Path(stdout_path).read_text(encoding="utf-8", errors="replace")
    dynamic = ("CONFIRMED" if "dynamic oracle : CONFIRMED" in text else
               "NOT RUN" if "dynamic oracle : NOT RUN" in text else "FAILED")
    recall = None
    for line in text.splitlines():
        if line.startswith("advisory recall:"):
            try:
                recall = float(line.split(":", 1)[1].strip().rstrip("%"))
            except ValueError:
                recall = None
    return {"dynamic_oracle": dynamic, "advisory_recall_percent": recall}


def _run_job(job: dict, run_root: Path, args: argparse.Namespace) -> dict:
    job_dir = run_root / "jobs" / job["entry_id"]
    job_dir.mkdir(parents=True, exist_ok=True)
    _write_json(job_dir / "job.json", {"sample": args.sample.name, **job})
    row = {
        "entry_id": job["entry_id"], "report_id": job["report_id"],
        "stratum": job["stratum"], "sub": job.get("sub"),
        "job_dir": str(job_dir), "started_at": _now(),
        "stages": {}, "findings": None, "advisory_recall": None,
        "entry_recall": None, "dynamic_oracle": "NOT RUN",
        "stop_stage": None, "passed": False,
    }
    t0 = time.perf_counter()

    # ---- stage 1: localization (default config, advisory scope) ----
    localize_out = job_dir / "localize"
    cmd = [
        sys.executable, "-m", "vulnagent.benchmark.course_vulngym_batch",
        "--vendor", str(args.vendor), "--out", str(localize_out),
        "--only-reports", job["report_id"],
        "--offline-cache", str(args.offline_cache),
        "--case-history-root", str(run_root / "history"),
    ]
    loc = _run(cmd, ROOT, args.job_timeout, job_dir / "logs", "localize")
    row["stages"]["localization"] = {"rc": loc["rc"],
                                     "elapsed_s": loc["elapsed_s"],
                                     "timed_out": loc["timed_out"]}
    findings = _find_findings(localize_out) if loc["rc"] == 0 else None
    row["findings"] = _count_lines(findings) if findings else 0
    if loc["rc"] != 0 or findings is None or row["findings"] == 0:
        row["stop_stage"] = "environment" if _env_like(loc) else "localization"
        row["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return row

    # ---- stage 2/3: official scoring scoped to the advisory ----
    score_dir = job_dir / "scoring"
    scoped = score_dir / f"entries.{job['report_id']}.jsonl"
    if _scoped_entries(job["report_id"], scoped) == 0:
        row["stop_stage"] = "scoring"
        row["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return row
    report_json = score_dir / "report.json"
    score = _run([
        sys.executable, str(VENDOR / "examples" / "evaluate.py"), str(findings),
        "--entries", str(scoped), "--json-out", str(report_json), "-v",
    ], ROOT, args.job_timeout, score_dir, "evaluate")
    row["stages"]["scoring"] = {"rc": score["rc"],
                                "elapsed_s": score["elapsed_s"],
                                "timed_out": score["timed_out"]}
    if score["rc"] != 0 or not report_json.is_file():
        row["stop_stage"] = "environment" if _env_like(score) else "scoring"
        row["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return row
    report = json.loads(report_json.read_text(encoding="utf-8"))
    recall = report["recall"]
    row["advisory_recall"] = recall["advisory_level"]["value"]
    row["entry_recall"] = recall["entry_level"]["value"]
    row["scoring_detail"] = {
        "advisory_numerator": recall["advisory_level"]["numerator"],
        "advisory_denominator": recall["advisory_level"]["denominator"],
        "entry_numerator": recall["entry_level"]["numerator"],
        "entry_denominator": recall["entry_level"]["denominator"],
    }

    # ---- stage 4: harness / dynamic oracle ----
    task_dir = job.get("dynamic_task_dir")
    if not task_dir:
        row["stop_stage"] = "harness"
        row["harness"] = "missing: 官方 01-vulngym 动态 oracle 只绑定课程 nltk 任务，本地无该条目靶机"
        row["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return row
    if shutil.which("docker") is None:
        row["stop_stage"] = "environment"
        row["harness"] = "docker_not_on_path"
        row["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return row

    t_dyn = time.perf_counter()
    judge = _run([
        sys.executable, "-m", "vulnagent.benchmark.official_judge_runner",
        "--task", task_dir, "--output", str(findings),
        "--out", str(job_dir / "official_judge"),
    ], ROOT, args.judge_timeout, job_dir / "logs", "judge")
    parsed = _parse_dynamic(judge["stdout_path"])
    row["stages"]["dynamic"] = {"rc": judge["rc"],
                                "elapsed_s": round(time.perf_counter() - t_dyn, 2),
                                "timed_out": judge["timed_out"], **parsed}
    row["dynamic_oracle"] = parsed.get("dynamic_oracle", "FAILED")
    row["passed"] = (row["dynamic_oracle"] == "CONFIRMED"
                     and (row["advisory_recall"] or 0) > 0)
    row["stop_stage"] = "pass" if row["passed"] else (
        "environment" if _env_like(judge) else "judge")
    row["elapsed_s"] = round(time.perf_counter() - t0, 2)
    return row


def _count_lines(path: Path) -> int:
    with path.open(encoding="utf-8", errors="replace") as handle:
        return sum(1 for line in handle if line.strip())


def _render_markdown(payload: dict) -> str:
    lines = [
        f"# VulnGym 端到端批量结果 {payload['run_id']}", "",
        f"- sample: `{payload['sample']}`",
        f"- execute: {payload['execute']}",
        f"- 默认配置：未传 model/provider/localization-mode，全部走代码默认",
        f"- wall: {payload['wall_s']}s", "",
        "| entry | 分层 | 子类 | 耗时(s) | findings | advisory recall | entry recall | dynamic | 停在哪一阶段 |",
        "|---|---|---|---:|---:|---:|---:|---|---|",
    ]
    for row in payload["rows"]:
        adv = "-" if row["advisory_recall"] is None else f"{row['advisory_recall']*100:.1f}%"
        ent = "-" if row["entry_recall"] is None else f"{row['entry_recall']*100:.1f}%"
        lines.append(
            f"| {row['entry_id']} | {row['stratum']} | {row.get('sub') or '-'} | "
            f"{row.get('elapsed_s', 0)} | {row['findings']} | {adv} | {ent} | "
            f"{row['dynamic_oracle']} | {row['stop_stage']} |")
    lines += ["", "## 阶段分布", ""]
    for stage, count in sorted(payload["stage_counts"].items()):
        lines.append(f"- {stage}: {count}")
    lines += ["", "## 说明", "",
              "- `harness` = 有 findings、判分已跑，但没有该条目的动态靶机；dynamic 记 NOT RUN，不算通过。",
              "- `judge` = 动态或召回判分未通过。`environment` = 依赖/超时/网络类失败。",
              "- 运行器默认不读 `benchmark/answers/`；判分阶段只按 report_id 收窄分母。", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, default=DEFAULT_SAMPLE)
    parser.add_argument("--out", type=Path, default=None,
                        help="run root (default: artifacts/vulngym_e2e_2026-11-27/run-<utc>)")
    parser.add_argument("--vendor", type=Path, default=VENDOR)
    parser.add_argument("--offline-cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--job-timeout", type=float, default=1800.0)
    parser.add_argument("--judge-timeout", type=float, default=300.0)
    parser.add_argument("--execute", action="store_true",
                        help="actually run jobs (default: plan only, no subprocess)")
    args = parser.parse_args(argv)

    sample = json.loads(args.sample.read_text(encoding="utf-8"))
    run_root = (args.out or
                (ROOT / "artifacts" / "vulngym_e2e_2026-11-27" / f"run-{_utc()}")).resolve()
    run_root.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(args.sample, run_root / "sample.json")

    plan = {
        "run_id": run_root.name, "sample": str(args.sample),
        "execute": args.execute, "created_at": _now(),
        "preflight": {
            "vendor_entries": (args.vendor / "data" / "entries.jsonl").is_file(),
            "evaluate": (args.vendor / "examples" / "evaluate.py").is_file(),
            "offline_cache": args.offline_cache.is_dir(),
            "docker_on_path": shutil.which("docker") is not None,
            "jobs": len(sample["jobs"]),
            "jobs_with_harness": sum(1 for j in sample["jobs"]
                                     if j.get("dynamic_task_dir")),
        },
    }
    _write_json(run_root / "plan.json", plan)

    if not args.execute:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        print(f"\nplan written: {run_root / 'plan.json'}")
        print("not executing: pass --execute after Docker is confirmed free")
        return 0

    started = time.perf_counter()
    rows = []
    for job in sample["jobs"]:
        print(f"[e2e] {job['entry_id']} ({job['stratum']}/{job.get('sub')})",
              flush=True)
        row = _run_job(job, run_root, args)
        _write_json(Path(row["job_dir"]) / "result.json", row)
        rows.append(row)
        print(f"      stop={row['stop_stage']} findings={row['findings']} "
              f"recall={row['advisory_recall']} {row.get('elapsed_s')}s", flush=True)

    stage_counts: dict[str, int] = {}
    for row in rows:
        stage_counts[row["stop_stage"]] = stage_counts.get(row["stop_stage"], 0) + 1
    payload = {
        "run_id": run_root.name, "sample": str(args.sample),
        "execute": True, "created_at": _now(),
        "wall_s": round(time.perf_counter() - started, 2),
        "stage_counts": stage_counts, "rows": rows,
        "totals": {
            "jobs": len(rows),
            "passed": sum(1 for r in rows if r["passed"]),
            "dynamic_confirmed": sum(1 for r in rows
                                     if r["dynamic_oracle"] == "CONFIRMED"),
            "advisory_covered": sum(1 for r in rows
                                    if (r["advisory_recall"] or 0) > 0),
        },
    }
    _write_json(run_root / "results.json", payload)
    (run_root / "results.md").write_text(_render_markdown(payload), encoding="utf-8")
    print(f"\nresults: {run_root / 'results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
