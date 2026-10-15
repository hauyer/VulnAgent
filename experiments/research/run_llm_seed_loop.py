"""MVP closed loop: coverage stall -> LLM seed-script -> container exec ->
corpus re-feed -> max-cover survival selection.

This is the AIxCC/ELFuzz pattern wired into a real target, minimal and honest:

  1. Run K episodes of libFuzzer in the isolated container; track ft.
  2. If edge coverage grows by < min_growth_pct for `stall_k` consecutive
     episodes, declare coverage stalled.
  3. Ask T2 (local Ollama 7b) to write a python ``generate() -> list[bytes]``
     script for the target format/hypothesis.
  4. HOST only AST-validates (import whitelist, no exec). Reject -> record.
  5. Run the script in the research container (network none) to materialize
     seeds into a corpus dir.
  6. Next episode runs WITH that corpus; if ft rises, the seeds survive
     (ELFuzz max-cover minimal version), else they are dropped.
  7. Every round is logged to artifacts/holdout/llm_seed_loop/<run_id>.json.

Usage (host, needs Docker Desktop + local Ollama):
  # baseline, no LLM seeds
  .\\.venv\\Scripts\\python.exe experiments\\research\\run_llm_seed_loop.py \\
      --target yajl-2.1.0 --episodes 4 --seconds 40 --mode no-llm
  # with LLM seed injection
  .\\.venv\\Scripts\\python.exe experiments\\research\\run_llm_seed_loop.py \\
      --target yajl-2.1.0 --episodes 4 --seconds 40 --mode llm

Honest contract: 0-crash is reported as 0-crash, not a finding. 7b script
failures are counted, not tuned away.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.settings import get_settings  # noqa: E402
from vulnagent.llm.input_script_generator import (  # noqa: E402
    InputScriptGenerator,
    host_syntax_check,
)
from vulnagent.llm.ollama_local import OllamaLocalLLM  # noqa: E402
from vulnagent.research.container_policy import DEFAULT_POLICY, validate_mounts  # noqa: E402
from vulnagent.research.coverage_gaps import (  # noqa: E402
    EvolutionContext,
    GenerationRecord,
    summarize_gap,
)
import run_full_track as full  # noqa: E402

CONTAINER_IMAGE = "research-base:m1"
FMT_BY_TARGET = {
    "cjson-1.7.18": "json",
    "yajl-2.1.0": "json",
    "libyaml-0.2.5": "yaml",
    "pugixml-1.14": "xml",
    "miniz-3.0.2": "zip",
}
TARGET_API_HINT = {
    "cjson-1.7.18": "cJSON_Parse / cJSON_ParseWithLength (JSON parser)",
    "yajl-2.1.0": "yajl_parse / yajl_tree_parse (incremental JSON parser)",
    "libyaml-0.2.5": "yaml_parser_load (YAML loader)",
    "pugixml-1.14": "pugi::xml_document::load_string (XML parser)",
    "miniz-3.0.2": "mz_uncompress / mz_zip_reader (deflate/zip)",
}


def _load_target_cfg(target_key: str) -> dict:
    import yaml
    cfg_path = REPO_ROOT / "configs" / "research" / "holdout_targets.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    targets = data.get("targets", data)
    if target_key not in targets:
        raise SystemExit(f"target {target_key} not in {cfg_path}")
    return targets[target_key]


def stalled(ft_series: list[int | None], k: int, min_growth_pct: float) -> bool:
    """True if the last k episodes grew by < min_growth_pct over the prior max.

    Flat-line (growth <= 0) counts as stalled; a small wiggle below the
    threshold also counts. Missing ft never counts as a stall.
    """
    if len(ft_series) < k + 1:
        return False
    window = ft_series[-(k + 1):]
    if any(v is None for v in window):
        return False
    baseline = max(window[:-k])
    if baseline <= 0:
        return False
    recent = window[-k:]
    growths = [(v - baseline) / baseline for v in recent]
    return all(g < min_growth_pct for g in growths)


def _extract_ft(report: dict) -> int | None:
    fuzz = report.get("fuzz", {}) if isinstance(report, dict) else {}
    for key in ("ft", "edge_coverage", "features"):
        v = fuzz.get(key)
        if isinstance(v, (int, float)):
            return int(v)
    # Fall back to the top-level fuzz dict shape used by the holdout track.
    for key in ("ft", "cov"):
        v = report.get(key)
        if isinstance(v, (int, float)):
            return int(v)
    return None


def _extract_crashes(report: dict) -> int:
    for key in ("unique_crashes", "crashes", "crash_count"):
        v = report.get(key)
        if isinstance(v, (int, float)):
            return int(v)
    fuzz = report.get("fuzz", {}) if isinstance(report, dict) else {}
    for key in ("crashes",):
        v = fuzz.get(key)
        if isinstance(v, (int, float)):
            return int(v)
    return 0


def run_seed_script_container(script_host: Path, out_host: Path, target_key: str) -> dict:
    """One-off container run of run_seed_script.py; returns its JSON report."""
    out_dir = REPO_ROOT / "artifacts" / "holdout" / "work" / target_key
    mounts = {
        str(REPO_ROOT / "src"): "/repo/src:ro",
        str(REPO_ROOT / "experiments" / "research"): "/repo/experiments/research:ro",
        str(out_dir): f"/repo/artifacts/holdout/work/{target_key}",
    }
    violations = validate_mounts(DEFAULT_POLICY, mounts)
    if violations:
        raise RuntimeError(f"mount policy: {violations}")
    script_rel = script_host.relative_to(out_dir).as_posix()
    out_rel = out_host.relative_to(out_dir).as_posix()
    cmd = ["docker", "run", "--rm", "--network", "none",
           "--cpus", DEFAULT_POLICY.cpu_limit, "--memory", DEFAULT_POLICY.memory_limit,
           "--pids-limit", str(DEFAULT_POLICY.pids_limit),
           "--entrypoint", "python3"]
    for host_p, c_p in mounts.items():
        cmd += ["-v", f"{host_p}:{c_p}"]
    cmd += ["-w", "/repo", CONTAINER_IMAGE,
            "experiments/research/run_seed_script.py",
            f"/repo/artifacts/holdout/work/{target_key}/{script_rel}",
            f"/repo/artifacts/holdout/work/{target_key}/{out_rel}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                           encoding="utf-8", errors="replace")
    line = (proc.stdout or "").strip().splitlines()
    if not line:
        return {"error": f"no output rc={proc.returncode}", "stderr": (proc.stderr or "")[-500:]}
    try:
        return json.loads(line[-1])
    except json.JSONDecodeError:
        return {"error": f"bad JSON: {line[-1][:200]}", "rc": proc.returncode}


async def main_async(args: argparse.Namespace) -> int:
    target_key = args.target
    fmt = FMT_BY_TARGET.get(target_key, "json")
    out_dir = REPO_ROOT / "artifacts" / "holdout" / "work" / target_key
    run_id = f"llmseed-{uuid.uuid4().hex[:10]}"
    artifacts_dir = REPO_ROOT / "artifacts" / "holdout" / "llm_seed_loop"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    llm = None
    gen = InputScriptGenerator(llm=None)
    if args.mode == "llm":
        settings = get_settings()
        llm = OllamaLocalLLM(
            model=settings.reasoner_model or settings.ollama_qwen_model,
            base_url=settings.ollama_base_url,
            timeout_seconds=settings.ollama_scan_timeout_seconds,
            response_limit=settings.ollama_scan_response_limit,
            num_gpu=settings.ollama_scan_num_gpu,
        )
        gen = InputScriptGenerator(llm=llm)

    log: dict = {
        "run_id": run_id, "target": target_key, "format": fmt,
        "mode": args.mode, "episodes": args.episodes, "seconds": args.seconds,
        "stall_k": args.stall_k, "min_growth_pct": args.min_growth_pct,
        "rounds": [], "ft_series": [], "llm_script_calls": 0,
        "llm_script_failures": 0, "seeds_injected": 0, "seeds_survived": 0,
        "crashes": 0, "generations": [],
    }
    extra_seeds: list[Path] = []
    hypothesis = f"boundary conditions and malformed {fmt} near parser entry points"
    # Multi-generation evolution memory: accumulates every LLM-seed round so
    # the next stalled generation sees what prior generations tried, what
    # survived, and where coverage is stuck (ft-saturation proxy + any real
    # uncovered-function list if the manifest ever carries one).
    evolve = EvolutionContext()

    for ep in range(args.episodes):
        ep_tag = f"{run_id}/ep{ep+1}"
        report = full._run_container_fuzz(
            target_key, args.seconds, ep_workdir=f"llmseed/{ep_tag}",
            extra_seeds=extra_seeds or None,
        )
        ft = _extract_ft(report)
        crashes = _extract_crashes(report)
        log["ft_series"].append(ft)
        log["crashes"] += crashes
        print(f"[ep{ep+1}] ft={ft} crashes={crashes} extra_seeds={len(extra_seeds)}")

        round_rec: dict = {"episode": ep + 1, "ft": ft, "crashes": crashes}

        if args.mode == "llm" and stalled(log["ft_series"], args.stall_k, args.min_growth_pct):
            log["llm_script_calls"] += 1
            print(f"[ep{ep+1}] coverage stalled -> asking T2 for seed script")
            api = TARGET_API_HINT.get(target_key, target_key)
            # Feedback injection: gap = ft-saturation proxy (and real uncovered
            # functions if the manifest ever carries a function_coverage block).
            gap = summarize_gap(report, log["ft_series"], extra_seeds)
            feedback = evolve.render_feedback(gap)
            round_rec["coverage_gap"] = gap.as_feedback_note()
            try:
                code, meta = await gen.generate(
                    hypothesis, api, fmt=fmt,
                    max_tokens=args.max_tokens,
                    feedback_context=feedback,
                )
            except Exception as exc:  # noqa: BLE001
                code, meta = "", {"error": f"{type(exc).__name__}: {exc}"}
            ok, reason = host_syntax_check(code) if code else (False, "empty")
            round_rec["script"] = {"ok": ok, "reason": reason, "meta": meta}
            if not ok:
                log["llm_script_failures"] += 1
                log["rounds"].append(round_rec)
                continue

            script_dir = out_dir / "llm_seeds" / run_id / f"gen{ep+1}"
            script_dir.mkdir(parents=True, exist_ok=True)
            (script_dir / "gen.py").write_text(code, encoding="utf-8")
            seed_dir = script_dir / "seeds"
            seed_dir.mkdir(exist_ok=True)
            res = run_seed_script_container(script_dir / "gen.py", seed_dir, target_key)
            round_rec["materialize"] = res
            n_seeds = int(res.get("seeds", 0))
            if n_seeds == 0:
                log["llm_script_failures"] += 1
                log["rounds"].append(round_rec)
                continue

            # Run ONE extra episode with the candidate corpus; survival = ft up.
            probe_tag = f"{run_id}/ep{ep+1}-probe"
            probe = full._run_container_fuzz(
                target_key, args.seconds, ep_workdir=f"llmseed/{probe_tag}",
                extra_seeds=[seed_dir],
            )
            probe_ft = _extract_ft(probe)
            baseline_ft = ft
            survived = probe_ft is not None and baseline_ft is not None and probe_ft > baseline_ft
            round_rec["survival"] = {"baseline_ft": baseline_ft, "probe_ft": probe_ft,
                                     "survived": survived, "n_seeds": n_seeds}
            log["seeds_injected"] += n_seeds
            # Record this generation's outcome into the evolution memory so the
            # NEXT stalled LLM call sees: what it produced, ft movement, and
            # survived/rejected verdict.
            gen_rec = GenerationRecord(
                generation=ep + 1,
                generator_label="llm-seed-batch",
                n_seeds=n_seeds,
                survived=survived,
                baseline_ft=baseline_ft,
                probe_ft=probe_ft,
                uncovered_functions=gap.uncovered_functions,
                note=("kept in corpus" if survived else "discarded, no new edge"),
            )
            evolve.add(gen_rec)
            log["generations"].append(gen_rec.to_dict())
            if survived:
                extra_seeds = [seed_dir]
                log["seeds_survived"] += n_seeds
                print(f"[ep{ep+1}] seeds survived: {baseline_ft} -> {probe_ft} ft")
            else:
                print(f"[ep{ep+1}] seeds rejected: {baseline_ft} -> {probe_ft} ft")
        log["rounds"].append(round_rec)

    out_path = artifacts_dir / f"{run_id}.json"
    out_path.write_text(json.dumps(log, indent=2), encoding="utf-8")
    print(f"\n=== {args.mode} done ===")
    print(f"ft series: {log['ft_series']}")
    print(f"script calls={log['llm_script_calls']} failures={log['llm_script_failures']} "
          f"injected={log['seeds_injected']} survived={log['seeds_survived']} "
          f"crashes={log['crashes']}")
    print(f"log: {out_path}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True)
    p.add_argument("--episodes", type=int, default=4)
    p.add_argument("--seconds", type=int, default=40)
    p.add_argument("--mode", choices=["llm", "no-llm"], default="llm")
    p.add_argument("--stall-k", type=int, default=2)
    p.add_argument("--min-growth-pct", type=float, default=0.02)
    p.add_argument("--max-tokens", type=int, default=640)
    args = p.parse_args()
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
