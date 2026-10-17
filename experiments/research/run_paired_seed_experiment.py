"""5c: FuzzBench-style paired experiment -- no-LLM baseline vs LLM seed loop.

Runs N independent repeats of each arm at the SAME budget, collects the final
feature/edge count per repeat, and reports medians plus a Mann-Whitney U test
(no scipy dependency: exact U computed by rank sum). A coverage advantage is
claimed significant ONLY when p < 0.05; otherwise it is reported as "not
significant at this budget".

Usage:
  .\\.venv\\Scripts\\python.exe experiments\\research\\run_paired_seed_experiment.py \\
      --target cjson-1.7.18 --repeats 3 --episodes 3 --seconds 25
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.llm.input_script_generator import (  # noqa: E402
    InputScriptGenerator,
    host_syntax_check,
)
from vulnagent.llm.ollama_local import OllamaLocalLLM  # noqa: E402
from vulnagent.settings import get_settings  # noqa: E402
import run_full_track as full  # noqa: E402


def _ft(report: dict) -> int | None:
    fz = report.get("fuzz", {}) if isinstance(report, dict) else {}
    return fz.get("ft")


def mann_whitney_u(a: list[float], b: list[float]) -> tuple[float, float]:
    """Two-sided Mann-Whitney U (thin forwarder to the authoritative stats).

    W8 convergence: the second hand-rolled rank/z implementation was deleted.
    The authoritative, cross-checked implementation lives in
    ``src/vulnagent/fuzz/stats_report.py`` and is re-exported through
    ``experiments/research/fuzz_stats.py``.  This wrapper keeps the historical
    ``(U, p_approx)`` 2-tuple signature used by this script; ``U`` is scipy's
    Mann-Whitney U for group B and ``p`` is the authoritative two-sided p
    (ties / continuity corrected).  Empty groups degrade to ``p=1.0``
    (unknown, never a fake significant result).
    """
    if not a or not b:
        return 0.0, 1.0
    from fuzz_stats import mann_whitney_u as _fw  # thin forwarder to stats_report

    u_b, _z, p = _fw(a, b)
    return float(u_b), float(p)


async def run_arm(target: str, episodes: int, seconds: int, use_llm: bool,
                  gen: InputScriptGenerator | None) -> dict:
    ft_series: list[int] = []
    extra: list[Path] = []
    script_calls = 0
    for ep in range(episodes):
        rep = full._run_container_fuzz(
            target, seconds, ep_workdir=f"paired/{uuid.uuid4().hex[:8]}/ep{ep}",
            extra_seeds=extra or None,
        )
        ft = _ft(rep)
        if ft is not None:
            ft_series.append(ft)
        # LLM arm: after ep1, try one seed generation if coverage flat.
        if use_llm and gen is not None and ep >= 1 and ft is not None:
            script_calls += 1
            try:
                code, _ = await gen.generate(
                    "boundary conditions near parser entry",
                    "cJSON_Parse (JSON parser)", fmt="json", max_tokens=512,
                )
                ok, _ = host_syntax_check(code)
                if ok:
                    # materialize in a scratch dir next to the mount root
                    out_dir = (REPO_ROOT / "artifacts/holdout/work" / target
                               / "paired-seeds")
                    out_dir.mkdir(parents=True, exist_ok=True)
                    (out_dir / "gen.py").write_text(code, encoding="utf-8")
                    res = full._run_container_fuzz(
                        target, seconds, ep_workdir=f"paired/{uuid.uuid4().hex[:8]}/probe",
                        extra_seeds=[out_dir],
                    )
                    pft = _ft(res)
                    if pft is not None and ft_series and pft > max(ft_series):
                        extra = [out_dir]
            except Exception:  # noqa: BLE001
                pass
    return {"ft_series": ft_series, "final_ft": ft_series[-1] if ft_series else None,
            "script_calls": script_calls}


async def amain(args) -> int:
    settings = get_settings()
    gen = None
    if args.mode_llm:
        llm = OllamaLocalLLM(
            model=settings.reasoner_model or settings.ollama_qwen_model,
            base_url=settings.ollama_base_url,
            timeout_seconds=settings.ollama_scan_timeout_seconds,
            response_limit=settings.ollama_scan_response_limit,
            num_gpu=settings.ollama_scan_num_gpu,
        )
        gen = InputScriptGenerator(llm=llm)

    baseline: list[int] = []
    llm_arm: list[int] = []
    details = {"baseline": [], "llm": []}
    for r in range(args.repeats):
        b = await run_arm(args.target, args.episodes, args.seconds, False, None)
        baseline.append(b["final_ft"])
        details["baseline"].append(b)
        l = await run_arm(args.target, args.episodes, args.seconds, True, gen)
        llm_arm.append(l["final_ft"])
        details["llm"].append(l)
        print(f"repeat {r+1}: baseline ft={b['final_ft']}  llm ft={l['final_ft']}")

    bvals = [v for v in baseline if v is not None]
    lvals = [v for v in llm_arm if v is not None]
    U, p = mann_whitney_u([float(v) for v in bvals], [float(v) for v in lvals])
    result = {
        "target": args.target, "repeats": args.repeats,
        "episodes": args.episodes, "seconds": args.seconds,
        "baseline_ft": baseline, "llm_ft": llm_arm,
        "baseline_median": statistics.median(bvals) if bvals else None,
        "llm_median": statistics.median(lvals) if lvals else None,
        "mann_whitney_U": U, "p_approx": p,
        "significant_at_0.05": bool(p < 0.05),
        "details": details,
    }
    out = REPO_ROOT / "artifacts/holdout/llm_seed_loop/paired_experiment.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in (
        "baseline_median", "llm_median", "mann_whitney_U", "p_approx",
        "significant_at_0.05")}, indent=2))
    print(f"log: {out}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target", default="cjson-1.7.18")
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--episodes", type=int, default=3)
    p.add_argument("--seconds", type=int, default=25)
    p.add_argument("--mode-llm", action="store_true")
    args = p.parse_args()
    return asyncio.run(amain(args))


if __name__ == "__main__":
    raise SystemExit(main())
