"""Legacy exploratory arms: no-LLM baseline vs LLM seed loop.

Despite this script's historical filename, these are independent runs, not
matched pairs. Treatment can launch extra seed-probe fuzz runs, so equal total
wall-clock cost is not established. Results are descriptive only until this
runner writes the versioned experiment protocol with complete identities and
budgets. The authoritative statistics floor still suppresses inferential
values below ten valid independent campaigns per arm.

Usage:
  .\\.venv\\Scripts\\python.exe experiments\\research\\run_paired_seed_experiment.py \\
      --target cjson-1.7.18 --repeats 3 --episodes 3 --seconds 25 --mode-llm
"""

from __future__ import annotations

import argparse
import asyncio
import json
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
from vulnagent.fuzz.stats_report import compare_arms  # noqa: E402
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
    helper_failures = 0
    syntax_rejections = 0
    probe_failures = 0
    for ep in range(episodes):
        try:
            rep = full._run_container_fuzz(
                target, seconds, ep_workdir=f"paired/{uuid.uuid4().hex[:8]}/ep{ep}",
                extra_seeds=extra or None,
            )
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "failed", "failure_class": type(exc).__name__,
                "failed_episode": ep, "ft_series": ft_series,
                "final_ft": ft_series[-1] if ft_series else None,
                "script_calls": script_calls, "helper_failures": helper_failures,
                "syntax_rejections": syntax_rejections,
                "probe_failures": probe_failures,
            }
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
                if not ok:
                    syntax_rejections += 1
                    continue
                # materialize in a scratch dir next to the mount root
                out_dir = (REPO_ROOT / "artifacts/holdout/work" / target
                           / "paired-seeds")
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "gen.py").write_text(code, encoding="utf-8")
                try:
                    res = full._run_container_fuzz(
                        target, seconds, ep_workdir=f"paired/{uuid.uuid4().hex[:8]}/probe",
                        extra_seeds=[out_dir],
                    )
                except Exception:  # noqa: BLE001
                    probe_failures += 1
                    continue
                pft = _ft(res)
                if pft is not None and ft_series and pft > max(ft_series):
                    extra = [out_dir]
            except Exception:  # noqa: BLE001
                helper_failures += 1
    return {"ft_series": ft_series, "final_ft": ft_series[-1] if ft_series else None,
            "script_calls": script_calls, "helper_failures": helper_failures,
            "syntax_rejections": syntax_rejections,
            "probe_failures": probe_failures}


async def _run_arm_safely(target: str, episodes: int, seconds: int,
                          use_llm: bool,
                          gen: InputScriptGenerator | None) -> dict:
    """Preserve an arm failure as a sample instead of aborting the study."""
    try:
        result = await run_arm(target, episodes, seconds, use_llm, gen)
    except Exception:  # noqa: BLE001
        return {
            "status": "failed", "failure_class": type(exc).__name__,
            "ft_series": [],
            "final_ft": None, "script_calls": 0,
        }
    if result.get("status") == "failed":
        return result
    result["status"] = "completed"
    if result.get("final_ft") is None:
        result["metric_status"] = "unavailable"
    else:
        result["metric_status"] = "ok"
    return result


def summarize_legacy_arms(baseline_runs: list[dict], treatment_runs: list[dict]) -> dict:
    """Report descriptive independent-arm results without causal claims."""
    def values(items: list[dict]) -> list[float]:
        return [
            float(item["final_ft"])
            for item in items
            if item.get("status") == "completed"
            and isinstance(item.get("final_ft"), (int, float))
            and not isinstance(item.get("final_ft"), bool)
        ]

    baseline_values = values(baseline_runs)
    treatment_values = values(treatment_runs)
    comparison = compare_arms(
        baseline_values, treatment_values,
        control_failed=[
            item.get("status") != "completed" or item.get("final_ft") is None
            for item in baseline_runs
        ],
        treatment_failed=[
            item.get("status") != "completed" or item.get("final_ft") is None
            for item in treatment_runs
        ],
    )
    return {
        "design": "independent",
        "causal_comparison_eligible": False,
        "comparison_eligibility_reason": (
            "legacy runner does not yet emit the versioned experiment protocol, "
            "complete target/build/Harness/image/artifact identities, or total arm wall-clock accounting"
        ),
        "independent_unit": "one campaign's final ft; episodes within a campaign are not independent samples",
        "equal_total_arm_budget_established": False,
        "baseline_ft": [item.get("final_ft") for item in baseline_runs],
        "llm_ft": [item.get("final_ft") for item in treatment_runs],
        "baseline_median": comparison.median_control,
        "llm_median": comparison.median_treatment,
        "mann_whitney_U": comparison.mann_whitney_u,
        "p_value_two_sided": comparison.p_value_approx,
        "p_approx": comparison.p_value_approx,
        "significant_at_0.05": False,
        "unadjusted_test_would_be_significant_at_0.05": comparison.significant,
        "significance_claim_allowed": False,
        "inferential_test_computable": comparison.computable,
        "minimum_independent_trials_per_arm": 10,
        "baseline_failure_or_missing_metric_rate": comparison.failure_rate_control,
        "llm_failure_or_missing_metric_rate": comparison.failure_rate_treatment,
    }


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

    details = {"baseline": [], "llm": []}
    for r in range(args.repeats):
        b = await _run_arm_safely(args.target, args.episodes, args.seconds, False, None)
        details["baseline"].append(b)
        l = await _run_arm_safely(args.target, args.episodes, args.seconds, True, gen)
        details["llm"].append(l)
        print(f"repeat {r+1}: baseline ft={b['final_ft']}  llm ft={l['final_ft']}")

    result = {
        **summarize_legacy_arms(details["baseline"], details["llm"]),
        "target": args.target, "repeats": args.repeats,
        "episodes": args.episodes, "seconds": args.seconds,
        "details": details,
    }
    out = REPO_ROOT / "artifacts/holdout/llm_seed_loop/paired_experiment.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in (
        "design", "causal_comparison_eligible", "baseline_median", "llm_median",
        "mann_whitney_U", "p_value_two_sided", "inferential_test_computable",
        "significant_at_0.05", "significance_claim_allowed")}, indent=2))
    print(f"log: {out}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target", default="cjson-1.7.18")
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--episodes", type=int, default=3)
    p.add_argument("--seconds", type=int, default=25)
    p.add_argument("--mode-llm", action="store_true",
                   help="enable the local helper treatment arm (required)")
    args = p.parse_args()
    if not args.mode_llm:
        p.error("--mode-llm is required; without it the treatment arm would not call the helper")
    return asyncio.run(amain(args))


if __name__ == "__main__":
    raise SystemExit(main())
