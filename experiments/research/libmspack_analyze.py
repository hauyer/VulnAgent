"""Host-side closed-loop analysis for the libmspack CHM longhaul run.

Reads per-round libFuzzer logs, drives the three decision modules
(coverage_plateau, reachable_gap, crash_signature), reduces the discovery
crash to a root_cause_key, and emits analysis.json + replay job inputs.
No CVE id / known answer is written anywhere; identities are function-level.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

WS = Path(r"D:\课程设计小学期\VulnAgent\artifacts\libmspack_longhaul_2026-10-15\workspace")
sys.path.insert(0, str(Path(r"D:\课程设计小学期\VulnAgent\src")))

from vulnagent.research.coverage_plateau import (  # noqa: E402
    RoundObservation,
    should_stop_on_plateau,
    next_time_budget_seconds,
)
from vulnagent.research.reachable_gap import analyze_gap, classify_blocker  # noqa: E402
from vulnagent.verification.crash_signature import crash_root_cause_key  # noqa: E402


def parse_round(log_path: Path) -> dict:
    text = log_path.read_text(encoding="utf-8", errors="replace")
    # Any status line carries "cov: C ft: F"; take the last one seen.
    cov_ft = re.findall(r"cov:\s*(\d+)\s+ft:\s*(\d+)", text)
    pulses = re.findall(r"#\d+\s+pulse\s+cov:\s*(\d+)\s+ft:\s*(\d+)", text)
    stat_runs = re.search(r"stat::number_of_executed_units:\s*(\d+)", text)
    stat_new = re.search(r"stat::new_units_added:\s*(\d+)", text)
    crashed = ("ERROR: AddressSanitizer" in text) or ("ERROR: UndefinedBehaviorSanitizer" in text)
    cov = int(cov_ft[-1][0]) if cov_ft else 0
    ft = int(cov_ft[-1][1]) if cov_ft else 0
    return {
        "log": log_path.name,
        "cov": cov,
        "ft": ft,
        "executed": int(stat_runs.group(1)) if stat_runs else 0,
        "new_units": int(stat_new.group(1)) if stat_new else 0,
        "crashed_in_round": crashed,
        "pulses": len(pulses),
    }


def main() -> None:
    rounds = []
    for i in range(3):
        p = WS / "rounds" / f"round_{i}.log"
        if p.is_file():
            r = parse_round(p)
            r["round"] = i
            rounds.append(r)

    # Coverage plateau on the ft series.
    obs = [RoundObservation(round_index=r["round"], coverage_value=float(r["ft"]),
                            wall_seconds=60 + r["round"] * 30) for r in rounds]
    plateau = should_stop_on_plateau(obs)
    budgets = {str(i): next_time_budget_seconds(i, base_seconds=60, factor=1.5, cap=180)
               for i in range(4)}

    # Crash signature from the captured replay stderr.
    replay_log = (WS / "build" / "crash_replay.log")
    stderr = replay_log.read_text(encoding="utf-8", errors="replace") if replay_log.is_file() else ""
    root_key = crash_root_cause_key(stderr)

    # reachable_gap (approximate): reachable = defined text syms in the built
    # static archive; observed = business functions present in the crash stack.
    # Exact per-function coverage is unavailable in the image (no sancov/
    # llvm-cov), so this is marked approximate like the libyaml round.
    reachable = set()
    syms_txt = WS / "build" / "reachable_syms.txt"
    if syms_txt.is_file():
        reachable = {ln.strip() for ln in syms_txt.read_text().splitlines() if ln.strip()}
    # business frames observed in the crash stack
    observed = set(re.findall(r"chmd_\w+|lzxd_\w+|mszipd_\w+", stderr))
    gap = analyze_gap(reachable, observed)
    blocker = classify_blocker(gap.reachable_not_covered, reachable)

    out = {
        "rounds": rounds,
        "coverage_plateau": {
            "stop": plateau.stop,
            "reason": plateau.reason,
            "consecutive_flat_rounds": plateau.consecutive_flat_rounds,
            "next_budget_seconds": budgets,
        },
        "reachable_gap": {
            "approximate": True,
            "reachable_size": len(gap.covered | gap.reachable_not_covered),
            "observed_size": len(observed),
            "coverage_ratio": round(gap.coverage_ratio, 3),
            "reachable_not_covered": sorted(gap.reachable_not_covered)[:20],
            "observed_unreachable": sorted(gap.observed_unreachable),
            "blocker_class_module": blocker,
            "note": "reachable=nm --defined-only over libmspack_chm.a; observed=chmd/lzxd/mszipd names in crash stack. No llvm-cov in image => approximate.",
        },
        "crash": {
            "root_cause_key": root_key,
            "stderr_captured": bool(stderr),
        },
    }
    (WS / "analysis.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
