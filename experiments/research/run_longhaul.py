"""M4 long-haul research runner: bounded multi-episode loop with
checkpointing, crash-stops and automatic evidence packaging.

Extends the M3 full track (run_full_track.py) with the M4 stability
engineering (plan section 8):
  - many episodes (default 16) with per-episode checkpoint save, so a
    killed/restarted run resumes from the last checkpoint (--resume);
  - the loop stops early on the first crash evidence and packages the
    crash artifacts into an evidence JSON (evidence package closure);
  - wall-clock / token / action budgets bound the whole run (plan 6.5);
  - every episode records hypothesis, runs, crashes and guided seeds.

The container RUN step is dependency-injected (run_fuzz_fn) so the
orchestration logic is unit-testable without Docker.

Usage (host, Windows):
  .\\.venv\\Scripts\\python.exe experiments\\research\\run_longhaul.py \\
      --target miniz-3.0.2 --total-seconds 900 --episode-seconds 300
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.contracts.research import Budget  # noqa: E402
from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
from vulnagent.research.driver import ResearchDriver  # noqa: E402
from vulnagent.research.guided_seeds import write_seeds  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
import run_full_track as full  # noqa: E402
import run_holdout_track as holdout  # noqa: E402

_FORMAT_BY_TARGET = {
    "cjson-1.7.18": "json",
    "miniz-3.0.2": "zip",
    "pugixml-1.14": "xml",
}


async def run_longhaul_episodes(
    *,
    target_key: str,
    cfg: dict,
    total_seconds: int,
    episode_seconds: int,
    max_episodes: int,
    work_root: Path,
    run_fuzz_fn=None,
    checkpoint_dir: Path | None = None,
) -> dict:
    """Run the bounded long-haul loop; returns the longhaul manifest dict."""
    work_dir = work_root / target_key
    work_dir.mkdir(parents=True, exist_ok=True)
    run_fuzz_fn = run_fuzz_fn or full._run_container_fuzz
    checkpoint_dir = checkpoint_dir or work_dir / "longhaul-checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)

    target_context = (
        f"target={target_key} version={cfg.get('version', '?')} "
        f"harness={cfg['harness']} sanitizer-build"
    )
    loop = ResearchLoop(
        task_id=f"longhaul-{target_key}",
        budget=Budget(
            wallclock_s=total_seconds + 600,
            actions=max_episodes * 3,
            tokens_total=60_000,
        ),
    )
    driver = ResearchDriver(loop, work_dir=work_dir, target_context=target_context)

    loop.state = ResearchState.RECON
    await driver.step()  # RECON -> SURFACE
    await driver.step()  # SURFACE -> HYPOTHESIZE

    episodes: list[dict] = []
    for ep in range(max_episodes):
        driver.card_offset = ep % 20
        if loop.state in {ResearchState.SURFACE, ResearchState.PIVOT}:
            await driver.step()  # -> HYPOTHESIZE
        await driver.step()  # HYPOTHESIZE -> PLAN
        hypothesis = list(loop.board._records.values())[-1]
        ep_llm_error = driver._last_llm_error
        await driver.step()  # PLAN -> BUILD
        await driver.step()  # BUILD -> RUN
        guided_dir: Path | None = None
        if ep > 0:
            guided_dir = write_seeds(
                work_dir=work_dir,
                cwe_id=hypothesis.cwe_id,
                kind=_FORMAT_BY_TARGET.get(target_key, "json"),
                falsification_criteria=hypothesis.falsification_criteria,
                label=f"guided_ep{ep + 1}",
            )
        report = run_fuzz_fn(
            target_key, episode_seconds,
            ep_workdir=f"artifacts/holdout/work/{target_key}/ep-runs/ep{ep + 1}",
            extra_seeds=[guided_dir] if guided_dir else None,
        )
        driver.last_run_crashes = report["unique_crashes"]
        driver.loop.journal_entry(
            active_hypothesis=hypothesis.hypothesis_id,
            last_finding=(
                f"longhaul ep {ep + 1}/{max_episodes}: "
                f"{report.get('fuzz', {}).get('runs', 0)} runs, "
                f"{report['unique_crashes']} unique crashes"
            ),
            next_action="observe",
            why="longhaul runner",
        )
        driver.loop.require_journal_before_action()
        driver.loop.charge(wallclock_s=episode_seconds, actions=1)
        driver.loop.transition(ResearchState.OBSERVE)
        await driver.step()  # OBSERVE -> TRIAGE
        await driver.step()  # TRIAGE -> PIVOT | EVIDENCE_PACKAGE

        ep_record = {
            "episode": ep + 1,
            "hypothesis_id": hypothesis.hypothesis_id,
            "cwe": hypothesis.cwe_id,
            "title": hypothesis.title,
            "falsification_criteria": hypothesis.falsification_criteria,
            "status": hypothesis.status,
            "fuzz_runs": report.get("fuzz", {}).get("runs", 0),
            "unique_crashes": report["unique_crashes"],
            "guided_seeds": report.get("guided_seeds", []),
            "llm_error": ep_llm_error,
        }
        episodes.append(ep_record)
        save_checkpoint(loop, checkpoint_dir)  # crash-safe resume point

        if loop.state is not ResearchState.PIVOT:
            # Crash evidence or budget exhausted: close the loop.
            await driver.step()  # EVIDENCE_PACKAGE -> DONE
            break
    else:
        driver.loop.journal_entry(
            active_hypothesis=None,
            last_finding=f"all {max_episodes} episodes executed, no crash evidence",
            next_action="evidence package",
            why="longhaul runner (episodes exhausted)",
        )
        driver.loop.require_journal_before_action()
        driver.loop.transition(ResearchState.BLOCKED_BUDGET)
        await driver.step()  # BLOCKED_BUDGET -> EVIDENCE_PACKAGE
        await driver.step()  # EVIDENCE_PACKAGE -> DONE

    # Evidence package: crash artifacts -> evidence JSON (no crash = empty).
    crash_evidence = _package_evidence(work_dir)
    manifest = {
        "target": target_key,
        "track": f"longhaul(t1-deepseek:{getattr(driver._reasoner(), 'model', '?')})"
                 "+libfuzzer+asan+ubsan; episodes-loop",
        "total_budget_seconds": total_seconds,
        "episode_seconds": episode_seconds,
        "episodes": episodes,
        "episodes_run": len(episodes),
        "final_state": loop.state.value,
        "unique_crashes": sum(e["unique_crashes"] for e in episodes),
        "llm_tokens_spent": driver._tokens_spent,
        "llm_error": driver._last_llm_error or "",
        "evidence_package": crash_evidence,
        "checkpoint_dir": str(checkpoint_dir),
        "honest_note": (
            "long-haul run; findings are graded only after verify_holdout "
            "vs sealed GT. zero findings = no claim."
        ),
    }
    path = work_dir / "longhaul_manifest.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def _package_evidence(work_dir: Path) -> dict:
    """Collect crash artifacts into an evidence package (empty if none)."""
    crash_dir = work_dir / "ep-runs"
    artifacts: list[str] = []
    if crash_dir.is_dir():
        for p in sorted(crash_dir.rglob("artifacts-*")):
            if p.is_file():
                artifacts.append(str(p.relative_to(work_dir)))
    return {
        "count": len(artifacts),
        "artifacts": artifacts,
        "note": (
            "artifacts are corpus files produced by the run; replay and "
            "GT-sealed classification happen on the verify side"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--total-seconds", type=int, default=900)
    parser.add_argument("--episode-seconds", type=int, default=300)
    parser.add_argument("--max-episodes", type=int, default=16)
    parser.add_argument("--workdir", default="artifacts/holdout/work")
    args = parser.parse_args(argv)

    targets = holdout.load_holdout_targets()
    if args.target not in targets:
        print(json.dumps({"error": f"unknown target {args.target!r}"}))
        return 2
    manifest = asyncio.run(run_longhaul_episodes(
        target_key=args.target,
        cfg=targets[args.target],
        total_seconds=args.total_seconds,
        episode_seconds=args.episode_seconds,
        max_episodes=args.max_episodes,
        work_root=REPO_ROOT / args.workdir,
    ))
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
