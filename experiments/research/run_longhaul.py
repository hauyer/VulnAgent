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
from vulnagent.research.checkpoint import (  # noqa: E402
    CheckpointError,
    load_checkpoint,
    resume_loop,
    save_checkpoint,
)
from vulnagent.research.driver import ResearchDriver  # noqa: E402
from vulnagent.research.episode_evidence import (  # noqa: E402
    build_episode_evidence,
    gate_episode,
)
from vulnagent.research.guided_seeds import write_seeds  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402
import run_full_track as full  # noqa: E402
import run_holdout_track as holdout  # noqa: E402


def _coverage_stalled(ft_series: list[int], window: int = 2) -> bool:
    """True if feature coverage (ft) has flat-lined for ``window`` episodes.

    Requires real ft values on every episode: a missing ft (e.g. the mock
    fuzz used in unit tests, or a parse failure) is "no signal" and never
    counts as a stall, so the loop is never cut on a guess.
    """
    if len(ft_series) <= window:
        return False
    recent = ft_series[-(window + 1):]
    if any(v is None for v in recent):
        return False
    baseline = max(recent[:-window])
    return all(v <= baseline for v in recent[-window:])

_FORMAT_BY_TARGET = {
    "cjson-1.7.18": "json",
    "miniz-3.0.2": "zip",
    "pugixml-1.14": "xml",
    "yajl-2.1.0": "json",
    "libyaml-0.2.5": "json",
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
    resume: bool = False,
    expected_task_id: str | None = None,
) -> dict:
    """Run the bounded long-haul loop; returns the longhaul manifest dict.

    ``resume=True`` rebuilds loop + driver from the last checkpoint in
    ``checkpoint_dir`` (budget counters restored, run lineage recorded);
    identity is validated before resuming — a mismatched task/target fails
    loudly instead of silently continuing.
    """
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
    run_id = _new_run_id()
    resumed_from: str | None = None
    # Build the code-aware program map for the driver grounding gate (mirrors
    # run_full_track). A missing source snapshot yields an honest
    # scanned=False map, in which case the grounding gate is skipped.
    src_dir = REPO_ROOT / "artifacts" / "cve_repro" / "src" / target_key
    provider = ProgramModelProvider(token_budget=8000)
    program_map = await provider.build(
        src_dir,
        project_identity=target_key,
        commit=str(cfg.get("version", "")),
        task_id=f"longhaul-{target_key}",
        target_id=target_key,
    )
    if resume:
        _validate_resume_identity(
            checkpoint_dir, target_key, expected_task_id=expected_task_id
        )
        cp = load_checkpoint(checkpoint_dir)
        loop = resume_loop(checkpoint_dir)
        loop.run_id = run_id
        loop.parent_run_id = cp.run_id or ""
        resumed_from = str(checkpoint_dir)
        # Re-enter the loop machinery from the restored state; the driver
        # is rebuilt with the same work dir and context.
        driver = ResearchDriver(
            loop, work_dir=work_dir, target_context=target_context,
            program_map=program_map, program_provider=provider,
        )
        # Continue from the state the checkpoint captured (PIVOT/SURFACE/HYPOTHESIZE).
        if loop.state in {ResearchState.RECON, ResearchState.SURFACE}:
            await driver.step()  # -> SURFACE / HYPOTHESIZE
        driver.card_offset = loop.round % 20
        episodes: list[dict] = []
        ep = loop.round
    else:
        driver = ResearchDriver(
            loop, work_dir=work_dir, target_context=target_context,
            program_map=program_map, program_provider=provider,
        )
        loop.run_id = run_id
        loop.state = ResearchState.RECON
        await driver.step()  # RECON -> SURFACE
        await driver.step()  # SURFACE -> HYPOTHESIZE
        episodes = []
        ep = 0

    ft_series: list[int] = []
    stall_count = 0
    # Budget guard at the loop top: once the (host-side) budget is spent, do
    # not open another episode. Without this the episode-cap is the only exit
    # and a tight budget collapses mid-episode (see below).
    while ep < max_episodes and not loop.budget_exhausted():
        driver.card_offset = ep % 20
        if loop.state in {ResearchState.SURFACE, ResearchState.PIVOT}:
            await driver.step()  # -> HYPOTHESIZE
        await driver.step()  # HYPOTHESIZE -> PLAN
        hypothesis = list(loop.board._records.values())[-1]
        ep_llm_error = driver._last_llm_error
        await driver.step()  # PLAN -> BUILD
        await driver.step()  # BUILD -> RUN
        stalled = _coverage_stalled(ft_series)
        guided_dirs: list[Path] = []
        if ep > 0:
            guided_dirs.append(write_seeds(
                work_dir=work_dir,
                cwe_id=hypothesis.cwe_id,
                kind=_FORMAT_BY_TARGET.get(target_key, "json"),
                falsification_criteria=hypothesis.falsification_criteria,
                label=f"guided_ep{ep + 1}",
            ))
        # Coverage flat-lined: inject a structurally diverse resource/
        # nesting seed set (independent of the current hypothesis) to push
        # the parser into unexplored state-machine states.
        if stalled:
            stall_count += 1
            guided_dirs.append(write_seeds(
                work_dir=work_dir,
                cwe_id="CWE-404",
                kind=_FORMAT_BY_TARGET.get(target_key, "json"),
                falsification_criteria=["diversify on coverage stall"],
                label=f"stall_ep{ep + 1}",
            ))
        report = run_fuzz_fn(
            target_key, episode_seconds,
            ep_workdir=f"artifacts/holdout/work/{target_key}/ep-runs/ep{ep + 1}",
            extra_seeds=guided_dirs or None,
        )
        ep_ft = (report.get("fuzz") or {}).get("ft")
        ft_series.append(int(ep_ft) if ep_ft is not None else None)

        # WP4 evidence gate: build observation-grade Evidence from the tool
        # facts and require it to clear the gate before a crash is treated as
        # observed_fault. Reports without unique_groups (injected mock fuzz)
        # use the raw count and record the gate as non-enforceable.
        ev_items, evidenced = build_episode_evidence(
            task_id=loop.task_id, target_key=target_key, episode=ep + 1,
            report=report, hypothesis=hypothesis,
        )
        if report.get("unique_groups"):
            gate_result = gate_episode(hypothesis, ev_items)
            observed_crashes = evidenced if gate_result.ok else 0
            gate_note = f"enforced ok={gate_result.ok} {gate_result.note}"
        else:
            gate_result = None
            observed_crashes = report["unique_crashes"]
            gate_note = "synthetic report (no unique_groups); gate not enforced"
        driver.last_run_crashes = observed_crashes
        driver.loop.journal_entry(
            active_hypothesis=hypothesis.hypothesis_id,
            last_finding=(
                f"longhaul ep {ep + 1}/{max_episodes}: "
                f"{report.get('fuzz', {}).get('runs', 0)} runs, "
                f"{report['unique_crashes']} unique crashes, "
                f"{observed_crashes} evidence-gated; {gate_note}"
            ),
            next_action="observe",
            why="longhaul runner",
        )
        driver.loop.require_journal_before_action()
        driver.loop.charge(wallclock_s=episode_seconds, actions=1)
        if loop.state is ResearchState.RUN:
            driver.loop.transition(ResearchState.OBSERVE)
            await driver.step()  # OBSERVE -> TRIAGE
            await driver.step()  # TRIAGE -> PIVOT | EVIDENCE_PACKAGE
        else:
            # Budget was exhausted during THIS episode's hypothesis/build
            # steps: the deterministic driver already walked the close-out
            # path (BLOCKED_BUDGET -> EVIDENCE_PACKAGE -> DONE). The fuzz
            # above still ran and its result is recorded below; we must NOT
            # transition to OBSERVE from a terminal state (that raised
            # "illegal transition done -> observe"). Finish walking to DONE
            # idempotently.
            while loop.state in {
                ResearchState.BLOCKED_BUDGET,
                ResearchState.EVIDENCE_PACKAGE,
            }:
                await driver.step()

        ep_record = {
            "episode": ep + 1,
            "hypothesis_id": hypothesis.hypothesis_id,
            "cwe": hypothesis.cwe_id,
            "title": hypothesis.title,
            "falsification_criteria": hypothesis.falsification_criteria,
            "status": hypothesis.status,
            "fuzz_runs": report.get("fuzz", {}).get("runs", 0),
            "fuzz_ft": ep_ft,
            "coverage_stalled": stalled,
            "harness_self_crashes": report.get("harness_self_crashes", 0),
            "unique_crashes": report["unique_crashes"],
            "observed_crashes": observed_crashes,
            "evidence_gate": gate_note,
            "evidence_ids": list(hypothesis.evidence_ids),
            "guided_seeds": report.get("guided_seeds", []),
            "llm_error": ep_llm_error,
        }
        episodes.append(ep_record)
        save_checkpoint(loop, checkpoint_dir)  # crash-safe resume point

        if loop.state is not ResearchState.PIVOT:
            # Crash evidence or budget exhausted: close the loop.
            await driver.step()  # EVIDENCE_PACKAGE -> DONE
            break
        ep += 1

    # Loop exit: either the episode cap was reached, or the budget guard at
    # the while condition tripped mid-campaign. In both normal cases we land
    # here on PIVOT; a crash/budget break already walked to DONE. Close
    # through the deterministic budget path unless already done (idempotent).
    if loop.state is not ResearchState.DONE:
        driver.loop.journal_entry(
            active_hypothesis=None,
            last_finding=(
                f"long-haul loop closed after {len(episodes)}/"
                f"{max_episodes} episodes (episode cap or budget exhausted); "
                "no further crash evidence to package"
            ),
            next_action="evidence package",
            why="longhaul runner (episodes/budget exhausted)",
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
        "coverage_ft_series": ft_series,
        "coverage_stall_episodes": stall_count,
        "program_map_scanned": bool(
            program_map is not None and program_map.snapshot.scanned
        ),
        "unique_crashes": sum(e["unique_crashes"] for e in episodes),
        "harness_self_crashes": sum(
            e.get("harness_self_crashes", 0) for e in episodes
        ),
        "llm_tokens_spent": driver._tokens_spent,
        "llm_error": driver._last_llm_error or "",
        "evidence_package": crash_evidence,
        "checkpoint_dir": str(checkpoint_dir),
        "run_id": loop.run_id,
        "parent_run_id": loop.parent_run_id,
        "resumed_from": resumed_from,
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


def _new_run_id() -> str:
    """Short run identity for lineage (task-scoped, no PII)."""
    import uuid

    return f"run-{uuid.uuid4().hex[:12]}"


def _validate_resume_identity(
    checkpoint_dir: Path,
    target_key: str,
    *,
    expected_task_id: str | None = None,
) -> None:
    """Fail loudly (never silently continue) when the checkpoint does not
    match the requested target/task."""
    try:
        cp = load_checkpoint(checkpoint_dir)
    except CheckpointError as exc:
        raise SystemExit(
            f"cannot resume: {exc}; start a fresh run or fix --workdir"
        ) from exc
    expected = expected_task_id or f"longhaul-{target_key}"
    if cp.task_id != expected:
        raise SystemExit(
            f"resume identity mismatch: checkpoint task_id={cp.task_id!r} "
            f"!= requested {expected!r}; refusing to silently continue"
        )


def _rebuild_loop_from_checkpoint(cp, fresh_task_id: str) -> ResearchLoop:
    """Reconstruct the loop with restored budget/spend/hypotheses."""
    from vulnagent.research.checkpoint import resume_loop

    loop = resume_loop(checkpoint_dir_for(cp))
    loop.task_id = fresh_task_id
    return loop


def checkpoint_dir_for(_cp) -> Path:
    """Helper kept explicit: resume path is validated by the caller."""
    raise NotImplementedError("use load_checkpoint directly; see _validate_resume_identity")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--total-seconds", type=int, default=900)
    parser.add_argument("--episode-seconds", type=int, default=300)
    parser.add_argument("--max-episodes", type=int, default=16)
    parser.add_argument("--workdir", default="artifacts/holdout/work")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="resume from the last checkpoint in the target's "
        "longhaul-checkpoints dir (identity-validated, never silent)",
    )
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
        resume=args.resume,
    ))
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
