"""Full research track vs baseline (M3 round 5): host-side LLM + container RUN.

Host process: ResearchLoop + ResearchDriver — the Lead (T1 DeepSeek
reasoner) proposes a falsifiable hypothesis from the pattern-card library
and build-only target context; the kernel guards run as usual.

RUN state: delegates to the no-answer track INSIDE the research container
(network-isolated, sanitizer build, same harness, same seeds, same
time-box as the B0 libFuzzer/AFL++ baselines). The returned manifest is
re-tagged as full_track_manifest.json with the same unique_crashes /
stack-hash semantics, so run_l1_acceptance.py can diff full vs B0.

Honest contract: this is a real end-to-end research-track execution with
a real T1 model; a 0-crash outcome is reported as such and is NOT a
finding. known/novel grading still only happens after GT sealing
(verify_holdout.py).

Usage (host, Windows, needs Docker Desktop):
  .\\.venv\\Scripts\\python.exe experiments\\research\\run_full_track.py \\
      --target cjson-1.7.18 --seconds 60
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.contracts.research import Budget  # noqa: E402
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402
from vulnagent.research.container_policy import DEFAULT_POLICY, validate_mounts  # noqa: E402
from vulnagent.research.driver import ResearchDriver  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.guided_seeds import write_seeds  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402
import run_holdout_track as holdout  # noqa: E402

CONTAINER_IMAGE = DEFAULT_RESEARCH_IMAGE

# target key -> data format for hypothesis-guided seed generation.
_FORMAT_BY_TARGET = {
    "cjson-1.7.18": "json",
    "miniz-3.0.2": "zip",
    "pugixml-1.14": "xml",
}


def _run_container_fuzz(target_key: str, seconds: int,
                        ep_workdir: str,
                        extra_seeds: list[Path] | None = None) -> dict:
    """Run the no-answer track in the isolated container; return its report.

    ``ep_workdir`` is the container-side per-episode workdir so the B0
    manifest (work/<target>/manifest.json) is never overwritten by a full
    track RUN episode.

    Mounts are minimal and read-only except the scoped output directory:
    source snapshots, research scripts, holdout config and the vulnagent
    package are mounted ``:ro``; only the current target's work directory is
    writable. The whole repo is never mounted (and never writable).
    """
    src_mount = REPO_ROOT / "artifacts" / "cve_repro" / "src"
    research_mount = REPO_ROOT / "experiments" / "research"
    configs_mount = REPO_ROOT / "configs" / "research"
    pkg_mount = REPO_ROOT / "src"
    out_dir = REPO_ROOT / "artifacts" / "holdout" / "work" / target_key
    mounts = {
        str(src_mount): "/repo/artifacts/cve_repro/src:ro",
        str(research_mount): "/repo/experiments/research:ro",
        str(configs_mount): "/repo/configs/research:ro",
        str(pkg_mount): "/repo/src:ro",
        str(out_dir): f"/repo/artifacts/holdout/work/{target_key}",
    }
    violations = validate_mounts(DEFAULT_POLICY, mounts)
    if violations:
        raise RuntimeError(
            "refusing to run container fuzz: mount policy violations: "
            + "; ".join(violations)
        )
    cmd = [
        "docker", "run", "--rm",
        "--network", "none" if DEFAULT_POLICY.network_disabled else "default",
        "--cpus", DEFAULT_POLICY.cpu_limit,
        "--memory", DEFAULT_POLICY.memory_limit,
        "--pids-limit", str(DEFAULT_POLICY.pids_limit),
        "--entrypoint", "python3",
    ]
    for host_path, container_path in mounts.items():
        cmd += ["-v", f"{host_path}:{container_path}"]
    cmd += [
        "-w", "/repo",
        CONTAINER_IMAGE,
        "experiments/research/run_holdout_track.py",
        "--target", target_key, "--workdir", ep_workdir,
        "--seconds", str(seconds),
    ]
    for p in extra_seeds or []:
        rel = p.relative_to(REPO_ROOT)
        # Container side is Linux: Windows backslashes would be a literal
        # file name containing '\' and the glob would silently match
        # nothing. Use forward slashes.
        cmd += ["--extra-seeds", rel.as_posix()]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=seconds + 180,
        encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"container fuzz failed rc={proc.returncode}: "
            f"{proc.stderr[-2000:]}"
        )
    # The track prints one JSON report; extract the last JSON object in
    # stdout (robust to any container preamble/warning lines).
    matches = list(re.finditer(r"\{[\s\S]*\}", proc.stdout))
    if not matches:
        raise RuntimeError(
            f"container fuzz produced no JSON report: {proc.stdout[-2000:]!r}"
        )
    data = json.loads(matches[-1].group(0))
    if not isinstance(data, dict):
        raise RuntimeError("container report JSON is not an object")
    return data


async def run_full_track(*, target_key: str, cfg: dict, seconds: int,
                         work_root: Path, episodes: int = 1,
                         run_id: str | None = None) -> dict:
    work_dir = work_root / target_key
    work_dir.mkdir(parents=True, exist_ok=True)
    # Unique run directory: this run's artifacts are consumed only from
    # runs/<run_id>, never from a sibling run's ep-runs.
    run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
    run_dir = work_dir / "runs" / run_id / "ep-runs"
    run_dir.mkdir(parents=True, exist_ok=True)
    target_context = (
        f"target={target_key} version={cfg.get('version', '?')} "
        f"harness={cfg['harness']} sanitizer-build"
    )
    loop = ResearchLoop(
        task_id=f"full-{target_key}",
        budget=Budget(wallclock_s=seconds + 300, kernel_actions=60,
                      tokens_total=60_000),
    )
    # WP1: build the code-aware ProgramModel from the target source snapshot
    # (host-visible copy under artifacts/cve_repro/src/<target>). No answers
    # are involved; the Lead now reasons against real symbols + bounded
    # source slices. A missing snapshot yields an honest unavailable map.
    src_dir = REPO_ROOT / "artifacts" / "cve_repro" / "src" / target_key
    provider = ProgramModelProvider(token_budget=8000)
    program_map = await provider.build(
        src_dir,
        project_identity=target_key,
        commit=str(cfg.get("version", "")),
        task_id=f"full-{target_key}",
        target_id=target_key,
    )
    driver = ResearchDriver(
        loop, work_dir=work_dir, target_context=target_context,
        program_map=program_map, program_provider=provider,
    )

    # RECON/SURFACE
    loop.state = ResearchState.RECON
    await driver.step()
    await driver.step()

    # Research episodes: each episode = new Lead hypothesis (rotating
    # pattern-card window) + one container RUN + triage. RUN time is split
    # evenly so the FULL track spends the SAME total fuzz budget as the B0
    # baselines (fair same-budget comparison).
    per_episode_seconds = max(1, seconds // episodes)
    episode_reports: list[dict] = []
    total_crashes = 0
    hypothesis = None  # set per episode; None when budget cuts in first
    import time as _time
    for ep in range(episodes):
        # Budget is checked BEFORE the action: never open an episode whose
        # fuzz run would outlive the budget.
        if loop.budget_exhausted():
            break
        driver.card_offset = ep  # rotate the pattern-card window
        if loop.state in {ResearchState.SURFACE, ResearchState.PIVOT}:
            await driver.step()  # SURFACE|PIVOT -> HYPOTHESIZE
        await driver.step()  # HYPOTHESIZE -> PLAN (real T1 Lead)
        hypothesis = list(loop.board._records.values())[-1]
        ep_llm_error = driver._last_llm_error  # snapshot per episode
        await driver.step()  # PLAN -> BUILD
        await driver.step()  # BUILD -> RUN
        guided_dir: Path | None = None
        if ep > 0:  # episode 1 keeps the plain corpus (B0-fair baseline)
            guided_dir = write_seeds(
                work_dir=work_dir,
                cwe_id=hypothesis.cwe_id,
                kind=_FORMAT_BY_TARGET.get(target_key, "json"),
                falsification_criteria=hypothesis.falsification_criteria,
                label=f"guided_ep{ep + 1}",
            )
        ep_workdir = f"artifacts/holdout/work/{target_key}/runs/{run_id}/ep-runs/ep{ep + 1}"
        # P2: clip this episode's fuzz budget to the REMAINING wall-clock so a
        # trailing episode never outlives the campaign budget (leave a small
        # safety margin for post-run packaging).
        remaining_wc = driver.loop.remaining().get("wallclock_s", per_episode_seconds)
        clipped_seconds = max(1, min(per_episode_seconds, int(remaining_wc) - 5))
        # Real wall-clock accounting: charge with the measured duration, not
        # a nominal split.
        t0 = _time.monotonic()
        report = _run_container_fuzz(
            target_key, clipped_seconds,
            ep_workdir=ep_workdir,
            extra_seeds=[guided_dir] if guided_dir else None,
        )
        wallclock_s = _time.monotonic() - t0
        total_crashes += report["unique_crashes"]
        driver.last_run_crashes = report["unique_crashes"]
        driver.loop.journal_entry(
            active_hypothesis=hypothesis.hypothesis_id,
            last_finding=(
                f"episode {ep + 1}/{episodes} real run done: "
                f"{report.get('fuzz', {}).get('runs', 0)} runs, "
                f"{report['unique_crashes']} unique crashes"
            ),
            next_action="observe",
            why="full track runner",
        )
        driver.loop.require_journal_before_action()
        driver.loop.charge(wallclock_s=wallclock_s, actions=1)
        driver.loop.transition(ResearchState.OBSERVE)
        await driver.step()  # OBSERVE -> TRIAGE
        await driver.step()  # TRIAGE -> PIVOT | EVIDENCE_PACKAGE
        episode_reports.append({
            "episode": ep + 1,
            "run_id": run_id,
            "ep_workdir": ep_workdir,
            "hypothesis_id": hypothesis.hypothesis_id,
            "cwe": hypothesis.cwe_id,
            "title": hypothesis.title,
            "falsification_criteria": hypothesis.falsification_criteria,
            "status": hypothesis.status,
            "fuzz_runs": report.get("fuzz", {}).get("runs", 0),
            "unique_crashes": report["unique_crashes"],
            "measured_wallclock_s": round(wallclock_s, 3),
            "guided_seeds": report.get("guided_seeds", []),
            "llm_error": ep_llm_error,
            "llm_tokens_spent": driver._tokens_spent,
        })
        if loop.state is not ResearchState.PIVOT:
            await driver.step()  # EVIDENCE_PACKAGE -> DONE
            break
    else:
        # All episodes used but budget remains: close the loop honestly.
        driver.loop.journal_entry(
            active_hypothesis=None,
            last_finding=f"all {episodes} episodes executed, no crash evidence",
            next_action="evidence package",
            why="full track runner (episodes exhausted)",
        )
        driver.loop.require_journal_before_action()
        driver.loop.transition(ResearchState.BLOCKED_BUDGET)
        await driver.step()  # BLOCKED_BUDGET -> EVIDENCE_PACKAGE
        await driver.step()  # EVIDENCE_PACKAGE -> DONE

    # Tag the container manifest as the full-track manifest (same schema).
    if episode_reports:
        full_manifest = dict(report)
    else:
        # Budget exhausted before the first episode completed: no run to
        # report on — emit an honest empty manifest, not a fake success.
        full_manifest = {
            "fuzz": {"runs": 0, "unique_crashes": 0},
            "unique_crashes": 0,
            "guided_seeds": [],
            "crash_artifacts": 0,
        }
    reasoner = driver._reasoner()
    full_manifest["run_id"] = run_id
    full_manifest["track"] = (
        "research(t1-"
        f"{getattr(reasoner, 'provider', '?')}:{getattr(reasoner, 'model', '?')}"
        f")+libfuzzer+asan+ubsan; episodes={episodes}"
    )
    full_manifest["fuzz"] = dict(full_manifest.get("fuzz", {}))
    full_manifest["unique_crashes"] = total_crashes
    full_manifest["episodes"] = episode_reports
    if hypothesis is not None:
        full_manifest["hypothesis"] = {
            "id": hypothesis.hypothesis_id,
            "cwe": hypothesis.cwe_id,
            "title": hypothesis.title,
            "rationale": hypothesis.rationale,
            "falsification_criteria": hypothesis.falsification_criteria,
            "status": hypothesis.status,
        }
    else:
        full_manifest["hypothesis"] = None
    full_manifest["llm_tokens_spent"] = driver._tokens_spent
    full_manifest["honest_note"] = (
        "full research track executed with real T1 model; result is a "
        "finding only after verify_holdout vs sealed GT. 0-crash = no "
        "claim."
    )
    path = work_dir / "full_track_manifest.json"
    path.write_text(
        json.dumps(full_manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return {
        "target": target_key,
        "final_state": loop.state.value,
        "hypothesis": hypothesis.hypothesis_id,
        "status": hypothesis.status,
        "unique_crashes": total_crashes,
        "episodes": len(episode_reports),
        "llm_tokens_spent": driver._tokens_spent,
        "llm_error": driver._last_llm_error or "",
        "full_track_manifest": str(path),
        "honest_note": "0-crash outcome is not a finding; grading after GT sealing",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="cjson-1.7.18")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--episodes", type=int, default=1)
    parser.add_argument("--workdir", default="artifacts/holdout/work")
    parser.add_argument("--run-id", default=None,
                        help="unique run directory id (default: fresh uuid)")
    args = parser.parse_args(argv)

    targets = holdout.load_holdout_targets()
    if args.target not in targets:
        print(json.dumps({"error": f"unknown target {args.target!r}"}))
        return 2
    result = asyncio.run(run_full_track(
        target_key=args.target, cfg=targets[args.target], seconds=args.seconds,
        work_root=REPO_ROOT / args.workdir, episodes=args.episodes,
        run_id=args.run_id,
    ))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
