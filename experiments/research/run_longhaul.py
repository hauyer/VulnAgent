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
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import asdict, replace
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
from vulnagent.research.entry_map import EntryMap, build_entry_map  # noqa: E402
from vulnagent.research.harness_entries import extract_harness_entries  # noqa: E402
from vulnagent.research.episode_evidence import (  # noqa: E402
    build_episode_evidence,
    gate_episode,
)
from vulnagent.research.experiment_spec import build_experiment_spec  # noqa: E402
from vulnagent.research.guided_seeds import write_seeds  # noqa: E402
from vulnagent.research.hypothesis import Hypothesis  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402
from vulnagent.research.run_observation import (  # noqa: E402
    RunTarget,
    classify_run,
)
from vulnagent.research.run_identity import (  # noqa: E402
    RunIdentity,
    build_run_identity,
)
import run_full_track as full  # noqa: E402
import run_holdout_track as holdout  # noqa: E402


def _file_sha256_16(path: Path) -> str:
    """Content hash (16 hex) of one file; 'unavailable' when unreadable."""
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return "unavailable"


def _dir_sha256_16(path: Path) -> str:
    """Stable content hash over all files under a directory; 'unavailable'."""
    if not path.is_dir():
        return "unavailable"
    try:
        h = hashlib.sha256()
        for p in sorted(path.rglob("*")):
            if p.is_file():
                h.update(p.relative_to(path).as_posix().encode("utf-8"))
                h.update(_file_sha256_16(p).encode("utf-8"))
        return h.hexdigest()[:16]
    except OSError:
        return "unavailable"


def _sanitizer_from_build(cfg: dict) -> str:
    compiler = str(cfg.get("compiler", ""))
    m = re.search(r"-fsanitize=([a-z0-9,]+)", compiler)
    return m.group(1) if m else "unknown"


def _resolve_repo_path(cfg_value: str) -> Path:
    """Resolve a config path relative to REPO_ROOT; absolute paths pass through."""
    p = Path(cfg_value)
    return p if p.is_absolute() else REPO_ROOT / p


def _compute_run_identity(
    cfg: dict,
    *,
    run_id: str,
    episode_id: str,
    src_dir: Path,
    seed_dir: Path,
    harness_path: Path,
) -> RunIdentity:
    """Fingerprint the full run: target source, harness, build, sanitizer,
    seed corpus. 'unavailable' marks a component that could not be hashed —
    it is never silently treated as identical."""
    return build_run_identity(
        run_id=run_id,
        episode_id=episode_id,
        target_hash=_dir_sha256_16(src_dir),
        harness_hash=_file_sha256_16(harness_path),
        build_config=str(cfg.get("compiler", "unknown")),
        sanitizer=_sanitizer_from_build(cfg),
        seed_corpus_hash=_dir_sha256_16(seed_dir),
    )


def _build_harness_entry_map(cfg: dict, pm) -> EntryMap | None:
    """Match harness CALL EXPRESSIONS against ProgramMap symbols -> EntryMap.

    The fuzz target is a library without ``main``; its real entries are the
    public APIs the harness actually invokes. The harness is parsed (native
    Tree-sitter), so only genuine call expressions count — a name in a
    comment or string literal is never an entry. Returns None (entry mapping
    unavailable) when the harness file or a scanned program map is missing,
    or the parse finds no matched calls — never a silent "no entries means
    unreachable" and never a text-regex fallback.
    """
    harness_cfg = str(cfg.get("harness", ""))
    harness_path = _resolve_repo_path(harness_cfg)
    if not harness_path.is_file():
        return None
    if pm is None or not pm.snapshot.scanned or not pm.symbols:
        return None
    extraction = extract_harness_entries(
        harness_path, {s.name for s in pm.symbols if s.name}
    )
    if extraction.status != "ok" or not extraction.matched:
        return None
    symbol_ids = {
        s.name: s.qualified_name
        for s in pm.symbols
        if s.name in extraction.matched
    }
    return build_entry_map(
        harness_file=str(harness_path),
        harness_hash=_file_sha256_16(harness_path),
        public_api_names=list(extraction.matched),
        build_config=str(cfg.get("compiler", "")),
        symbol_ids=symbol_ids,
        callsites=dict(extraction.callsites),
        unmatched=extraction.unmatched,
        ambiguous=extraction.ambiguous,
        indirect_calls=extraction.indirect_calls,
        has_syntax_error=extraction.has_syntax_error,
    )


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
            kernel_actions=max_episodes * 3,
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

    # Run identity: unique run dir + full resume fingerprint. The identity
    # binds target source, harness, build config, sanitizer and seed corpus;
    # resuming a drifted checkpoint is refused (never silently continued).
    # NOTE: on resume the NEW identity must NOT be persisted before the
    # historical one is validated, or drift checks compare identity to itself.
    harness_path = _resolve_repo_path(str(cfg.get("harness", "")))
    seed_dir = _resolve_repo_path(str(cfg.get("seed_dir", "")))
    identity = _compute_run_identity(
        cfg, run_id=run_id, episode_id="ep1",
        src_dir=src_dir, seed_dir=seed_dir, harness_path=harness_path,
    )
    identity_path = checkpoint_dir / "run_identity.json"

    # Harness -> public-API entry map: libraries have no main; the harness
    # defines which library APIs are actually reachable. Attach the matched
    # APIs as ProgramMap entries so the driver's grounding sees real entries.
    entry_map = _build_harness_entry_map(cfg, program_map)
    if entry_map is not None and entry_map.has_entries():
        program_map = replace(
            program_map,
            entry_points=tuple({"name": n} for n in entry_map.entry_names()),
        )

    if resume:
        # 1) Validate the HISTORICAL identity and checkpoint BEFORE writing
        #    anything new: the stored file must still describe the previous
        #    run, otherwise drift checks compare the new identity to itself.
        _validate_resume_identity(
            checkpoint_dir, target_key,
            expected_task_id=expected_task_id,
            expected_identity=identity,
        )
        cp = load_checkpoint(checkpoint_dir)
        loop = resume_loop(checkpoint_dir)
        loop.run_id = run_id
        loop.parent_run_id = cp.run_id or ""
        resumed_from = str(checkpoint_dir)
        # 2) Only after validation does the new run persist its own
        #    identity, carrying the parent lineage for the next resume.
        _save_run_identity(identity_path, identity, parent_run_id=loop.parent_run_id)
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
        # Fresh run: nothing to validate; persist the new identity directly.
        _save_run_identity(identity_path, identity, parent_run_id="")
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
    # P1-A closed-loop feedback: a per-episode recipe whose next input is
    # chosen from the PREVIOUS episode's observation (coverage / crash), not
    # from a fixed seed sequence. The generated bytes are materialized into a
    # seed directory and handed to the fuzz runner; the report's coverage and
    # crash facts become the next episode's Observation.
    from vulnagent.research.input_recipe import (
        Observation,
        InputRecipe,
        capacity_boundaries,
    )

    feedback_recipe = InputRecipe(
        recipe_id=f"fb-{run_id[:8]}",
        structure={"body": "variable"},
        length_partitions=capacity_boundaries(64),
        target_predicate="drive parser toward sink",
        change_reason="advance edge on coverage/predicate observation",
    )
    feedback_lengths = feedback_recipe.length_partitions
    prior_observation: Observation | None = None
    feedback_seed_dir = work_dir / "feedback" / run_id
    # Budget guard at the loop top: once the (host-side) budget is spent, do
    # not open another episode. Without this the episode-cap is the only exit
    # and a tight budget collapses mid-episode (see below).
    while ep < max_episodes and not loop.budget_exhausted():
        driver.card_offset = ep % 20
        if loop.state in {ResearchState.SURFACE, ResearchState.PIVOT}:
            await driver.step()  # -> HYPOTHESIZE
        await driver.step()  # HYPOTHESIZE -> PLAN
        hypothesis = list(loop.board._records.values())[-1]
        # Experiment spec: is this hypothesis checkable by the actual
        # harness? Libraries have no main; the harness must call the target
        # API, otherwise the run must not be logged as "tested".
        #
        # P0-B: resolve the call site from the SAME AST call facts the rest
        # of the model uses (locate_target -> ProgramMap.call_facts), instead
        # of comparing presumed_path[0] textually and hard-coding an empty
        # callsite id. The old branch was inverted: an EntryMap present
        # produced callsite_id="" -> unknown (skipped), while a missing
        # EntryMap was laundered as "entry_map_unavailable" -> ready (run).
        from vulnagent.research.experiment_spec import locate_target

        sink_name = hypothesis.sink or (
            hypothesis.presumed_path[0] if hypothesis.presumed_path else ""
        )
        loc = locate_target(program_map, symbol=sink_name)
        callsite_id = loc["callsite_id"] if loc["status"] == "resolved" else ""
        target_located = loc["status"] == "resolved"

        if entry_map is None:
            # Harness entry map could not be built (missing / unparseable
            # harness). This is EXPLORATORY fuzz, not a tested hypothesis: the
            # runner may still execute so a reachable target is not silently
            # dropped, but the episode must NOT claim the hypothesis was
            # checked (P0-B: "information insufficient" != "tested").
            spec_status = "exploratory"
            spec_ready = True
            harness_calls_target = False
        else:
            # The harness must actually invoke the target API. Compare on the
            # bare function name: the LLM may emit "validate()" while the
            # EntryMap stores "validate" (AST identifier, no call parens).
            def _bare(name: str) -> str:
                return name.split("(", 1)[0].strip()

            entry_names = {_bare(n) for n in entry_map.entry_names()}
            harness_calls_target = (
                _bare(sink_name) in entry_names if sink_name else False
            )
            hyp = Hypothesis(
                hypothesis_id=hypothesis.hypothesis_id,
                cwe=hypothesis.cwe_id or "",
                target_sink=hypothesis.sink,
                reach_chain=tuple(hypothesis.presumed_path),
                falsification=(
                    "; ".join(hypothesis.falsification_criteria)
                    or hypothesis.predicted_fault
                ),
            )
            spec = build_experiment_spec(
                hyp,
                target_callsite_id=callsite_id,
                harness_calls_target=bool(harness_calls_target),
                target_located=target_located,
                evidence_refs=(loc["callsite_id"],) if callsite_id else (),
            )
            spec_status = spec.status
            # WP3 execution gate: ONLY a READY spec reaches the runner as a
            # hypothesis test. unknown/untestable/environment_blocked skip the
            # fuzz call (the hypothesis was not actually exercised) -- but the
            # episode still consumes hypothesize/build wall-clock, so the
            # budget is charged below regardless.
            spec_ready = spec.is_testable
        ep_llm_error = driver._last_llm_error
        await driver.step()  # PLAN -> BUILD
        await driver.step()  # BUILD -> RUN
        stalled = _coverage_stalled(ft_series)
        guided_dirs: list[Path] = []
        feedback_prov = None
        if spec_ready:
            # P1-A: materialize the feedback-driven input for THIS episode.
            fb_data, fb_prov, fb_decision = driver.next_feedback_input(
                feedback_recipe, prior_observation, lengths=feedback_lengths,
            )
            ep_seed_dir = feedback_seed_dir / f"ep{ep + 1}"
            ep_seed_dir.mkdir(parents=True, exist_ok=True)
            (ep_seed_dir / "seed-input").write_bytes(fb_data)
            guided_dirs.append(ep_seed_dir)
            feedback_prov = {
                "content_hash": fb_prov.content_hash,
                "parent_hash": fb_prov.parent_hash,
                "length": fb_decision.length,
                "mode": fb_decision.mode,
                "justification": fb_decision.justification,
            }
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
            # P2: ep_workdir is a CONTAINER-SIDE POSIX relative path (relative
            # to the mounted target work root), NOT a Windows host absolute
            # path. The host-side seed dirs above are written on the host and
            # passed as extra_seeds; this string only tells the container where
            # to place its own artifacts inside the mounted volume.
            report = run_fuzz_fn(
                target_key, episode_seconds,
                ep_workdir=(
                    f"runs/{run_id}/ep-runs/ep{ep + 1}"
                ),
                extra_seeds=guided_dirs or None,
            )
        else:
            # WP3 execution gate: a non-ready spec never reaches the runner.
            report = {
                "fuzz": {}, "unique_groups": 0, "unique_crashes": 0,
                "harness_self_crashes": 0, "spec_skipped": spec_status,
                "guided_seeds": [],
            }
        ep_ft = (report.get("fuzz") or {}).get("ft")
        ft_series.append(int(ep_ft) if ep_ft is not None else None)

        # P1-A: recycle THIS episode's facts as the next episode's Observation,
        # so the next feedback input is causally driven by what actually ran.
        #
        # Batch C (course guide §4.C): entry/callsite reachability is a POST-RUN
        # observation derived from the real exit code, sanitizer crash groups
        # and llvm-cov function coverage -- never copied from ``spec_ready``
        # (which only says the experiment was executable pre-run). With no
        # coverage data (e.g. the mock fuzz / no llvm-cov product) the fields
        # stay None (unknown) rather than being laundered as reached.
        run_obs = None
        if feedback_prov is not None:
            prev_ft = ft_series[-2] if len(ft_series) >= 2 else None
            coverage_delta = (
                int(ep_ft) - int(prev_ft)
                if ep_ft is not None and prev_ft is not None else 0
            )
            run_target = RunTarget(
                entry_names=(
                    tuple(entry_map.entry_names())
                    if entry_map is not None else ()
                ),
                callsite_functions=(
                    (loc["symbol"],)
                    if loc.get("status") == "resolved" and loc.get("symbol")
                    else ()
                ),
                evidence_refs=(callsite_id,) if callsite_id else (),
            )
            run_obs = classify_run(
                exit_code=(report.get("fuzz") or {}).get("exit_code"),
                sanitizer_report={
                    "unique_groups": report.get("unique_groups") or [],
                    "harness_self_crashes": report.get(
                        "harness_self_crashes", 0
                    ),
                    "unique_crashes": report.get("unique_crashes", 0),
                },
                coverage_report=report,
                spec=run_target,
            )
            prior_observation = Observation(
                input_hash=feedback_prov["content_hash"],
                input_length=feedback_prov["length"],
                entry_reached=run_obs.entry_reached,
                callsite_reached=run_obs.callsite_reached,
                predicate=run_obs.target_fault is True,
                coverage_delta=coverage_delta,
                fault_signature=(
                    "crash" if run_obs.target_fault is True else None
                ),
            )

        # WP4 evidence gate: build observation-grade Evidence from the tool
        # facts and require it to clear the gate before a crash is treated as
        # observed_fault. Reports without unique_groups (injected mock fuzz)
        # use the raw count and record the gate as non-enforceable.
        if spec_ready:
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
        else:
            ev_items, evidenced = (), 0
            gate_result = None
            observed_crashes = 0
            gate_note = f"spec {spec_status}; runner not executed"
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
        # Budget: every episode (ready or skipped) has already consumed the
        # hypothesize/build wall-clock via driver.step(); charge the full
        # episode window so the campaign closes on real budget pressure.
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
            "entry_api": sink_name,
            "harness_calls_target": harness_calls_target,
            "experiment_spec": spec_status,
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
            "feedback_input": feedback_prov,
            "post_run_observation": (
                {
                    "entry_reached": run_obs.entry_reached,
                    "callsite_reached": run_obs.callsite_reached,
                    "entry_rejection_reason": run_obs.entry_rejection_reason,
                    "callsite_rejection_reason": run_obs.callsite_rejection_reason,
                    "target_fault": run_obs.target_fault,
                    "harness_fault": run_obs.harness_fault,
                    "observed_stack": list(run_obs.observed_stack),
                }
                if run_obs is not None else None
            ),
        }
        episodes.append(ep_record)
        save_checkpoint(loop, checkpoint_dir)  # crash-safe resume point

        if loop.state is not ResearchState.PIVOT:
            # Crash evidence or budget exhausted: close the loop.
            await driver.step()  # EVIDENCE_PACKAGE -> DONE
            break
        ep += 1

    # Loop exit: either the episode cap was reached, or the budget guard at
    # the while condition tripped mid-campaign. Walk to DONE through whatever
    # state we are already in (PIVOT is the normal cap-out; a crash/budget
    # break may have already advanced us to BLOCKED_BUDGET/EVIDENCE_PACKAGE).
    if loop.state is ResearchState.PIVOT:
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
    elif loop.state is ResearchState.BLOCKED_BUDGET:
        await driver.step()  # -> EVIDENCE_PACKAGE
        await driver.step()  # -> DONE
    elif loop.state is ResearchState.EVIDENCE_PACKAGE:
        await driver.step()  # -> DONE

    # Evidence package: crash artifacts -> evidence JSON (no crash = empty).
    # Only this run's own directory is consumed; sibling/historical runs are
    # never aggregated.
    crash_evidence = _package_evidence(work_dir, run_id=run_id)
    manifest = {
        "target": target_key,
        "track": f"longhaul(tier:{getattr(driver._reasoner(), 'model', 'mock')})"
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
        "run_identity": asdict(identity),
        "entry_map": (
            {
                "harness_file": entry_map.harness_file,
                "harness_hash": entry_map.harness_hash,
                "public_apis": list(entry_map.entry_names()),
                "build_config": entry_map.build_config,
            }
            if entry_map is not None else None
        ),
        "honest_note": (
            "long-haul run; findings are graded only after verify_holdout "
            "vs sealed GT. zero findings = no claim."
        ),
    }
    path = work_dir / "longhaul_manifest.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def _package_evidence(work_dir: Path, *, run_id: str) -> dict:
    """Collect crash artifacts into an evidence package (empty if none).

    Consumes ONLY the current run's own directory
    ``runs/{run_id}/ep-runs``. Historical artifacts from sibling runs or the
    legacy ``ep-runs`` layout are never aggregated into this run's package.
    """
    artifacts: list[str] = []
    root = work_dir / "runs" / run_id / "ep-runs"
    if root.is_dir():
        for p in sorted(root.rglob("artifacts-*")):
            if p.is_file():
                artifacts.append(str(p.relative_to(work_dir)))
    return {
        "count": len(artifacts),
        "run_id": run_id,
        "artifacts": artifacts,
        "note": (
            "artifacts are corpus files produced by THIS run only; replay "
            "and GT-sealed classification happen on the verify side"
        ),
    }


def _new_run_id() -> str:
    """Short run identity for lineage (task-scoped, no PII)."""
    import uuid

    return f"run-{uuid.uuid4().hex[:12]}"


#: Fingerprint fields that gate an automatic resume. A resume is refused when
#: any of these is missing, unreadable or marked 'unavailable' — an unknown
#: version or an unhashable component must never silently continue a run.
_FINGERPRINT_FIELDS = (
    "target_hash", "harness_hash", "build_config",
    "sanitizer", "seed_corpus_hash",
)


def _save_run_identity(
    identity_path: Path, identity: RunIdentity, *, parent_run_id: str
) -> None:
    """Persist the new run identity AFTER resume validation has passed.

    The stored JSON carries the parent lineage so a later resume can bind the
    full fingerprint without overwriting history before it is checked.
    """
    payload = asdict(identity)
    payload["parent_run_id"] = parent_run_id
    identity_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _identity_drift(stored: dict, expected: RunIdentity) -> list[str]:
    """Return the fingerprint fields that drifted between a stored identity
    dict and the expected identity (empty = safe to resume)."""
    return [
        f for f in _FINGERPRINT_FIELDS
        if stored.get(f) != getattr(expected, f)
    ]


def _validate_resume_identity(
    checkpoint_dir: Path,
    target_key: str,
    *,
    expected_task_id: str | None = None,
    expected_identity: RunIdentity | None = None,
) -> None:
    """Fail loudly (never silently continue) when the checkpoint does not
    match the requested target/task AND the full run fingerprint (target
    source hash, harness hash, build config, sanitizer, seed corpus hash).

    Fail-closed on incomplete evidence too: a missing identity file, an
    unreadable file, or any fingerprint field that is missing / empty /
    'unavailable' refuses the resume — unknown versions must not continue.
    """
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
    if expected_identity is not None:
        identity_path = checkpoint_dir / "run_identity.json"
        if not identity_path.is_file():
            raise SystemExit(
                f"resume identity missing: {identity_path} not found; "
                "refusing to silently continue"
            )
        try:
            stored = json.loads(identity_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(
                f"resume identity unreadable: {exc}; refusing to silently continue"
            ) from exc
        # Fail-closed: an unhashable/missing component is a hard refusal.
        for f in _FINGERPRINT_FIELDS:
            if stored.get(f) in (None, "", "unavailable"):
                raise SystemExit(
                    f"resume identity incomplete: {f}={stored.get(f)!r} in "
                    f"{identity_path}; refusing to silently continue"
                )
            if getattr(expected_identity, f) in (None, "", "unavailable"):
                raise SystemExit(
                    f"resume identity cannot be recomputed: {f}="
                    f"{getattr(expected_identity, f)!r}; refusing to "
                    "silently continue"
                )
        drift = _identity_drift(stored, expected_identity)
        if drift:
            raise SystemExit(
                f"resume identity drift: {drift}; refusing to silently continue"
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
