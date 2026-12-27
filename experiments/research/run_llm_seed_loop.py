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

Provenance & coverage feedback (2026-10-15):
  * Every episode fingerprints the corpus it feeds (byte-level sha256 of the
    default seed dir + survived extra seeds) into ``round_rec.input_hash``;
    episode N+1's ``parent_hash`` is episode N's digest, so the causal input
    lineage is durable in the final JSON (input_recipe provenance, no answers).
  * The container fuzz runs ``run_holdout_track.run_track`` which builds with
    ``coverage=True`` and collects ``llvm-cov`` function coverage; the manifest
    already carries ``llvm_cov.uncovered``. Those real function names are
    surfaced through ``summarize_gap`` -> ``EvolutionContext.render_feedback``
    into the LLM prompt. When the block is absent, no names are invented.
  * ``--max-tokens`` defaults to 2048: 640 truncated the 7b-generated script
    mid-``generate()`` (pugixml longhaul ep6 / n=3 paired run 2026-10-15),
    which the host AST gate then rejected as ``unterminated string literal``.
    The default is now paired with a few-shot minimal-``return`` prompt template
    so 7b actually emits a parseable script.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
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
    host_mutator_check,
    host_syntax_check,
)
from vulnagent.research.corpus_accumulator import (  # noqa: E402
    CorpusAccumulator,
    classify_mutator_script_failure,
    detect_no_change,
)
from vulnagent.research.mutator_corpus import FailureKind, input_sha256  # noqa: E402
from vulnagent.llm.ollama_local import OllamaLocalLLM  # noqa: E402
from vulnagent.research.container_policy import DEFAULT_POLICY, validate_mounts  # noqa: E402
from vulnagent.research.coverage_gaps import (  # noqa: E402
    EvolutionContext,
    GenerationRecord,
    filter_uncovered_for_llm,
    summarize_gap,
)
from dataclasses import replace  # noqa: E402
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402
import run_full_track as full  # noqa: E402

CONTAINER_IMAGE = DEFAULT_RESEARCH_IMAGE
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


def _extract_cost_seconds(report: dict, wall: float) -> float:
    """Book one probe's cost on this run.

    Prefer the adapter's own reported ``cost_seconds`` (deterministic in tests
    and honest for a real libFuzzer run, which knows its own wall time); fall
    back to the host-side ``perf_counter`` wall timing when the adapter does not
    report one.
    """
    v = report.get("cost_seconds") if isinstance(report, dict) else None
    if isinstance(v, (int, float)):
        return float(v)
    return round(wall, 6)


def _load_parent_seeds(corpus_in: list[Path]) -> dict[str, bytes]:
    """Map staged seed filename -> raw bytes, mirroring the container staging
    in :func:`run_mutator_container` (later dirs override earlier on name
    collision). Used to pair a mutated output ``mut-<name>`` with its parent so
    the loop can detect a no-change mutation and record the parent hash.
    """
    lookup: dict[str, bytes] = {}
    for d in corpus_in:
        if d is None:
            continue
        dp = Path(d)
        if not dp.is_dir():
            continue
        for f in sorted(p for p in dp.iterdir() if p.is_file()):
            lookup[f.name] = f.read_bytes()
    return lookup


def corpus_input_hash(seed_dir: Path | str | None, extra_seeds) -> str:
    """Byte-level sha256 fingerprint of the corpus fed to ONE fuzz episode.

    This is the loop's ``input_hash`` (input_recipe provenance, 16-char hex):
    it hashes every seed FILE the episode actually consumes — the target's
    default seed directory plus every extra (LLM-seed) directory — in sorted
    filename order, hashing ``name + NUL + raw bytes + NUL``. Two episodes
    feeding byte-identical files get the same digest; any added, removed or
    changed seed moves it. An empty corpus digests the empty buffer.

    It is computed on the HOST from the canonical source directories, so the
    provenance chain is durable without re-running the container. The
    ``parent_hash`` of episode N+1 is episode N's digest, making the causal
    input lineage explicit in the final JSON (see :mod:`input_recipe`).
    """
    h = hashlib.sha256()
    files: list[Path] = []
    sources: list[Path | None] = []
    if seed_dir is not None:
        sources.append(Path(seed_dir))
    sources.extend(Path(p) for p in (extra_seeds or []))
    for d in sources:
        if d is not None and d.is_dir():
            files.extend(sorted(p for p in d.iterdir() if p.is_file()))
    for f in files:
        h.update(f.name.encode("utf-8", errors="replace"))
        h.update(b"\0")
        h.update(f.read_bytes())
        h.update(b"\0")
    return h.hexdigest()[:16]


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


def run_mutator_container(script_host: Path, corpus_in_dirs: list[Path],
                          corpus_out: Path, target_key: str) -> dict:
    """One-off container run of run_mutator_script.py.

    Stages every file from every input corpus directory (default seeds + any
    survived extra seeds) into a single read-only staging dir, mounts it and
    the output dir, and runs the LLM-written ``mutate(data: bytes) -> bytes``
    over each staged seed. Returns the container's JSON report.
    """
    work = REPO_ROOT / "artifacts" / "holdout" / "work" / target_key
    work.mkdir(parents=True, exist_ok=True)
    stage = work / "mutator_in"
    stage.mkdir(parents=True, exist_ok=True)
    # Reset the staging dir so we never feed a previous round's seeds.
    for p in stage.iterdir():
        if p.is_file():
            p.unlink()
    n_in = 0
    for d in corpus_in_dirs:
        if d is None:
            continue
        dp = Path(d)
        if not dp.is_dir():
            continue
        for f in sorted(p for p in dp.iterdir() if p.is_file()):
            (stage / f.name).write_bytes(f.read_bytes())
            n_in += 1

    mounts = {
        str(REPO_ROOT / "src"): "/repo/src:ro",
        str(REPO_ROOT / "experiments" / "research"): "/repo/experiments/research:ro",
        str(work): f"/repo/artifacts/holdout/work/{target_key}",
    }
    violations = validate_mounts(DEFAULT_POLICY, mounts)
    if violations:
        raise RuntimeError(f"mount policy: {violations}")
    script_rel = script_host.relative_to(work).as_posix()
    stage_rel = stage.relative_to(work).as_posix()
    out_rel = corpus_out.relative_to(work).as_posix()
    cmd = ["docker", "run", "--rm", "--network", "none",
           "--cpus", DEFAULT_POLICY.cpu_limit, "--memory", DEFAULT_POLICY.memory_limit,
           "--pids-limit", str(DEFAULT_POLICY.pids_limit),
           "--entrypoint", "python3"]
    for host_p, c_p in mounts.items():
        cmd += ["-v", f"{host_p}:{c_p}"]
    cmd += ["-w", "/repo", CONTAINER_IMAGE,
            "experiments/research/run_mutator_script.py",
            f"/repo/artifacts/holdout/work/{target_key}/{script_rel}",
            f"/repo/artifacts/holdout/work/{target_key}/{stage_rel}",
            f"/repo/artifacts/holdout/work/{target_key}/{out_rel}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                           encoding="utf-8", errors="replace")
    line = (proc.stdout or "").strip().splitlines()
    if not line:
        return {"error": f"no output rc={proc.returncode}",
                "stderr": (proc.stderr or "")[-500:], "staged_inputs": n_in}
    try:
        report = json.loads(line[-1])
    except json.JSONDecodeError:
        return {"error": f"bad JSON: {line[-1][:200]}", "rc": proc.returncode,
                "staged_inputs": n_in}
    report.setdefault("staged_inputs", n_in)
    return report


async def run_seed_loop(
    *,
    target_key: str,
    cfg: dict,
    episodes: int,
    seconds: int,
    mode: str,
    stall_k: int,
    min_growth_pct: float,
    max_tokens: int,
    run_id: str | None = None,
    gen: InputScriptGenerator | None = None,
    fuzzer=None,
    materializer=None,
    mutator_materializer=None,
    mutator_mode: str = "mutate",
    artifacts_dir: Path | None = None,
    work_out_dir: Path | None = None,
) -> dict:
    """The closed loop, with the container fuzz + seed materialization steps
    dependency-injected so the orchestration (stall detection, parent-hash
    provenance, uncovered-function feedback, survival selection) is testable
    without Docker or Ollama.

    ``fuzzer`` has the same shape as :func:`run_full_track._run_container_fuzz`
    and MUST return the holdout-track manifest dict — which (since
    ``run_holdout_track.run_track`` builds with ``coverage=True`` and calls
    ``collect_function_coverage``) already carries ``function_coverage`` and
    ``llvm_cov.uncovered``. Those names flow into the LLM prompt via
    :func:`summarize_gap` -> :meth:`EvolutionContext.render_feedback`; no
    function names are ever invented when the block is absent.

    Returns the durable run log dict (also written to
    ``artifacts_dir/<run_id>.json`` when ``artifacts_dir`` is given).
    """
    fmt = FMT_BY_TARGET.get(target_key, "json")
    run_id = run_id or f"llmseed-{uuid.uuid4().hex[:10]}"
    out_dir = work_out_dir or (
        REPO_ROOT / "artifacts" / "holdout" / "work" / target_key
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    if artifacts_dir is not None:
        artifacts_dir.mkdir(parents=True, exist_ok=True)

    fuzz = fuzzer or full._run_container_fuzz
    mat = materializer or run_seed_script_container
    mut_mat = mutator_materializer or run_mutator_container
    gen = gen or InputScriptGenerator(llm=None)

    # Byte-level input provenance: the default seed corpus is constant across
    # episodes; only the survived extra seeds move between rounds. Resolve it
    # once so every episode fingerprints the same on-disk default corpus.
    default_seed_dir = (
        REPO_ROOT / cfg["seed_dir"] if cfg.get("seed_dir") else None
    )

    log: dict = {
        "run_id": run_id, "target": target_key, "format": fmt,
        "mode": mode, "mutator_mode": mutator_mode,
        "episodes": episodes, "seconds": seconds,
        "stall_k": stall_k, "min_growth_pct": min_growth_pct,
        "rounds": [], "ft_series": [], "llm_script_calls": 0,
        "llm_script_failures": 0, "seeds_injected": 0, "seeds_survived": 0,
        "crashes": 0, "generations": [],
        # section 4.E: classified generation failures + unified probe
        # cost/crash accounting (every exploratory probe is booked here, not
        # silently absorbed).
        "failure_breakdown": {},
        "probe_cost_seconds": 0.0,
        "probe_crashes": 0,
    }
    extra_seeds: list[Path] = []
    hypothesis = f"boundary conditions and malformed {fmt} near parser entry points"
    # Multi-generation evolution memory: accumulates every LLM-seed round so
    # the next stalled generation sees what prior generations tried, what
    # survived, and where coverage is stuck (ft-saturation proxy + the real
    # uncovered-function list when the manifest carries one).
    evolve = EvolutionContext()
    # Provenance cursor: episode N+1's input_hash parents episode N's.
    prev_input_hash: str | None = None
    # section 4.E: persistent on-disk accumulating extra-seed corpus. Created
    # once per run; mutated outputs are MERGED into it (SHA-256 dedup, never
    # replacing the old extra_seeds), and every later episode feeds this same
    # snapshot dir. Old generations are kept as effective ancestors.
    accumulator = CorpusAccumulator(
        out_dir / "llm_seeds" / run_id / "accumulated_extra"
    )

    for ep in range(episodes):
        ep_tag = f"{run_id}/ep{ep+1}"
        # Byte-level fingerprint of the corpus THIS episode feeds to libFuzzer.
        input_hash = corpus_input_hash(default_seed_dir, extra_seeds)
        mode_label = "llm_seed" if extra_seeds else "baseline"
        report = fuzz(
            target_key, seconds, ep_workdir=f"llmseed/{ep_tag}",
            extra_seeds=extra_seeds or None,
        )
        ft = _extract_ft(report)
        crashes = _extract_crashes(report)
        log["ft_series"].append(ft)
        log["crashes"] += crashes
        print(f"[ep{ep+1}] ft={ft} crashes={crashes} extra_seeds={len(extra_seeds)}")

        round_rec: dict = {
            "episode": ep + 1, "ft": ft, "crashes": crashes,
            # Input-recipe provenance chain (byte-level sha256 of the corpus
            # files fed this episode; parent = previous episode's digest).
            "input_hash": input_hash,
            "parent_hash": prev_input_hash,
            "mode": mode_label,
            "observation_ft": ft,
        }

        if mode == "llm" and stalled(log["ft_series"], stall_k, min_growth_pct):
            log["llm_script_calls"] += 1
            print(f"[ep{ep+1}] coverage stalled -> asking T2 for {mutator_mode} script")
            api = TARGET_API_HINT.get(target_key, target_key)
            # Feedback injection: gap = ft-saturation proxy PLUS the real
            # llvm-cov uncovered-function list when the manifest carries it
            # (extract_uncovered_functions reads report["llvm_cov"]["uncovered"]
            # and report["function_coverage"]); empty unless present.
            gap = summarize_gap(report, log["ft_series"], extra_seeds)
            # Coarse reachable-surface filter: drop harness-only accessors /
            # printers / destructors that new parser inputs can never reach.
            # filter_uncovered_for_llm degrades to the original list if the
            # heuristic would empty it.
            filtered_uncovered = tuple(
                filter_uncovered_for_llm(list(gap.uncovered_functions))
            )
            if filtered_uncovered != gap.uncovered_functions:
                gap = replace(gap, uncovered_functions=filtered_uncovered)
            feedback = evolve.render_feedback(gap)
            round_rec["coverage_gap"] = gap.as_feedback_note()
            round_rec["uncovered_functions"] = list(gap.uncovered_functions)
            round_rec["llm_mode"] = mutator_mode
            try:
                code, meta = await gen.generate(
                    hypothesis, api, fmt=fmt,
                    max_tokens=max_tokens,
                    feedback_context=feedback,
                    mode=mutator_mode,
                )
            except Exception as exc:  # noqa: BLE001
                code, meta = "", {"error": f"{type(exc).__name__}: {exc}"}
            if mutator_mode == "mutate":
                ok, reason = host_mutator_check(code) if code else (False, "empty")
            else:
                ok, reason = host_syntax_check(code) if code else (False, "empty")
            round_rec["script"] = {"ok": ok, "reason": reason, "meta": meta}
            if not ok:
                # section 4.E: classify the LLM script failure instead of just
                # counting "one failure". Empty output / non-script falls to
                # runtime_exception; a max_tokens cutoff (unclosed bracket /
                # unterminated string) is length_truncated, not a grammar bug.
                kind = (
                    classify_mutator_script_failure(code, reason)
                    if code else FailureKind.RUNTIME_EXCEPTION.value
                )
                breakdown = log["failure_breakdown"]
                breakdown[kind] = breakdown.get(kind, 0) + 1
                round_rec["script"]["failure_kind"] = kind
                log["llm_script_failures"] += 1
                log["rounds"].append(round_rec)
                prev_input_hash = input_hash
                continue

            script_dir = out_dir / "llm_seeds" / run_id / f"gen{ep+1}"
            script_dir.mkdir(parents=True, exist_ok=True)
            if mutator_mode == "mutate":
                script_path = script_dir / "mutate.py"
                script_path.write_text(code, encoding="utf-8")
                out_dir_mut = script_dir / "mutated"
                out_dir_mut.mkdir(exist_ok=True)
                # Apply the mutator to the current corpus (default seeds + any
                # accumulated extra seeds). The container stages them read-only.
                corpus_in = [default_seed_dir, *extra_seeds]
                res = mut_mat(script_path, corpus_in, out_dir_mut, target_key)
                round_rec["materialize"] = res

                # section 4.E: fold the container's mutated outputs through the
                # on-disk SHA-256 accumulator. This MERGES them into the
                # accumulated extra corpus instead of replacing it, and dedups
                # no-change / already-seen outputs so a wobbling ft can never
                # book a duplicate as a gain.
                parent_lookup = _load_parent_seeds(corpus_in)
                out_blobs: list[bytes] = []
                parent_digests: list[str | None] = []
                no_change_parents: list[str | None] = []
                n_no_change = 0
                mutated_files = sorted(
                    p for p in out_dir_mut.iterdir() if p.is_file()
                ) if out_dir_mut.exists() else []
                for out_f in mutated_files:
                    out_bytes = out_f.read_bytes()
                    parent_name = out_f.name.removeprefix("mut-")
                    parent_bytes = parent_lookup.get(parent_name)
                    parent_digest = (
                        input_sha256(parent_bytes) if parent_bytes is not None else None
                    )
                    if parent_bytes is not None and detect_no_change(parent_bytes, out_bytes):
                        # The mutator returned the parent byte-for-byte: zero new
                        # structure. Do NOT feed it to the accumulator and never
                        # book it as new coverage; just record the parent.
                        n_no_change += 1
                        no_change_parents.append(parent_digest)
                        continue
                    out_blobs.append(out_bytes)
                    parent_digests.append(parent_digest)
                acc_report = accumulator.add_batch(
                    out_blobs, parent_hashes=parent_digests
                )
                n_seeds = acc_report.n_accepted
                seed_dir = accumulator.snapshot_dir
                round_rec["accumulation"] = {
                    "input_files": int(res.get("input_files", len(parent_lookup))),
                    "output_files": int(res.get("output_files", len(mutated_files))),
                    "new_hashes": list(acc_report.accepted_hashes),
                    "duplicate_hashes": list(acc_report.duplicate_hashes),
                    "parent_seed_hashes": [
                        h for h in parent_digests if h is not None
                    ],
                    "no_change_parent_hashes": [
                        h for h in no_change_parents if h is not None
                    ],
                    "no_change": n_no_change,
                    "cumulative_seeds": acc_report.cumulative_seeds,
                    "snapshot_dir": str(accumulator.snapshot_dir),
                }
                # The container already reports per-file errors; book them as
                # runtime exceptions rather than pretending success.
                for _err in res.get("errors", []) or []:
                    bk = log["failure_breakdown"]
                    k = FailureKind.RUNTIME_EXCEPTION.value
                    bk[k] = bk.get(k, 0) + 1
                if n_seeds == 0:
                    # Script ran, but every output was a duplicate / no-change:
                    # nothing new to probe, and this is NOT a script failure.
                    round_rec["survival"] = {
                        "survived": False,
                        "reason": "no_new_inputs_after_dedup",
                        "n_seeds": 0,
                        "new_hashes": [],
                        "duplicate_hashes": list(acc_report.duplicate_hashes),
                        "no_change": n_no_change,
                        "probe_parent_hash": input_hash,
                        "probe_mode": "exploratory",
                    }
                    log["rounds"].append(round_rec)
                    prev_input_hash = input_hash
                    continue
            else:
                script_path = script_dir / "gen.py"
                script_path.write_text(code, encoding="utf-8")
                seed_dir = script_dir / "seeds"
                seed_dir.mkdir(exist_ok=True)
                res = mat(script_path, seed_dir, target_key)
                round_rec["materialize"] = res
                n_seeds = int(res.get("seeds", 0))
            if n_seeds == 0:
                log["llm_script_failures"] += 1
                log["rounds"].append(round_rec)
                prev_input_hash = input_hash
                continue

            # Run ONE exploratory probe against the MERGED corpus (default
            # seeds + the accumulated extra seeds). ft before/after and the
            # probe's crashes + wall cost are booked on this run; a single
            # probe's ft wobble is recorded but never used to *replace* the old
            # corpus (section 4.E).
            probe_tag = f"{run_id}/ep{ep+1}-probe"
            t_probe = time.perf_counter()
            probe = fuzz(
                target_key, seconds, ep_workdir=f"llmseed/{probe_tag}",
                extra_seeds=[seed_dir],
            )
            probe_wall = time.perf_counter() - t_probe
            probe_ft = _extract_ft(probe)
            probe_crashes = _extract_crashes(probe)
            probe_cost = _extract_cost_seconds(probe, probe_wall)
            baseline_ft = ft
            survived = (
                probe_ft is not None and baseline_ft is not None
                and probe_ft > baseline_ft
            )
            probe_input_hash = corpus_input_hash(default_seed_dir, [seed_dir])
            log["probe_cost_seconds"] += probe_cost
            log["probe_crashes"] += probe_crashes
            log["crashes"] += probe_crashes
            accum = round_rec.get("accumulation", {})
            round_rec["survival"] = {
                "baseline_ft": baseline_ft, "probe_ft": probe_ft,
                "ft_before": baseline_ft, "ft_after": probe_ft,
                "ft_delta": (
                    probe_ft - baseline_ft
                    if probe_ft is not None and baseline_ft is not None else None
                ),
                "survived": survived, "n_seeds": n_seeds,
                "new_hashes": list(accum.get("new_hashes", [])),
                "duplicate_hashes": list(accum.get("duplicate_hashes", [])),
                "cost_seconds": probe_cost,
                "crashes": probe_crashes,
                "probe_input_hash": probe_input_hash,
                "probe_parent_hash": input_hash,
                "parent_input_hash": input_hash,
                "observation_prompt": gap.as_feedback_note(),
                "probe_mode": "exploratory",
                # Single-probe ft movement is an observation, NOT proof the
                # mutation caused the gain (ft wobbles run to run).
                "gain_attributed": False,
            }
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
            if mutator_mode == "mutate":
                # section 4.E: always MERGE the deduped new seeds into the
                # accumulating on-disk corpus. The probe fed the merged corpus,
                # old seeds are never replaced, and ft_delta is recorded as an
                # observation rather than as proof the mutation caused it.
                extra_seeds = [accumulator.snapshot_dir]
                log["seeds_survived"] += n_seeds
                print(f"[ep{ep+1}] mutate merged {n_seeds} new seed(s) "
                      f"(cumulative {len(accumulator)}); "
                      f"ft {baseline_ft}->{probe_ft} ft_delta={survived} (obs only)")
            elif survived:
                extra_seeds = [seed_dir]
                log["seeds_survived"] += n_seeds
                print(f"[ep{ep+1}] seeds survived: {baseline_ft} -> {probe_ft} ft")
            else:
                print(f"[ep{ep+1}] seeds rejected: {baseline_ft} -> {probe_ft} ft")
        log["rounds"].append(round_rec)
        prev_input_hash = input_hash

    if artifacts_dir is not None:
        out_path = artifacts_dir / f"{run_id}.json"
        out_path.write_text(json.dumps(log, indent=2), encoding="utf-8")
        log["artifact"] = str(out_path)
    return log


async def main_async(args: argparse.Namespace) -> int:
    target_key = args.target
    cfg = _load_target_cfg(target_key)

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

    artifacts_dir = REPO_ROOT / "artifacts" / "holdout" / "llm_seed_loop"
    log = await run_seed_loop(
        target_key=target_key, cfg=cfg,
        episodes=args.episodes, seconds=args.seconds, mode=args.mode,
        stall_k=args.stall_k, min_growth_pct=args.min_growth_pct,
        max_tokens=args.max_tokens, gen=gen,
        mutator_mode=args.mutator_mode,
        artifacts_dir=artifacts_dir,
    )
    print(f"\n=== {args.mode} done ===")
    print(f"ft series: {log['ft_series']}")
    print(f"script calls={log['llm_script_calls']} failures={log['llm_script_failures']} "
          f"injected={log['seeds_injected']} survived={log['seeds_survived']} "
          f"crashes={log['crashes']}")
    print(f"log: {log.get('artifact')}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True)
    p.add_argument("--episodes", type=int, default=4)
    p.add_argument("--seconds", type=int, default=40)
    p.add_argument("--mode", choices=["llm", "no-llm"], default="llm")
    p.add_argument("--mutator-mode", choices=["seed", "mutate"], default="mutate",
                   help="stall-branch behavior: 'mutate' = LLM writes "
                        "mutate(data:bytes)->bytes applied to existing corpus; "
                        "'seed' = legacy generate()->list[bytes] static batch.")
    p.add_argument("--stall-k", type=int, default=2)
    p.add_argument("--min-growth-pct", type=float, default=0.02)
    p.add_argument("--max-tokens", type=int, default=2048)
    args = p.parse_args()
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
