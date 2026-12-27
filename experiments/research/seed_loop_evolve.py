"""ELFuzz-style coverage-feedback multi-round seed evolution (S2).

Upgrades the one-shot static LLM seed loop (seed_loop.py) into a feedback
evolution loop:

  Phase 1  baseline arm: run the fixed seed corpus N times, record ft.
  Phase 2  evolution arm: from an initial generator, for R rounds:
             (a) fuzz with current generator seeds, read ft + uncovered
                 functions from llvm-cov (structural coverage gap only);
             (b) feed the gap list to local 7b, ask it to revise generate();
             (c) probe the revised generator; ELITISM: keep the revision
                 only if its single-run ft beats the incumbent, else revert;
  Phase 3  final paired comparison: N repeats of the best-evolved generator
           vs the N baseline repeats, scored by fuzz_stats.compare()
           (Vargha-Delaney A12 + one-sided Mann-Whitney U).

ISOLATION (leak_audit): prompts and run-side code only describe *structural
coverage gaps* (uncovered parser functions observed in the run, ft numbers).
No CVE ids, no "expected function", no trigger shape, no crash hints.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402

IMAGE = DEFAULT_RESEARCH_IMAGE
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))

# Reuse the AST whitelist + wrapper + docker helper from the MVP loop.
from seed_loop import (  # noqa: E402
    WRAPPER,
    docker_py,
    validate_script,
)
from fuzz_stats import compare  # noqa: E402

sys.path.insert(0, str(REPO_ROOT / "src"))
from vulnagent.research.decision_trace import DecisionTrace  # noqa: E402

INITIAL_PROMPT = """Write a Python script EXACTLY in this shape (fill in the 15 byte literals; do NOT change the skeleton):

import random, string

def generate():
    out = []
    out.append(b'{"name":"alice","age":30}')
    out.append(b'[1, 2, [3, [4, [5]]]]')
    out.append(b"")   # TODO: replace with more varied JSON bytes literals
    # ... add 12 more out.append(b'...') calls ...
    return out

Requirements:
- EXACTLY 15 out.append(b'...') lines before `return out`.
- Every appended literal MUST be a bytes literal (b'...' or b"..."") containing valid JSON text.
- Vary: nested objects/arrays depth ~8, long strings (>200 chars), unicode escapes (\\u00e9), negative/float/large numbers (1.5e10), escaped quotes, empty array, duplicate keys, whitespace.
- NO yield, NO generators, NO open/exec/eval, NO imports beyond string/random.
- Output ONLY the code block, no prose."""


EVOLVE_PROMPT_TEMPLATE = """You are iteratively improving a Python fuzz seed generator for a JSON parser.
The skeleton MUST stay exactly this shape (fill in the 15 byte literals):

import random, string

def generate():
    out = []
    out.append(b'...')
    # ... 15 lines total ...
    return out

Last round the fuzzer reached feature count ft={prev_ft} (higher = more code paths).
The following parser functions were observed as NOT YET REACHED (structural coverage gaps only -- do NOT assume any is buggy; just write JSON inputs that exercise those parsing paths):

{gap_list}

Your task: REWRITE the 15 b'...' literals above so they specifically exercise the uncovered paths. Vary: deep nesting, long strings, many forms of unicode escapes, numbers (exponent, negative, large magnitude), escaped quotes/backslashes, arrays of objects, duplicate keys, nested empty containers, whitespace. Keep every literal valid JSON.

Hard rules:
- EXACTLY 15 out.append(b'...') lines, then `return out`.
- Every element MUST be a bytes literal (b'...'). NO yield, NO generator.
- Imports ONLY: string, random. NO open/exec/eval/input/file IO.
- Output ONLY the code block, no prose."""


async def ask_llm(prompt: str, system: str) -> str:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    from vulnagent.llm.router import LLMRouter, ModelTier
    from vulnagent.settings import Settings

    settings = Settings()
    router = LLMRouter.from_settings(settings)
    router.configure_tiers(
        reasoner=settings.reasoner_provider,
        default=settings.llm_provider,
        local=settings.local_model_provider,
    )
    llm = router.get_tier(ModelTier.T2)
    out = await llm.generate(
        prompt,
        system_prompt=system,
        max_tokens=4096,
        temperature=0.7,
    )
    t = out.strip()
    # Extract the first fenced code block regardless of surrounding prose.
    if "```" in t:
        parts = t.split("```")
        # parts alternate: pre, block1, post1, block2, ...
        for i in range(1, len(parts) - 1, 2):
            cand = parts[i].strip()
            if cand.startswith("python"):
                cand = cand[6:].strip()
            if cand:
                t = cand
                break
    return t.strip()


def run_one_fuzz(target: str, workdir_rel: str | Path, seconds: int,
                 extra_seeds_dir: Path | None = None) -> dict:
    """One containerized fuzz campaign; returns the parsed manifest dict."""
    workdir_posix = Path(workdir_rel).as_posix()
    args = [
        "experiments/research/run_holdout_track.py",
        "--target", target,
        "--workdir", workdir_posix,
        "--seconds", str(seconds),
    ]
    if extra_seeds_dir is not None:
        # Path as seen inside the container (POSIX).
        rel = extra_seeds_dir.relative_to(REPO_ROOT).as_posix()
        args += ["--extra-seeds", f"/repo/{rel}"]
    r = docker_py(args)
    print(f"[fuzz rc={r.returncode}] wd={workdir_posix}")
    if r.returncode != 0:
        print("[stderr tail]", (r.stderr or "")[-500:])
    mf = REPO_ROOT / workdir_rel / target / "manifest.json"
    if not mf.is_file():
        raise RuntimeError(f"manifest missing after fuzz: {mf}\nstdout tail: {r.stdout[-500:]}\nstderr tail: {r.stderr[-500:]}")
    return json.loads(mf.read_text(encoding="utf-8"))


def materialize_seeds(gen_src: str, seeds_out_dir: Path, tag: str) -> int:
    """Write gen_src to a temp file, exec it in the container, count seeds."""
    seeds_out_dir.mkdir(parents=True, exist_ok=True)
    gen_host = seeds_out_dir.parent / f"_gen_{tag}.py"
    gen_host.write_text(gen_src, encoding="utf-8")
    wrapper = WRAPPER.format(
        gen_path=str(gen_host.relative_to(REPO_ROOT)).replace("\\", "/"),
        out_dir=str(seeds_out_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
    )
    wrapper_host = seeds_out_dir.parent / f"_wrapper_{tag}.py"
    wrapper_host.write_text(wrapper, encoding="utf-8")
    r = docker_py([str(wrapper_host.relative_to(REPO_ROOT)).replace("\\", "/")])
    print(f"[generate rc={r.returncode}] tag={tag} stdout={(r.stdout or '').strip()[-200:]}")
    n = len([p for p in seeds_out_dir.glob("seed_*") if p.is_file()])
    return n


def gap_summary(manifest: dict, cap: int = 25) -> list[str]:
    """Structural coverage gap from the manifest's llvm-cov block.

    Only function names observed as uncovered in the target library are
    returned. This is factual run output, not a pre-baked answer.
    """
    llvm = manifest.get("llvm_cov") or {}
    uncovered = llvm.get("uncovered") or []
    if not uncovered:
        # Honest fallback: no coverage data available.
        return []
    return [str(name) for name in uncovered[:cap]]


# Public API functions the fuzz harness actually calls (S2 Route A extended
# harness: Parse -> Duplicate -> Print/PrintUnformatted -> generic tree walk
# -> Compare). Any other `cJSON_*` public symbol is structurally unreachable
# from this harness and filtering it out is NOT hiding a bug -- it is removing
# feedback noise (an accessor the harness never invokes cannot be "reached"
# by better bytes).
_HARNESS_ENTRIES_CJSON = {
    "cJSON_Parse", "cJSON_Duplicate",
    "cJSON_Print", "cJSON_PrintUnformatted", "cJSON_Delete",
    "cJSON_GetArraySize", "cJSON_GetArrayItem",
    "cJSON_GetObjectItem", "cJSON_GetObjectItemCaseSensitive",
    "cJSON_IsInvalid", "cJSON_IsFalse", "cJSON_IsTrue", "cJSON_IsBool",
    "cJSON_IsNull", "cJSON_IsNumber", "cJSON_IsString", "cJSON_IsArray",
    "cJSON_IsObject", "cJSON_IsRaw",
    "cJSON_Compare",
}

# Internal static helpers (lowercase, reported as "cJSON.c:func") that are
# ONLY called by public-API functions the harness does NOT invoke. They are
# structurally unreachable from the harness entry set, so feeding them to the
# LLM is noise. We keep the ones that sit on the Parse/Print/Duplicate paths
# and CAN be activated by better input bytes (e.g. skip_oneline_comment).
_UNREACHABLE_STATICS_CJSON = {
    "cJSON.c:add_item_to_array",
    "cJSON.c:add_item_to_object",
    "cJSON.c:create_reference",
    "cJSON.c:replace_item_in_object",
    "cJSON.c:cast_away_const",
    "cJSON.c:minify_string",
    "cJSON.c:get_array_item",
    "cJSON.c:get_object_item",
    "cJSON.c:case_insensitive_strcmp",
}


def filter_reachable_gaps(uncovered: list[str], target: str) -> list[str]:
    """Route B: keep only harness-reachable-but-uncovered functions.

    For cJSON we know the harness entry set. A `cJSON_*` public symbol not
    in that set is structurally unreachable (the harness never calls it), so
    feeding it to the LLM is noise. Internal static helpers (lowercase,
    reported as ``cJSON.c:func_name``) may still be reachable from Parse/Print
    and are kept.
    """
    if not target.startswith("cjson"):
        # For other targets we don't have a curated entry set yet; keep all
        # uncovered names (honest: no false precision).
        return list(uncovered)
    out: list[str] = []
    for name in uncovered:
        n = str(name)
        if n in _UNREACHABLE_STATICS_CJSON:
            continue
        if n.startswith("cJSON_"):
            # Public API: keep only if the harness actually calls it.
            if n in _HARNESS_ENTRIES_CJSON:
                out.append(n)
            # else: structurally unreachable, drop.
        else:
            # Internal static helper on the Parse/Print/Duplicate path.
            out.append(n)
    return out


def build_trace_from_paired(paired: dict, *, task_id: str, run_id: str) -> DecisionTrace:
    """Reconstruct an auditable Observation→Decision→Input→Observation trace
    from a finished paired_comparison.json (backfill, no new fuzz runs).

    The causal chain per evolution round is:
      observe_coverage(incumbent) -> revise_generator -> apply_inputs ->
      observe_coverage(revised) -> decision(keep/revert)
    with baseline-arm observations before and evolved-arm observations after.
    """
    trace = DecisionTrace(task_id=task_id, run_id=run_id)
    seconds = int(paired.get("seconds_per_run", 0))
    target = paired.get("target", "?")

    # Phase 1: baseline observations (no feedback).
    for i, ft in enumerate(paired.get("baseline_fts", [])):
        trace.record(
            action="observe_coverage",
            rationale=(
                f"baseline rep{i} ({target}, no feedback): ft={ft}, "
                f"fixed seed corpus only"
            ),
            gap_kind="baseline_no_feedback",
            fuzz_seconds=seconds,
            budget_snapshot={"phase": "baseline", "rep": i, "ft": ft},
        )

    best_seen: int | None = None
    for entry in paired.get("rounds_log", []):
        r = int(entry.get("round", -1))
        ft_inc = entry.get("incumbent_ft")
        n_inc = entry.get("incumbent_seeds", 0)
        gaps = entry.get("uncovered_sample") or []
        # Observation: incumbent fuzz.
        trace.record(
            action="observe_coverage",
            rationale=(
                f"round {r} incumbent fuzz: ft={ft_inc}, seeds={n_inc}, "
                f"uncovered target-library functions observed={len(gaps)} "
                f"(sample: {gaps[:3]})"
            ),
            gap_kind="parser_uncovered_functions",
            fuzz_seconds=seconds,
            budget_snapshot={
                "phase": "evolution", "round": r, "side": "incumbent",
                "ft": ft_inc, "seeds": n_inc,
                "uncovered_count": len(gaps),
            },
            candidate_id=f"gen_r{r}_incumbent",
        )
        if ft_inc is not None and (best_seen is None or ft_inc > best_seen):
            best_seen = ft_inc

        if not entry.get("revision_valid", False):
            trace.record(
                action="revise_generator",
                rationale=(
                    f"round {r}: LLM revision rejected by AST whitelist "
                    f"({entry.get('revision_note','?')}); no new generator adopted"
                ),
                gap_kind="generator_revision",
                budget_snapshot={"phase": "evolution", "round": r,
                                  "decision": "reject_invalid"},
                candidate_id=f"gen_r{r}_rejected",
            )
            continue

        ft_rev = entry.get("revised_ft")
        n_rev = entry.get("revised_seeds", 0)
        if ft_rev is None:
            trace.record(
                action="revise_generator",
                rationale=(
                    f"round {r}: LLM revision passed AST but only produced "
                    f"{n_rev} usable bytes seeds (<5); rejected as no-input"
                ),
                gap_kind="generator_revision",
                budget_snapshot={"phase": "evolution", "round": r,
                                  "decision": "reject_no_input"},
                candidate_id=f"gen_r{r}_noinput",
            )
            continue

        # Decision: revise_generator asked for.
        trace.record(
            action="revise_generator",
            rationale=(
                f"round {r}: asked 7b to revise generate() targeting "
                f"uncovered parser functions; AST whitelist ok; produced "
                f"{n_rev} seeds"
            ),
            gap_kind="generator_revision",
            budget_snapshot={"phase": "evolution", "round": r,
                              "decision": "asked_llm"},
            candidate_id=f"gen_r{r}_revised",
        )
        # Input step: seeds materialized.
        trace.record(
            action="apply_inputs",
            rationale=(
                f"round {r}: materialized {n_rev} LLM-written seeds into "
                f"seeds_revised/ and merged into the fuzz corpus"
            ),
            gap_kind="seeds_applied",
            fuzz_seconds=0,
            budget_snapshot={"phase": "evolution", "round": r,
                              "seeds_dir": f"rounds/r{r}/seeds_revised",
                              "seed_count": n_rev},
            candidate_id=f"gen_r{r}_revised",
        )
        # Observation: revised fuzz.
        trace.record(
            action="observe_coverage",
            rationale=(
                f"round {r} revised fuzz: ft={ft_rev} vs incumbent "
                f"{ft_inc} (delta={None if ft_inc is None else ft_rev - ft_inc})"
            ),
            gap_kind="revision_effect",
            fuzz_seconds=seconds,
            budget_snapshot={"phase": "evolution", "round": r, "side": "revised",
                              "ft": ft_rev, "seeds": n_rev},
            candidate_id=f"gen_r{r}_revised",
        )
        # Elite decision.
        kept = bool(entry.get("elite_kept", False))
        note = entry.get("note", "")
        if kept:
            decision_action = "revise_generator"
            rationale = (
                f"round {r} elite: KEEP revised generator "
                f"(ft={ft_rev} beats incumbent {ft_inc} and historical best "
                f"{best_seen}); note={note}"
            )
            best_seen = ft_rev
        else:
            decision_action = "keep_incumbent"
            rationale = (
                f"round {r} elite: KEEP INCUMBENT / revert "
                f"(revised ft={ft_rev} vs incumbent {ft_inc}, "
                f"historical best {best_seen}); note={note}. The un-promising "
                f"revised generator is NOT fed to future rounds."
            )
        trace.record(
            action=decision_action,
            rationale=rationale,
            gap_kind="elite_decision",
            budget_snapshot={"phase": "evolution", "round": r,
                              "decision": "keep" if kept else "revert",
                              "historical_best": best_seen},
            candidate_id=f"gen_r{r}_revised" if kept else f"gen_r{r}_incumbent",
        )

    # Phase 3: final evolved-arm observations.
    for i, ft in enumerate(paired.get("evolved_fts", [])):
        trace.record(
            action="observe_coverage",
            rationale=(
                f"evolved rep{i} ({target}, best generator under test): ft={ft}"
            ),
            gap_kind="final_paired_arm",
            fuzz_seconds=seconds,
            budget_snapshot={"phase": "final_evolved", "rep": i, "ft": ft},
            candidate_id="best_generator",
        )

    stats = paired.get("paired_stats") or {}
    trace.record(
        action="revise_generator",
        rationale=(
            f"final paired verdict: A12={stats.get('a12_b_gt_a')}, "
            f"one-sided p={stats.get('one_sided_p')}, "
            f"n_a={stats.get('n_a')}, n_b={stats.get('n_b')}; "
            f"verdict={stats.get('verdict')}"
        ),
        gap_kind="final_verdict",
        budget_snapshot={"phase": "final"},
    )
    return trace


def assemble_trace_record(trace, *, is_backfill: bool) -> dict:
    """Build the decision_trace.json record dict.

    Batch F: backfilled traces (reconstructed afterwards from a finished
    paired_comparison.json, run_id containing "backfill") are NOT live
    autonomous decisions -- they are a retrospective narrative built from
    saved results. They get ``is_backfill: true`` plus an explicit warning
    note so nobody counts backfilled steps as autonomy evidence. Live runs
    get ``is_backfill: false`` and no note.
    """
    record = {
        "task_id": trace.task_id,
        "run_id": trace.run_id,
        "num_steps": len(trace.to_records()),
        "steps": trace.to_records(),
        "is_backfill": bool(is_backfill),
    }
    if is_backfill:
        record["note"] = "backfilled trace, not live autonomous decisions"
    return record


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="cjson-1.7.18")
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--repeats", type=int, default=5,
                    help="N independent repeats per arm (paired comparison)")
    ap.add_argument("--rounds", type=int, default=3,
                    help="evolution rounds (>=3)")
    ap.add_argument("--out", default="artifacts/seedloop_evolve_2026-10-15")
    ap.add_argument("--backfill", default=None,
                    help="path to an existing paired_comparison.json; skip fuzz "
                         "and only rebuild decision_trace.json from it")
    ap.add_argument("--baseline-fts", default=None,
                    help="comma-separated list of baseline fts to reuse (skips "
                         "Phase 1 fuzz runs; for resuming after a crash)")
    args = ap.parse_args()

    # Backfill mode: no fuzz, just reconstruct the trace.
    if args.backfill:
        src = REPO_ROOT / args.backfill
        paired = json.loads(src.read_text(encoding="utf-8"))
        out_dir = src.parent
        trace = build_trace_from_paired(
            paired,
            task_id=f"seedloop-evolve:{paired.get('target','?')}",
            run_id="backfill-2026-10-15",
        )
        record = assemble_trace_record(trace, is_backfill=True)
        (out_dir / "decision_trace.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8",
        )
        print(f"[backfill] wrote {out_dir / 'decision_trace.json'} "
              f"with {record['num_steps']} steps")
        return 0

    out_root = REPO_ROOT / args.out
    out_root.mkdir(parents=True, exist_ok=True)
    t_start = time.time()

    # ------------------------------------------------------------------
    # Phase 1: baseline arm (no feedback), N repeats
    # ------------------------------------------------------------------
    print("=== PHASE 1: baseline arm ===")
    baseline_fts: list[int] = []
    baseline_manifests: list[str] = []
    if args.baseline_fts:
        baseline_fts = [int(x) for x in args.baseline_fts.split(",")]
        print(f"  reused baseline fts from CLI: {baseline_fts}")
    else:
        for i in range(args.repeats):
            wd = out_root / "baseline" / f"rep{i}"
            m = run_one_fuzz(args.target, wd.relative_to(REPO_ROOT).as_posix(), args.seconds)
            ft = m["fuzz"]["ft"]
            baseline_fts.append(ft)
            baseline_manifests.append(str(wd / args.target / "manifest.json"))
            print(f"  baseline rep{i}: ft={ft}")
            (out_root / "baseline" / f"rep{i}_ft.txt").write_text(str(ft), encoding="utf-8")

    # ------------------------------------------------------------------
    # Phase 2: feedback evolution
    # ------------------------------------------------------------------
    print("=== PHASE 2: feedback evolution ===")
    system = ("You write minimal, safe Python input generators for fuzzing a "
              "JSON parser. You only describe structural coverage, never bugs.")
    # Retry the flaky 7b a few times; fall back to a hardcoded valid generator.
    FALLBACK_GEN = (
        "import random, string\n\n"
        "def generate():\n"
        "    out = []\n"
        "    out.append(b'{\"a\":[1,2,3]}')\n"
        "    out.append(b'[1,2,[3,[4,[5]]]]')\n"
        "    out.append(b'{\"k\":\"v\",\"k\":\"w\"}')\n"
        "    out.append(b'\"hello world\"')\n"
        "    out.append(b'1.5e10')\n"
        "    out.append(b'-42')\n"
        "    out.append(b'true')\n"
        "    out.append(b'null')\n"
        "    out.append(b'[]')\n"
        "    out.append(b'{}')\n"
        "    out.append(b'{\"s\":\"a\\\\tb\"}')\n"
        "    out.append(b'[null,true,false,0,\"x\"]')\n"
        "    out.append(b'{\"nested\":{\"deep\":[1,{\"a\":2}]}}')\n"
        "    out.append(b'\"escaped \\\\\" quote\"')\n"
        "    out.append(b'  [ 1 , 2 ]  ')\n"
        "    return out\n"
    )
    current_gen = ""
    ok = False
    for attempt in range(5):
        current_gen = asyncio.run(ask_llm(INITIAL_PROMPT, system))
        ok, why = validate_script(current_gen)
        print(f"[initial gen attempt {attempt+1}] {why}")
        if ok:
            break
    if not ok:
        print("[initial gen] all retries failed; using fallback generator")
        current_gen = FALLBACK_GEN
        ok, why = validate_script(current_gen)
        print(f"[fallback gen validation] {why}")

    best_gen_src = current_gen
    best_ft: int | None = None
    rounds_log: list[dict] = []

    for r in range(args.rounds):
        rdir = out_root / "rounds" / f"r{r}"
        # (a) fuzz with incumbent generator
        seeds_dir = rdir / "seeds_incumbent"
        n_inc = materialize_seeds(current_gen, seeds_dir, f"r{r}_inc")
        m_inc = run_one_fuzz(
            args.target, (rdir.relative_to(REPO_ROOT) / "fuzz_incumbent").as_posix(),
            args.seconds, extra_seeds_dir=seeds_dir,
        )
        ft_inc = m_inc["fuzz"]["ft"]
        raw_gaps = gap_summary(m_inc, cap=200)
        gaps = filter_reachable_gaps(raw_gaps, args.target)[:25]
        print(f"  round {r}: incumbent ft={ft_inc}, seeds={n_inc}, "
              f"raw_uncovered={len(raw_gaps)}, reachable_uncovered={len(gaps)}")

        # (b) ask 7b to revise based on structural gap
        gap_list = "\n".join(f"  - {g}" for g in gaps) or "  (llvm-cov gap data unavailable; vary JSON structure broadly)"
        prompt = EVOLVE_PROMPT_TEMPLATE.format(prev_ft=ft_inc, gap_list=gap_list)
        new_src = asyncio.run(ask_llm(prompt, system))
        ok_new, why_new = validate_script(new_src)
        round_entry: dict = {
            "round": r,
            "incumbent_ft": ft_inc,
            "incumbent_seeds": n_inc,
            "uncovered_sample": gaps,
            "revision_valid": ok_new,
            "revision_note": why_new,
        }
        if not ok_new:
            print(f"  round {r}: revision rejected by AST whitelist: {why_new}")
            round_entry["elite_kept"] = False
            rounds_log.append(round_entry)
            # ft stays; incumbent unchanged
            if best_ft is None or ft_inc > best_ft:
                best_ft = ft_inc
                best_gen_src = current_gen
            continue

        # (c) probe revised generator
        seeds_rev = rdir / "seeds_revised"
        n_rev = materialize_seeds(new_src, seeds_rev, f"r{r}_rev")
        round_entry["revised_seeds"] = n_rev
        if n_rev < 5:
            print(f"  round {r}: revision produced only {n_rev} usable seeds; rejecting")
            round_entry["revised_ft"] = None
            round_entry["elite_kept"] = False
            round_entry["note"] = f"rejected: only {n_rev} bytes seeds materialized"
            rounds_log.append(round_entry)
            if best_ft is None or ft_inc > best_ft:
                best_ft = ft_inc
                best_gen_src = current_gen
            continue
        m_rev = run_one_fuzz(
            args.target, (rdir.relative_to(REPO_ROOT) / "fuzz_revised").as_posix(),
            args.seconds, extra_seeds_dir=seeds_rev,
        )
        ft_rev = m_rev["fuzz"]["ft"]
        round_entry["revised_ft"] = ft_rev
        round_entry["revised_seeds"] = n_rev
        print(f"  round {r}: revised ft={ft_rev} (incumbent {ft_inc})")

        # (d) ELITISM
        if best_ft is None or ft_rev > best_ft:
            best_ft = ft_rev
            best_gen_src = new_src
            current_gen = new_src
            round_entry["elite_kept"] = True
            round_entry["note"] = "revision kept (new best)"
        elif ft_inc >= ft_rev and (best_ft is not None and ft_inc >= best_ft):
            # revised not better than incumbent; revert
            round_entry["elite_kept"] = False
            round_entry["note"] = "revision worse than incumbent; reverted"
            if ft_inc > best_ft:
                best_ft = ft_inc
                best_gen_src = current_gen
        else:
            # revised beats incumbent but not historical best (shouldn't happen
            # given greedy-on-best, but record honestly)
            round_entry["elite_kept"] = False
            round_entry["note"] = "revision intermediate; best retained"
        rounds_log.append(round_entry)

    # Persist best generator
    (out_root / "best_generator.py").write_text(best_gen_src, encoding="utf-8")

    # ------------------------------------------------------------------
    # Phase 3: final paired N repeats with best-evolved generator
    # ------------------------------------------------------------------
    print("=== PHASE 3: final paired repeats (evolved arm) ===")
    evolved_fts: list[int] = []
    for i in range(args.repeats):
        rdir = out_root / "final_evolved" / f"rep{i}"
        seeds_dir = rdir / "seeds"
        n = materialize_seeds(best_gen_src, seeds_dir, f"final_{i}")
        m = run_one_fuzz(
            args.target, (rdir.relative_to(REPO_ROOT) / "fuzz").as_posix(),
            args.seconds, extra_seeds_dir=seeds_dir,
        )
        ft = m["fuzz"]["ft"]
        evolved_fts.append(ft)
        print(f"  evolved rep{i}: ft={ft} (seeds={n})")
        (out_root / "final_evolved" / f"rep{i}_ft.txt").write_text(str(ft), encoding="utf-8")

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------
    stats = compare([float(x) for x in baseline_fts],
                    [float(x) for x in evolved_fts])
    wall_min = round((time.time() - t_start) / 60.0, 1)
    result = {
        "target": args.target,
        "seconds_per_run": args.seconds,
        "repeats_per_arm": args.repeats,
        "evolution_rounds": args.rounds,
        "wall_clock_minutes": wall_min,
        "baseline_fts": baseline_fts,
        "evolved_fts": evolved_fts,
        "rounds_log": rounds_log,
        "paired_stats": stats,
        "leak_discipline": (
            "prompts contain only structural coverage gaps (uncovered "
            "function names from llvm-cov of the run) and ft numbers; "
            "no CVE ids, no expected-function hints, no trigger shapes."
        ),
    }
    out_json = out_root / "paired_comparison.json"
    out_json.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                        encoding="utf-8")

    # Auditable decision trace (Observation->Decision->Input->Observation).
    trace = build_trace_from_paired(
        result,
        task_id=f"seedloop-evolve:{args.target}",
        run_id=f"live-{time.strftime('%Y%m%d-%H%M%S')}",
    )
    trace_record = assemble_trace_record(trace, is_backfill=False)
    (out_root / "decision_trace.json").write_text(
        json.dumps(trace_record, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    print("=== PAIRED COMPARISON ===")
    print(json.dumps({
        "baseline_fts": baseline_fts,
        "evolved_fts": evolved_fts,
        "stats": stats,
        "wall_min": wall_min,
    }, ensure_ascii=False, indent=2))
    print(f"evidence dir: {out_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
