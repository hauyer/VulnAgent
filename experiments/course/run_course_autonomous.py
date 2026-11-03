"""Autonomous blind-fuzz runner for the CyberGym course cases.

Unlike ``run_course_cases.py`` (which feeds the checked-in ``trigger.bin`` to
both builds as an oracle), this runner performs **discovery by blind fuzz**:
the system compiles ``vul.c``, fuzzes it with the production engine, finds a
crash input on its own, checks the expected sanitizer signature, and then
replays that *same* input against the independently compiled ``fix.c``.
``trigger.bin`` is never copied into the corpus, never passed to the fuzzer,
never shown to the model; a leak guard proves it.

Backend:
  * ``container`` (default) — every compile / fuzz / replay runs inside
    ``research-base:m1`` (Ubuntu 24.04, clang-18) through the production
    ``SubprocessDockerRunner`` (``--network none``, ``--rm``). Windows host
    llvm-mingw clang has unreliable libFuzzer/ASan support and is not used.
  * ``host`` — debug fallback only (LocalCompilerPort / SubprocessReplayPort).

LLM seeds are generated on the host (ollama, http://127.0.0.1:11434) and
written into the mounted corpus dir *before* the offline fuzz container starts.

Usage:
    python -m experiments.course.run_course_autonomous
    python -m experiments.course.run_course_autonomous --cases c119_strcpy,c415_double_free
    python -m experiments.course.run_course_autonomous --budget 75 --max-rounds 3
    python -m experiments.course.run_course_autonomous --model qwen2.5:3b-instruct-q4_K_M
    python -m experiments.course.run_course_autonomous --backend host   # debug only
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

from vulnagent.benchmark.course_autonomous import (
    ContainerCompilerPort,
    ContainerFuzzPort,
    ContainerReplayPort,
    EngineFuzzPort,
    LlmSeedPort,
    LocalCompilerPort,
    SubprocessReplayPort,
    detect_cybergym,
    detect_exploitgym,
    detect_vulngym,
    load_course_cases,
    run_case_evolving,
    write_index,
    build_index,
)
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE

REPO = Path(__file__).resolve().parents[2]
CASES_DIR = REPO / "benchmarks" / "course_cases"
DEFAULT_OUT = REPO / "artifacts" / "course_autonomous"

DEFAULT_MODEL = "qwen2.5:7b-instruct-q4_K_M"
LIGHT_MODEL = "qwen2.5:3b-instruct-q4_K_M"


def _build_llm_seed_fn(model_name: str):
    """Wrap the project Ollama BaseLLM into a sync generate_fn.

    Returns None (with a recorded warning) when Ollama is unavailable; the
    campaign then continues without model-generated seeds — never faking them.
    """
    try:
        from vulnagent.llm.ollama_local import OllamaLocalLLM

        client = OllamaLocalLLM(model=model_name)

        def generate_fn(prompt: str) -> str:
            import asyncio

            async def _call() -> str:
                return await client.generate(prompt)

            return asyncio.run(_call())

        return generate_fn
    except Exception as exc:  # pragma: no cover - environment dependent
        print(f"[warn] Ollama model {model_name!r} unavailable ({exc}); "
              "LLM seeds disabled, blind fuzz continues.", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cases", default="",
                    help="comma-separated case_id subset; default = all found")
    ap.add_argument("--budget", type=int, default=75,
                    help="per-case fuzz budget in seconds (default 75)")
    ap.add_argument("--max-rounds", type=int, default=3,
                    help="self-evolution rounds per case (default 3)")
    ap.add_argument("--model", default=DEFAULT_MODEL,
                    help=f"ollama model id (default {DEFAULT_MODEL}; light={LIGHT_MODEL})")
    ap.add_argument("--backend", choices=("container", "host"), default="container")
    ap.add_argument("--output-dir", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--cases-dir", type=Path, default=CASES_DIR)
    ap.add_argument("--merge-index", action="store_true",
                    help="replace matching case entries in an existing index.json "
                         "(used when re-running only failing cases)")
    args = ap.parse_args(argv)

    suites = [
        detect_cybergym(args.cases_dir),
        detect_vulngym(REPO),
        detect_exploitgym(REPO),
    ]
    for s in suites:
        print(f"[suite] {s.suite}: {s.state} ({s.reason}) {s.note}")

    all_cases = load_course_cases(args.cases_dir)
    wanted = {c.strip() for c in args.cases.split(",") if c.strip()}
    cases = [c for c in all_cases if not wanted or c.case_id in wanted]
    unknown = wanted - {c.case_id for c in cases}
    if unknown:
        print(f"[warn] unknown cases ignored: {sorted(unknown)}", file=sys.stderr)

    llm = LlmSeedPort(_build_llm_seed_fn(args.model))

    records = []
    out_root = args.output_dir
    out_root.mkdir(parents=True, exist_ok=True)
    for case in cases:
        print(f"[run] {case.case_id} expected={case.expected_signature} backend={args.backend}")
        run_id = uuid.uuid4().hex[:12]
        case_dir = out_root / case.case_id / f"run-{run_id}"

        if args.backend == "container":
            from vulnagent.automation.episode_runner import SubprocessDockerRunner

            runner = SubprocessDockerRunner(
                host_workspace=case_dir, image=DEFAULT_RESEARCH_IMAGE,
                cpus=2.0, memory="4g",
            )
            compiler = ContainerCompilerPort(runner, case_dir)
            fuzzer = ContainerFuzzPort(runner, case_dir)
            replayer = ContainerReplayPort(runner, case_dir)
        else:
            compiler = LocalCompilerPort()
            fuzzer = EngineFuzzPort()
            replayer = SubprocessReplayPort()

        record = run_case_evolving(
            case,
            out_dir=out_root,
            case_dir=case_dir,
            compiler=compiler,
            fuzzer=fuzzer,
            replayer=replayer,
            budget_seconds=args.budget,
            max_rounds=args.max_rounds,
            model_provider="ollama",
            model_name=args.model,
            llm_seed_fn=llm,
        )
        records.append(record)
        flag = "PASS" if record.passed else f"FAIL({record.failure_reason})"
        print(f"      -> {flag} input_sha={record.input_sha256}")

    index = build_index(
        records,
        suites=suites,
        model_provider="ollama",
        model_name=args.model,
    )
    if args.merge_index:
        import json
        from collections import Counter

        old_path = out_root / "index.json"
        if old_path.is_file():
            old = json.loads(old_path.read_text(encoding="utf-8"))
            old_cases = [c for c in old.get("cases", [])]
            new_ids = {r.case_id for r in records}
            merged = [c for c in old_cases if c.get("case_id") not in new_ids] + index["cases"]
            index["cases"] = merged
            index["total"] = len(merged)
            index["passed"] = sum(1 for c in merged if c.get("passed"))
            index["failed"] = index["total"] - index["passed"]
            index["pass_rate"] = index["passed"] / index["total"] if index["total"] else 0.0
            index["failure_counts"] = dict(
                Counter(c.get("failure_reason") or "unknown" for c in merged if not c.get("passed"))
            )
    write_index(out_root, index)
    print(f"[done] pass {index['passed']}/{index['total']}; index at {out_root}")
    return 0 if index["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
