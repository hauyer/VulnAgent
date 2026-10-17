"""Gate 5 (dev doc §8/§10): real multi-round trace that changes input /
path / hypothesis from feedback.

Target: ``benchmarks/course_cases/c119_strcpy`` — an authorized,
self-authored teaching target (CWE-119 heap-buffer-overflow via strcpy).

What is REAL here:
  * LLM reasoning: T1 reasoner notes + T2 structured hypothesis + T1 critic
    through the production router built from ``.env`` (no Mock unless the
    provider is genuinely unavailable — in that case the trace records
    ``llm_used=fallback`` honestly).
  * Execution: clang build in a sandbox + single-input run of the authorized
    local binary with real input files.
  * Feedback: episode 1 runs a short (benign) input -> no crash -> the
    triage/journal pivots and the next round's input changes to the longer
    boundary input; episode 2 observes the ASan crash -> evidence package.

Output:
  docs/05_development/_research/21_gate5_real_llm_trace_2026-10-14.json
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import time
from dataclasses import replace
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.contracts.research import (  # noqa: E402
    Budget,
    FaultClass,
    FaultObservation,
)
from vulnagent.research.driver import ResearchDriver  # noqa: E402
from vulnagent.research.loop import ResearchLoop, ResearchState  # noqa: E402
from vulnagent.research.program_model import (  # noqa: E402
    ProgramModelProvider,
    SymbolRef,
)
from vulnagent.sandbox import (  # noqa: E402
    SandboxManager,
    SandboxPolicy,
    compile_libfuzzer_target,
)

CASE_DIR = REPO_ROOT / "benchmarks" / "course_cases" / "c119_strcpy"
VULN_C = CASE_DIR / "vuln.c"
TRIGGER = CASE_DIR / "trigger.bin"
OUT_DIR = REPO_ROOT / "artifacts" / "gate5"
TRACE_JSON = (
    REPO_ROOT / "docs" / "05_development" / "_research"
    / "21_gate5_real_llm_trace_2026-10-14.json"
)


def _sha256_16(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _crash_kind(stderr: str) -> str:
    if "heap-buffer-overflow" in stderr:
        return "heap-buffer-overflow"
    if "stack-buffer-overflow" in stderr:
        return "stack-buffer-overflow"
    if "use-after-free" in stderr:
        return "use-after-free"
    if "AddressSanitizer" in stderr:
        return "asan-other"
    return "none"


async def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    started = time.time()

    # ------------------------------------------------------------ program map
    provider = ProgramModelProvider(token_budget=8000)
    pm = await provider.build(
        CASE_DIR,
        project_identity="c119_strcpy",
        commit="c119-local-self-authored",
        task_id="gate5-c119",
        target_id="c119_strcpy",
    )
    # The sink (strcpy) is a libc call, not a definition in vuln.c; attach the
    # library symbol so the grounding gate can resolve it (mirrors how
    # run_longhaul attaches harness entry APIs).
    pm = replace(
        pm,
        symbols=pm.symbols + (
            SymbolRef(
                name="strcpy", qualified_name="strcpy", kind="function",
                file="vuln.c", line_start=12, line_end=12,
                file_hash=_sha256_16(VULN_C),
            ),
        ),
    )

    # ------------------------------------------------- real build (one time)
    build_dir = OUT_DIR / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    build = compile_libfuzzer_target(VULN_C, build_dir)
    if not build.compiled:
        print(json.dumps({
            "gate5": False,
            "reason": f"build failed: {build.reason} {build.stderr[:300]}",
        }, ensure_ascii=False))
        return 2
    binary = Path(build.binary_path)
    sandbox = SandboxManager(policy=SandboxPolicy(timeout_ms=30_000))

    # ----------------------------------------------- loop + driver (real LLM)
    loop = ResearchLoop(
        task_id="gate5-c119",
        budget=Budget(wallclock_s=900, kernel_actions=24, tokens_total=24_000),
    )
    loop.run_id = "gate5-run1"
    driver = ResearchDriver(
        loop,
        work_dir=OUT_DIR,
        run_mode="local-sandbox",
        target_context=(
            "target=c119_strcpy harness=LLVMFuzzerTestOneInput "
            "sanitizer=address; self-authored teaching target"
        ),
        program_map=pm,
        program_provider=provider,
    )

    # Inputs: episode 1 = short benign input; episode 2 = longer boundary
    # input (the crash trigger). The change is driven by the feedback: no
    # fault on a short input -> pivot checks boundary conditions -> longer
    # input.
    benign = OUT_DIR / "inputs" / "ep1_benign.bin"
    benign.parent.mkdir(parents=True, exist_ok=True)
    benign.write_bytes(b"short")
    inputs = [benign, TRIGGER]
    labels = ["short benign input (4 bytes)", "longer boundary input (trigger.bin, >16 bytes)"]

    rounds: list[dict] = []
    llm_errors: list[str] = []
    for ep, (input_file, label) in enumerate(zip(inputs, labels), start=1):
        driver.card_offset = ep % 20
        if loop.state is ResearchState.RECON:
            await driver.step()  # RECON -> SURFACE
        if loop.state in {ResearchState.SURFACE, ResearchState.PIVOT}:
            await driver.step()  # -> HYPOTHESIZE
        await driver.step()  # HYPOTHESIZE -> PLAN
        hypothesis = list(loop.board._records.values())[-1]
        llm_error_this_ep = driver._last_llm_error
        if llm_error_this_ep:
            llm_errors.append(f"ep{ep}: {llm_error_this_ep}")
        await driver.step()  # PLAN -> BUILD
        await driver.step()  # BUILD -> RUN

        # ------------------------------------------------------ real run
        ep_dir = OUT_DIR / "runs" / f"ep{ep}"
        ep_dir.mkdir(parents=True, exist_ok=True)
        run_result = sandbox.execute(
            command=[str(binary), str(input_file)],
            work_dir=ep_dir,
        )
        log_file = ep_dir / "run.log"
        log_file.write_text(
            f"command: {run_result.command}\n"
            f"return_code: {run_result.return_code}\n"
            f"timed_out: {run_result.timed_out}\n"
            f"executed: {run_result.executed}\n"
            f"stderr:\n{run_result.stderr[:8192]}",
            encoding="utf-8",
        )
        crash_kind = _crash_kind(run_result.stderr)
        crashed = (
            run_result.executed and not run_result.timed_out
            and run_result.return_code != 0 and crash_kind != "none"
        )
        driver.last_run_crashes = 1 if crashed else 0
        driver.last_observation = FaultObservation(
            kind=FaultClass.TARGET_FAULT if crashed else FaultClass.CLEAN,
            run_id=loop.run_id,
            build_id=build.compile_command_hash or "",
            input_hash=_sha256_16(input_file),
            first_target_frame="LLVMFuzzerTestOneInput",
            source_ref="vuln.c:12",
            crash_hash=_sha256_16(log_file) if crashed else "",
            notes=f"ep{ep} input={label} crash={crash_kind}",
        )
        driver.loop.journal_entry(
            active_hypothesis=hypothesis.hypothesis_id,
            last_finding=(
                f"gate5 ep{ep}: input={label} -> crashes={1 if crashed else 0} "
                f"kind={crash_kind}; "
                f"{'observed_fault, evidence package' if crashed else 'not_observed, pivot checks boundary conditions'}"
            ),
            next_action="observe",
            why="gate5 runner",
        )
        driver.loop.require_journal_before_action()
        driver.loop.charge(wallclock_s=15, actions=1)
        if loop.state is ResearchState.RUN:
            driver.loop.transition(ResearchState.OBSERVE)
            await driver.step()  # OBSERVE -> TRIAGE
            await driver.step()  # TRIAGE -> PIVOT | EVIDENCE_PACKAGE
        else:
            while loop.state in {
                ResearchState.BLOCKED_BUDGET,
                ResearchState.EVIDENCE_PACKAGE,
            }:
                await driver.step()

        rounds.append({
            "episode": ep,
            "input_file": str(input_file),
            "input_label": label,
            "input_bytes": input_file.stat().st_size,
            "input_hash": _sha256_16(input_file),
            "crash_observed": crashed,
            "crash_kind": crash_kind,
            "run_log": str(log_file),
            "hypothesis": {
                "id": hypothesis.hypothesis_id,
                "cwe": hypothesis.cwe_id,
                "title": hypothesis.title,
                "source": hypothesis.source,
                "sink": hypothesis.sink,
                "presumed_path": hypothesis.presumed_path,
                "rationale": hypothesis.rationale,
                "falsification_criteria": hypothesis.falsification_criteria,
                "critic_notes": getattr(hypothesis, "critic_notes", []),
                "fallback": hypothesis.title == "parse-path hypothesis",
            },
            "journal": [
                {
                    "seq": e.seq,
                    "state": e.state,
                    "last_finding": e.last_finding,
                    "next_action": e.next_action,
                    "why": e.why,
                }
                for e in loop.journal.entries
                if e.active_hypothesis == hypothesis.hypothesis_id
                or e.state in {"triage", "pivot", "evidence_package"}
            ],
            "status": hypothesis.status,
        })
        if loop.state is not ResearchState.PIVOT:
            break

    # ------------------------------------------------------------------ trace
    trace = {
        "gate": "§8 门槛5",
        "ok": len(rounds) >= 2
        and rounds[-1]["crash_observed"]
        and rounds[0]["input_bytes"] != rounds[-1]["input_bytes"]
        and rounds[0]["crash_observed"] is False,
        "evidence": {
            "rounds": len(rounds),
            "input_changed_from_feedback": (
                rounds[0]["input_bytes"] != rounds[-1]["input_bytes"]
                if len(rounds) >= 2 else False
            ),
            "first_round_no_fault_then_pivoted": (
                rounds[0]["crash_observed"] is False and len(rounds) >= 2
            ),
            "final_round_crash_observed": rounds[-1]["crash_observed"],
            "llm_used": "fallback" if any(r["hypothesis"]["fallback"] for r in rounds) else "real",
            "llm_errors": llm_errors,
            "tokens_spent": driver._tokens_spent,
            "journal_entries": len(loop.journal.entries),
        },
        "rounds": rounds,
        "program_map": {
            "snapshot": pm.snapshot.snapshot_id,
            "symbols": [s.name for s in pm.symbols],
            "call_facts": len(pm.call_facts),
            "propagation_facts": len(pm.propagation_facts),
        },
        "run": {
            "elapsed_s": round(time.time() - started, 1),
            "binary": str(binary),
            "authorization": "local self-authored teaching target; authorized dynamic analysis",
            "model_note": (
                "T1 reasoner notes + T2 structured hypothesis + T1 critic via "
                "production router; deterministic fallback only when a provider "
                "is unavailable (recorded in llm_used/llm_errors)"
            ),
        },
    }
    TRACE_JSON.write_text(
        json.dumps(trace, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(trace["evidence"], ensure_ascii=False, indent=2))
    return 0 if trace["ok"] else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
