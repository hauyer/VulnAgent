"""P2 probe: does structure-aware wasm mutation auto-discover the
p1c-wasm3-surface fault class in the blind runner?

Compares, on the same target build / seeds / machine / budget:

  * A: byte mutation only (existing ``GenericWasmPolicy``, historical 0 crashes)
  * B: structure-aware mutation (new ``WasmSectionAwarePolicy``: corrupt
       section sizes / export counts / item lengths, truncate payloads,
       duplicate/delete sections)

The question is NOT "does B crash more" -- it is "can the blind runner now
*automatically generate* the damaged-structure inputs that the p1c
independent-surface scan only found by replaying a learned corpus".  A
negative result is still informative: it records that the blind CLI input
face does not reach the export-call path that the p1c all-mode driver does.

Honesty: no GT is fed; seeds are the same harmless modules as the wasm3
blind case; the new policy has no target knowledge (see its docstring and
the label-free unit test).

Usage:
    python -m experiments.run_p2_wasm_surface_probe
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from vulnagent.benchmark.discovery_ports import AgentTargetSpec
from vulnagent.benchmark.runner import (
    BlindDiscoveryRunner,
    GenericWasmPolicy,
    SandboxBoundedExecutor,
)
from vulnagent.benchmark.wasm_structure import WasmSectionAwarePolicy

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT = REPO_ROOT / "artifacts" / "experiments" / "p2-wasm-surface-probe"

MAX_EXECUTIONS = 1000  # per arm
SEED = 7
_FAULT_KINDS = {"memory_fault", "target_assertion"}


def _load_spec() -> AgentTargetSpec:
    spec_path = REPO_ROOT / "artifacts" / "experiments" / "wasm3-blind" / "spec.json"
    raw = json.loads(spec_path.read_text(encoding="utf-8"))
    return AgentTargetSpec(
        opaque_case_id=raw["opaque_case_id"],
        target_path=Path(raw["target_path"]),
        target_sha256=raw.get("target_sha256"),
        seed_dir=Path(raw["seed_dir"]),
        time_budget_seconds=int(raw["time_budget_seconds"]),
        max_executions=MAX_EXECUTIONS,
        per_input_timeout_seconds=float(raw.get("per_input_timeout_seconds", 30.0)),
        exec_args=tuple(raw.get("exec_args") or ()),
        symbolize_frames=bool(raw.get("symbolize_frames", False)),
    )


def _run_arm(spec: AgentTargetSpec, arm: str) -> dict[str, object]:
    workdir = OUT / arm
    runner = BlindDiscoveryRunner(workdir)
    seed_inputs = [
        p.read_bytes() for p in sorted(spec.seed_dir.glob("*")) if p.is_file()
    ]
    policy = GenericWasmPolicy() if arm == "byte" else WasmSectionAwarePolicy()
    started = time.monotonic()
    outcome = runner.run(
        spec=spec,
        executor=SandboxBoundedExecutor(),
        policy=policy,
        seed=SEED,
        extra_seed_inputs=seed_inputs,
    )
    elapsed = time.monotonic() - started
    trace = [
        json.loads(line)
        for line in outcome.trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    exit_kinds: dict[str, int] = {}
    first_fault_idx: int | None = None
    fault_inputs = 0
    for row in trace:
        kind = row.get("exit_kind")
        if kind:
            exit_kinds[str(kind)] = exit_kinds.get(str(kind), 0) + 1
            if str(kind) in _FAULT_KINDS:
                fault_inputs += 1
                if first_fault_idx is None and isinstance(row.get("idx"), int):
                    first_fault_idx = int(row["idx"])
    return {
        "arm": arm,
        "policy": type(policy).__name__,
        "status": outcome.status,
        "reason": outcome.reason,
        "executions": outcome.executions,
        "crashes": outcome.crashes,
        "cluster_count": len(outcome.clusters),
        "candidate_count": len(outcome.candidates),
        "candidate_ids": [c.vulnerability_id for c in outcome.candidates],
        "exit_kind_distribution": exit_kinds,
        "fault_inputs": fault_inputs,
        "first_fault_execution_idx": first_fault_idx,
        "elapsed_seconds": round(elapsed, 2),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    spec = _load_spec()
    assert spec.target_path.is_file(), f"target missing: {spec.target_path}"
    arms = {"byte": _run_arm(spec, "byte"), "structure": _run_arm(spec, "structure")}
    results = {
        "case": "wasm3-blind (CVE-2021-38592 build) via blind runner",
        "target_sha256": spec.target_sha256,
        "seed": SEED,
        "max_executions_per_arm": MAX_EXECUTIONS,
        "arms": arms,
        "question": (
            "can the blind runner AUTO-generate the damaged-structure inputs "
            "that p1c-wasm3-surface found only by replaying a learned corpus?"
        ),
        "interpretation": _interpret(arms),
    }
    (OUT / "results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    _write_readme(results)
    print(json.dumps(results["arms"], ensure_ascii=False, indent=2))
    print("->", OUT / "results.json")


def _interpret(arms: dict[str, object]) -> str:
    b = arms["byte"]
    s = arms["structure"]
    if s["crashes"] > 0:
        return (
            f"structure arm auto-discovered {s['crashes']} crash(es) "
            f"(fault_inputs={s['fault_inputs']}, first at idx "
            f"{s['first_fault_execution_idx']}) vs byte arm {b['crashes']}: "
            "structure-aware mutation improves the reachable input face to "
            "auto-find the damaged-structure fault class."
        )
    return (
        f"negative: structure arm produced no crash (byte arm: "
        f"{b['crashes']}).  The blind CLI input face likely does not call the "
        "export-call path the p1c all-mode driver does; auto-discovery of "
        "that fault class needs an independent export-driving input face, "
        "not just structure mutation.  exit_kind distributions are recorded."
    )


def _write_readme(results: dict[str, object]) -> None:
    arms = results["arms"]
    b, s = arms["byte"], arms["structure"]
    lines = [
        "# P2 probe: structure-aware wasm mutation vs byte mutation",
        "",
        f"- date: 2026-09-27, seed: {results['seed']}, "
        f"{results['max_executions_per_arm']} executions/arm",
        f"- target: wasm3-blind build ({results['target_sha256'][:12]}...), "
        "same seeds (harmless modules) as the wasm3 blind case",
        f"- byte arm:      {b['policy']} crashes={b['crashes']} "
        f"candidates={b['candidate_count']} "
        f"dist={json.dumps(b['exit_kind_distribution'], ensure_ascii=False)}",
        f"- structure arm: {s['policy']} crashes={s['crashes']} "
        f"candidates={s['candidate_count']} "
        f"dist={json.dumps(s['exit_kind_distribution'], ensure_ascii=False)} "
        f"fault_inputs={s['fault_inputs']} first_idx={s['first_fault_execution_idx']}",
        "",
        f"## Question / interpretation",
        "",
        results["question"],
        "",
        results["interpretation"],
        "",
        "## Honesty",
        "",
        "- The new policy has no target knowledge (label-free unit test).",
        "- Seeds are the same harmless modules as the wasm3 blind case; no GT "
        "is fed; negative results are recorded as-is.",
        "- A negative result here does NOT weaken p1c-wasm3-surface; it "
        "records that the blind CLI input face differs from the p1c all-mode "
        "export-driving driver.",
        "",
    ]
    (OUT / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
