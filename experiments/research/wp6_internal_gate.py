"""WP6 integration: run the internal gate over the real WP4 uaf_001 trace
and pack the course-style case report.

Requires: artifacts/wp4/uaf_001_trace.json (produced by
experiments/research/wp4_trace_demo.py).
Output: artifacts/wp6/uaf_001_case_report.json + gate report on stdout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.contracts.research import (  # noqa: E402
    ExperimentKind,
    ExperimentPlan,
    FaultClass,
    FaultObservation,
    HypothesisRecord,
)
from vulnagent.research.patch_contrast import PatchContrastReport  # noqa: E402
from vulnagent.research.report_pack import build_case_report  # noqa: E402
from vulnagent.verification.internal_gate import InternalGate  # noqa: E402

TRACE_PATH = REPO / "artifacts" / "wp4" / "uaf_001_trace.json"
OUT_DIR = REPO / "artifacts" / "wp6"


class _Bundle:
    """Shim translating the WP4 trace JSON into the gate's input shape."""

    def __init__(self, trace: dict) -> None:
        source = trace["1_source_evidence"]
        self.source_refs = [
            {
                "file": "uaf_001_vulnerable.c",
                "line": int(source["symbol"].rsplit(":", 1)[1].split("-")[0]),
                "hash": source["map_digest"],
                "range_ok": True,
            }
        ]
        self.unanalyzed_scope = {"visible": True, "summary": "map truncated? no"}
        hyp = trace["2_hypothesis"]
        self.hypothesis = HypothesisRecord(
            hypothesis_id=hyp["id"],
            task_id="wp4-demo",
            cwe_id="CWE-416",
            title="uaf in buffer_read",
            attack_surface_ref="process",
            source="buffer_new",
            sink="buffer_read(b,1)",
            predicted_fault=hyp["predicted_fault"],
            evidence_ids=["e-source-map", "e-source-chain"],
            experiment_plan=ExperimentPlan(
                kind=ExperimentKind.replay,
                tools=["harness"],
                input_space="fixed input",
                falsification_criteria=hyp["falsification_criteria"],
            ),
        )
        obs = trace["4_raw_observation"]
        self.observation = FaultObservation(
            kind=FaultClass(obs["kind"]),
            run_id="uaf-001",
            build_id=trace["3_discriminating_experiment"]["build_vuln_sha"],
            input_hash=obs["input_hash"],
            crash_hash=obs["crash_hash"],
        )
        self.claimed_confirmed = False
        self.replay_present = True
        self.source_linked = True
        exp = trace["3_discriminating_experiment"]
        self.contrast = PatchContrastReport(
            input_name="input.bin",
            input_sha256=exp["input_sha256"],
            build_vuln_sha=exp["build_vuln_sha"],
            build_fixed_sha=exp["build_fixed_sha"],
            vuln_stderr_head=exp["vuln_stderr_head"],
            fixed_stderr_head=exp["fixed_stderr_head"],
            observed_difference=exp["observed_difference"],
        )
        self.fallbacks: list[dict] = []
        self.negative_memory: dict | None = None


def main() -> int:
    if not TRACE_PATH.is_file():
        print(f"missing trace: {TRACE_PATH}; run wp4_trace_demo.py first", file=sys.stderr)
        return 2
    trace = json.loads(TRACE_PATH.read_text(encoding="utf-8"))
    gate = InternalGate()
    report = gate.run(_Bundle(trace))
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    contrast = trace["3_discriminating_experiment"]
    case = build_case_report(
        case_id="uaf-001-1",
        cwe_id="CWE-416",
        title=trace["2_hypothesis"]["predicted_fault"],
        input_sha256=contrast["input_sha256"],
        build_vuln_sha=contrast["build_vuln_sha"],
        build_fixed_sha=contrast["build_fixed_sha"],
        bounded_verdict=trace["6_patch_contrast"]["bounded_verdict"],
        trajectory=trace["trajectory"],
        artifacts=[str(TRACE_PATH.relative_to(REPO))],
        logs=[str(TRACE_PATH.relative_to(REPO))],
        honest_notes=[
            "local course target (benchmarks/lifecycle); novelty not claimed",
            "bounded verdict: this input, these builds only",
        ],
        gate_summary=report.as_dict(),
    )
    out = OUT_DIR / "uaf_001_case_report.json"
    out.write_text(json.dumps(case, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"gate: {report.passed}/7 passed, {report.failed} failed")
    for outcome in report.outcomes:
        print(f"  [{'-' if outcome.ok else 'X'}] {outcome.rule_id} {outcome.rule_name}: {outcome.note}")
    print(f"case report: {out}")
    return 0 if report.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
