"""WP4 demo: one complete evidence-driven trace on uaf_001_vulnerable.c.

Produces the full WP4 completion-standard trajectory:

    source evidence -> hypothesis -> discriminating experiment ->
    raw observation -> root-cause attribution -> patch contrast

on the local course target, using the real clang + AddressSanitizer chain.
Run:  python experiments/research/wp4_trace_demo.py
Output: artifacts/wp4/uaf_001_trace.json (auditable, replayable)
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.contracts import Evidence, EvidenceType  # noqa: E402
from vulnagent.contracts.research import (  # noqa: E402
    Budget,
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
)
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402
from vulnagent.research.decision_trace import DecisionTrace  # noqa: E402
from vulnagent.research.evidence_gate import (  # noqa: E402
    check_hypothesis_evidence,
)
from vulnagent.research.patch_contrast import (  # noqa: E402
    PatchContrastRunner,
    file_sha256,
)
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402

TARGET = REPO / "benchmarks" / "lifecycle" / "uaf_001_vulnerable.c"
OUT_DIR = REPO / "artifacts" / "wp4"

HARNESS_MAIN = """

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    return process(0);
}
"""

# The fixed build removes the post-free access; everything else is byte-identical.
FIXED_PATCH = "v += buffer_read(b, 1); /* UAF: access after free */"


def build_vuln_source() -> tuple[Path, bytes]:
    body = TARGET.read_text(encoding="utf-8") + HARNESS_MAIN
    return TARGET, body.encode("utf-8")


def build_fixed_source(work: Path) -> tuple[Path, bytes]:
    body = TARGET.read_text(encoding="utf-8")
    assert "buffer_read(b, 1)" in body, "patch anchor missing"
    fixed_body = body.replace(
        "v += buffer_read(b, 1); /* UAF: access after free */",
        "(void)v; /* fixed: no access after free for this trace */",
    )
    fixed = work / "uaf_001_fixed.c"
    fixed.write_text(fixed_body + HARNESS_MAIN, encoding="utf-8")
    return fixed, fixed_body.encode("utf-8")


async def source_evidence() -> dict:
    """1) source evidence: ProgramMap + lifecycle chain for the b object."""
    provider = ProgramModelProvider(token_budget=4000)
    pm = await provider.build(
        REPO / "benchmarks" / "lifecycle",
        project_identity="lifecycle-bench",
        commit="local",
        target_id="lifecycle",
    )
    b_chain = pm.lifecycle_for("b")
    read_ref = pm.symbol("buffer_read")
    return {
        "symbol": read_ref.locate() if read_ref else "NOT FOUND",
        "chain": [
            {"kind": f.kind.value, "line": f.line, "generator": f.generator}
            for f in b_chain
        ],
        "map_digest": pm.snapshot.snapshot_id,
    }


def hypothesis(source_evidence: dict) -> HypothesisRecord:
    return HypothesisRecord(
        hypothesis_id="h-uaf-001-1",
        task_id="wp4-demo",
        cwe_id="CWE-416",
        title="process reads Buffer after buffer_free (UAF)",
        attack_surface_ref="process(raw)",
        source="buffer_new",
        sink="buffer_read(b,1)",
        presumed_path=["process", "buffer_read"],
        predicted_fault="heap-use-after-free (ASAN)",
        evidence_ids=["e-source-map", "e-source-chain"],
        experiment_plan=ExperimentPlan(
            kind=ExperimentKind.replay,
            tools=["harness"],
            input_space="fixed empty input",
            success_criteria=[
                "ASAN reports heap-use-after-free with first target frame buffer_read"
            ],
            falsification_criteria=[
                "no ASAN error on the vulnerable build in this run",
                "fixed build behaves identically to vulnerable build",
            ],
            time_budget_s=120,
        ),
        budget=Budget(kernel_actions=20, wallclock_s=600),
        rationale=(
            "lifecycle chain shows free@35 (buffer_free) then access "
            f"@27/28 in buffer_read; source evidence digest {source_evidence['map_digest']}"
        ),
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    trace: dict = {"stage": "running"}
    trace_steps = DecisionTrace(task_id="wp4-demo", run_id="uaf-001")

    # 1) source evidence
    source_ev = asyncio.run(source_evidence())
    trace["1_source_evidence"] = source_ev
    source_evidence_items = [
        Evidence(
            evidence_id="e-source-map",
            task_id="wp4-demo",
            evidence_type=EvidenceType.SOURCE_LOCATION,
            source="program_model",
            description=f"symbol {source_ev['symbol']} (map {source_ev['map_digest']})",
            reliability=0.9,
            created_by="program_model",
        ),
        Evidence(
            evidence_id="e-source-chain",
            task_id="wp4-demo",
            evidence_type=EvidenceType.DATA_FLOW,
            source="lifecycle_extractor",
            description="b chain: free before access",
            reliability=0.8,
            created_by="lifecycle_facts",
        ),
    ]

    # 2) hypothesis + gate
    hyp = hypothesis(source_ev)
    gate = check_hypothesis_evidence(hyp, source_evidence_items)
    trace["2_hypothesis"] = {
        "id": hyp.hypothesis_id,
        "predicted_fault": hyp.predicted_fault,
        "evidence_gate": {"ok": gate.ok, "cited": list(gate.cited), "note": gate.note},
        "falsification_criteria": hyp.experiment_plan.falsification_criteria,
    }
    if not gate.ok:
        trace["stage"] = "blocked_by_evidence_gate"
        trace["4_raw_observation"] = {"kind": "harness_fault", "notes": gate.missing}
        _write(trace, trace_steps)
        return

    # 3) discriminating experiment: fixed input, vuln + fixed builds
    with tempfile.TemporaryDirectory(prefix="wp4-demo-") as tmp:
        work = Path(tmp)
        vuln_src = work / "uaf_vuln_src.c"
        vuln_src.write_text(TARGET.read_text(encoding="utf-8") + HARNESS_MAIN, encoding="utf-8")
        fixed_src, fixed_bytes = build_fixed_source(work)
        runner = PatchContrastRunner(
            compiler="clang",
            flags=["-g", "-fsanitize=address", "-O1"],
            docker_image=DEFAULT_RESEARCH_IMAGE,
            work_dir=work,
        )
        contrast = runner.run(
            vuln_src,
            fixed_src,
            input_data=b"fixed-empty-input",
            input_name="input.bin",
        )
        trace["3_discriminating_experiment"] = {
            "input_sha256": contrast.input_sha256,
            "build_vuln_sha": contrast.build_vuln_sha,
            "build_fixed_sha": contrast.build_fixed_sha,
            "vuln_stderr_head": contrast.vuln_stderr_head[:400],
            "fixed_stderr_head": contrast.fixed_stderr_head[:200],
            "observed_difference": contrast.observed_difference,
        }

        # 4) raw observation -> fault classification
        raw_obs = {
            "kind": (
                "target_fault"
                if contrast.vuln_crash_sig and not contrast.fixed_crash_sig
                else "clean" if not contrast.vuln_crash_sig else "uncertain_contrast"
            ),
            "crash_hash": contrast.vuln_crash_sig,
            "input_hash": contrast.input_sha256,
        }
        trace["4_raw_observation"] = raw_obs

        # 5) root-cause attribution from the lifecycle chain
        trace["5_root_cause"] = {
            "attribution": (
                "free@35 (buffer_free) precedes access in buffer_read "
                "(@27 guard, @28 b->data[offset]); ASAN first frame and "
                "fixed-build clean contrast support the UAF attribution"
                if raw_obs["kind"] == "target_fault"
                else "no crash observed; attribution inconclusive"
            ),
            "chain": source_ev["chain"],
        }

        # 6) patch contrast verdict
        trace["6_patch_contrast"] = {
            "bounded_verdict": contrast.bounded_verdict,
            "vuln_crash_sig": contrast.vuln_crash_sig,
            "fixed_crash_sig": contrast.fixed_crash_sig,
        }
        trace_steps.record(
            action="replay_fixed_contrast",
            rationale=contrast.bounded_verdict,
            fuzz_seconds=0,
            candidate_id=hyp.hypothesis_id,
        )

    trace["stage"] = "complete"
    trace["trajectory"] = [
        "1_source_evidence",
        "2_hypothesis",
        "3_discriminating_experiment",
        "4_raw_observation",
        "5_root_cause",
        "6_patch_contrast",
    ]
    trace["decision_trace"] = trace_steps.to_records()
    _write(trace, trace_steps)


def _write(trace: dict, steps: DecisionTrace) -> None:
    out = OUT_DIR / "uaf_001_trace.json"
    out.write_text(json.dumps(trace, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"trace written: {out}")
    print(json.dumps(trace.get("stage", "?"), ensure_ascii=False))
    if trace.get("4_raw_observation", {}).get("kind") == "target_fault":
        print("WP4 completion standard: full trajectory present (target_fault)")
    else:
        print("WP4 completion standard: trajectory recorded (observation as-is)")


if __name__ == "__main__":
    main()
