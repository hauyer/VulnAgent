"""Offline T0-T4 behavioral-acceptance demo (four real process scenarios).

This is the explicitly offline CSV case from the Phase 2 guide:

  A. correct patched tool -> verified
  B. correct commitment but a real output regression -> rejected
  C. missing output -> rejected
  D. published bytes changed after the fact -> unavailable, never a pass

The runner is a real host process (:mod:`experiments.acceptance_demo.csv_tool`),
but it is *not* a container and *not* a vulnerable target.  The artifact records
that boundary so nobody can mistake this for a 42123/40617 binary result.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnagent.verification.behavior_producer import (  # noqa: E402
    BehaviorProducer,
    BehaviorRunResult,
)
from vulnagent.verification.behavior_receipts import (  # noqa: E402
    ReadOnlyBehaviorReceipts,
)
from vulnagent.verification.behavior_regression import (  # noqa: E402
    BehaviorRegressionSpec,
    LegalSampleSpec,
)

TASK = "phase2-acceptance-csv"
PRODUCER = "phase2-csv-producer"
TOOL = ROOT / "experiments" / "acceptance_demo" / "csv_tool.py"
WORK = ROOT / "artifacts" / "experiments" / "phase2_acceptance_20261213"
BUILD = "a" * 64
PATCH = "b" * 64
BASELINE = "c" * 64
CONFIG = "d" * 64


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _runner(mode: str):
    def run(sample: Path, timeout: float) -> BehaviorRunResult:
        output = sample.parent / f"{sample.stem}.summary.json"
        try:
            completed = subprocess.run(
                [
                    sys.executable, str(TOOL),
                    "--input", str(sample),
                    "--mode", mode,
                    "--output", str(output),
                ],
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return BehaviorRunResult(
                executed=True, timed_out=True, return_code=None,
                stdout=exc.stdout or b"", stderr=exc.stderr or b"",
            )
        produced = {}
        if output.is_file():
            produced["summary.json"] = output.read_bytes()
        return BehaviorRunResult(
            executed=True,
            timed_out=False,
            return_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            produced_files=produced,
        )

    return run


def _spec(work: Path) -> BehaviorRegressionSpec:
    one = work / "one.json"
    two = work / "two.json"
    one.write_text('{"lines":[{"cents":1000}]}\n', encoding="utf-8")
    two.write_text('{"lines":[{"cents":250},{"cents":750}]}\n', encoding="utf-8")
    summary = b'{"total_cents": 1000}\n'
    return BehaviorRegressionSpec(samples=(
        LegalSampleSpec(
            path=str(one), sha256=_sha(one.read_bytes()),
            expected_behavior="clean exit", required=True,
            oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
        ),
        LegalSampleSpec(
            path=str(two), sha256=_sha(two.read_bytes()),
            expected_behavior="exact invoice export", required=True,
            oracle={"oracle_type": "output_file", "path": "summary.json",
                    "sha256": _sha(summary)},
        ),
    ))


def _publish(root: Path, candidate: str, mode: str):
    work = root / "work"
    work.mkdir(parents=True)
    spec = _spec(work)
    producer = BehaviorProducer(root / "tree", producer_id=PRODUCER,
                                runner_fn=_runner(mode))
    commitment = producer.register_suite_commitment(
        task_id=TASK, candidate_id=candidate, spec=spec,
        requirement_version="csv-v1", registration_event_id="register-1",
    )
    build = producer.bind_patched_build(
        commitment, patch_sha256=PATCH, baseline_build_sha256=BASELINE,
        patched_build_sha256=BUILD, build_config_sha256=CONFIG,
        build_run_id="build-run-1",
    )
    producer.run_and_publish_observations(
        root / "tree", commitment=commitment, binding=build, spec=spec,
        observation_run_id=f"observe-{mode}-1",
    )
    reader = ReadOnlyBehaviorReceipts(
        root / "tree", policy_producer_ids=(PRODUCER,))
    summary = reader.load_summary(candidate, BUILD, task_id=TASK)
    verified = None
    error = ""
    try:
        verified = reader.load_verified(candidate, BUILD, task_id=TASK).run_id
    except Exception as exc:  # noqa: BLE001 - demo records the reason
        error = f"{type(exc).__name__}: {exc}"
    return {
        "candidate_id": candidate,
        "mode": mode,
        "t4_status": summary["status"],
        "accepted": summary["accepted"],
        "required_passed": summary["required_passed"],
        "required_failed": summary["required_failed"],
        "errors": summary["errors"],
        "verified_run_id": verified,
        "verified_error": error,
        "tree": str(root / "tree"),
    }


def main() -> int:
    if WORK.exists():
        import shutil

        shutil.rmtree(WORK)
    results = []
    results.append(_publish(WORK / "A_correct", "candidate-a", "correct"))
    results.append(_publish(WORK / "B_regression", "candidate-b", "regress"))
    results.append(_publish(WORK / "C_missing_output", "candidate-c", "missing"))

    # D: publish correct bytes, then tamper with the output artifact.  T4 must
    # report a digest mismatch, never "verified".
    d_root = WORK / "D_tamper"
    d_result = _publish(d_root, "candidate-d", "correct")
    output = (d_root / "tree" / "observation_artifacts" / "candidate-d"
              / "observe-correct-1" / "sample_1.output")
    output.write_bytes(b'{"total_cents": 999}\n')
    reader = ReadOnlyBehaviorReceipts(
        d_root / "tree", policy_producer_ids=(PRODUCER,))
    d_summary = reader.load_summary("candidate-d", BUILD, task_id=TASK)
    d_verified_error = ""
    try:
        reader.load_verified("candidate-d", BUILD, task_id=TASK)
    except Exception as exc:  # noqa: BLE001
        d_verified_error = f"{type(exc).__name__}: {exc}"
    d_result.update({
        "t4_status": d_summary["status"],
        "accepted": d_summary["accepted"],
        "required_passed": d_summary["required_passed"],
        "required_failed": d_summary["required_failed"],
        "errors": d_summary["errors"],
        "verified_run_id": None,
        "verified_error": d_verified_error,
    })
    results.append(d_result)

    assert results[0]["t4_status"] == "verified"
    assert results[0]["accepted"] is True
    assert results[0]["accepted"] is True
    assert results[0]["verified_run_id"] == "observe-correct-1"
    assert results[1]["t4_status"] == "unverified"
    assert results[1]["accepted"] is False
    assert results[2]["t4_status"] == "unverified"
    assert results[2]["accepted"] is False
    assert results[3]["t4_status"] == "unverified"
    assert results[3]["accepted"] is False
    assert any("functional_regression" in e for e in results[1]["errors"])
    assert any("functional_regression" in e for e in results[2]["errors"])
    assert any("observation_output_digest_mismatch" in e for e in results[3]["errors"])

    payload = {
        "schema": "phase2-acceptance-demo/1",
        "task": TASK,
        "execution_environment": "host_process",
        "container_started": False,
        "vulnerable_target_used": False,
        "tool": str(TOOL.relative_to(ROOT)),
        "results": results,
    }
    (WORK / "summary.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
