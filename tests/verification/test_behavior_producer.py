"""T0-T3 producer: real bytes, declared oracles, strict reader accepts/rejects."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from vulnagent.verification.behavior_acceptance import strict_suite_commitment
from vulnagent.verification.behavior_producer import (
    BehaviorProducer,
    BehaviorProducerError,
    BehaviorRunResult,
)
from vulnagent.verification.behavior_receipts import (
    BehaviorReceiptUnavailable,
    ReadOnlyBehaviorReceipts,
)
from vulnagent.verification.behavior_regression import (
    BehaviorRegressionSpec,
    LegalSampleSpec,
)

_TASK = "task-producer"
_CANDIDATE = "candidate-producer"
_BUILD = "a" * 64
_PATCH = "b" * 64
_BASELINE = "c" * 64
_CONFIG = "d" * 64
_SUMMARY = b'{"total_cents": 10}\n'


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _spec(tmp_path: Path) -> BehaviorRegressionSpec:
    one = tmp_path / "one.json"
    two = tmp_path / "two.json"
    one.write_bytes(b'{"lines":[1],"total_cents":1}\n')
    two.write_bytes(b'{"lines":[2],"total_cents":2}\n')
    return BehaviorRegressionSpec(samples=(
        LegalSampleSpec(
            path=str(one), sha256=_digest(one.read_bytes()),
            expected_behavior="clean exit", required=True,
            oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
        ),
        LegalSampleSpec(
            path=str(two), sha256=_digest(two.read_bytes()),
            expected_behavior="invoice export", required=True,
            oracle={"oracle_type": "output_file", "path": "summary.json",
                    "sha256": _digest(_SUMMARY)},
        ),
    ))


def _runner(_path: Path, _timeout: float) -> BehaviorRunResult:
    return BehaviorRunResult(
        executed=True, timed_out=False, return_code=0,
        stdout=b'{"ok":true}\n', produced_files={"summary.json": _SUMMARY},
    )


def _publish(tmp_path: Path, *, runner=_runner):
    spec = _spec(tmp_path)
    producer = BehaviorProducer(tmp_path / "tree", producer_id="producer-1",
                                runner_fn=runner)
    commitment = producer.register_suite_commitment(
        task_id=_TASK, candidate_id=_CANDIDATE, spec=spec,
        requirement_version="invoice-v1", registration_event_id="register-1",
    )
    build = producer.bind_patched_build(
        commitment, patch_sha256=_PATCH, baseline_build_sha256=_BASELINE,
        patched_build_sha256=_BUILD, build_config_sha256=_CONFIG,
        build_run_id="build-run-1",
    )
    bundle = producer.run_and_publish_observations(
        tmp_path / "tree", commitment=commitment, binding=build, spec=spec,
        observation_run_id="observe-run-1",
    )
    return producer, bundle


def test_producer_publishes_t0_t3_and_strict_reader_accepts(tmp_path: Path) -> None:
    _, bundle = _publish(tmp_path)
    assert bundle.receipt.required_indices == (0, 1)
    assert all(item.status == "pass" for item in bundle.receipt.results)
    reader = ReadOnlyBehaviorReceipts(
        tmp_path / "tree", policy_producer_ids=("producer-1",))
    receipt = reader.load_verified(_CANDIDATE, _BUILD, task_id=_TASK)
    assert receipt.observation_manifest_sha256 == bundle.manifest.digest()
    summary = reader.load_summary(_CANDIDATE, _BUILD, task_id=_TASK)
    assert summary["accepted"] is True
    assert summary["required_passed"] == 2


def test_producer_records_missing_output_as_fail_not_pass(tmp_path: Path) -> None:
    def broken(path: Path, timeout: float) -> BehaviorRunResult:
        if path.name == "two.json":
            return BehaviorRunResult(executed=True, timed_out=False, return_code=0)
        return _runner(path, timeout)

    _, bundle = _publish(tmp_path, runner=broken)
    assert bundle.receipt.results[1].status == "fail"
    assert "summary.json" in bundle.receipt.results[1].reason


def test_producer_records_runner_exception_as_unknown(tmp_path: Path) -> None:
    def broken(path: Path, timeout: float) -> BehaviorRunResult:
        if path.name == "one.json":
            raise RuntimeError("container unavailable")
        return _runner(path, timeout)

    _, bundle = _publish(tmp_path, runner=broken)
    assert bundle.receipt.results[0].status == "unknown"
    assert "container unavailable" in bundle.receipt.results[0].reason


def test_producer_rejects_same_run_for_build_and_observation(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    producer = BehaviorProducer(tmp_path / "tree", producer_id="producer-1",
                                runner_fn=_runner)
    commitment = producer.register_suite_commitment(
        task_id=_TASK, candidate_id=_CANDIDATE, spec=spec,
        requirement_version="v1", registration_event_id="r1",
    )
    build = producer.bind_patched_build(
        commitment, patch_sha256=_PATCH, baseline_build_sha256=_BASELINE,
        patched_build_sha256=_BUILD, build_config_sha256=_CONFIG,
        build_run_id="same-run",
    )
    with pytest.raises(BehaviorProducerError, match="observation_run_not_independent"):
        producer.run_and_publish_observations(
            tmp_path / "tree", commitment=commitment, binding=build, spec=spec,
            observation_run_id="same-run",
        )


def test_producer_tampered_output_is_unavailable(tmp_path: Path) -> None:
    _publish(tmp_path)
    output = (tmp_path / "tree" / "observation_artifacts" / _CANDIDATE
              / "observe-run-1" / "sample_1.output")
    output.write_bytes(b'{"total_cents": 9}\n')
    reader = ReadOnlyBehaviorReceipts(
        tmp_path / "tree", policy_producer_ids=("producer-1",))
    with pytest.raises(BehaviorReceiptUnavailable, match="strict_acceptance_rejected"):
        reader.load_verified(_CANDIDATE, _BUILD, task_id=_TASK)
    summary = reader.load_summary(_CANDIDATE, _BUILD, task_id=_TASK)
    assert summary["status"] == "unverified"
    assert any(
        item.startswith("observation_output_digest_mismatch")
        for item in summary["errors"])


def test_producer_rejects_untrusted_producer(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    producer = BehaviorProducer(tmp_path / "tree", producer_id="producer-1",
                                runner_fn=_runner)
    commitment = strict_suite_commitment(
        task_id=_TASK, candidate_id=_CANDIDATE, requirement_version="v1",
        spec=spec, allowed_producer_ids=("other-producer",),
        policy_version="acceptance/1", registration_event_id="r1",
    )
    with pytest.raises(BehaviorProducerError, match="build_producer_not_allowed"):
        producer.bind_patched_build(
            commitment, patch_sha256=_PATCH, baseline_build_sha256=_BASELINE,
            patched_build_sha256=_BUILD, build_config_sha256=_CONFIG,
            build_run_id="build-run-1",
        )
