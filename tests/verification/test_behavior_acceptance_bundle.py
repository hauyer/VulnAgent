"""T0-T4 behavioral acceptance records: frozen suite, build, observation, receipt."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vulnagent.verification.behavior_acceptance import (
    AcceptanceRecordError,
    BehaviorAcceptanceBundle,
    BuildBinding,
    ObservationManifest,
    ObservationRecord,
    SuiteCommitment,
    acceptance_errors,
    strict_suite_commitment,
)
from vulnagent.verification.behavior_receipts import (
    BehaviorReceiptUnavailable,
    ReadOnlyBehaviorReceipts,
    publish_acceptance_bundle,
)
from vulnagent.verification.behavior_regression import (
    BehaviorExpectation,
    BehaviorReceipt,
    BehaviorRegressionSpec,
    LegalSampleResult,
    LegalSampleSpec,
)

_TASK = "task-1"
_CANDIDATE = "candidate-1"
_PRODUCER = "producer-1"
_BUILD = "b" * 64
_PATCH = "c" * 64
_CONFIG = "d" * 64
_INPUT_BYTES = b'{"lines":[{"id":"a","cents":1000}],"total_cents":1000}\n'
_INPUT = hashlib.sha256(_INPUT_BYTES).hexdigest()


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _bundle(tmp_path: Path, *, output: bytes = b'{"total_cents": 10}\n',
            policy: tuple[str, ...] = (_PRODUCER,), published: bool = True,
            sample_sha: str = _INPUT) -> BehaviorAcceptanceBundle:
    spec = BehaviorRegressionSpec(samples=(
        LegalSampleSpec(
            path="cases/one.json", sha256=sample_sha,
            expected_behavior="exact invoice export", oracle={"json": True},
            required=True,
        ),
    ))
    commitment = strict_suite_commitment(
        task_id=_TASK, candidate_id=_CANDIDATE, requirement_version="invoice-v1",
        spec=spec, allowed_producer_ids=policy, policy_version="policy/1",
        registration_event_id="register-1",
    )
    build = BuildBinding(
        task_id=_TASK, candidate_id=_CANDIDATE,
        commitment_digest=commitment.digest(), patch_sha256=_PATCH,
        baseline_build_sha256="a" * 64, patched_build_sha256=_BUILD,
        build_config_sha256=_CONFIG, producer_id=_PRODUCER,
        build_run_id="build-run-1",
    )
    output_sha = _digest(output)
    log_sha = _digest(b"exit 0\n")
    manifest = ObservationManifest(
        task_id=_TASK, candidate_id=_CANDIDATE,
        build_binding_digest=build.digest(), run_id="regression-run-1",
        producer_id=_PRODUCER, published=published,
        samples=(ObservationRecord(
            index=0, input_sha256=sample_sha, input_ref="case-0/input.json",
            output_sha256=output_sha,
            output_ref="case-0/output.json", executed=True, timed_out=False,
            return_code=0, log_sha256=log_sha, log_ref="case-0/run.log",
            result="pass",
        ),),
    )
    receipt = BehaviorReceipt(
        candidate_id=_CANDIDATE, patched_build_sha256=_BUILD,
        run_id="regression-run-1", required_indices=(0,),
        results=(LegalSampleResult(
            index=0, path="cases/one.json", required=True, status="pass",
            reason="oracle passed", executed=True, timed_out=False,
            return_code=0, sha256_matched=True,
            produced_files={"output.json": output_sha},
        ),),
        task_id=_TASK, suite_sha256=commitment.suite_sha256,
        producer_id=_PRODUCER,
        observation_manifest_sha256=manifest.digest(),
    )
    expected = BehaviorExpectation(
        task_id=_TASK, candidate_id=_CANDIDATE, patched_build_sha256=_BUILD,
        suite_sha256=commitment.suite_sha256, required_indices=(0,),
        allowed_producer_ids=(_PRODUCER,), excluded_run_ids=("build-run-1",),
    )
    root = tmp_path / "tree"
    (root / "observation_artifacts" / "case-0").mkdir(parents=True, exist_ok=True)
    (root / "observation_artifacts" / "case-0" / "input.json").write_bytes(_INPUT_BYTES)
    (root / "observation_artifacts" / "case-0" / "output.json").write_bytes(output)
    (root / "observation_artifacts" / "case-0" / "run.log").write_bytes(b"exit 0\n")
    return BehaviorAcceptanceBundle(
        commitment=commitment, build=build, manifest=manifest,
        receipt=receipt, expected=expected,
    )


def _reader(root: Path, *, policy: tuple[str, ...] = (_PRODUCER,)) -> ReadOnlyBehaviorReceipts:
    return ReadOnlyBehaviorReceipts(root, policy_producer_ids=policy)


def test_t0_t4_bundle_publishes_and_strict_reader_accepts(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    paths = publish_acceptance_bundle(bundle, tmp_path / "tree")
    assert all(path.is_file() for path in paths.values())
    receipt = _reader(tmp_path / "tree").load_verified(
        _CANDIDATE, _BUILD, task_id=_TASK)
    assert receipt.candidate_id == _CANDIDATE
    summary = _reader(tmp_path / "tree").load_summary(
        _CANDIDATE, _BUILD, task_id=_TASK)
    assert summary["accepted"] is True
    assert summary["required_passed"] == 1


def test_t0_rejects_required_sample_without_real_digest() -> None:
    spec = BehaviorRegressionSpec(samples=(
        LegalSampleSpec(path="cases/one.json", sha256="", oracle={"json": True}),
    ))
    with pytest.raises(AcceptanceRecordError, match="required_sample_not_fully_identified"):
        strict_suite_commitment(
            task_id=_TASK, candidate_id=_CANDIDATE, requirement_version="v1",
            spec=spec, allowed_producer_ids=(_PRODUCER,), policy_version="p",
            registration_event_id="r",
        )


def test_t1_commitment_change_invalidates_build_binding(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    # A second commitment with the same ids but a different suite digest must
    # not be accepted merely because the old build still names its old digest.
    changed = SuiteCommitment(
        task_id=bundle.commitment.task_id,
        candidate_id=bundle.commitment.candidate_id,
        requirement_version=bundle.commitment.requirement_version,
        suite_sha256="f" * 64,
        required_indices=bundle.commitment.required_indices,
        allowed_producer_ids=bundle.commitment.allowed_producer_ids,
        policy_version=bundle.commitment.policy_version,
        registration_event_id=bundle.commitment.registration_event_id,
    )
    errors = acceptance_errors(
        BehaviorAcceptanceBundle(
            commitment=changed, build=bundle.build, manifest=bundle.manifest,
            receipt=bundle.receipt, expected=bundle.expected,
        ),
        requested_task_id=_TASK, requested_candidate_id=_CANDIDATE,
        requested_build_sha256=_BUILD, policy_producer_ids=(_PRODUCER,),
    )
    assert "build_commitment_mismatch" in errors
    assert "suite_commitment_mismatch" in errors


def test_t2_missing_output_or_changed_bytes_is_unavailable(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    publish_acceptance_bundle(bundle, tmp_path / "tree")
    output = tmp_path / "tree" / "observation_artifacts" / "case-0" / "output.json"
    output.write_bytes(b'{"total_cents": 9}\n')
    with pytest.raises(BehaviorReceiptUnavailable, match="strict_acceptance_rejected"):
        _reader(tmp_path / "tree").load_verified(_CANDIDATE, _BUILD, task_id=_TASK)
    summary = _reader(tmp_path / "tree").load_summary(_CANDIDATE, _BUILD, task_id=_TASK)
    assert summary["status"] == "unverified"
    assert any(
        item.startswith("observation_output_digest_mismatch")
        for item in summary["errors"])


def test_t2_changed_input_bytes_is_unavailable(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    publish_acceptance_bundle(bundle, tmp_path / "tree")
    source = tmp_path / "tree" / "observation_artifacts" / "case-0" / "input.json"
    source.write_bytes(b'{"lines":[],"total_cents":0}\n')
    summary = _reader(tmp_path / "tree").load_summary(_CANDIDATE, _BUILD, task_id=_TASK)
    assert summary["status"] == "unverified"
    assert any(
        item.startswith("observation_input_digest_mismatch")
        for item in summary["errors"])


def test_probe_summary_keeps_missing_artifact_reasons() -> None:
    # A non-existent tree must produce a reportable unavailable shape, not raise
    # into a caller that would otherwise render it as a generic error.
    reader = _reader(Path("does-not-exist"))
    result = reader.probe_summary(_CANDIDATE, _BUILD, task_id=_TASK)
    assert result["status"] == "unavailable"
    assert result["accepted"] is False
    assert result["functional_validation"] is False
    assert result["errors"]


def test_t0_commitment_cannot_be_replaced_after_registration(tmp_path: Path) -> None:
    first = _bundle(tmp_path)
    publish_acceptance_bundle(first, tmp_path / "tree")
    changed = _bundle(tmp_path, sample_sha="f" * 64)
    with pytest.raises(BehaviorReceiptUnavailable, match="commitment_already_registered"):
        publish_acceptance_bundle(changed, tmp_path / "tree")


def test_t2_unpublished_manifest_is_rejected(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    publish_acceptance_bundle(bundle, tmp_path / "tree")
    path = tmp_path / "tree" / "observations" / f"{_CANDIDATE}.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["published"] = False
    path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(
        BehaviorReceiptUnavailable,
        match="observation_manifest_digest_mismatch|strict_acceptance_rejected",
    ):
        _reader(tmp_path / "tree").load_verified(_CANDIDATE, _BUILD, task_id=_TASK)


def test_t2_manifest_bytes_must_match_receipt_digest(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    publish_acceptance_bundle(bundle, tmp_path / "tree")
    path = tmp_path / "tree" / "observations" / f"{_CANDIDATE}.json"
    raw = path.read_bytes().replace(b'"pass"', b'"fail"')
    path.write_bytes(raw)
    with pytest.raises(BehaviorReceiptUnavailable, match="strict_acceptance_rejected"):
        _reader(tmp_path / "tree").load_verified(_CANDIDATE, _BUILD, task_id=_TASK)
    summary = _reader(tmp_path / "tree").load_summary(_CANDIDATE, _BUILD, task_id=_TASK)
    assert "observation_digest_mismatch" in summary["errors"]


def test_publisher_rejects_bundle_its_reader_would_reject(tmp_path: Path) -> None:
    from dataclasses import replace

    bundle = _bundle(tmp_path)
    failed_manifest = replace(
        bundle.manifest,
        samples=(replace(bundle.manifest.samples[0], result="fail"),),
    )
    broken = replace(
        bundle,
        manifest=failed_manifest,
        receipt=replace(
            bundle.receipt,
            observation_manifest_sha256=failed_manifest.digest(),
        ),
    )
    with pytest.raises(
        BehaviorReceiptUnavailable,
        match="invalid_acceptance_bundle.*observation_result_conflict",
    ):
        publish_acceptance_bundle(broken, tmp_path / "broken-tree")


def test_t4_empty_policy_and_wrong_task_are_rejected(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    publish_acceptance_bundle(bundle, tmp_path / "tree")
    with pytest.raises(BehaviorReceiptUnavailable, match="strict_acceptance_rejected"):
        _reader(tmp_path / "tree", policy=()).load_verified(
            _CANDIDATE, _BUILD, task_id=_TASK)
    with pytest.raises(BehaviorReceiptUnavailable, match="requested_task_mismatch"):
        _reader(tmp_path / "tree").load_verified(
            _CANDIDATE, _BUILD, task_id="other-task")
