"""Two-stage behavioral acceptance records (T0-T3) and strict bundle checks.

A receipt alone cannot prove that the suite was frozen before the patch was
built, or that the observations it claims were the bytes actually captured.
This module adds the missing immutable records:

  * ``SuiteCommitment`` -- frozen before the patch result is known (T0);
  * ``BuildBinding`` -- binds that commitment to real build digests (T1);
  * ``ObservationManifest`` -- binds the independent run and output digests (T2);
  * ``BehaviorAcceptanceBundle`` -- validates all four files together (T3/T4).

Nothing here executes a target or promotes a vulnerability.  A bundle that
validates only proves the declared files agree with each other and with the
requested task/candidate/build; it remains ``unavailable`` if any file is
missing, unpublished, or contradicts another.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable

from vulnagent.verification.behavior_regression import (
    BEHAVIOR_RECEIPT_SCHEMA,
    SAMPLE_FAIL,
    SAMPLE_PASS,
    SAMPLE_UNKNOWN,
    BehaviorExpectation,
    BehaviorReceipt,
    BehaviorRegressionSpec,
    LegalSampleResult,
    behavior_suite_identity,
)

__all__ = [
    "ACCEPTANCE_POLICY_VERSION",
    "AcceptanceRecordError",
    "SuiteCommitment",
    "BuildBinding",
    "ObservationRecord",
    "ObservationManifest",
    "BehaviorAcceptanceBundle",
    "strict_suite_commitment",
    "acceptance_errors",
    "acceptance_summary",
]

ACCEPTANCE_POLICY_VERSION = "behavior-acceptance/1"
_HEX = frozenset("0123456789abcdef")
_RESULTS = frozenset({SAMPLE_PASS, SAMPLE_FAIL, SAMPLE_UNKNOWN})


class AcceptanceRecordError(ValueError):
    """A T0-T3 record is malformed; callers must not sign it."""

    def __init__(self, reason: str, *, detail: str = "") -> None:
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _text(value: object, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise AcceptanceRecordError(f"missing_{label}")
    return text


def _sha(value: object, label: str) -> str:
    text = str(value or "").strip().lower()
    if len(text) != 64 or any(ch not in _HEX for ch in text):
        raise AcceptanceRecordError(f"invalid_{label}")
    return text


def _indices(value: Iterable[object], label: str) -> tuple[int, ...]:
    indices: list[int] = []
    for item in value:
        if type(item) is not int or item < 0:
            raise AcceptanceRecordError(f"invalid_{label}")
        indices.append(item)
    if len(set(indices)) != len(indices):
        raise AcceptanceRecordError(f"duplicate_{label}")
    return tuple(indices)


def _canonical(payload: dict[str, Any]) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class SuiteCommitment:
    """T0: the frozen suite, before any patched-build output is seen."""

    task_id: str
    candidate_id: str
    requirement_version: str
    suite_sha256: str
    required_indices: tuple[int, ...]
    allowed_producer_ids: tuple[str, ...]
    policy_version: str
    registration_event_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _text(self.task_id, "commitment_task"))
        object.__setattr__(
            self, "candidate_id", _text(self.candidate_id, "commitment_candidate"))
        object.__setattr__(
            self, "requirement_version",
            _text(self.requirement_version, "requirement_version"))
        object.__setattr__(
            self, "suite_sha256", _sha(self.suite_sha256, "commitment_suite"))
        object.__setattr__(
            self, "required_indices", _indices(self.required_indices, "required_index"))
        if not self.required_indices:
            raise AcceptanceRecordError("commitment_without_required_samples")
        producers = tuple(str(item).strip() for item in self.allowed_producer_ids)
        if not producers or any(not item for item in producers):
            raise AcceptanceRecordError("commitment_without_trusted_producers")
        object.__setattr__(self, "allowed_producer_ids", producers)
        object.__setattr__(
            self, "policy_version", _text(self.policy_version, "policy_version"))
        object.__setattr__(
            self, "registration_event_id",
            _text(self.registration_event_id, "registration_event_id"))

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": ACCEPTANCE_POLICY_VERSION,
            "task_id": self.task_id,
            "candidate_id": self.candidate_id,
            "requirement_version": self.requirement_version,
            "suite_sha256": self.suite_sha256,
            "required_indices": list(self.required_indices),
            "allowed_producer_ids": list(self.allowed_producer_ids),
            "policy_version": self.policy_version,
            "registration_event_id": self.registration_event_id,
        }

    def digest(self) -> str:
        return _canonical(self.as_dict())


@dataclass(frozen=True, slots=True)
class BuildBinding:
    """T1: the commitment and the real build identities of the patch."""

    task_id: str
    candidate_id: str
    commitment_digest: str
    patch_sha256: str
    baseline_build_sha256: str
    patched_build_sha256: str
    build_config_sha256: str
    producer_id: str
    build_run_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _text(self.task_id, "build_task"))
        object.__setattr__(
            self, "candidate_id", _text(self.candidate_id, "build_candidate"))
        object.__setattr__(
            self, "commitment_digest",
            _sha(self.commitment_digest, "build_commitment"))
        object.__setattr__(
            self, "patch_sha256", _sha(self.patch_sha256, "patch_sha"))
        object.__setattr__(
            self, "baseline_build_sha256",
            _sha(self.baseline_build_sha256, "baseline_build"))
        object.__setattr__(
            self, "patched_build_sha256",
            _sha(self.patched_build_sha256, "patched_build"))
        object.__setattr__(
            self, "build_config_sha256",
            _sha(self.build_config_sha256, "build_config"))
        object.__setattr__(
            self, "producer_id", _text(self.producer_id, "build_producer"))
        object.__setattr__(
            self, "build_run_id", _text(self.build_run_id, "build_run"))

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": ACCEPTANCE_POLICY_VERSION,
            "task_id": self.task_id,
            "candidate_id": self.candidate_id,
            "commitment_digest": self.commitment_digest,
            "patch_sha256": self.patch_sha256,
            "baseline_build_sha256": self.baseline_build_sha256,
            "patched_build_sha256": self.patched_build_sha256,
            "build_config_sha256": self.build_config_sha256,
            "producer_id": self.producer_id,
            "build_run_id": self.build_run_id,
        }

    def digest(self) -> str:
        return _canonical(self.as_dict())


@dataclass(frozen=True, slots=True)
class ObservationRecord:
    """T2: one captured sample result, including output and log identities."""

    index: int
    input_sha256: str
    output_sha256: str | None
    executed: bool
    timed_out: bool
    return_code: int | None
    log_sha256: str | None
    result: str
    input_ref: str | None = None
    output_ref: str | None = None
    log_ref: str | None = None

    def __post_init__(self) -> None:
        if type(self.index) is not int or self.index < 0:
            raise AcceptanceRecordError("invalid_observation_index")
        object.__setattr__(
            self, "input_sha256", _sha(self.input_sha256, "observation_input"))
        object.__setattr__(
            self, "result", str(self.result or "").strip())
        if self.output_sha256 is not None:
            object.__setattr__(
                self, "output_sha256",
                _sha(self.output_sha256, "observation_output"))
        if type(self.executed) is not bool or type(self.timed_out) is not bool:
            raise AcceptanceRecordError("invalid_observation_flags")
        if self.return_code is not None and type(self.return_code) is not int:
            raise AcceptanceRecordError("invalid_observation_return_code")
        if self.log_sha256 is not None:
            object.__setattr__(
                self, "log_sha256", _sha(self.log_sha256, "observation_log"))
        if self.result not in _RESULTS:
            raise AcceptanceRecordError("invalid_observation_result")
        for ref, label in (
            (self.input_ref, "input_ref"),
            (self.output_ref, "output_ref"),
            (self.log_ref, "log_ref"),
        ):
            if ref is None:
                continue
            text = str(ref).strip().replace("\\", "/")
            if (
                not text
                or text.startswith("/")
                or ":" in text
                or ".." in text.split("/")
            ):
                raise AcceptanceRecordError(f"invalid_observation_{label}")
            object.__setattr__(self, label, text)

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "input_sha256": self.input_sha256,
            "input_ref": self.input_ref,
            "output_sha256": self.output_sha256,
            "output_ref": self.output_ref,
            "executed": self.executed,
            "timed_out": self.timed_out,
            "return_code": self.return_code,
            "log_sha256": self.log_sha256,
            "log_ref": self.log_ref,
            "result": self.result,
        }


@dataclass(frozen=True, slots=True)
class ObservationManifest:
    """T2/T3: one independent run over the frozen suite."""

    task_id: str
    candidate_id: str
    build_binding_digest: str
    run_id: str
    producer_id: str
    samples: tuple[ObservationRecord, ...]
    published: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _text(self.task_id, "manifest_task"))
        object.__setattr__(
            self, "candidate_id", _text(self.candidate_id, "manifest_candidate"))
        object.__setattr__(
            self, "build_binding_digest",
            _sha(self.build_binding_digest, "manifest_binding"))
        object.__setattr__(self, "run_id", _text(self.run_id, "manifest_run"))
        object.__setattr__(
            self, "producer_id", _text(self.producer_id, "manifest_producer"))
        if type(self.published) is not bool:
            raise AcceptanceRecordError("invalid_publish_flag")
        indices = _indices((item.index for item in self.samples), "sample_index")
        if len(indices) != len(self.samples):
            raise AcceptanceRecordError("duplicate_sample_index")
        if not self.samples:
            raise AcceptanceRecordError("empty_observation_manifest")

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": ACCEPTANCE_POLICY_VERSION,
            "task_id": self.task_id,
            "candidate_id": self.candidate_id,
            "build_binding_digest": self.build_binding_digest,
            "run_id": self.run_id,
            "producer_id": self.producer_id,
            "published": self.published,
            "samples": [item.as_dict() for item in self.samples],
        }

    def digest(self) -> str:
        # ``published`` is part of the byte identity: a half-published file must
        # never hash to the same value as the completed manifest.
        return _canonical(self.as_dict())


@dataclass(frozen=True, slots=True)
class BehaviorAcceptanceBundle:
    commitment: SuiteCommitment
    build: BuildBinding
    manifest: ObservationManifest
    receipt: BehaviorReceipt
    expected: BehaviorExpectation


def strict_suite_commitment(
    *,
    task_id: str,
    candidate_id: str,
    requirement_version: str,
    spec: BehaviorRegressionSpec,
    allowed_producer_ids: Iterable[str],
    policy_version: str,
    registration_event_id: str,
) -> SuiteCommitment:
    """Freeze a suite only when every required input has a real digest."""

    for index, sample in enumerate(spec.samples):
        if sample.required and len(str(sample.sha256 or "").strip()) != 64:
            raise AcceptanceRecordError(
                "required_sample_not_fully_identified", detail=str(index))
    suite_sha = behavior_suite_identity(spec)
    return SuiteCommitment(
        task_id=task_id,
        candidate_id=candidate_id,
        requirement_version=requirement_version,
        suite_sha256=suite_sha,
        required_indices=tuple(
            index for index, sample in enumerate(spec.samples) if sample.required),
        allowed_producer_ids=tuple(allowed_producer_ids),
        policy_version=policy_version,
        registration_event_id=registration_event_id,
    )


def _result_map(receipt: BehaviorReceipt) -> dict[int, LegalSampleResult]:
    return {item.index: item for item in receipt.results}


def acceptance_errors(
    bundle: BehaviorAcceptanceBundle,
    *,
    requested_task_id: str,
    requested_candidate_id: str,
    requested_build_sha256: str,
    policy_producer_ids: Iterable[str],
) -> tuple[str, ...]:
    """Every reason the T0-T3 records must not be used for this request."""

    errors: list[str] = []
    commitment = bundle.commitment
    build = bundle.build
    manifest = bundle.manifest
    receipt = bundle.receipt
    expected = bundle.expected
    task = str(requested_task_id or "").strip()
    candidate = str(requested_candidate_id or "").strip()
    requested_build = str(requested_build_sha256 or "").strip().lower()

    if not task or commitment.task_id != task:
        errors.append("commitment_task_mismatch")
    if not task or build.task_id != task:
        errors.append("build_task_mismatch")
    if not task or manifest.task_id != task:
        errors.append("manifest_task_mismatch")
    if not task or receipt.task_id != task or expected.task_id != task:
        errors.append("requested_task_mismatch")
    if not candidate or commitment.candidate_id != candidate:
        errors.append("commitment_candidate_mismatch")
    if not candidate or build.candidate_id != candidate:
        errors.append("build_candidate_mismatch")
    if not candidate or manifest.candidate_id != candidate:
        errors.append("manifest_candidate_mismatch")
    if not candidate or receipt.candidate_id != candidate or expected.candidate_id != candidate:
        errors.append("requested_candidate_mismatch")
    if (
        not requested_build
        or build.patched_build_sha256 != requested_build
        or receipt.patched_build_sha256.strip().lower() != requested_build
        or expected.patched_build_sha256.strip().lower() != requested_build
    ):
        errors.append("requested_build_mismatch")

    if build.commitment_digest != commitment.digest():
        errors.append("build_commitment_mismatch")
    if manifest.build_binding_digest != build.digest():
        errors.append("observation_binding_mismatch")
    if receipt.observation_manifest_sha256.strip().lower() != manifest.digest():
        errors.append("observation_digest_mismatch")
    if not manifest.published:
        errors.append("observation_unpublished")
    if manifest.run_id != receipt.run_id:
        errors.append("observation_run_mismatch")
    if manifest.run_id == build.build_run_id:
        errors.append("non_independent_run")
    if manifest.producer_id != receipt.producer_id:
        errors.append("producer_mismatch")

    if receipt.schema != BEHAVIOR_RECEIPT_SCHEMA:
        errors.append("unsupported_receipt_schema")
    if commitment.suite_sha256 != receipt.suite_sha256.strip().lower():
        errors.append("suite_commitment_mismatch")
    if tuple(commitment.required_indices) != tuple(receipt.required_indices):
        errors.append("required_set_mismatch")
    if tuple(commitment.required_indices) != tuple(expected.required_indices):
        errors.append("expected_required_set_mismatch")

    allowed = {str(item).strip() for item in commitment.allowed_producer_ids}
    configured = {str(item).strip() for item in policy_producer_ids if str(item).strip()}
    if not configured:
        errors.append("trusted_producers_unconfigured")
    elif not (configured & allowed):
        errors.append("trusted_producer_policy_empty")
    producer = receipt.producer_id.strip()
    if not producer or producer not in allowed or producer not in configured:
        errors.append("untrusted_producer")
    if producer not in {str(item).strip() for item in expected.allowed_producer_ids}:
        errors.append("expected_producer_mismatch")

    if tuple(sorted(item.index for item in manifest.samples)) != tuple(
            sorted(receipt.required_indices)):
        # A manifest may contain optional samples too; only require all frozen
        # required indices to be present, and reject duplicate/extra-only sets.
        if not set(receipt.required_indices).issubset(
                {item.index for item in manifest.samples}):
            errors.append("required_observation_missing")
    results = _result_map(receipt)
    by_index = {item.index: item for item in manifest.samples}
    for index in receipt.required_indices:
        result = results.get(index)
        observed = by_index.get(index)
        if result is None or observed is None:
            errors.append("required_observation_missing")
            continue
        if observed.result != result.status:
            errors.append("observation_result_conflict")
        if (
            observed.executed != result.executed
            or observed.timed_out != result.timed_out
            or observed.return_code != result.return_code
        ):
            errors.append("observation_execution_conflict")
        if observed.result == SAMPLE_PASS and not observed.output_sha256:
            errors.append(f"required_output_missing:{index}")
        if not observed.input_ref:
            errors.append(f"observation_input_reference_missing:{index}")
        if observed.output_sha256 and not observed.output_ref:
            errors.append(f"observation_output_reference_missing:{index}")
        if observed.log_sha256 and not observed.log_ref:
            errors.append(f"observation_log_reference_missing:{index}")
    if not errors:
        aggregate = all(
            results.get(index) is not None
            and results[index].status == SAMPLE_PASS
            for index in receipt.required_indices
        )
        if not aggregate:
            errors.append("functional_regression")
    return tuple(dict.fromkeys(errors))


def acceptance_summary(bundle: BehaviorAcceptanceBundle) -> dict[str, Any]:
    """Read-only projection: history, current result and evidence references."""

    required = set(bundle.receipt.required_indices)
    results = list(bundle.receipt.results)
    required_results = [item for item in results if item.index in required]
    optional_results = [item for item in results if item.index not in required]
    return {
        "schema": ACCEPTANCE_POLICY_VERSION,
        "task_id": bundle.receipt.task_id,
        "candidate_id": bundle.receipt.candidate_id,
        "patched_build_sha256": bundle.receipt.patched_build_sha256,
        "suite_sha256": bundle.receipt.suite_sha256,
        "producer_id": bundle.receipt.producer_id,
        "run_id": bundle.receipt.run_id,
        "observation_manifest_sha256": bundle.receipt.observation_manifest_sha256,
        "declared": bool(required_results),
        "required_total": len(required_results),
        "required_passed": sum(item.status == SAMPLE_PASS for item in required_results),
        "required_failed": sum(item.status == SAMPLE_FAIL for item in required_results),
        "required_unknown": sum(item.status == SAMPLE_UNKNOWN for item in required_results),
        "optional_total": len(optional_results),
        "optional_failed": sum(item.status == SAMPLE_FAIL for item in optional_results),
        "functional_validation": bool(required_results) and all(
            item.status == SAMPLE_PASS for item in required_results),
    }
