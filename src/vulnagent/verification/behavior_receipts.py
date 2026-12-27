"""Read-only access to producer-written behavioral-regression receipts.

The fix gate must not judge functional behaviour from anything the candidate (or
its task metadata) claims.  It may only read receipts produced by an independent
regression producer and check them against a PREDECLARED expectation.  This
module is that seam:

  * :class:`ReadOnlyBehaviorReceipts` -- loads one receipt + one expectation per
    candidate from disk, validates their binding with
    :func:`~vulnagent.verification.behavior_regression.behavior_receipt_errors`
    and returns the receipt, or raises :class:`BehaviorReceiptUnavailable`.
  * :func:`dump_receipt` / :func:`dump_expectation` -- the producer side of the
    same format. They write JSON only; they never execute anything.

Nothing here starts a container, runs a binary, or writes into the receipt tree
from the gate side.  A missing receipt is an ``unavailable`` observation, never
a pass.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

from vulnagent.verification.behavior_acceptance import (
    ACCEPTANCE_POLICY_VERSION,
    AcceptanceRecordError,
    BehaviorAcceptanceBundle,
    BuildBinding,
    ObservationManifest,
    ObservationRecord,
    SuiteCommitment,
    acceptance_errors,
    acceptance_summary,
)
from vulnagent.verification.behavior_regression import (
    BEHAVIOR_RECEIPT_SCHEMA,
    SAMPLE_FAIL,
    SAMPLE_PASS,
    SAMPLE_UNKNOWN,
    BehaviorExpectation,
    BehaviorReceipt,
    LegalSampleResult,
    behavior_receipt_errors,
)

__all__ = [
    "BehaviorReceiptUnavailable",
    "ReadOnlyBehaviorReceipts",
    "dump_receipt",
    "dump_expectation",
    "publish_acceptance_bundle",
    "summarize_unavailable",
]

_STATUSES = frozenset({SAMPLE_PASS, SAMPLE_FAIL, SAMPLE_UNKNOWN})
_MAX_CANDIDATE_ID = 200


class BehaviorReceiptUnavailable(RuntimeError):
    """The receipt/expectation pair cannot be trusted for this candidate."""

    def __init__(self, reason: str, *, detail: str = "") -> None:
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _candidate_filename(candidate_id: str) -> str:
    """Candidate ids become file names; reject anything that could escape."""
    text = str(candidate_id or "").strip()
    if not text or len(text) > _MAX_CANDIDATE_ID:
        raise BehaviorReceiptUnavailable("invalid_candidate_id")
    if any(ch in text for ch in ("/", "\\", ":", "\0")) or text in {".", ".."}:
        raise BehaviorReceiptUnavailable("invalid_candidate_id", detail=text)
    return f"{text}.json"


def _read_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise BehaviorReceiptUnavailable(f"missing_{label}", detail=str(path))
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BehaviorReceiptUnavailable(f"unreadable_{label}", detail=str(exc)) from exc
    if not isinstance(value, dict):
        raise BehaviorReceiptUnavailable(f"unreadable_{label}", detail="not an object")
    return value


def _parse_indices(value: object, label: str) -> tuple[int, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise BehaviorReceiptUnavailable(f"malformed_{label}")
    indices: list[int] = []
    for item in value:
        if type(item) is not int or item < 0:
            raise BehaviorReceiptUnavailable(f"malformed_{label}")
        indices.append(item)
    if len(set(indices)) != len(indices):
        raise BehaviorReceiptUnavailable(f"malformed_{label}", detail="duplicate index")
    return tuple(indices)


def _parse_str_tuple(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, (list, tuple)):
        raise BehaviorReceiptUnavailable("malformed_expectation")
    return tuple(str(item) for item in value if str(item).strip())


def _parse_sample(value: object) -> LegalSampleResult:
    if not isinstance(value, dict):
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="sample not an object")
    index = value.get("index")
    if type(index) is not int or index < 0:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad sample index")
    required = value.get("required")
    if type(required) is not bool:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad sample required")
    status = value.get("status")
    if status not in _STATUSES:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad sample status")
    produced = value.get("produced_files")
    if produced is None:
        produced_files: dict[str, str | None] = {}
    elif isinstance(produced, dict):
        produced_files = {
            str(key): (None if item is None else str(item)) for key, item in produced.items()
        }
    else:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad produced_files")
    return_code = value.get("return_code")
    if return_code is not None and type(return_code) is not int:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad return_code")
    executed = value.get("executed", False)
    timed_out = value.get("timed_out", False)
    if type(executed) is not bool or type(timed_out) is not bool:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad execution flags")
    sha_matched = value.get("sha256_matched")
    if sha_matched is not None and type(sha_matched) is not bool:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="bad sha256_matched")
    return LegalSampleResult(
        index=index,
        path=str(value.get("path", "")),
        required=required,
        status=str(status),
        reason=str(value.get("reason", "")),
        executed=executed,
        timed_out=timed_out,
        return_code=return_code,
        sha256_matched=sha_matched,
        produced_files=produced_files,
    )


def _parse_receipt(value: dict[str, Any]) -> BehaviorReceipt:
    results = value.get("results")
    if not isinstance(results, (list, tuple)) or not results:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail="no samples")
    parsed = tuple(_parse_sample(item) for item in results)
    schema = value.get("schema")
    if type(schema) is not str or schema != BEHAVIOR_RECEIPT_SCHEMA:
        raise BehaviorReceiptUnavailable(
            "unsupported_receipt_schema",
            detail=str(schema),
        )
    try:
        return BehaviorReceipt(
            candidate_id=str(value.get("candidate_id") or ""),
            patched_build_sha256=str(value.get("patched_build_sha256") or ""),
            run_id=str(value.get("run_id") or ""),
            required_indices=_parse_indices(value.get("required_indices"), "receipt"),
            results=parsed,
            task_id=str(value.get("task_id") or ""),
            suite_sha256=str(value.get("suite_sha256") or ""),
            producer_id=str(value.get("producer_id") or ""),
            observation_manifest_sha256=str(
                value.get("observation_manifest_sha256") or ""),
            schema=schema,
            driver_mode=str(value.get("driver_mode") or "libfuzzer"),
            validation_tier=str(value.get("validation_tier") or ""),
            suite_semantic_checks=(
                dict(value["suite_semantic_checks"])
                if isinstance(value.get("suite_semantic_checks"), dict)
                else {}
            ),
        )
    except ValueError as exc:
        raise BehaviorReceiptUnavailable("malformed_receipt", detail=str(exc)) from exc


def _parse_expectation(value: dict[str, Any]) -> BehaviorExpectation:
    return BehaviorExpectation(
        task_id=str(value.get("task_id") or ""),
        candidate_id=str(value.get("candidate_id") or ""),
        patched_build_sha256=str(value.get("patched_build_sha256") or ""),
        suite_sha256=str(value.get("suite_sha256") or ""),
        required_indices=_parse_indices(value.get("required_indices"), "expectation"),
        allowed_producer_ids=_parse_str_tuple(value.get("allowed_producer_ids")),
        excluded_run_ids=_parse_str_tuple(value.get("excluded_run_ids")),
    )


def _parse_acceptance_commitment(value: dict[str, Any]) -> SuiteCommitment:
    if value.get("schema") != ACCEPTANCE_POLICY_VERSION:
        raise BehaviorReceiptUnavailable("unsupported_commitment_schema")
    try:
        return SuiteCommitment(
            task_id=str(value.get("task_id") or ""),
            candidate_id=str(value.get("candidate_id") or ""),
            requirement_version=str(value.get("requirement_version") or ""),
            suite_sha256=str(value.get("suite_sha256") or ""),
            required_indices=_parse_indices(value.get("required_indices"), "commitment"),
            allowed_producer_ids=_parse_str_tuple(value.get("allowed_producer_ids")),
            policy_version=str(value.get("policy_version") or ""),
            registration_event_id=str(value.get("registration_event_id") or ""),
        )
    except AcceptanceRecordError as exc:
        raise BehaviorReceiptUnavailable("malformed_commitment", detail=exc.reason) from exc


def _parse_acceptance_build(value: dict[str, Any]) -> BuildBinding:
    if value.get("schema") != ACCEPTANCE_POLICY_VERSION:
        raise BehaviorReceiptUnavailable("unsupported_build_schema")
    try:
        return BuildBinding(
            task_id=str(value.get("task_id") or ""),
            candidate_id=str(value.get("candidate_id") or ""),
            commitment_digest=str(value.get("commitment_digest") or ""),
            patch_sha256=str(value.get("patch_sha256") or ""),
            baseline_build_sha256=str(value.get("baseline_build_sha256") or ""),
            patched_build_sha256=str(value.get("patched_build_sha256") or ""),
            build_config_sha256=str(value.get("build_config_sha256") or ""),
            producer_id=str(value.get("producer_id") or ""),
            build_run_id=str(value.get("build_run_id") or ""),
        )
    except AcceptanceRecordError as exc:
        raise BehaviorReceiptUnavailable("malformed_build", detail=exc.reason) from exc


def _parse_observation_record(value: object) -> ObservationRecord:
    if not isinstance(value, dict):
        raise BehaviorReceiptUnavailable("malformed_observation", detail="not an object")
    try:
        return ObservationRecord(
            index=value.get("index"),
            input_sha256=str(value.get("input_sha256") or ""),
            output_sha256=(
                None if value.get("output_sha256") is None
                else str(value.get("output_sha256"))
            ),
            executed=value.get("executed"),
            timed_out=value.get("timed_out"),
            return_code=value.get("return_code"),
            log_sha256=(
                None if value.get("log_sha256") is None
                else str(value.get("log_sha256"))
            ),
            result=str(value.get("result") or ""),
            input_ref=(
                None if value.get("input_ref") is None
                else str(value.get("input_ref"))
            ),
            output_ref=(
                None if value.get("output_ref") is None
                else str(value.get("output_ref"))
            ),
            log_ref=(
                None if value.get("log_ref") is None
                else str(value.get("log_ref"))
            ),
        )
    except AcceptanceRecordError as exc:
        raise BehaviorReceiptUnavailable("malformed_observation", detail=exc.reason) from exc


def _parse_observation_manifest(value: dict[str, Any]) -> ObservationManifest:
    if value.get("schema") != ACCEPTANCE_POLICY_VERSION:
        raise BehaviorReceiptUnavailable("unsupported_manifest_schema")
    samples = value.get("samples")
    if not isinstance(samples, (list, tuple)):
        raise BehaviorReceiptUnavailable("malformed_observation")
    try:
        return ObservationManifest(
            task_id=str(value.get("task_id") or ""),
            candidate_id=str(value.get("candidate_id") or ""),
            build_binding_digest=str(value.get("build_binding_digest") or ""),
            run_id=str(value.get("run_id") or ""),
            producer_id=str(value.get("producer_id") or ""),
            samples=tuple(_parse_observation_record(item) for item in samples),
            published=value.get("published") is True,
        )
    except AcceptanceRecordError as exc:
        raise BehaviorReceiptUnavailable("malformed_observation", detail=exc.reason) from exc


def _read_bytes(path: Path, label: str) -> bytes:
    if not path.is_file():
        raise BehaviorReceiptUnavailable(f"missing_{label}", detail=str(path))
    try:
        return path.read_bytes()
    except OSError as exc:
        raise BehaviorReceiptUnavailable(f"unreadable_{label}", detail=str(exc)) from exc


def _decode_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise BehaviorReceiptUnavailable(f"unreadable_{label}", detail=str(exc)) from exc
    if not isinstance(value, dict):
        raise BehaviorReceiptUnavailable(f"unreadable_{label}", detail="not an object")
    return value


class ReadOnlyBehaviorReceipts:
    """Load + validate one trusted receipt per candidate from a read-only tree.

    Layout::

        <root>/<candidate_id>.json              # BehaviorReceipt.as_dict()
        <expectations_root>/<candidate_id>.json # predeclared expectation

    ``expectations_root`` defaults to ``<root>/expectations``.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        expectations_root: str | Path | None = None,
        commitments_root: str | Path | None = None,
        builds_root: str | Path | None = None,
        observations_root: str | Path | None = None,
        observation_artifacts_root: str | Path | None = None,
        policy_producer_ids: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.root = Path(root)
        self.expectations_root = (
            Path(expectations_root) if expectations_root is not None
            else self.root / "expectations"
        )
        self.commitments_root = (
            Path(commitments_root) if commitments_root is not None
            else self.root / "commitments"
        )
        self.builds_root = (
            Path(builds_root) if builds_root is not None
            else self.root / "builds"
        )
        self.observations_root = (
            Path(observations_root) if observations_root is not None
            else self.root / "observations"
        )
        self.observation_artifacts_root = (
            Path(observation_artifacts_root)
            if observation_artifacts_root is not None
            else self.root / "observation_artifacts"
        )
        self.policy_producer_ids = tuple(
            str(item).strip() for item in policy_producer_ids if str(item).strip())

    def __call__(self, candidate_id: str, patched_build_sha256: str) -> BehaviorReceipt:
        return self.load(candidate_id, patched_build_sha256)

    def checkpoint_identity(self) -> dict[str, str]:
        """Stable, fully-understood identity for the runtime checkpoint hash.

        Without this the store would be treated as an opaque object (it holds
        only ``Path`` attributes, which have no ``__dict__``), and a resumed
        Task would be refused with ``agent_identity_incomplete``.
        """
        return {
            "class": type(self).__name__,
            "root": str(self.root),
            "expectations_root": str(self.expectations_root),
            "commitments_root": str(self.commitments_root),
            "builds_root": str(self.builds_root),
            "observations_root": str(self.observations_root),
            "observation_artifacts_root": str(self.observation_artifacts_root),
            "policy_producer_ids": list(self.policy_producer_ids),
        }

    def load(self, candidate_id: str, patched_build_sha256: str) -> BehaviorReceipt:
        """Return the receipt only if it is bound to this candidate and build."""
        name = _candidate_filename(candidate_id)
        receipt = _parse_receipt(_read_json(self.root / name, "receipt"))
        expected = _parse_expectation(
            _read_json(self.expectations_root / name, "expectation"))
        requested_candidate = str(candidate_id or "").strip()
        if (
            receipt.candidate_id != requested_candidate
            or expected.candidate_id != requested_candidate
        ):
            raise BehaviorReceiptUnavailable(
                "requested_candidate_mismatch",
                detail=receipt.candidate_id,
            )
        requested = str(patched_build_sha256 or "").strip().lower()
        if not requested or receipt.patched_build_sha256.strip().lower() != requested:
            raise BehaviorReceiptUnavailable(
                "receipt_build_identity_mismatch",
                detail=receipt.patched_build_sha256,
            )
        errors = behavior_receipt_errors(receipt, expected)
        if errors:
            raise BehaviorReceiptUnavailable(
                "receipt_rejected", detail=",".join(errors))
        return receipt

    def load_bound(
        self,
        candidate_id: str,
        patched_build_sha256: str,
        *,
        task_id: str,
        suite_sha256: str = "",
        excluded_run_ids: tuple[str, ...] | list[str] = (),
    ) -> BehaviorReceipt:
        """Strict entry: also bind the caller's task and, when given, suite.

        ``load`` remains the legacy two-argument seam.  A caller that knows the
        current task must use this method so a same-named candidate from another
        task cannot be credited to this one.
        """

        receipt = self.load(candidate_id, patched_build_sha256)
        requested_task = str(task_id or "").strip()
        if not requested_task or receipt.task_id != requested_task:
            raise BehaviorReceiptUnavailable(
                "requested_task_mismatch", detail=receipt.task_id)
        if suite_sha256:
            requested_suite = str(suite_sha256).strip().lower()
            if receipt.suite_sha256.strip().lower() != requested_suite:
                raise BehaviorReceiptUnavailable(
                    "requested_suite_mismatch", detail=receipt.suite_sha256)
        excluded = {str(item).strip() for item in excluded_run_ids}
        if receipt.run_id.strip() in excluded:
            raise BehaviorReceiptUnavailable(
                "non_independent_run", detail=receipt.run_id)
        return receipt

    def _load_bundle(
        self,
        candidate_id: str,
        patched_build_sha256: str,
        *,
        task_id: str,
    ) -> BehaviorAcceptanceBundle:
        name = _candidate_filename(candidate_id)
        receipt = self.load(candidate_id, patched_build_sha256)
        requested_task = str(task_id or "").strip()
        if not requested_task or receipt.task_id != requested_task:
            raise BehaviorReceiptUnavailable(
                "requested_task_mismatch", detail=receipt.task_id)
        expected = _parse_expectation(
            _read_json(self.expectations_root / name, "expectation"))
        commitment = _parse_acceptance_commitment(
            _read_json(self.commitments_root / name, "commitment"))
        build = _parse_acceptance_build(
            _read_json(self.builds_root / name, "build"))
        manifest_raw = _read_bytes(self.observations_root / name, "observation")
        manifest = _parse_observation_manifest(
            _decode_object(manifest_raw, "observation"))
        if hashlib.sha256(manifest_raw).hexdigest() != manifest.digest():
            raise BehaviorReceiptUnavailable(
                "observation_manifest_digest_mismatch")
        return BehaviorAcceptanceBundle(
            commitment=commitment,
            build=build,
            manifest=manifest,
            receipt=receipt,
            expected=expected,
        )

    def load_verified(
        self,
        candidate_id: str,
        patched_build_sha256: str,
        *,
        task_id: str,
    ) -> BehaviorReceipt:
        """T4: require commitment, build, manifest and receipt to agree.

        The manifest is read once as bytes; its digest must equal both its own
        canonical content and the digest stored in the receipt.  A legacy tree
        without these files is unavailable, never silently downgraded.
        """

        bundle = self._load_bundle(
            candidate_id, patched_build_sha256, task_id=task_id)
        errors = acceptance_errors(
            bundle,
            requested_task_id=task_id,
            requested_candidate_id=candidate_id,
            requested_build_sha256=patched_build_sha256,
            policy_producer_ids=self.policy_producer_ids,
        )
        artifact_errors = self._observation_artifact_errors(bundle)
        if errors or artifact_errors:
            raise BehaviorReceiptUnavailable(
                "strict_acceptance_rejected",
                detail=",".join((*errors, *artifact_errors)),
            )
        return bundle.receipt

    def _observation_artifact_errors(
        self, bundle: BehaviorAcceptanceBundle) -> tuple[str, ...]:
        """Recompute every output/log digest from the actual captured files."""

        root = self.observation_artifacts_root.resolve()
        errors: list[str] = []
        for sample in bundle.manifest.samples:
            for digest, ref, code in (
                (sample.input_sha256, sample.input_ref, "input"),
                (sample.output_sha256, sample.output_ref, "output"),
                (sample.log_sha256, sample.log_ref, "log"),
            ):
                if digest is None:
                    continue
                if not ref:
                    errors.append(
                        f"observation_{code}_reference_missing:{sample.index}")
                    continue
                path = (root / ref).resolve()
                if not path.is_relative_to(root):
                    errors.append(
                        f"observation_{code}_reference_escape:{sample.index}")
                    continue
                if not path.is_file():
                    errors.append(
                        f"observation_{code}_missing:{sample.index}")
                    continue
                try:
                    actual = hashlib.sha256(path.read_bytes()).hexdigest()
                except OSError:
                    errors.append(
                        f"observation_{code}_unreadable:{sample.index}")
                    continue
                if actual != digest:
                    errors.append(
                        f"observation_{code}_digest_mismatch:{sample.index}")
        return tuple(dict.fromkeys(errors))

    def load_summary(
        self,
        candidate_id: str,
        patched_build_sha256: str,
        *,
        task_id: str,
    ) -> dict[str, Any]:
        """Strict bundle projection for reports; never used as a pass signal."""

        bundle = self._load_bundle(
            candidate_id, patched_build_sha256, task_id=task_id)
        errors = acceptance_errors(
            bundle,
            requested_task_id=task_id,
            requested_candidate_id=candidate_id,
            requested_build_sha256=patched_build_sha256,
            policy_producer_ids=self.policy_producer_ids,
        )
        artifact_errors = self._observation_artifact_errors(bundle)
        summary = acceptance_summary(bundle)
        if bundle.receipt.validation_tier:
            summary["validation_tier"] = bundle.receipt.validation_tier
        if bundle.receipt.suite_semantic_checks:
            summary["suite_semantic_checks"] = dict(bundle.receipt.suite_semantic_checks)
        summary["errors"] = list(dict.fromkeys((*errors, *artifact_errors)))
        summary["accepted"] = not summary["errors"]
        summary["status"] = "verified" if summary["accepted"] else "unverified"
        return summary

    def probe_summary(
        self,
        candidate_id: str,
        patched_build_sha256: str,
        *,
        task_id: str,
    ) -> dict[str, Any]:
        """Strict projection that never raises for missing/invalid artifacts.

        This is the report/gate-facing shape: ``status`` is one of
        ``verified``/``unverified``/``unavailable``, and every failure keeps the
        concrete reason list instead of collapsing to a boolean.
        """

        try:
            return self.load_summary(
                candidate_id, patched_build_sha256, task_id=task_id)
        except BehaviorReceiptUnavailable as exc:
            result = summarize_unavailable(exc.reason)
            result["detail"] = exc.detail
            result["errors"] = (
                [item for item in exc.detail.split(",") if item]
                if exc.reason == "strict_acceptance_rejected" else [exc.reason]
            )
            result["accepted"] = False
            result["status"] = "unavailable"
            return result


def _write_json(path: str | Path, payload: dict[str, Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return target


def dump_receipt(receipt: BehaviorReceipt, path: str | Path) -> Path:
    """Producer-side serialisation of one receipt (no execution, no inference)."""
    return _write_json(path, receipt.as_dict())


def dump_expectation(expectation: BehaviorExpectation, path: str | Path) -> Path:
    """Producer-side serialisation of the predeclared expectation."""
    return _write_json(path, {
        "task_id": expectation.task_id,
        "candidate_id": expectation.candidate_id,
        "patched_build_sha256": expectation.patched_build_sha256,
        "suite_sha256": expectation.suite_sha256,
        "required_indices": list(expectation.required_indices),
        "allowed_producer_ids": list(expectation.allowed_producer_ids),
        "excluded_run_ids": list(expectation.excluded_run_ids),
    })


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)


def publish_acceptance_bundle(
    bundle: BehaviorAcceptanceBundle,
    root: str | Path,
    *,
    expectations_root: str | Path | None = None,
    commitments_root: str | Path | None = None,
    builds_root: str | Path | None = None,
    observations_root: str | Path | None = None,
) -> dict[str, Path]:
    """T3 producer: write content first, then the published manifest last.

    The manifest is first written with ``published=false`` so a crash leaves a
    visible incomplete publication.  Only after receipt, expectation, commitment
    and build are durable is the manifest atomically replaced with
    ``published=true``.  Readers still validate every digest; the flag merely
    prevents a half-written publication from being mistaken for a complete one.
    """

    root_path = Path(root)
    expectation_dir = (
        Path(expectations_root) if expectations_root is not None
        else root_path / "expectations")
    commitment_dir = (
        Path(commitments_root) if commitments_root is not None
        else root_path / "commitments")
    build_dir = (
        Path(builds_root) if builds_root is not None
        else root_path / "builds")
    observation_dir = (
        Path(observations_root) if observations_root is not None
        else root_path / "observations")
    name = _candidate_filename(bundle.receipt.candidate_id)

    commitment = bundle.commitment
    build = bundle.build
    manifest = bundle.manifest
    receipt = bundle.receipt
    if build.commitment_digest != commitment.digest():
        raise BehaviorReceiptUnavailable("build_commitment_mismatch")
    if manifest.build_binding_digest != build.digest():
        raise BehaviorReceiptUnavailable("observation_binding_mismatch")
    if not manifest.published:
        raise BehaviorReceiptUnavailable("observation_not_published")
    if receipt.observation_manifest_sha256 != manifest.digest():
        raise BehaviorReceiptUnavailable("observation_digest_mismatch")

    # A producer must not publish a bundle its own strict reader would reject.
    # This is structural only; the read-only T4 path additionally re-hashes the
    # actual input/output/log files before accepting.
    pre_errors = tuple(
        item for item in acceptance_errors(
            bundle,
            requested_task_id=receipt.task_id,
            requested_candidate_id=receipt.candidate_id,
            requested_build_sha256=receipt.patched_build_sha256,
            policy_producer_ids=commitment.allowed_producer_ids,
        )
        # A truthful negative observation is exactly what T4 must be allowed to
        # inspect and reject.  Refusing to publish it would turn a measured
        # regression into an unavailable receipt and hide the evidence.
        if item != "functional_regression"
    )
    if pre_errors:
        raise BehaviorReceiptUnavailable(
            "invalid_acceptance_bundle", detail=",".join(pre_errors))

    commitment_path = commitment_dir / name
    commitment_bytes = _canonical_bytes(commitment.as_dict())
    if commitment_path.is_file() and commitment_path.read_bytes() != commitment_bytes:
        # T0 is a pre-registration: once written for a task/candidate it cannot
        # be replaced by a suite that happens to fit the observed results.
        raise BehaviorReceiptUnavailable("commitment_already_registered")

    _atomic_write(
        commitment_dir / name,
        commitment_bytes,
    )
    _atomic_write(build_dir / name, _canonical_bytes(build.as_dict()))
    _atomic_write(
        observation_dir / name,
        _canonical_bytes(replace(manifest, published=False).as_dict()),
    )
    _atomic_write(
        expectation_dir / name,
        _canonical_bytes({
            "task_id": bundle.expected.task_id,
            "candidate_id": bundle.expected.candidate_id,
            "patched_build_sha256": bundle.expected.patched_build_sha256,
            "suite_sha256": bundle.expected.suite_sha256,
            "required_indices": list(bundle.expected.required_indices),
            "allowed_producer_ids": list(bundle.expected.allowed_producer_ids),
            "excluded_run_ids": list(bundle.expected.excluded_run_ids),
        }),
    )
    _atomic_write(root_path / name, _canonical_bytes(receipt.as_dict()))
    published = replace(manifest, published=True)
    _atomic_write(observation_dir / name, _canonical_bytes(published.as_dict()))
    return {
        "receipt": root_path / name,
        "expectation": expectation_dir / name,
        "commitment": commitment_dir / name,
        "build": build_dir / name,
        "observation": observation_dir / name,
    }


def summarize_unavailable(reason: str) -> dict[str, Any]:
    """The exact ``unavailable`` shape the fix gate records; never a pass."""
    return {
        "status": "unavailable",
        "reason": reason,
        "functional_validation": False,
        "declared": False,
        "all_required_passed": False,
        "any_required_failed": False,
        "any_required_unknown": False,
        "results": [],
    }
