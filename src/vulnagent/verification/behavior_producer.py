"""Independent T0-T3 behavioral-acceptance producer.

The fix gate is read-only: it may only consume a receipt that was produced by
an independent runner *before* the patched build was observed.  This module is
the producer side of that boundary.

It deliberately does **not** know how to start a container.  The caller injects
a ``runner_fn`` that executes one legal sample in its own environment and
returns :class:`BehaviorRunResult`.  The producer then:

1. freezes the suite commitment (T0) from a fully identified spec;
2. binds that commitment to the real build digests (T1);
3. writes every input, stdout/stderr/log and produced file under
   ``observation_artifacts/<candidate>/<run>/`` and publishes the manifest,
   receipt, expectation, commitment and build records atomically (T2/T3).

The bytes written here are the bytes the strict reader re-hashes in T4.  A
missing sample, a hash mismatch, a runner exception or a timeout is recorded as
``unknown``; it is never promoted to ``pass``.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Mapping

from vulnagent.verification.behavior_acceptance import (
    ACCEPTANCE_POLICY_VERSION,
    BehaviorAcceptanceBundle,
    BuildBinding,
    ObservationManifest,
    ObservationRecord,
    SuiteCommitment,
    strict_suite_commitment,
)
from vulnagent.verification.behavior_oracle import (
    RunObservation,
    classify_oracle_suite_tier,
)
from vulnagent.verification.behavior_receipts import publish_acceptance_bundle
from vulnagent.verification.behavior_regression import (
    BEHAVIOR_RECEIPT_SCHEMA,
    SAMPLE_UNKNOWN,
    BehaviorExpectation,
    BehaviorReceipt,
    BehaviorRegressionSpec,
    LegalSampleResult,
    behavior_suite_identity,
    build_legal_sample_result,
    evaluate_suite_level_semantics,
)

__all__ = [
    "BehaviorProducerError",
    "BehaviorRunResult",
    "BehaviorProducer",
]

_HEX = frozenset("0123456789abcdef")


class BehaviorProducerError(RuntimeError):
    """The producer cannot create a trustworthy bundle for this request."""

    def __init__(self, reason: str, *, detail: str = "") -> None:
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(name: str) -> str:
    text = str(name or "").strip().replace("\\", "/")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not text or text.startswith("/") or ".." in parts or ":" in text:
        raise BehaviorProducerError("unsafe_produced_file_name", detail=text)
    return "/".join(parts)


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


@dataclass(frozen=True, slots=True)
class BehaviorRunResult:
    """One real execution of a legal sample.

    ``produced_files`` maps a sample-relative file name to its raw bytes.  The
    producer writes those bytes under the observation directory and gives the
    oracle a ``name -> sha256`` mapping, which is what
    :class:`~vulnagent.verification.behavior_oracle.OutputFileOracle` expects.
    """

    executed: bool
    timed_out: bool
    return_code: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    produced_files: Mapping[str, bytes] = field(default_factory=dict)
    input_id: str = ""
    workspace_before: Mapping[str, str] = field(default_factory=dict)
    workspace_after: Mapping[str, str] = field(default_factory=dict)


class _OracleOutcome:
    """Duck-typed outcome accepted by ``build_legal_sample_result``."""

    __slots__ = (
        "executed", "timed_out", "return_code", "stdout", "stderr",
        "input_id", "produced_bytes", "workspace_before", "workspace_after",
    )

    def __init__(self, result: BehaviorRunResult) -> None:
        self.executed = bool(result.executed)
        self.timed_out = bool(result.timed_out)
        self.return_code = result.return_code
        self.stdout = result.stdout.decode("utf-8", errors="replace")
        self.stderr = result.stderr.decode("utf-8", errors="replace")
        self.input_id = str(result.input_id or "")
        self.produced_bytes = dict(result.produced_files or {})
        self.workspace_before = dict(result.workspace_before or {})
        self.workspace_after = dict(result.workspace_after or {})


RunnerFn = Callable[[Path, float], BehaviorRunResult]


class BehaviorProducer:
    """Build a T0-T3 acceptance bundle from an injected independent runner."""

    def __init__(
        self,
        root: str | Path,
        *,
        producer_id: str,
        runner_fn: RunnerFn,
        timeout_seconds: float = 10.0,
        allowed_producer_ids: tuple[str, ...] | None = None,
        driver_mode: str = "libfuzzer",
    ) -> None:
        self.root = Path(root)
        self.producer_id = str(producer_id or "").strip()
        if not self.producer_id:
            raise BehaviorProducerError("missing_producer_id")
        if not callable(runner_fn):
            raise BehaviorProducerError("runner_fn_not_callable")
        if timeout_seconds <= 0:
            raise BehaviorProducerError("invalid_timeout")
        self.runner_fn = runner_fn
        self.timeout_seconds = float(timeout_seconds)
        self.driver_mode = str(driver_mode or "libfuzzer")
        self.allowed_producer_ids = tuple(
            allowed_producer_ids or (self.producer_id,)
        )

    # -- T0 -----------------------------------------------------------------
    def register_suite_commitment(
        self,
        *,
        task_id: str,
        candidate_id: str,
        spec: BehaviorRegressionSpec,
        requirement_version: str,
        registration_event_id: str,
        allowed_producer_ids: tuple[str, ...] | None = None,
    ) -> SuiteCommitment:
        """Freeze the suite before any patched-build output exists."""
        producers = tuple(allowed_producer_ids or self.allowed_producer_ids)
        if self.producer_id not in producers:
            raise BehaviorProducerError("producer_not_allowed")
        return strict_suite_commitment(
            task_id=task_id,
            candidate_id=candidate_id,
            requirement_version=requirement_version,
            spec=spec,
            allowed_producer_ids=producers,
            policy_version=ACCEPTANCE_POLICY_VERSION,
            registration_event_id=registration_event_id,
        )

    # -- T1 -----------------------------------------------------------------
    def bind_patched_build(
        self,
        commitment: SuiteCommitment,
        *,
        patch_sha256: str,
        baseline_build_sha256: str,
        patched_build_sha256: str,
        build_config_sha256: str,
        build_run_id: str,
        producer_id: str | None = None,
    ) -> BuildBinding:
        """Bind the frozen commitment to the real patched-build identity."""
        producer = str(producer_id or self.producer_id).strip()
        if producer not in commitment.allowed_producer_ids:
            raise BehaviorProducerError("build_producer_not_allowed", detail=producer)
        return BuildBinding(
            task_id=commitment.task_id,
            candidate_id=commitment.candidate_id,
            commitment_digest=commitment.digest(),
            patch_sha256=patch_sha256,
            baseline_build_sha256=baseline_build_sha256,
            patched_build_sha256=patched_build_sha256,
            build_config_sha256=build_config_sha256,
            producer_id=producer,
            build_run_id=build_run_id,
        )

    # -- T2/T3 --------------------------------------------------------------
    def run_and_publish_observations(
        self,
        root: str | Path,
        *,
        commitment: SuiteCommitment,
        binding: BuildBinding,
        spec: BehaviorRegressionSpec,
        observation_run_id: str,
        producer_id: str | None = None,
        runner_fn: RunnerFn | None = None,
    ) -> BehaviorAcceptanceBundle:
        """Execute every frozen sample and publish the complete acceptance bundle."""
        producer = str(producer_id or self.producer_id).strip()
        if producer not in commitment.allowed_producer_ids:
            raise BehaviorProducerError("observation_producer_not_allowed", detail=producer)
        run_id = str(observation_run_id or "").strip()
        if not run_id:
            raise BehaviorProducerError("missing_observation_run_id")
        if run_id == binding.build_run_id:
            raise BehaviorProducerError(
                "observation_run_not_independent",
                detail="observation run id equals build run id",
            )
        if binding.commitment_digest != commitment.digest():
            raise BehaviorProducerError("commitment_binding_mismatch")
        if behavior_suite_identity(spec) != commitment.suite_sha256:
            raise BehaviorProducerError("registered_suite_mismatch")

        runner = runner_fn or self.runner_fn
        artifacts_root = Path(root) / "observation_artifacts"
        candidate_dir = artifacts_root / commitment.candidate_id / run_id
        candidate_dir.mkdir(parents=True, exist_ok=True)

        records: list[ObservationRecord] = []
        results: list[LegalSampleResult] = []
        suite_observations: list[RunObservation] = []
        input_digests: list[str] = []
        produced_files_by_index: list[dict[str, str | None]] = []
        for index, sample in enumerate(spec.samples):
            sample_path = Path(sample.path)
            if not sample_path.is_file():
                raise BehaviorProducerError(
                    "legal_sample_missing", detail=str(sample_path))
            actual_input = sample_path.read_bytes()
            actual_sha = _sha256_bytes(actual_input)
            expected_sha = str(sample.sha256 or "").strip().lower()
            sha_matched = (not expected_sha) or actual_sha == expected_sha

            input_ref = f"{commitment.candidate_id}/{run_id}/sample_{index}.input"
            _atomic_write(Path(root) / "observation_artifacts" / input_ref, actual_input)

            if sha_matched:
                runner_error = ""
                try:
                    run_result = runner(sample_path, self.timeout_seconds)
                except Exception as exc:  # noqa: BLE001 - record as unknown
                    runner_error = f"{type(exc).__name__}: {exc}"
                    run_result = BehaviorRunResult(
                        executed=False,
                        timed_out=False,
                        return_code=None,
                        stderr=runner_error.encode("utf-8"),
                    )
            else:
                runner_error = "legal sample sha256 mismatch; not executed"
                run_result = BehaviorRunResult(
                    executed=False,
                    timed_out=False,
                    return_code=None,
                    stderr=b"legal sample sha256 mismatch; not executed",
                )

            stdout_ref = f"{commitment.candidate_id}/{run_id}/sample_{index}.stdout"
            stderr_ref = f"{commitment.candidate_id}/{run_id}/sample_{index}.stderr"
            log_ref = f"{commitment.candidate_id}/{run_id}/sample_{index}.log"
            output_ref = f"{commitment.candidate_id}/{run_id}/sample_{index}.output"
            _atomic_write(Path(root) / "observation_artifacts" / stdout_ref,
                          run_result.stdout)
            _atomic_write(Path(root) / "observation_artifacts" / stderr_ref,
                          run_result.stderr)
            log_payload = (
                f"executed={run_result.executed}\n"
                f"timed_out={run_result.timed_out}\n"
                f"return_code={run_result.return_code}\n"
                "--- stdout ---\n"
            ).encode("utf-8") + run_result.stdout + b"\n--- stderr ---\n" + run_result.stderr
            _atomic_write(Path(root) / "observation_artifacts" / log_ref, log_payload)

            sealed_files: dict[str, str] = {}
            named_files: dict[str, str] = {}
            for name, payload in run_result.produced_files.items():
                relative = _safe_relative(name)
                ref = f"{commitment.candidate_id}/{run_id}/sample_{index}.files/{relative}"
                _atomic_write(Path(root) / "observation_artifacts" / ref, payload)
                sealed_files[relative] = _sha256_bytes(payload)
                named_files[relative] = ref

            output_payload = run_result.produced_files.get("stdout.txt", run_result.stdout)
            _atomic_write(Path(root) / "observation_artifacts" / output_ref, output_payload)

            oracle_outcome = _OracleOutcome(run_result)
            effective_input_id = oracle_outcome.input_id or f"sample_{index}:{actual_sha[:16]}"
            oracle_outcome.input_id = effective_input_id
            legal = build_legal_sample_result(
                index=index,
                recorded={
                    "path": sample.path,
                    "required": bool(sample.required),
                    "oracle": dict(sample.oracle) if isinstance(sample.oracle, dict) else {},
                },
                outcome=oracle_outcome,
                produced_files=sealed_files,
                sha256_matched=sha_matched,
                run_error=runner_error,
            )
            if not sha_matched:
                legal = LegalSampleResult(
                    index=index,
                    path=sample.path,
                    required=bool(sample.required),
                    status=SAMPLE_UNKNOWN,
                    reason="legal sample sha256 mismatch before execution (fail-closed)",
                    executed=False,
                    timed_out=False,
                    return_code=None,
                    sha256_matched=False,
                    produced_files=sealed_files,
                )
            elif runner_error:
                legal = replace(legal, reason=runner_error)
            results.append(legal)
            input_digests.append(actual_sha)
            produced_files_by_index.append(dict(sealed_files))
            suite_observations.append(RunObservation(
                label=f"fixed-legal[{index}]",
                executed=bool(legal.executed),
                timed_out=bool(legal.timed_out),
                return_code=legal.return_code,
                stdout=oracle_outcome.stdout,
                stderr=oracle_outcome.stderr,
                input_id=effective_input_id,
                produced_bytes=dict(oracle_outcome.produced_bytes),
                workspace_before=dict(oracle_outcome.workspace_before),
                workspace_after=dict(oracle_outcome.workspace_after),
            ))
            records.append(ObservationRecord(
                index=index,
                input_sha256=actual_sha,
                output_sha256=_sha256_bytes(output_payload),
                executed=legal.executed,
                timed_out=legal.timed_out,
                return_code=legal.return_code,
                log_sha256=_sha256_bytes(log_payload),
                result=legal.status,
                input_ref=input_ref,
                output_ref=output_ref,
                log_ref=log_ref,
            ))

        # Suite-level cross-sample semantic validation stage: re-evaluates
        # distinct-output, sample-identity, and multi-sample invariants across
        # all collected observations BEFORE sealing manifest and receipt.
        results, suite_semantic_checks = evaluate_suite_level_semantics(
            spec=spec,
            observations=suite_observations,
            results=results,
            input_digests=input_digests,
            produced_files_by_index=produced_files_by_index,
        )
        records = [
            replace(rec, result=res.status) if rec.result != res.status else rec
            for rec, res in zip(records, results)
        ]

        manifest = ObservationManifest(
            task_id=commitment.task_id,
            candidate_id=commitment.candidate_id,
            build_binding_digest=binding.digest(),
            run_id=run_id,
            producer_id=producer,
            samples=tuple(records),
            published=True,
        )
        validation_tier = classify_oracle_suite_tier([
            sample.oracle for sample in spec.required_samples
            if isinstance(sample.oracle, Mapping)
        ])
        receipt = BehaviorReceipt(
            candidate_id=commitment.candidate_id,
            patched_build_sha256=binding.patched_build_sha256,
            run_id=run_id,
            required_indices=commitment.required_indices,
            results=tuple(results),
            task_id=commitment.task_id,
            suite_sha256=commitment.suite_sha256,
            producer_id=producer,
            observation_manifest_sha256=manifest.digest(),
            schema=BEHAVIOR_RECEIPT_SCHEMA,
            driver_mode=self.driver_mode,
            validation_tier=validation_tier,
            suite_semantic_checks=suite_semantic_checks if suite_semantic_checks.get("evaluated") else {},
        )
        expected = BehaviorExpectation(
            task_id=commitment.task_id,
            candidate_id=commitment.candidate_id,
            patched_build_sha256=binding.patched_build_sha256,
            suite_sha256=commitment.suite_sha256,
            required_indices=commitment.required_indices,
            allowed_producer_ids=commitment.allowed_producer_ids,
            excluded_run_ids=(binding.build_run_id,),
        )
        bundle = BehaviorAcceptanceBundle(
            commitment=commitment,
            build=binding,
            manifest=manifest,
            receipt=receipt,
            expected=expected,
        )
        publish_acceptance_bundle(bundle, Path(root))
        # ``named_files`` is intentionally not part of the receipt.  The strict
        # reader only trusts the declared output/log digests and the sealed
        # ``produced_files`` mapping used by the oracle; auxiliary names are
        # written for human inspection.
        _ = named_files
        return bundle


def sha256_path(path: str | Path) -> str:
    """Public helper for callers that need the same file identity."""
    return _sha256_path(Path(path))
