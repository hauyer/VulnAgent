"""Stage C: structured legal behavioral-regression spec for the independent fix gate.

A crash PoV (proof-of-vulnerability) input only proves the fault reproduces.  It
does NOT prove the fixed build still parses and behaves correctly on *legal*
input: a patch that early-returns, rejects every input, or bails at the entry
looks identical on the PoV ("the crash is gone").  The independent verifier must
therefore run a declared suite of LEGAL inputs against the fixed build and
judge each one by its own executable oracle.

This module defines the structured spec that travels from target ingestion all
the way to the independent replay runner:

  * :class:`LegalSampleSpec` -- one legal input: on-disk path, its recorded
    sha256, an executable oracle (kind + expected value), and whether it is
    ``required``.
  * :class:`BehaviorRegressionSpec` -- the ordered list of legal samples for a
    target.
  * :func:`build_legal_sample_result` -- PURE classification of one executed
    (or not-executed) sample into ``pass`` / ``fail`` / ``unknown``.

This is an INTERNAL DTO under ``verification/``.  It is deliberately NOT added
to ``vulnagent.contracts``: experiment fields must not be spread onto the frozen
public schemas (AGENTS.md §6/§17).  It is carried on the internal
:class:`~vulnagent.verification.replay_job.ReplayJob` and serialised onto the
existing ``candidate.metadata["replay_context"]`` hook.

Robustness contract (stage C): a missing / un-readable sample file, an
un-runnable oracle, a runner exception, or a timeout degrades THAT sample to
``unknown`` and the verification continues -- it never crashes the whole
verification.  An identity-hash mismatch (sample bytes drifted from the
recorded digest) fails closed: the sample is ``unknown`` and the fix is never
credited on top of it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Protocol

from vulnagent.verification import behavior_oracle

__all__ = [
    "LegalSampleSpec",
    "BehaviorRegressionSpec",
    "SAMPLE_PASS",
    "SAMPLE_FAIL",
    "SAMPLE_UNKNOWN",
    "sample_to_identity_entry",
    "build_legal_sample_result",
    "LegalSampleResult",
    "BehaviorReceipt",
    "BehaviorExpectation",
    "BEHAVIOR_RECEIPT_SCHEMA",
    "BEHAVIOR_SUITE_SCHEMA",
    "behavior_suite_identity",
    "behavior_receipt_errors",
]

#: Frozen identities.  A receipt produced under an older schema is not accepted
#: by :func:`behavior_receipt_errors`; bump deliberately when the contract moves.
BEHAVIOR_SUITE_SCHEMA = "behavior-suite/1"
BEHAVIOR_RECEIPT_SCHEMA = "behavior-receipt/2"

_HEX = frozenset("0123456789abcdef")


def _is_sha256(value: object) -> bool:
    text = str(value or "").strip().lower()
    return len(text) == 64 and all(ch in _HEX for ch in text)

#: Per-sample verdict strings.  ``unknown`` is a first-class outcome (the sample
#: could not be evaluated), never silently folded into "pass".
SAMPLE_PASS = "pass"
SAMPLE_FAIL = "fail"
SAMPLE_UNKNOWN = "unknown"


class _Outcome(Protocol):
    """Duck-typed run outcome (matches replay_verifier.RunOutcome).

    Declared structurally so this module never imports replay_verifier (which
    would create an import cycle).
    """

    executed: bool
    timed_out: bool
    return_code: int | None
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class LegalSampleSpec:
    """One legal regression input and its executable oracle.

    Attributes:
        path: on-disk path of the legal input (discovery side).
        sha256: optional recorded digest. CLI-ingested samples carry the full
            SHA-256 and are checked again at replay-job creation; legacy callers
            may leave it empty and receive the builder's short digest binding.
        expected_behavior: human-readable label (e.g. ``clean_exit_with_output``).
        oracle: the executable oracle spec the fixed build must satisfy on THIS
            sample, as a ``behavior_oracle.build_oracle`` dict
            (``{"oracle_type": "exit_code", "allowed_codes": [0]}`` ...).
        required: when True (default) this sample MUST complete AND pass before
            the fix may be credited.  A non-required sample still reports its
            own result but cannot by itself block confirmation.
    """

    path: str
    sha256: str = ""
    expected_behavior: str = "clean_exit_with_output"
    oracle: dict[str, Any] | None = None
    required: bool = True


@dataclass(frozen=True, slots=True)
class BehaviorRegressionSpec:
    """The ordered legal-regression suite for one target."""

    samples: tuple[LegalSampleSpec, ...] = field(default=())

    def __iter__(self):  # pragma: no cover - trivial
        return iter(self.samples)

    def __len__(self) -> int:  # pragma: no cover - trivial
        return len(self.samples)

    @property
    def required_samples(self) -> tuple[LegalSampleSpec, ...]:
        return tuple(s for s in self.samples if s.required)


def sample_to_identity_entry(spec: LegalSampleSpec, sha256: str) -> dict[str, Any]:
    """Serialise one sample into the ReplayJob's ``legal_inputs`` identity list.

    The independent runner re-checks ``sha256`` before executing the sample and
    applies ``oracle`` to judge it.  ``required`` decides whether the sample can
    block fix confirmation.
    """
    return {
        "path": str(spec.path),
        "sha256": sha256,
        "expected_behavior": str(spec.expected_behavior or "clean_exit_with_output"),
        "source": "legal_regression",
        "required": bool(spec.required),
        "oracle": dict(spec.oracle) if isinstance(spec.oracle, dict) else {},
    }


@dataclass(frozen=True, slots=True)
class LegalSampleResult:
    """Structured outcome of running one legal sample on the fixed build."""

    index: int
    path: str
    required: bool
    status: str  # SAMPLE_PASS | SAMPLE_FAIL | SAMPLE_UNKNOWN
    reason: str
    executed: bool = False
    timed_out: bool = False
    return_code: int | None = None
    sha256_matched: bool | None = None
    produced_files: dict[str, str | None] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "path": self.path,
            "required": self.required,
            "status": self.status,
            "reason": self.reason,
            "executed": self.executed,
            "timed_out": self.timed_out,
            "return_code": self.return_code,
            "sha256_matched": self.sha256_matched,
            "produced_files": dict(self.produced_files),
        }


def build_legal_sample_result(
    *,
    index: int,
    recorded: dict[str, Any],
    outcome: _Outcome | None,
    produced_files: dict[str, str | None] | None = None,
    sha256_matched: bool | None = None,
    run_error: str = "",
    global_oracles: Iterable[dict[str, Any]] | None = None,
) -> LegalSampleResult:
    """Classify ONE legal sample into pass / fail / unknown (pure, no I/O).

    Order of fail-closed decisions:

      * never ran (missing file / budget exhausted / runner exception) ->
        ``unknown`` with the reason recorded;
      * recorded identity does not match on-disk bytes -> ``unknown`` (a tampered
        sample can never be credited);
      * the process did not execute or timed out -> ``unknown``;
      * executed: evaluate the sample's own oracle together with the target's
        declared ``global_oracles`` suite on THIS observation and artifact
        manifest. An un-buildable / un-evaluable oracle -> ``unknown``; an
        active contradiction -> ``fail``; all good -> ``pass``.
    """
    path = str(recorded.get("path", ""))
    required = bool(recorded.get("required", True))
    sealed_files = dict(
        produced_files or getattr(outcome, "produced_files", {}) or {})

    if outcome is None:
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_UNKNOWN,
            reason=run_error or "sample was not executed",
            sha256_matched=sha256_matched,
        )
    if sha256_matched is False:
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_UNKNOWN,
            reason="legal sample sha256 mismatch before execution (fail-closed)",
            executed=outcome.executed, timed_out=outcome.timed_out,
            return_code=outcome.return_code, sha256_matched=False,
        )
    if not outcome.executed:
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_UNKNOWN,
            reason="legal sample process did not execute (environment failure)",
            executed=False, timed_out=outcome.timed_out,
            return_code=outcome.return_code, sha256_matched=sha256_matched,
        )
    if outcome.timed_out:
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_UNKNOWN,
            reason="legal sample timed out within the reserved budget",
            executed=True, timed_out=True, return_code=outcome.return_code,
            sha256_matched=sha256_matched,
        )

    observation = behavior_oracle.RunObservation(
        label=f"fixed-legal[{index}]",
        executed=True,
        timed_out=False,
        return_code=outcome.return_code,
        stdout=outcome.stdout or "",
        stderr=outcome.stderr or "",
        input_id=str(getattr(outcome, "input_id", "") or path),
        produced_bytes=dict(getattr(outcome, "produced_bytes", {}) or {}),
        workspace_before=dict(getattr(outcome, "workspace_before", {}) or {}),
        workspace_after=dict(getattr(outcome, "workspace_after", {}) or {}),
    )
    own_oracle = recorded.get("oracle")
    specs: list[dict[str, Any]] = []
    if isinstance(own_oracle, dict) and own_oracle:
        specs.append(own_oracle)
    if global_oracles:
        for item in global_oracles:
            if isinstance(item, dict) and item not in specs:
                specs.append(dict(item))
    if not specs:
        # No executable oracle declared for this sample: functional behaviour is
        # UNMEASURED.  A bare exit-0 must not be promoted to a pass (fail-closed).
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_UNKNOWN,
            reason="no executable behavior oracle declared for this legal sample",
            executed=True, timed_out=False, return_code=outcome.return_code,
            sha256_matched=sha256_matched,
        )
    suite = behavior_oracle.evaluate_oracle_suite(
        specs, observations=[observation], produced_files=sealed_files,
    )
    if suite.status == behavior_oracle.OracleStatus.PASS:
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_PASS, reason="legal sample oracle passed",
            executed=True, timed_out=False, return_code=outcome.return_code,
            sha256_matched=sha256_matched, produced_files=sealed_files,
        )
    if suite.status == behavior_oracle.OracleStatus.FAIL:
        why = "; ".join(
            r for v in suite.per_oracle for r in v.reasons
        ) or "legal sample oracle contradicted expected behaviour"
        return LegalSampleResult(
            index=index, path=path, required=required,
            status=SAMPLE_FAIL, reason=why,
            executed=True, timed_out=False, return_code=outcome.return_code,
            sha256_matched=sha256_matched, produced_files=sealed_files,
        )
    why = "; ".join(
        r for v in suite.per_oracle for r in v.reasons
    ) or "legal sample oracle could not be evaluated (configuration / runtime)"
    return LegalSampleResult(
        index=index, path=path, required=required,
        status=SAMPLE_UNKNOWN, reason=why,
        executed=True, timed_out=False, return_code=outcome.return_code,
        sha256_matched=sha256_matched, produced_files=sealed_files,
    )


@dataclass(frozen=True, slots=True)
class BehaviorReceipt:
    """Trusted regression observations and the predeclared required sample set.

    A receipt is produced by the regression PRODUCER (the side that ran the legal
    suite) and read back read-only by the fix gate.  ``task_id``,
    ``suite_sha256``, ``producer_id`` and ``observation_manifest_sha256`` bind it
    to one task, one predeclared suite, one producer and one artifact manifest, so
    a receipt cannot be replayed onto a different candidate or build.
    """

    candidate_id: str
    patched_build_sha256: str
    run_id: str
    required_indices: tuple[int, ...]
    results: tuple[LegalSampleResult, ...]
    task_id: str = ""
    suite_sha256: str = ""
    producer_id: str = ""
    observation_manifest_sha256: str = ""
    schema: str = BEHAVIOR_RECEIPT_SCHEMA
    driver_mode: str = "libfuzzer"
    validation_tier: str = ""

    def __post_init__(self) -> None:
        indices = tuple(self.required_indices)
        if len(set(indices)) != len(indices):
            raise ValueError("required_indices must be unique")
        if any(type(i) is not int or i < 0 for i in indices):
            raise ValueError("required_indices must be non-negative integers")

    def as_dict(self) -> dict[str, Any]:
        """Preserve producer identity instead of stamping the requested candidate."""
        payload = {
            **aggregate_legal_regression(list(self.results)),
            "schema": self.schema,
            "task_id": self.task_id,
            "candidate_id": self.candidate_id,
            "patched_build_sha256": self.patched_build_sha256,
            "suite_sha256": self.suite_sha256,
            "producer_id": self.producer_id,
            "observation_manifest_sha256": self.observation_manifest_sha256,
            "run_id": self.run_id,
            "required_indices": list(self.required_indices),
            "driver_mode": str(self.driver_mode or "libfuzzer"),
        }
        if self.validation_tier:
            payload["validation_tier"] = str(self.validation_tier)
        return payload


@dataclass(frozen=True, slots=True)
class BehaviorExpectation:
    """What the fix gate expects a trustworthy receipt to be bound to."""

    task_id: str
    candidate_id: str
    patched_build_sha256: str
    suite_sha256: str
    required_indices: tuple[int, ...] = ()
    allowed_producer_ids: tuple[str, ...] = ()
    excluded_run_ids: tuple[str, ...] = ()


def behavior_suite_identity(spec: BehaviorRegressionSpec) -> str:
    """Identity of the PREDECLARED legal suite (no file paths, no run data).

    The identity is computed before any execution and travels with the expected
    receipt, so a receipt cannot quietly swap in a smaller or weaker suite after
    the numbers looked bad.
    """
    samples = list(spec.samples)
    if not samples:
        raise ValueError("behavior suite must declare at least one legal sample")
    if not spec.required_samples:
        raise ValueError("behavior suite must declare at least one required sample")
    entries = []
    for index, sample in enumerate(samples):
        digest = str(sample.sha256 or "").strip().lower()
        if digest and not _is_sha256(digest):
            raise ValueError(
                f"legal sample {index} sha256 must be a full 64-hex digest or empty"
            )
        oracle = sample.oracle if isinstance(sample.oracle, dict) else {}
        entries.append({
            "index": index,
            "input_sha256": digest,
            "required": bool(sample.required),
            "expected_behavior": str(sample.expected_behavior or "clean_exit_with_output"),
            "oracle": oracle,
        })
    payload = json.dumps(
        {"schema": BEHAVIOR_SUITE_SCHEMA, "samples": entries},
        sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def behavior_receipt_errors(
    receipt: BehaviorReceipt, expected: BehaviorExpectation,
) -> tuple[str, ...]:
    """Every reason the receipt must NOT be trusted for this candidate.

    An empty tuple is the only trustworthy case; anything else means the fix may
    not be credited.  Unknown / missing values fail closed (they are reported,
    not treated as a match).
    """
    errors: list[str] = []
    if receipt.schema != BEHAVIOR_RECEIPT_SCHEMA:
        errors.append("unsupported_receipt_schema")
    if not expected.task_id or receipt.task_id != expected.task_id:
        errors.append("task_identity_mismatch")
    if not expected.candidate_id or receipt.candidate_id != expected.candidate_id:
        errors.append("candidate_identity_mismatch")
    if (
        not _is_sha256(expected.patched_build_sha256)
        or not _is_sha256(receipt.patched_build_sha256)
        or receipt.patched_build_sha256.strip().lower()
        != expected.patched_build_sha256.strip().lower()
    ):
        errors.append("build_identity_mismatch")
    if not _is_sha256(expected.suite_sha256) or not _is_sha256(receipt.suite_sha256) \
            or receipt.suite_sha256.strip().lower() != expected.suite_sha256.strip().lower():
        errors.append("suite_identity_mismatch")
    run_id = str(receipt.run_id or "").strip()
    if not run_id:
        errors.append("missing_run_id")
    elif run_id in {str(item).strip() for item in expected.excluded_run_ids}:
        errors.append("non_independent_run")
    producer = str(receipt.producer_id or "").strip()
    allowed = {str(item).strip() for item in expected.allowed_producer_ids}
    if not allowed or not producer or producer not in allowed:
        errors.append("untrusted_producer")
    if not _is_sha256(receipt.observation_manifest_sha256):
        errors.append("missing_observation_identity")
    if tuple(receipt.required_indices) != tuple(expected.required_indices):
        errors.append("required_set_mismatch")
    return tuple(errors)


def aggregate_legal_regression(
    results: list[LegalSampleResult],
) -> dict[str, Any]:
    """Aggregate per-sample results into the fix-gate decision inputs.

    Returns a dict with:
      * ``declared`` -- any required samples exist;
      * ``all_required_passed`` -- True iff at least one required sample and
        EVERY required sample is ``pass``;
      * ``any_required_failed`` / ``any_required_unknown``;
      * ``results`` -- the per-sample dicts.
    """
    required = [r for r in results if r.required]
    return {
        "declared": bool(required),
        "all_required_passed": bool(required) and all(
            r.status == SAMPLE_PASS for r in required
        ),
        "any_required_failed": any(r.status == SAMPLE_FAIL for r in required),
        "any_required_unknown": any(r.status == SAMPLE_UNKNOWN for r in required),
        "results": [r.as_dict() for r in results],
    }
