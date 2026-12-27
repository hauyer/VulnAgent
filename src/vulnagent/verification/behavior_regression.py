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
    "evaluate_suite_level_semantics",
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
    suite_relations: tuple[dict[str, Any], ...] = field(default=())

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


def _output_fingerprint(obs: behavior_oracle.RunObservation) -> str:
    """Canonical digest over stdout + produced artifact bytes for one sample."""
    h = hashlib.sha256()
    h.update((obs.stdout or "").encode("utf-8", errors="replace"))
    h.update(b"\x00")
    produced = getattr(obs, "produced_bytes", None) or {}
    for key in sorted(produced.keys()):
        h.update(str(key).encode("utf-8"))
        h.update(b"\x00")
        h.update(bytes(produced[key]))
        h.update(b"\x00")
    return h.hexdigest()


def _oracle_requires_distinct(spec: dict[str, Any] | None) -> bool:
    if not isinstance(spec, dict) or not spec:
        return False
    kind = str(spec.get("oracle_type") or spec.get("kind") or "").strip().lower()
    if kind not in {
        "image_output",
        "xml_output",
        "archive_output",
        "document_output",
        "data_transform",
        "cli_side_effect",
        "execution_profile",
    }:
        return False
    return bool(spec.get("require_distinct_outputs", True))


def evaluate_suite_level_semantics(
    *,
    spec: BehaviorRegressionSpec,
    observations: list[behavior_oracle.RunObservation],
    results: list[LegalSampleResult],
    input_digests: list[str],
    produced_files_by_index: list[dict[str, str | None]] | None = None,
) -> tuple[list[LegalSampleResult], dict[str, Any]]:
    """Run suite-level cross-sample semantic checks after per-sample oracles.

    Catches cross-sample failures that per-sample evaluation cannot see:
      1. hardcoded/constant outputs across distinct inputs (when
         ``require_distinct_outputs=True``);
      2. missing or duplicate sample identities (duplicate input bytes or
         duplicate ``input_id`` on a multi-input distinct-output suite);
      3. insufficient completed distinct required observations;
      4. multi-observation re-evaluation of shared semantic oracle specs;
      5. declared cross-sample ``suite_relations`` (e.g. ``outputs_distinct``,
         ``output_size_monotonic``, ``all_required_distinct``).

    When ``require_distinct_outputs=False`` (legitimate constant output),
    constant-output checks are explicitly skipped to prevent false rejections.
    """
    updated = list(results)
    checks: list[dict[str, Any]] = []
    violations: list[str] = []
    demote_fail: dict[int, list[str]] = {}
    demote_unknown: dict[int, list[str]] = {}

    required_indices = [i for i, s in enumerate(spec.samples) if s.required]
    profile_indices = {
        idx for idx in required_indices
        if (spec.samples[idx].oracle or {}).get("oracle_type") == "execution_profile"
    }

    def fingerprint(idx: int) -> str:
        if idx not in profile_indices:
            return _output_fingerprint(observations[idx])
        # The profile oracle validates the digest. Envelope whitespace or
        # unrelated metadata cannot establish distinct execution paths.
        try:
            profile = json.loads(observations[idx].stdout)
        except (ValueError, TypeError, RecursionError):
            return ""
        return str(profile.get("profile_sha256", "")).lower() if isinstance(profile, dict) else ""
    distinct_required = [
        i for i in required_indices
        if _oracle_requires_distinct(spec.samples[i].oracle)
    ]

    # 1. Cross-sample identity completeness, duplicate inputs, min count,
    #    and constant-output check for required distinct-output semantic samples.
    if len(distinct_required) >= 2:
        seen_input_hashes: dict[str, int] = {}
        seen_input_ids: dict[str, int] = {}
        valid_outputs: dict[int, str] = {}
        missing_id_indices: list[int] = []
        dup_indices: list[int] = []

        for idx in distinct_required:
            obs = observations[idx] if idx < len(observations) else None
            inp_hash = str(input_digests[idx] if idx < len(input_digests) else "").strip().lower()
            inp_id = str(getattr(obs, "input_id", "") or "").strip() if obs is not None else ""
            if not _is_sha256(inp_hash) or not inp_id:
                missing_id_indices.append(idx)
                demote_unknown.setdefault(idx, []).append("missing_sample_identity")
                continue
            if inp_hash in seen_input_hashes:
                dup_indices.extend([seen_input_hashes[inp_hash], idx])
            else:
                seen_input_hashes[inp_hash] = idx
            if inp_id in seen_input_ids:
                dup_indices.extend([seen_input_ids[inp_id], idx])
            else:
                seen_input_ids[inp_id] = idx

            res = updated[idx]
            if (
                obs is not None
                and obs.executed is True
                and obs.timed_out is False
                and type(obs.return_code) is int
                and res.status == SAMPLE_PASS
            ):
                valid_outputs[idx] = fingerprint(idx)

        if missing_id_indices:
            msg = f"missing_sample_identity:{sorted(set(missing_id_indices))}"
            violations.append(msg)
            checks.append({"check": "sample_identity", "status": SAMPLE_UNKNOWN, "detail": msg})
        elif dup_indices:
            msg = f"duplicate_sample_identity:{sorted(set(dup_indices))}"
            violations.append(msg)
            checks.append({"check": "sample_identity", "status": SAMPLE_FAIL, "detail": msg})
            for idx in set(dup_indices):
                demote_fail.setdefault(idx, []).append(msg)
        else:
            checks.append({"check": "sample_identity", "status": SAMPLE_PASS, "detail": "unique"})

        if len(valid_outputs) < 2 and len(valid_outputs) > 0:
            # Partial pass on a distinct-output suite: cannot certify cross-sample distinctness
            # when fewer than 2 required samples completed cleanly.
            msg = f"insufficient_required_observations_for_distinctness:{len(valid_outputs)}/{len(distinct_required)}"
            violations.append(msg)
            checks.append({"check": "min_distinct_observations", "status": SAMPLE_UNKNOWN, "detail": msg})
            for idx in valid_outputs:
                demote_unknown.setdefault(idx, []).append(msg)
        elif len(valid_outputs) >= 2:
            distinct_out_count = len(set(valid_outputs.values()))
            if distinct_out_count < 2:
                msg = (
                    "constant_output_across_distinct_inputs:"
                    f"indices={sorted(valid_outputs.keys())}"
                )
                violations.append(msg)
                checks.append({
                    "check": "distinct_outputs_across_inputs",
                    "status": SAMPLE_FAIL,
                    "detail": msg,
                })
                for idx in valid_outputs:
                    demote_fail.setdefault(idx, []).append(msg)
            else:
                checks.append({
                    "check": "distinct_outputs_across_inputs",
                    "status": SAMPLE_PASS,
                    "detail": f"{distinct_out_count} distinct outputs across {len(valid_outputs)} inputs",
                })

    # 2. Multi-observation re-evaluation of grouped identical semantic oracle specs
    groups: dict[str, tuple[dict[str, Any], list[int]]] = {}
    for idx in required_indices:
        oracle_spec = spec.samples[idx].oracle
        if not isinstance(oracle_spec, dict) or not oracle_spec:
            continue
        kind = str(oracle_spec.get("oracle_type") or oracle_spec.get("kind") or "").strip().lower()
        if kind == "exit_code":
            continue
        key = json.dumps(oracle_spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        groups.setdefault(key, (oracle_spec, []))[1].append(idx)

    for oracle_spec, group_indices in groups.values():
        if len(group_indices) < 2:
            continue
        group_obs = [observations[i] for i in group_indices if i < len(observations)]
        merged_files: dict[str, str | None] = {}
        if produced_files_by_index:
            for i in group_indices:
                if i < len(produced_files_by_index):
                    merged_files.update(produced_files_by_index[i])
        verdict = behavior_oracle.evaluate_oracle_suite(
            [oracle_spec], observations=group_obs, produced_files=merged_files,
        )
        reasons = [r for v in verdict.per_oracle for r in v.reasons]
        if verdict.status == behavior_oracle.OracleStatus.FAIL:
            msg = "suite_oracle_failed:" + ("; ".join(reasons) or "failed")
            violations.append(msg)
            checks.append({"check": "grouped_suite_oracle", "status": SAMPLE_FAIL, "detail": msg})
            for idx in group_indices:
                if updated[idx].status == SAMPLE_PASS:
                    demote_fail.setdefault(idx, []).append(msg)
        elif verdict.status == behavior_oracle.OracleStatus.UNKNOWN:
            msg = "suite_oracle_unknown:" + ("; ".join(reasons) or "unknown")
            violations.append(msg)
            checks.append({"check": "grouped_suite_oracle", "status": SAMPLE_UNKNOWN, "detail": msg})
            for idx in group_indices:
                if updated[idx].status == SAMPLE_PASS:
                    demote_unknown.setdefault(idx, []).append(msg)
        else:
            checks.append({
                "check": "grouped_suite_oracle",
                "status": SAMPLE_PASS,
                "detail": f"{len(group_indices)} samples verified together",
            })

    # 3. Optional declared cross-sample suite_relations
    for rel in spec.suite_relations or ():
        if not isinstance(rel, dict):
            continue
        kind = str(rel.get("relation") or "").strip().lower()
        raw_indices = rel.get("indices")
        idxs = (
            [int(i) for i in raw_indices if isinstance(i, int) and 0 <= i < len(observations)]
            if isinstance(raw_indices, (list, tuple))
            else list(required_indices)
        )
        if kind == "outputs_distinct" and len(idxs) >= 2:
            fps = [fingerprint(i) if i < len(observations) else "" for i in idxs]
            if not all(fps) or len(set(fps)) < len(idxs):
                msg = f"suite_relation_failed:outputs_distinct:{idxs}"
                violations.append(msg)
                checks.append({"check": "relation:outputs_distinct", "status": SAMPLE_FAIL, "detail": msg})
                for i in idxs:
                    demote_fail.setdefault(i, []).append(msg)
            else:
                checks.append({"check": "relation:outputs_distinct", "status": SAMPLE_PASS, "detail": str(idxs)})
        elif kind == "output_size_monotonic" and len(idxs) >= 2:
            sizes = [
                len((observations[i].stdout or "").encode("utf-8"))
                + sum(len(bytes(v)) for v in (getattr(observations[i], "produced_bytes", None) or {}).values())
                for i in idxs
            ]
            if any(sizes[k] > sizes[k + 1] for k in range(len(sizes) - 1)):
                msg = f"suite_relation_failed:output_size_monotonic:{sizes}"
                violations.append(msg)
                checks.append({"check": "relation:output_size_monotonic", "status": SAMPLE_FAIL, "detail": msg})
                for i in idxs:
                    demote_fail.setdefault(i, []).append(msg)
            else:
                checks.append({"check": "relation:output_size_monotonic", "status": SAMPLE_PASS, "detail": str(sizes)})

    # Apply fail-closed demotions (FAIL takes precedence over UNKNOWN)
    for idx in range(len(updated)):
        item = updated[idx]
        if idx in demote_fail:
            reason = "suite_level_semantic_violation: " + "; ".join(dict.fromkeys(demote_fail[idx]))
            updated[idx] = LegalSampleResult(
                index=item.index,
                path=item.path,
                required=item.required,
                status=SAMPLE_FAIL,
                reason=reason,
                executed=item.executed,
                timed_out=item.timed_out,
                return_code=item.return_code,
                sha256_matched=item.sha256_matched,
                produced_files=dict(item.produced_files),
            )
        elif idx in demote_unknown and item.status == SAMPLE_PASS:
            reason = "suite_level_semantic_unverified: " + "; ".join(dict.fromkeys(demote_unknown[idx]))
            updated[idx] = LegalSampleResult(
                index=item.index,
                path=item.path,
                required=item.required,
                status=SAMPLE_UNKNOWN,
                reason=reason,
                executed=item.executed,
                timed_out=item.timed_out,
                return_code=item.return_code,
                sha256_matched=item.sha256_matched,
                produced_files=dict(item.produced_files),
            )

    if any(c["status"] == SAMPLE_FAIL for c in checks):
        overall = SAMPLE_FAIL
    elif any(c["status"] == SAMPLE_UNKNOWN for c in checks):
        overall = SAMPLE_UNKNOWN
    elif checks:
        overall = SAMPLE_PASS
    else:
        overall = "not_applicable"

    summary = {
        "evaluated": bool(checks),
        "status": overall,
        "checks": checks,
        "violations": list(dict.fromkeys(violations)),
    }
    if profile_indices:
        summary["evidence_kind"] = "execution_profile"
    elif required_indices:
        summary["evidence_kind"] = "sample_oracle"
    return updated, summary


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
    suite_semantic_checks: dict[str, Any] = field(default_factory=dict)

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
        if self.suite_semantic_checks:
            payload["suite_semantic_checks"] = dict(self.suite_semantic_checks)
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
    identity = {"schema": BEHAVIOR_SUITE_SCHEMA, "samples": entries}
    # Preserve the digest for suites without relations. A new declaration
    # with cross-sample constraints must commit to the relations as well.
    if spec.suite_relations:
        identity.update(schema="behavior-suite/2", relations=spec.suite_relations)
    payload = json.dumps(
        identity,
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
