"""Stage D: BehaviorOracle protocol -- the executable functional-correctness gate.

Before stage D the fix-regression check could pass on "exit code 0 and some
stdout was produced" (e.g. a fuzzer banner): a fixed build that early-returns
or rejects all input exits 0 on the proof-of-vulnerability input and prints
something, so the pseudo-fix looked like a genuine fix.  The guide (course
progress guide 2026-10-18, stage D items 1-2) requires every target to declare
an *executable* behavior criterion; when no such oracle exists -- or the oracle
cannot be evaluated on the fixed build -- the repair verdict MUST stay
``unknown`` (UNCERTAIN), never a default pass.

This module is pure / I/O-free: it consumes observed run data (duck-typed) and
the on-disk produced-file identity the caller already sealed, so it is unit
testable without a container.  Concrete oracle families:

* ``exit_code``        -- a declared set of accepted exit codes;
* ``json_output``      -- stdout parses as JSON and carries required fields;
* ``output_file``      -- a produced artifact exists with the right format/hash;
* ``protocol_response``-- the run output contains a declared protocol response;
* ``target_test_suite``-- the target's own test suite exited with code 0.

Hard rules enforced here:

* "stdout/stderr was non-empty" is NEVER, by itself, a pass criterion.  An
  oracle must check a declared structural identity (exit code set, JSON fields,
  file hash, response payload, test-suite result).
* A suite with ZERO declared oracles evaluates to ``unknown`` -- repair
  validation is fail-closed, not a default pass.
* Any single oracle that cannot be evaluated (binary did not execute, file
  missing when required, JSON unparseable) pulls the whole suite to
  ``unknown``; an oracle that actively contradicts the expectation pulls the
  suite to ``fail``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, runtime_checkable

from vulnagent.utils.patch_review import sha256_identity
from vulnagent.verification.semantic_behavior_oracles import (
    ORACLE_KIND_ARCHIVE_OUTPUT,
    ORACLE_KIND_CLI_SIDE_EFFECT,
    ORACLE_KIND_DATA_TRANSFORM,
    ORACLE_KIND_DOCUMENT_OUTPUT,
    ORACLE_KIND_EXECUTION_PROFILE,
    ORACLE_KIND_IMAGE_OUTPUT,
    ORACLE_KIND_XML_OUTPUT,
    ArchiveOutputOracle,
    CliSideEffectOracle,
    DataTransformOracle,
    DocumentOutputOracle,
    ExecutionProfileOracle,
    ImageOutputOracle,
    XmlOutputOracle,
    build_semantic_oracle,
    classify_oracle_suite_tier,
    snapshot_workspace,
)

__all__ = [
    "OracleStatus",
    "RunObservation",
    "OracleVerdict",
    "SuiteVerdict",
    "BehaviorOracle",
    "ExitCodeOracle",
    "JsonOutputOracle",
    "OutputFileOracle",
    "ProtocolResponseOracle",
    "TargetTestSuiteOracle",
    "ImageOutputOracle",
    "XmlOutputOracle",
    "ArchiveOutputOracle",
    "DocumentOutputOracle",
    "DataTransformOracle",
    "CliSideEffectOracle",
    "ExecutionProfileOracle",
    "build_oracle",
    "classify_oracle_suite_tier",
    "evaluate_oracle_suite",
    "snapshot_workspace",
    "ORACLE_KIND_EXIT_CODE",
    "ORACLE_KIND_JSON_OUTPUT",
    "ORACLE_KIND_OUTPUT_FILE",
    "ORACLE_KIND_PROTOCOL_RESPONSE",
    "ORACLE_KIND_TARGET_TEST_SUITE",
    "ORACLE_KIND_IMAGE_OUTPUT",
    "ORACLE_KIND_XML_OUTPUT",
    "ORACLE_KIND_ARCHIVE_OUTPUT",
    "ORACLE_KIND_DOCUMENT_OUTPUT",
    "ORACLE_KIND_DATA_TRANSFORM",
    "ORACLE_KIND_CLI_SIDE_EFFECT",
    "ORACLE_KIND_EXECUTION_PROFILE",
]

ORACLE_KIND_EXIT_CODE = "exit_code"
ORACLE_KIND_JSON_OUTPUT = "json_output"
ORACLE_KIND_OUTPUT_FILE = "output_file"
ORACLE_KIND_PROTOCOL_RESPONSE = "protocol_response"
ORACLE_KIND_TARGET_TEST_SUITE = "target_test_suite"


class OracleStatus:
    """Verdict of one oracle (or the whole suite)."""

    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"  # could not be evaluated -- never a default pass


@dataclass(frozen=True, slots=True)
class RunObservation:
    """One observed execution of a (fixed) build.

    Attributes:
        label: which observation this is (e.g. ``fixed-pov`` /
            ``fixed-legal[0]``) for audit output.
        executed: whether the process really ran (env failure -> unknown).
        timed_out: whether the run was killed for exceeding its budget.
        return_code: process exit code.
        stdout / stderr: captured streams.
    """

    label: str
    executed: bool
    timed_out: bool
    return_code: int | None
    stdout: str = ""
    stderr: str = ""
    input_id: str = ""
    produced_bytes: Mapping[str, bytes] = field(default_factory=dict)
    workspace_before: Mapping[str, str] = field(default_factory=dict)
    workspace_after: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class OracleVerdict:
    """Result of evaluating one oracle."""

    kind: str
    status: str  # OracleStatus
    reasons: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class SuiteVerdict:
    """Aggregate verdict over a list of declared oracles."""

    status: str  # OracleStatus
    per_oracle: tuple[OracleVerdict, ...]

    @property
    def declared(self) -> bool:
        return bool(self.per_oracle)


@runtime_checkable
class BehaviorOracle(Protocol):
    """An executable functional-correctness criterion for the fixed build."""

    kind: str

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        """Evaluate the oracle over the fixed-build run observations.

        ``produced_files`` maps a relative artifact path to its sealed sha256
        (``None`` when the file was absent from the work dir).
        """


def _hashing(observations: list[RunObservation]) -> list[RunObservation]:
    return observations


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject a JSON object that repeats a key (ambiguous business output)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _json_token(value: Any) -> str:
    """Stable structural representation of a JSON value for strict comparison.

    ``True`` and ``1`` therefore compare unequal, and ``5`` and ``5.0`` are
    distinguishable, so a type change cannot slide through on Python equality.
    """
    return json.dumps(
        value,
        sort_keys=True,
        allow_nan=False,
        separators=(",", ":"),
    )


# --------------------------------------------------------------------------- #
# concrete oracle families
# --------------------------------------------------------------------------- #
class ExitCodeOracle:
    """The fixed build must exit with a code from a DECLARED set.

    This is the only exit-code criterion allowed: a bare "rc == 0" heuristic
    hidden inside a verifier is not.  Every observation that actually executed
    must land inside the allowed set.
    """

    kind = ORACLE_KIND_EXIT_CODE

    def __init__(self, allowed_codes: set[int] | frozenset[int]) -> None:
        if not allowed_codes:
            raise ValueError("ExitCodeOracle needs a non-empty allowed_codes set")
        self.allowed = frozenset(int(c) for c in allowed_codes)

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        ran = [o for o in observations if o.executed]
        if not ran:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                ("no fixed-build observation executed; exit-code oracle "
                 "cannot be evaluated",),
            )
        bad = [o for o in ran if o.return_code not in self.allowed]
        if bad:
            return OracleVerdict(
                self.kind, OracleStatus.FAIL,
                tuple(
                    f"{o.label}: exit code {o.return_code} not in declared "
                    f"set {sorted(self.allowed)}"
                    for o in bad
                ),
            )
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(ran)} executed observation(s) exited within declared "
             f"set {sorted(self.allowed)}",),
        )


class JsonOutputOracle:
    """stdout must parse as a JSON object carrying every declared assertion.

    Strictness rules (P0-01) -- a functional assertion may never pass by
    omission:

    * every field named in ``expected_values`` is ALSO a required field, so a
      caller that only supplies expectations cannot skip the missing-field
      check;
    * values compare by JSON structure, not Python ``==`` -- ``{"ok": 1}`` does
      not satisfy ``{"ok": true}`` and ``5.0`` does not satisfy ``5``;
    * duplicate object keys, ``NaN``/``Infinity`` and a non-object root are
      contradictions (``fail``), never silently tolerated;
    * EVERY assigned observation must satisfy the assertion -- one good sample
      can never mask a broken one;
    * an observation that did not execute / timed out / produced no stdout is
      unmeasured (``unknown``), and unknown never becomes a default pass.
    """

    kind = ORACLE_KIND_JSON_OUTPUT

    def __init__(
        self,
        *,
        required_fields: list[str] | None = None,
        expected_values: dict[str, Any] | None = None,
    ) -> None:
        fields = [] if required_fields is None else required_fields
        values = {} if expected_values is None else expected_values

        if not isinstance(fields, list):
            raise ValueError("required_fields must be a list of field names")
        if not isinstance(values, dict):
            raise ValueError("expected_values must be a JSON object")

        keys: list[Any] = [*fields, *values.keys()]
        if not keys:
            raise ValueError(
                "JsonOutputOracle needs required_fields or expected_values")
        if any(not isinstance(key, str) or not key.strip() for key in keys):
            raise ValueError("invalid JSON field name in oracle declaration")

        # An expected value implies the field must exist on the observed object.
        self.required_fields = tuple(dict.fromkeys(keys))

        try:
            self.expected_values = json.loads(_json_token(values))
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError("invalid JSON expectation") from exc

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        failed: list[str] = []
        unknown: list[str] = []

        for observation in observations:
            if (
                observation.executed is not True
                or observation.timed_out is not False
                or type(observation.return_code) is not int
                or not isinstance(observation.stdout, str)
                or not observation.stdout.strip()
            ):
                unknown.append(
                    f"{observation.label}: incomplete observation")
                continue

            try:
                data = json.loads(
                    observation.stdout,
                    object_pairs_hook=_unique_object,
                )
                # Reject NaN / Infinity and any other non-standard JSON value.
                _json_token(data)
            except (ValueError, TypeError, RecursionError):
                failed.append(
                    f"{observation.label}: stdout is not the declared JSON "
                    f"structure (unparseable, duplicate keys or non-standard "
                    f"numeric value)")
                continue

            if not isinstance(data, dict):
                failed.append(
                    f"{observation.label}: expected a JSON object")
                continue

            missing = [
                key for key in self.required_fields if key not in data
            ]
            wrong = [
                key
                for key, expected in self.expected_values.items()
                if key in data
                and _json_token(data[key]) != _json_token(expected)
            ]
            if missing or wrong:
                failed.append(
                    f"{observation.label}: missing={missing}, wrong={wrong}")

        if failed:
            return OracleVerdict(
                self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown or not observations:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                tuple(unknown or ["no observation to evaluate"]),
            )
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} observation(s) satisfied the declared "
             f"JSON assertion",),
        )


class OutputFileOracle:
    """A produced artifact must exist with the declared format/identity."""

    kind = ORACLE_KIND_OUTPUT_FILE

    def __init__(
        self,
        path: str,
        *,
        must_exist: bool = True,
        sha256: str | None = None,
    ) -> None:
        self.path = str(path)
        self.must_exist = bool(must_exist)
        self.sha256 = (sha256 or "").strip() or None

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        recorded = produced_files.get(self.path)
        if recorded is None and self.path not in produced_files:
            if self.must_exist:
                return OracleVerdict(
                    self.kind, OracleStatus.FAIL,
                    (f"required output file '{self.path}' was not produced by "
                     "the fixed build",),
                )
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                (f"output file '{self.path}' not observed; existence was not "
                 "required but could not be confirmed",),
            )
        if self.sha256:
            if not recorded:
                return OracleVerdict(
                    self.kind, OracleStatus.FAIL,
                    (f"output file '{self.path}' missing although sha256 "
                     f"identity was declared ({self.sha256[:16]}...)",),
                )
            # P0-03: only a complete 64-hex SHA-256 proves content identity.
            # A short preview / file name / size is location information, never
            # an identity, so either side lacking a full digest is unmeasured.
            expected = sha256_identity(self.sha256)
            actual = sha256_identity(recorded)
            if not expected:
                return OracleVerdict(
                    self.kind, OracleStatus.UNKNOWN,
                    (f"output file '{self.path}': declared identity is not a "
                     "full 64-hex SHA-256; content identity cannot be proven",),
                )
            if not actual:
                return OracleVerdict(
                    self.kind, OracleStatus.UNKNOWN,
                    (f"output file '{self.path}': observed identity "
                     f"'{str(recorded)[:16]}' is not a full 64-hex SHA-256; "
                     "content identity cannot be proven",),
                )
            if actual != expected:
                return OracleVerdict(
                    self.kind, OracleStatus.FAIL,
                    (f"output file '{self.path}' content hash mismatch "
                     f"(recorded={actual[:16]}, expected={expected[:16]})",),
                )
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"output file '{self.path}' present"
             + (" with declared identity" if self.sha256 else ""),),
        )


class ProtocolResponseOracle:
    """A declared protocol response must appear in the captured output."""

    kind = ORACLE_KIND_PROTOCOL_RESPONSE

    def __init__(self, expected_substring: str, *, stream: str = "stdout") -> None:
        if not expected_substring:
            raise ValueError("ProtocolResponseOracle needs expected_substring")
        self.expected = str(expected_substring)
        self.stream = "stderr" if stream == "stderr" else "stdout"

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        ran = [o for o in observations if o.executed]
        if not ran:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                ("no fixed-build observation executed; protocol-response "
                 "oracle cannot be evaluated",),
            )
        for o in ran:
            text = o.stderr if self.stream == "stderr" else o.stdout
            if self.expected in (text or ""):
                return OracleVerdict(
                    self.kind, OracleStatus.PASS,
                    (f"{o.label}: declared protocol response present on "
                     f"{self.stream}",),
                )
        return OracleVerdict(
            self.kind, OracleStatus.FAIL,
            (f"declared protocol response {self.expected!r} absent from "
             f"{self.stream} of every executed observation",),
        )


class TargetTestSuiteOracle:
    """The target's own test suite exited with the declared code.

    The suite result is supplied by the runner (duck-typed observation); this
    oracle only judges it.  When the suite was never executed the verdict is
    ``unknown`` -- repair is not credited.
    """

    kind = ORACLE_KIND_TARGET_TEST_SUITE

    def __init__(self, *, expected_exit_code: int = 0) -> None:
        self.expected = int(expected_exit_code)

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        # The target test suite runs as its own observation labeled
        # ``target-test-suite``.
        suite = [o for o in observations if o.label == "target-test-suite"]
        if not suite:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                ("target test suite was not executed on the fixed build",),
            )
        obs = suite[-1]
        if not obs.executed or obs.timed_out:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                (f"target test suite did not complete (executed="
                 f"{obs.executed}, timed_out={obs.timed_out})",),
            )
        if obs.return_code == self.expected:
            return OracleVerdict(
                self.kind, OracleStatus.PASS,
                (f"target test suite exited {obs.return_code} as declared",),
            )
        return OracleVerdict(
            self.kind, OracleStatus.FAIL,
            (f"target test suite exited {obs.return_code}, expected "
             f"{self.expected}",),
        )


# --------------------------------------------------------------------------- #
# spec deserialization + suite evaluation
# --------------------------------------------------------------------------- #
def build_oracle(spec: dict[str, Any]) -> BehaviorOracle:
    """Build one oracle from a JSON-friendly cfg spec.

    Unknown/malicious spec shapes raise ``ValueError``; the caller treats an
    un-buildable oracle as ``unknown`` rather than guessing a pass.
    """
    kind = str(spec.get("oracle_type") or spec.get("kind") or "").strip().lower()
    if kind == ORACLE_KIND_EXIT_CODE:
        # P1: do NOT default to [0].  A bare "fixed build exited 0" must not
        # auto-confirm a functional fix -- the caller treats an un-buildable
        # oracle as unknown.  Declared allowed_codes are mandatory.
        codes = spec.get("allowed_codes") or spec.get("exit_codes")
        if not codes:
            raise ValueError(
                "exit_code oracle requires declared allowed_codes; "
                "defaulting to {0} would confirm a fix on process exit alone")
        return ExitCodeOracle({int(c) for c in codes})
    if kind == ORACLE_KIND_JSON_OUTPUT:
        # Pass the raw declarations through: silently coercing them (e.g. a
        # string "version" into ["v", "e", ...]) would hide a broken config.
        return JsonOutputOracle(
            required_fields=spec.get("required_fields"),
            expected_values=spec.get("expected_values"),
        )
    if kind == ORACLE_KIND_OUTPUT_FILE:
        return OutputFileOracle(
            str(spec.get("path") or spec.get("file") or ""),
            must_exist=bool(spec.get("must_exist", True)),
            sha256=spec.get("sha256"),
        )
    if kind == ORACLE_KIND_PROTOCOL_RESPONSE:
        return ProtocolResponseOracle(
            str(spec.get("expected_substring") or spec.get("contains") or ""),
            stream=str(spec.get("stream") or "stdout"),
        )
    if kind == ORACLE_KIND_TARGET_TEST_SUITE:
        return TargetTestSuiteOracle(
            expected_exit_code=int(spec.get("expected_exit_code", 0)),
        )
    if kind in {
        ORACLE_KIND_IMAGE_OUTPUT,
        ORACLE_KIND_XML_OUTPUT,
        ORACLE_KIND_ARCHIVE_OUTPUT,
        ORACLE_KIND_DOCUMENT_OUTPUT,
        ORACLE_KIND_DATA_TRANSFORM,
        ORACLE_KIND_CLI_SIDE_EFFECT,
        ORACLE_KIND_EXECUTION_PROFILE,
    }:
        return build_semantic_oracle(spec)
    raise ValueError(f"unknown behavior oracle type: {kind!r}")


def evaluate_oracle_suite(
    specs: list[dict[str, Any]] | None,
    *,
    observations: list[RunObservation],
    produced_files: dict[str, str | None] | None = None,
) -> SuiteVerdict:
    """Evaluate the declared oracle suite over the fixed-build observations.

    Fail-closed aggregation:
      * zero declared oracles                    -> ``unknown``;
      * any oracle could not be evaluated        -> ``unknown``;
      * any oracle actively contradicts          -> ``fail``;
      * all oracles pass                         -> ``pass``.
    """
    produced_files = dict(produced_files or {})
    oracles: list[BehaviorOracle] = []
    build_failures: list[str] = []
    for raw in specs or []:
        if not isinstance(raw, dict):
            build_failures.append(f"non-dict oracle spec skipped: {raw!r}")
            continue
        try:
            oracles.append(build_oracle(raw))
        except (ValueError, TypeError, OverflowError) as exc:
            # A malformed declaration is unmeasurable, never a pass.
            build_failures.append(
                f"invalid oracle specification: {type(exc).__name__}: {exc}")
    verdicts: list[OracleVerdict] = []
    for oracle in oracles:
        try:
            verdicts.append(oracle.evaluate(observations, produced_files))
        except Exception as exc:  # an oracle that blows up never passes
            verdicts.append(OracleVerdict(
                getattr(oracle, "kind", "unknown"),
                OracleStatus.UNKNOWN,
                (f"oracle evaluation error: {exc}",),
            ))
    for msg in build_failures:
        verdicts.append(OracleVerdict(
            "spec", OracleStatus.UNKNOWN, (msg,)))
    if not verdicts:
        return SuiteVerdict(
            OracleStatus.UNKNOWN, (),
        )
    status = OracleStatus.PASS
    for v in verdicts:
        if v.status == OracleStatus.FAIL:
            status = OracleStatus.FAIL
            break
        if v.status == OracleStatus.UNKNOWN:
            status = OracleStatus.UNKNOWN
    return SuiteVerdict(status, tuple(verdicts))


def sha256_text(text: str) -> str:
    """Seal a captured stream's content identity (16-char prefix)."""
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()[:16]
