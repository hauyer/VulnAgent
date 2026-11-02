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
from typing import Any, Protocol, runtime_checkable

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
    "build_oracle",
    "evaluate_oracle_suite",
    "ORACLE_KIND_EXIT_CODE",
    "ORACLE_KIND_JSON_OUTPUT",
    "ORACLE_KIND_OUTPUT_FILE",
    "ORACLE_KIND_PROTOCOL_RESPONSE",
    "ORACLE_KIND_TARGET_TEST_SUITE",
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
    """stdout must parse as JSON and carry the declared fields/values."""

    kind = ORACLE_KIND_JSON_OUTPUT

    def __init__(
        self,
        *,
        required_fields: list[str] | None = None,
        expected_values: dict[str, Any] | None = None,
    ) -> None:
        self.required_fields = tuple(required_fields or ())
        self.expected_values = dict(expected_values or {})
        if not self.required_fields and not self.expected_values:
            raise ValueError(
                "JsonOutputOracle needs required_fields or expected_values")

    def evaluate(
        self,
        observations: list[RunObservation],
        produced_files: dict[str, str | None],
    ) -> OracleVerdict:
        ran = [o for o in observations if o.executed]
        if not ran:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                ("no fixed-build observation executed; JSON oracle cannot be "
                 "evaluated",),
            )
        produced = [o for o in ran if (o.stdout or "").strip()]
        if not produced:
            return OracleVerdict(
                self.kind, OracleStatus.UNKNOWN,
                ("no executed observation produced stdout; the JSON oracle "
                 "cannot be evaluated (output non-empty alone never counts)",),
            )
        for obs in produced:
            text = (obs.stdout or "").strip()
            try:
                data = json.loads(text)
            except (ValueError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            missing = [f for f in self.required_fields if f not in data]
            wrong = [
                k for k, v in self.expected_values.items()
                if k in data and data[k] != v
            ]
            if not missing and not wrong:
                return OracleVerdict(
                    self.kind, OracleStatus.PASS,
                    (f"{obs.label}: stdout JSON carries declared "
                     f"fields/values",),
                )
            reasons: list[str] = []
            if missing:
                reasons.append(
                    f"{obs.label}: JSON missing required fields: {missing}")
            if wrong:
                reasons.append(
                    f"{obs.label}: JSON field values contradict declared "
                    f"expectation: {wrong}")
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(reasons))
        # The build DID produce stdout (e.g. a fuzzer banner) but not the
        # declared JSON structure: an active contradiction, not "unmeasured".
        return OracleVerdict(
            self.kind, OracleStatus.FAIL,
            ("fixed build produced stdout but none of it was the declared JSON "
             "structure (banner output is not functional correctness)",),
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
            if not (
                recorded == self.sha256
                or self.sha256.startswith(recorded)
                or recorded.startswith(self.sha256)
            ):
                return OracleVerdict(
                    self.kind, OracleStatus.FAIL,
                    (f"output file '{self.path}' content hash mismatch "
                     f"(recorded={recorded[:16]}, expected="
                     f"{self.sha256[:16]})",),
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
        return JsonOutputOracle(
            required_fields=list(spec.get("required_fields") or []),
            expected_values=dict(spec.get("expected_values") or {}),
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
        except ValueError as exc:
            build_failures.append(str(exc))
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
