"""Batch C (course guide §4.C): post-run hit observation, kept independent of
spec readiness.

The old long-haul loop set ``entry_reached`` / ``callsite_reached`` to
``spec_ready`` -- i.e. it laundered the *pre-run* judgement "this experiment is
executable" into the *post-run* fact "the entry / call site was actually hit".
A ready spec can still run inputs that the parser rejects, that never reach the
harness entry, or that reach the entry but not the dangerous call site. This
module separates the two layers:

* :class:`RunTarget` names which functions we are watching on behalf of one
  experiment (the harness entry API names and the enclosing functions of the
  target call site). It is built by the caller from the resolved ProgramMap /
  EntryMap; it is NOT the frozen public ExperimentSpec.
* :func:`classify_run` reads the *actual* exit code, sanitizer crash groups and
  llvm-cov function-level coverage from one fuzz episode and returns a
  :class:`RunObservation`. Unknown is the default: when a signal is missing it
  stays ``None`` rather than being guessed from ``spec_ready``.

Reachability is function-level (llvm-cov reports covered functions, not lines),
which is an honest approximation: a covered enclosing function means the code
path ran, not that the specific call statement was executed.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.coverage_gaps import demangle

__all__ = [
    "RunObservation",
    "RunTarget",
    "classify_run",
    "REASON_FORMAT_REJECTED",
    "REASON_ENTRY_NOT_REACHED",
    "REASON_CALLSITE_NOT_REACHED",
    "REASON_CONDITION_NOT_MET",
]

#: entry_rejection_reason values.
REASON_FORMAT_REJECTED = "format_rejected"
REASON_ENTRY_NOT_REACHED = "entry_not_reached"
#: callsite_rejection_reason values.
REASON_CALLSITE_NOT_REACHED = "callsite_not_reached"
REASON_CONDITION_NOT_MET = "condition_not_met"


@dataclass(frozen=True, slots=True)
class RunTarget:
    """Which functions one experiment is trying to exercise.

    Attributes:
        entry_names: harness / public-API entry names the input should reach.
        callsite_functions: enclosing business functions of the target call
            site(s) (the functions that contain the dangerous call).
        evidence_refs: stable references (e.g. callsite ids) to carry through.
    """

    entry_names: tuple[str, ...] = ()
    callsite_functions: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RunObservation:
    """What one run actually observed -- never a copy of spec readiness.

    Every reach/fault field defaults to ``None`` (unknown). A boolean means a
    real signal decided it; ``None`` means we have no data and must not guess.

    Attributes:
        entry_reached: the harness entry function was covered (None=unknown).
        callsite_reached: the enclosing function of the target call site was
            covered (None=unknown).
        entry_rejection_reason: ``format_rejected`` | ``entry_not_reached`` | None.
        callsite_rejection_reason: ``callsite_not_reached`` |
            ``condition_not_met`` | None.
        target_fault: a sanitizer crash lands in the target (None=unknown).
        harness_fault: the crash lands in the harness / harness-side code.
        observed_stack: first sanitizer frames of the target fault, if any.
        evidence_refs: stable references backing this observation.
    """

    entry_reached: bool | None = None
    callsite_reached: bool | None = None
    entry_rejection_reason: str | None = None
    callsite_rejection_reason: str | None = None
    target_fault: bool | None = None
    harness_fault: bool | None = None
    observed_stack: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# name normalization / matching
# ---------------------------------------------------------------------------


def _short_name(name: str) -> str:
    """Normalize a coverage function name to its short identifier.

    Demangles Itanium C++ symbols (best effort), strips argument lists and
    return-type prefixes, and keeps the last ``::`` component. ``cJSON_Parse``
    stays ``cJSON_Parse``; ``_ZNK4pugi13xml_attribute6as_intEi`` becomes
    ``as_int``. This is intentionally coarse -- it matches the function-level
    granularity llvm-cov reports at.
    """
    if not isinstance(name, str):
        return ""
    n = demangle(name).strip()
    n = n.split("(", 1)[0]  # drop argument list
    n = n.split(")")[-1]  # drop any trailing return-type suffix
    n = n.split("::")[-1].strip()
    return n


def _covered_function_names(coverage_report) -> set[str] | None:
    """Return the set of covered short function names, or None when no usable
    function-level coverage data exists.

    ``None`` is the honest "we did not get llvm-cov output" result: a missing
    block, a collection error, or a non-dict report all degrade to None rather
    than being treated as "nothing was covered".
    """
    if not isinstance(coverage_report, dict):
        return None
    llvm = coverage_report.get("llvm_cov")
    if isinstance(llvm, dict) and llvm.get("error"):
        # llvm-cov / profraw / profdata failed -> no coverage facts.
        return None
    block = coverage_report.get("function_coverage") or coverage_report.get(
        "functions"
    )
    if not isinstance(block, list):
        return None
    covered: set[str] = set()
    for entry in block:
        if not isinstance(entry, dict):
            continue
        if entry.get("covered") is not True:
            continue
        short = _short_name(str(entry.get("name", "")))
        if short:
            covered.add(short)
    return covered


def _ft(coverage_report) -> int | None:
    """Pull the libFuzzer feature/edge count out of the coverage block."""
    if not isinstance(coverage_report, dict):
        return None
    fuzz = coverage_report.get("fuzz")
    if isinstance(fuzz, dict):
        for key in ("ft", "edge_coverage", "features", "cov"):
            v = fuzz.get(key)
            if isinstance(v, (int, float)):
                return int(v)
    for key in ("ft", "cov"):
        v = coverage_report.get(key)
        if isinstance(v, (int, float)):
            return int(v)
    return None


def _any_reached(names: tuple[str, ...], covered: set[str] | None) -> bool | None:
    """True when at least one name is covered; False when coverage data exists
    and none are covered; None when we have no names to check or no coverage."""
    targets = {_short_name(n) for n in names if n}
    targets.discard("")
    if not targets:
        return None
    if covered is None:
        return None
    return bool(targets & covered)


# ---------------------------------------------------------------------------
# fault classification
# ---------------------------------------------------------------------------


def _classify_fault(exit_code: int | None, sanitizer_report):
    """Split a non-zero exit into target fault vs. harness/environment fault.

    Returns ``(target_fault, harness_fault, observed_stack)``. Origins come
    from the holdout crash classifier (``crash_origin``): a crash whose first
    source frame is a harness file is a harness self-crash, not a target bug.
    A non-zero exit with no recognizable crash group stays unknown rather than
    being guessed.
    """
    groups: list = []
    harness_self = 0
    unique_crashes = 0
    if isinstance(sanitizer_report, dict):
        raw_groups = sanitizer_report.get("unique_groups")
        if isinstance(raw_groups, list):
            groups = [g for g in raw_groups if isinstance(g, dict)]
        harness_self = sanitizer_report.get("harness_self_crashes", 0) or 0
        unique_crashes = sanitizer_report.get("unique_crashes", 0) or 0

    exited_clean = exit_code == 0
    if exited_clean and not groups:
        return False, False, ()

    target_groups = [
        g for g in groups if g.get("origin") in ("target", "mixed")
    ]
    harness_groups = [g for g in groups if g.get("origin") == "harness"]

    if target_groups:
        stack = tuple(str(f) for f in (target_groups[0].get("stack_head") or ()))
        return True, False, stack
    if harness_groups or (harness_self and not groups):
        # Crashes that are exclusively harness-side (self-crashes) are not a
        # target fault; they are Harness/environment failures per §9.
        return False, True, ()
    if groups or unique_crashes:
        # Crashes exist but origin is "unknown" -> do not guess target vs harness.
        return None, None, ()
    # Non-zero exit with no crash artifact recorded: environment/runner fault.
    if exit_code not in (0, None):
        return None, True, ()
    return False, False, ()


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def classify_run(
    exit_code: int | None,
    sanitizer_report,
    coverage_report,
    spec: RunTarget | None = None,
) -> RunObservation:
    """Build a :class:`RunObservation` from one fuzz episode's raw facts.

    Parameters
    ----------
    exit_code:
        Process exit code of the fuzz target (``fuzz.exit_code``). ``0`` /
        ``None`` means a clean run; non-zero accompanies a crash.
    sanitizer_report:
        Dict carrying ``unique_groups`` (each with ``origin`` and
        ``stack_head``), ``harness_self_crashes`` and ``unique_crashes``.
    coverage_report:
        Dict carrying ``function_coverage`` / ``functions``
        (``[{"name", "covered"}]``), an ``llvm_cov`` block with an ``error``
        field, and optionally the ``fuzz`` block (for ``ft``).
    spec:
        :class:`RunTarget` naming the entry and callsite functions to check.
    """
    spec = spec or RunTarget()
    covered = _covered_function_names(coverage_report)
    ft = _ft(coverage_report)

    target_fault, harness_fault, stack = _classify_fault(
        exit_code, sanitizer_report
    )

    entry_reached = _any_reached(spec.entry_names, covered)
    callsite_reached = _any_reached(spec.callsite_functions, covered)

    entry_reason: str | None = None
    callsite_reason: str | None = None

    # Format rejection: zero features covered and no target fault means every
    # input was rejected at the parser/format layer before taking any branch.
    if ft == 0 and target_fault is not True:
        entry_reason = REASON_FORMAT_REJECTED
        entry_reached = False
        callsite_reached = False
    else:
        if entry_reached is False:
            entry_reason = REASON_ENTRY_NOT_REACHED
        if callsite_reached is False:
            callsite_reason = REASON_CALLSITE_NOT_REACHED
        elif callsite_reached is True and target_fault is not True:
            # We reached the call site but the vulnerable condition did not
            # fire this budget window. This is an observation, NOT a
            # refutation of the hypothesis.
            callsite_reason = REASON_CONDITION_NOT_MET

    return RunObservation(
        entry_reached=entry_reached,
        callsite_reached=callsite_reached,
        entry_rejection_reason=entry_reason,
        callsite_rejection_reason=callsite_reason,
        target_fault=target_fault,
        harness_fault=harness_fault,
        observed_stack=stack,
        evidence_refs=tuple(spec.evidence_refs),
    )
