"""Post-patch regression fuzz gate.

Frontier-research increment. A ``CONFIRMED`` finding does not end the loop:
once a patch is proposed, the accumulated corpus (Batch E
:class:`~vulnagent.research.corpus_accumulator.CorpusAccumulator`) must be
replayed through an independent replay job (Batch A
:class:`~vulnagent.verification.replay_job.ReplayJob`) against the *fixed*
build, and three conditions must hold before the fix is accepted:

1. **PoV no longer triggers** -- the same proof-of-vulnerability input that
   crashed the vulnerable build exits cleanly on the fixed build.
2. **No new crash** -- replaying the accumulated corpus on the fixed build
   surfaces no *new* sanitizer crash (the patch did not break another code
   path).
3. **Coverage not collapsed** -- the fixed build's libFuzzer feature/edge
   count (``ft``) must not drop by more than the configured tolerance
   (default 10%); a patch that silently removes reachable coverage is not a
   safe fix.

All three are required alongside an independently checked baseline, execution
results, leak and semantic checks and successful normal behavior. Only then can
:attr:`PatchRegressionResult.fix_validated` become ``True`` and the verdict label become
``reproduced_and_fixed``. Any failure (including an *unknown* signal, e.g. a
missing ``ft`` measurement) leaves ``fix_validated=False`` and rolls the
verdict back to ``fault_reproduced_fix_unvalidated`` -- matching the Batch D
four-tuple contract: a reproduced fault whose fix is not independently
validated is NOT a confirmation.

This module does not itself compile or run anything. It consumes observed
fixed-build replay results (duck-typed) so it is unit-testable without a
container; the real runner wires Batch A/E artifacts into it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vulnagent.verification.verification_record import (
    VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED,
    VERDICT_REPRODUCED_AND_FIXED,
)

__all__ = [
    "PatchRegressionResult",
    "PatchRegressionGate",
    "DEFAULT_COVERAGE_DROP_TOLERANCE",
    "LEAK_CLEAN",
    "LEAK_DETECTED",
    "LEAK_UNAVAILABLE",
    "LEAK_NOT_RUN",
    "LeakCheckResult",
    "classify_leak_output",
]

#: A fixed build whose ``ft`` drops by more than this fraction of the
#: pre-fix baseline fails the coverage-not-collapsed gate.
DEFAULT_COVERAGE_DROP_TOLERANCE = 0.10

#: LeakSanitizer verdicts written to ``patch_certificate.json``.
LEAK_CLEAN = "clean"
LEAK_DETECTED = "leak_detected"
LEAK_UNAVAILABLE = "unavailable_in_container"
LEAK_NOT_RUN = "not_run"

_LEAK_ERROR = "ERROR: LeakSanitizer: detected memory leaks"
_LEAK_FATAL_MARKERS = (
    "LeakSanitizer has encountered a fatal error",
    "LeakSanitizer does not work under ptrace",
    "failed to ptrace",
    "ptrace",
    "LeakSanitizer is not supported",
    "unable to suspend",
    "Cannot allocate memory",
)


@dataclass(frozen=True, slots=True)
class LeakCheckResult:
    """Outcome of one ``ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`` run.

    ``clean`` is only ever reported when LSan really ran and exited 0; a
    container that cannot support LSan (no ptrace, seccomp) is reported as
    ``unavailable_in_container`` with the observed stderr, never as clean.
    """

    status: str
    reason: str = ""
    exit_codes: tuple[int | None, ...] = ()

    @property
    def blocks_validation(self) -> bool:
        return self.status == LEAK_DETECTED

    @property
    def honest(self) -> bool:
        return self.status in (LEAK_CLEAN, LEAK_DETECTED, LEAK_UNAVAILABLE, LEAK_NOT_RUN)


def classify_leak_output(
    runs: list[tuple[int | None, str]],
) -> LeakCheckResult:
    """Map raw LSan run outputs onto the three real certificate states.

    ``runs`` is one ``(exit_code, output)`` pair per leak-checked input set
    (the PoC replay and the corpus regression). An exit code of ``None`` means
    the step never produced one (timeout), which is not evidence of a leak but
    also not evidence of cleanliness.
    """
    if not runs:
        return LeakCheckResult(status=LEAK_NOT_RUN, reason="no leak check was executed")
    codes = tuple(rc for rc, _ in runs)
    for rc, out in runs:
        if _LEAK_ERROR in (out or ""):
            return LeakCheckResult(
                status=LEAK_DETECTED,
                reason=_LEAK_ERROR,
                exit_codes=codes,
            )
    for rc, out in runs:
        text = out or ""
        for marker in _LEAK_FATAL_MARKERS:
            if marker.lower() in text.lower():
                return LeakCheckResult(
                    status=LEAK_UNAVAILABLE,
                    reason=f"LeakSanitizer unavailable in container: {marker}",
                    exit_codes=codes,
                )
    if all(rc == 0 for rc in codes):
        return LeakCheckResult(
            status=LEAK_CLEAN,
            reason="LSan ran and exited 0 on the PoC replay and the regression corpus",
            exit_codes=codes,
        )
    if any(rc is None for rc in codes):
        return LeakCheckResult(
            status=LEAK_NOT_RUN,
            reason="a leak-check step timed out or was skipped",
            exit_codes=codes,
        )
    return LeakCheckResult(
        status=LEAK_NOT_RUN,
        reason=f"leak-check steps exited non-zero without an LSan report: {codes}",
        exit_codes=codes,
    )


@dataclass(frozen=True, slots=True)
class PatchRegressionResult:
    """Outcome of replaying the accumulated corpus on the fixed build.

    Attributes:
        candidate_id: which CONFIRMED candidate this regression is for.
        pov_no_longer_triggers: the PoV input exits cleanly on the fix.
        no_new_crash: replaying the corpus surfaces no new sanitizer crash.
        coverage_not_collapsed: ``ft`` on the fix within tolerance of baseline;
            ``None`` means we could not measure it (fail-closed: treated as
            not-passing).
        ft_baseline / ft_fixed: recorded feature/edge counts, when measured.
        fix_validated: all replay, execution, leak, semantic and functional checks passed.
        verdict_label: ``reproduced_and_fixed`` only when
            ``fix_validated`` is True; otherwise
            ``fault_reproduced_fix_unvalidated``.
    """

    candidate_id: str
    pov_no_longer_triggers: bool | None
    no_new_crash: bool | None
    coverage_not_collapsed: bool | None
    ft_baseline: int | None
    ft_fixed: int | None
    fix_validated: bool
    verdict_label: str
    notes: str = ""


class PatchRegressionGate:
    """Decide whether a proposed fix survives post-patch regression replay."""

    def __init__(
        self,
        *,
        coverage_drop_tolerance: float = DEFAULT_COVERAGE_DROP_TOLERANCE,
    ) -> None:
        if not 0.0 <= coverage_drop_tolerance < 1.0:
            raise ValueError(
                "coverage_drop_tolerance must be in [0.0, 1.0), "
                f"got {coverage_drop_tolerance}"
            )
        self.coverage_drop_tolerance = float(coverage_drop_tolerance)

    # -- internal checks -------------------------------------------------

    def _coverage_ok(
        self, ft_baseline: int | None, ft_fixed: int | None
    ) -> bool | None:
        if ft_baseline is None or ft_fixed is None:
            # Unknown coverage: fail-closed, we cannot claim it held.
            return None
        if ft_baseline <= 0:
            # Baseline had no features at all -- nothing to collapse; a fix
            # that also reports zero features is not "collapsed".
            return ft_fixed >= 0
        floor = ft_baseline * (1.0 - self.coverage_drop_tolerance)
        return ft_fixed >= floor

    # -- public API -------------------------------------------------------

    def evaluate(
        self,
        *,
        candidate_id: str,
        pov_triggers_on_fixed: bool,
        new_crashes_on_fixed: bool,
        ft_baseline: int | None,
        ft_fixed: int | None,
        notes: str = "",
        oracle_functional_ok: bool | None = None,
        coverage_gate_mode: str = "",
        leak_status: str = LEAK_NOT_RUN,
        semantic_passed: bool | None = None,
        execution_evidence_ok: bool = False,
    ) -> PatchRegressionResult:
        """Evaluate the post-patch regression gates.

        Parameters
        ----------
        candidate_id:
            The CONFIRMED candidate whose fix is being validated.
        pov_triggers_on_fixed:
            ``True`` when the PoV input STILL crashes the fixed build.
        new_crashes_on_fixed:
            ``True`` when replaying the accumulated corpus on the fixed build
            surfaced a new sanitizer crash.
        ft_baseline / ft_fixed:
            Pre-fix and post-fix libFuzzer feature/edge counts. ``None`` when
            not measured (treated as fail-closed).
        oracle_functional_ok:
            Only an explicit positive functional result supports a validated fix.
        execution_evidence_ok:
            The producer verified baseline, build, replay and regression exits.
        leak_status:
            ``clean`` / ``leak_detected`` / ``unavailable_in_container`` /
            ``not_run``. A detected leak blocks validation outright; an
            unavailable LSan is recorded but does not fabricate a leak.
        semantic_passed:
            Result of the deterministic diff audit. A pseudo-fix (deleted
            deallocation only, early-return stub) can never validate.
        """
        pov_ok = pov_triggers_on_fixed is False
        crashes_ok = new_crashes_on_fixed is False
        cov_ok = self._coverage_ok(ft_baseline, ft_fixed)
        if (str(coverage_gate_mode or "") == "per_file_behavior_suite"
                and oracle_functional_ok is True
                and new_crashes_on_fixed is False):
            # Per-file AFL/standalone drivers have no libFuzzer ft counters;
            # a trusted per-file behavior receipt is the coverage evidence.
            cov_ok = True
        oracle_ok = oracle_functional_ok is True
        leaks_ok = leak_status == LEAK_CLEAN

        fix_validated = bool(
            pov_ok and crashes_ok and cov_ok is True and oracle_ok
            and leaks_ok and semantic_passed is True and execution_evidence_ok is True
        )

        if fix_validated:
            verdict = VERDICT_REPRODUCED_AND_FIXED
        else:
            verdict = VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED

        extra = []
        if not leaks_ok:
            extra.append("leak_detected" if leak_status == LEAK_DETECTED else "leak_check_unavailable")
        if not oracle_ok:
            extra.append("normal_behavior_not_confirmed")
        if execution_evidence_ok is not True:
            extra.append("execution_evidence_incomplete")
        if not semantic_passed:
            extra.append("semantic_audit_failed" if semantic_passed is False else "semantic_audit_unavailable")
        merged_notes = "; ".join(x for x in (notes, ",".join(extra)) if x)

        return PatchRegressionResult(
            candidate_id=candidate_id,
            pov_no_longer_triggers=pov_ok,
            no_new_crash=crashes_ok,
            coverage_not_collapsed=cov_ok,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
            fix_validated=fix_validated,
            verdict_label=verdict,
            notes=merged_notes,
        )

    def evaluate_from_replay(
        self,
        *,
        candidate_id: str,
        fixed_replay_result: Any,
        ft_baseline: int | None,
    ) -> PatchRegressionResult:
        """Adapt a duck-typed fixed-build replay result to :meth:`evaluate`.

        ``fixed_replay_result`` may be the Batch A replay job's post-fix
        outcome; this helper reads the attributes the runner is expected to
        produce (``pov_replayed_crash`` / ``new_crashes`` / ``ft``) without
        importing the concrete replay verifier, keeping this gate decoupled.
        """
        pov_triggers = getattr(fixed_replay_result, "pov_replayed_crash", None) is not False
        new_crashes = getattr(fixed_replay_result, "new_crashes", None) is not False
        ft_fixed = getattr(fixed_replay_result, "ft", None)
        if ft_fixed is not None:
            ft_fixed = int(ft_fixed)
        return self.evaluate(
            candidate_id=candidate_id,
            pov_triggers_on_fixed=pov_triggers,
            new_crashes_on_fixed=new_crashes,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
            oracle_functional_ok=getattr(fixed_replay_result, "oracle_functional_ok", None),
            semantic_passed=getattr(fixed_replay_result, "semantic_passed", None),
            execution_evidence_ok=getattr(fixed_replay_result, "execution_evidence_ok", False),
            leak_status=getattr(fixed_replay_result, "leak_status", LEAK_NOT_RUN),
        )
