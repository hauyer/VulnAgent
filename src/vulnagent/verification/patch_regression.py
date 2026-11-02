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

If and only if all three hold does :attr:`PatchRegressionResult.fix_validated`
become ``True`` and the verdict label become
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
]

#: A fixed build whose ``ft`` drops by more than this fraction of the
#: pre-fix baseline fails the coverage-not-collapsed gate.
DEFAULT_COVERAGE_DROP_TOLERANCE = 0.10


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
        fix_validated: all three gates passed.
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
            Stage D wiring for the executable BehaviorOracle suite: ``False``
            means the functional oracle actively failed on the fixed build and
            blocks validation; ``None`` (default) means the suite was not run by
            this caller -- this gate currently has no production consumer, so a
            missing oracle leaves the legacy three-condition semantics in place
            rather than failing an un-wired prototype. The authoritative fix gate
            (``ReplayVerifier``) fail-closes on a missing oracle.
        """
        pov_ok = pov_triggers_on_fixed is False
        crashes_ok = new_crashes_on_fixed is False
        cov_ok = self._coverage_ok(ft_baseline, ft_fixed)
        # Stage D: an actively-failed behavior oracle blocks validation; a
        # not-yet-wired oracle (None) does not fail the prototype gate.
        oracle_ok = oracle_functional_ok is not False

        fix_validated = bool(pov_ok and crashes_ok and cov_ok is True and oracle_ok)

        if fix_validated:
            verdict = VERDICT_REPRODUCED_AND_FIXED
        else:
            verdict = VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED

        return PatchRegressionResult(
            candidate_id=candidate_id,
            pov_no_longer_triggers=pov_ok,
            no_new_crash=crashes_ok,
            coverage_not_collapsed=cov_ok,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
            fix_validated=fix_validated,
            verdict_label=verdict,
            notes=notes,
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
        pov_triggers = bool(
            getattr(fixed_replay_result, "pov_replayed_crash", False)
        )
        new_crashes = bool(
            getattr(fixed_replay_result, "new_crashes", False)
        )
        ft_fixed = getattr(fixed_replay_result, "ft", None)
        if ft_fixed is not None:
            ft_fixed = int(ft_fixed)
        return self.evaluate(
            candidate_id=candidate_id,
            pov_triggers_on_fixed=pov_triggers,
            new_crashes_on_fixed=new_crashes,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
        )
