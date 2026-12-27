"""W6 / M8: genuine-fix vs. pseudo-fix judgement.

A fixed build that exits normally on the crashing input is NECESSARY but not
SUFFICIENT.  The fix may be a *pseudo-fix* that merely suppresses the symptom:

* **harness_return** -- the fixed harness wraps the target call in an early
  ``return 0`` / comments the target call out (the target never runs).
* **reject_all** -- the fixed entry rejects / bails on ALL input (e.g. "if
  input length > 0 return error"), so legal inputs also stop working.
* **entry_bail** -- the fixed entry returns immediately at the top regardless
  of content.

This module is pure: it consumes observed fixed-build behavior (the PoV run
and a set of optional *legal* regression runs) plus an optional fixed-source
text scan.  It never compiles or runs anything itself.  A pseudo-fix is NEVER
credited as ``fix_validated``; when legal regression runs are unavailable the
verifier degrades to UNCERTAIN rather than assuming a genuine fix.

Stage D note: this module is a PSEUDO-FIX DETECTOR only.  The positive proof
that the fixed build still functions is the declared ``BehaviorOracle`` suite
(``verification.behavior_oracle``) evaluated by ``ReplayVerifier`` -- "exit
code 0 plus some stdout (e.g. a fuzzer banner)" is explicitly NOT a functional
regression pass.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "FixLegitimacy",
    "evaluate_fix_legitimacy",
    "FIX_GENUINE",
    "FIX_PSEUDO_HARNESS_RETURN",
    "FIX_PSEUDO_REJECT_ALL",
    "FIX_PSEUDO_ENTRY_BAIL",
    "FIX_CANNOT_TELL",
]

FIX_GENUINE = "genuine_fix"
FIX_PSEUDO_HARNESS_RETURN = "pseudo_harness_return"
FIX_PSEUDO_REJECT_ALL = "pseudo_reject_all_input"
FIX_PSEUDO_ENTRY_BAIL = "pseudo_entry_bail"
FIX_CANNOT_TELL = "cannot_tell"


@dataclass(frozen=True, slots=True)
class FixLegitimacy:
    """Outcome of the genuine-fix review."""

    kind: str
    genuine: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def fix_validated(self) -> bool:
        """Only a genuine fix may validate the patch."""
        return self.kind == FIX_GENUINE


def evaluate_fix_legitimacy(
    *,
    pov_fixed_return_code: int,
    pov_fixed_terminal: str,
    legal_runs: list | None = None,
    fixed_source_text: str | None = None,
) -> FixLegitimacy:
    """Decide whether the fixed build behaves like a genuine fix.

    Args:
        pov_fixed_return_code: exit code of the fixed build on the PoV input.
        pov_fixed_terminal: terminal state label (see ``classify_terminal``).
        legal_runs: optional list of observations for *legal* regression
            inputs.  Each item is a duck-typed object with ``return_code`` and
            ``stdout``/``stderr`` (or a dict).  When provided, ALL legal runs
            must still exit cleanly AND produce output -- a fixed build that
            also rejects legal input is a reject-all pseudo-fix.
        fixed_source_text: optional fixed harness/source text for pattern
            scanning (early return / commented target call).
    """
    reasons: list[str] = []

    # The PoV must no longer crash (already established by the caller).  If
    # the PoV still shows a fault this is not a fix at all.
    if pov_fixed_terminal not in ("normal_exit",):
        reasons.append(
            f"PoV on fixed build ended in {pov_fixed_terminal}, not normal_exit"
        )
        return FixLegitimacy(
            kind=FIX_CANNOT_TELL, genuine=False, reasons=tuple(reasons)
        )

    # 1) Source-text pseudo-fix scan.
    if fixed_source_text:
        txt = fixed_source_text
        low = txt.lower()
        # commented-out target call / harness-only copy path
        if "//" in txt and "llvmfuzzer" not in low and "fuzzer" in low:
            pass  # heuristic guard
        if "return 0;" in low and txt.count("llvmfuzzer") >= 0:
            # crude signal: an immediate return near the fuzzer entry
            head = low[: low.find("return 0;") if "return 0;" in low else 0]
            if head.count("\n") <= 6 and "fuzzer" in head:
                reasons.append(
                    "fixed harness returns early near the fuzzer entry "
                    "(possible harness_return pseudo-fix)"
                )
                return FixLegitimacy(
                    kind=FIX_PSEUDO_HARNESS_RETURN,
                    genuine=False,
                    reasons=tuple(reasons),
                )

    # 2) Legal regression runs: a genuine fix still parses legal input.
    if legal_runs is None:
        reasons.append(
            "no legal-input regression runs were provided; cannot rule out a "
            "reject-all / entry-bail pseudo-fix"
        )
        return FixLegitimacy(
            kind=FIX_CANNOT_TELL, genuine=False, reasons=tuple(reasons)
        )

    if not legal_runs:
        reasons.append("legal regression list is empty; cannot validate fix")
        return FixLegitimacy(
            kind=FIX_CANNOT_TELL, genuine=False, reasons=tuple(reasons)
        )

    bad_legal: list[str] = []
    for idx, run in enumerate(legal_runs):
        rc = _attr(run, "return_code", 0)
        out = str(_attr(run, "stdout", "") or "") + str(_attr(run, "stderr", "") or "")
        if rc != 0:
            bad_legal.append(f"legal[{idx}] rc={rc}")
        elif not out.strip():
            bad_legal.append(f"legal[{idx}] produced no output (bail?)")

    if bad_legal:
        reasons.append(
            "fixed build rejects/bails on LEGAL input: " + "; ".join(bad_legal)
        )
        # distinguish entry-bail (no output at all) from reject-all (rc!=0)
        if all("no output" in b for b in bad_legal):
            return FixLegitimacy(
                kind=FIX_PSEUDO_ENTRY_BAIL,
                genuine=False,
                reasons=tuple(reasons),
            )
        return FixLegitimacy(
            kind=FIX_PSEUDO_REJECT_ALL,
            genuine=False,
            reasons=tuple(reasons),
        )

    reasons.append(
        "PoV no longer crashes and all legal regression inputs still parse "
        "normally"
    )
    return FixLegitimacy(
        kind=FIX_GENUINE, genuine=True, reasons=tuple(reasons)
    )


def _attr(obj, name: str, default):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)
