"""Automated patch generator.

Generates fix patches based on RCA results. ``generate`` is always a
*suggestion* producer: it never claims ``applies_cleanly`` / ``fixes_crash`` /
``verified`` by itself. In mock mode the result is additionally tagged
``simulated=True`` because no process ran at all. In real mode the result is
explicitly NOT VERIFIED until a real apply + compile + replay + regression
pipeline has run and its outcome is promoted through :meth:`apply_validation`.
Mock/non-mock configuration is never by itself evidence of a verified fix.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["PatchResult", "PatchValidation", "PatchGenerator"]


@dataclass(frozen=True, slots=True)
class PatchResult:
    diff_text: str
    applies_cleanly: bool
    fixes_crash: bool
    introduces_regressions: bool
    verified: bool
    simulated: bool
    note: str = ""


@dataclass(frozen=True, slots=True)
class PatchValidation:
    """Outcome of a REAL apply + build + replay + regression pipeline.

    Only a pipeline that actually applied the patch, rebuilt the target,
    replayed the crash input and ran the regression set may construct this
    object. Callers must not fabricate it from configuration flags.

    The booleans are NOT enough: a verified promotion additionally requires
    non-empty evidence refs for the build artifact, the crash replay and the
    regression run. An empty ref means the pipeline did not run or its output
    was not preserved — the patch stays unverified.
    """

    applies_cleanly: bool
    fixes_crash: bool
    introduces_regressions: bool
    build_evidence_ref: str = ""
    replay_evidence_refs: tuple[str, ...] = ()
    regression_evidence_refs: tuple[str, ...] = ()

    def has_real_validation_artifacts(self) -> bool:
        """True only when every required pipeline output is referenced."""
        return bool(
            self.build_evidence_ref
            and self.replay_evidence_refs
            and self.regression_evidence_refs
        )


class PatchGenerator:
    """Generate and validate fix patches.

    ``generate`` returns a structural *suggestion*. The verification flags
    stay ``False`` until :meth:`apply_validation` is fed a real
    :class:`PatchValidation` — there is no path where a configuration switch
    (mock vs non-mock) alone makes a patch "verified".
    """

    def __init__(self, mock: bool = True):
        self.mock = mock

    def generate(self, root_cause: str, target_function: str,
                 llm=None) -> PatchResult:
        """Generate a patch *suggestion* based on RCA findings.

        Returns a NOT VERIFIED suggestion in every mode. ``mock=True`` adds
        the ``simulated`` tag; ``mock=False`` without a real validation
        pipeline is still unverified (verified flags come only from
        :meth:`apply_validation`).
        """
        if "overflow" in root_cause.lower() or "bounds" in root_cause.lower():
            diff = (
                f"--- a/{target_function}.c\n"
                f"+++ b/{target_function}.c\n"
                f"@@ -10,4 +10,6 @@\n"
                f" void {target_function}(...) {{\n"
                f"+    if (input_len >= buffer_size) {{\n"
                f"+        return -1;\n"
                f"+    }}\n"
                f"     memcpy(buf, input, input_len);"
            )
            if self.mock:
                return PatchResult(
                    diff_text=diff,
                    applies_cleanly=False,
                    fixes_crash=False,
                    introduces_regressions=False,
                    verified=False,
                    simulated=True,
                    note="SIMULATED: patch suggestion generated but NOT applied, compiled, or regression-tested.",
                )
            return PatchResult(
                diff_text=diff,
                applies_cleanly=False,
                fixes_crash=False,
                introduces_regressions=False,
                verified=False,
                simulated=False,
                note="NOT VERIFIED: patch suggestion generated but no independent apply/build/replay/regression pipeline ran; verified flags are set only by apply_validation() from real validation artifacts.",
            )
        return PatchResult(
            diff_text="",
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=self.mock,
            note="No patch pattern matched root cause." if self.mock else
                 "No patch pattern matched root cause; nothing to validate.",
        )

    def apply_validation(
        self, patch: PatchResult, validation: PatchValidation
    ) -> PatchResult:
        """Promote a suggested patch using a REAL validation outcome.

        Only a fully clean, crash-fixing, regression-free real run WITH
        preserved pipeline artifacts (build ref + replay refs + regression
        refs) sets ``verified=True``. Booleans without those refs — a
        fabricated PatchValidation — leave the patch unverified so it can
        never be misreported as a confirmed fix.
        """
        if (
            validation.applies_cleanly
            and validation.fixes_crash
            and not validation.introduces_regressions
            and validation.has_real_validation_artifacts()
        ):
            refs = ", ".join(validation.replay_evidence_refs) or "none"
            return PatchResult(
                diff_text=patch.diff_text,
                applies_cleanly=True,
                fixes_crash=True,
                introduces_regressions=False,
                verified=True,
                simulated=False,
                note=(
                    f"VERIFIED: applied cleanly, crash fixed, no regressions; "
                    f"build={validation.build_evidence_ref}; "
                    f"replay refs: {refs}; "
                    f"regression refs: {', '.join(validation.regression_evidence_refs)}"
                ),
            )
        return PatchResult(
            diff_text=patch.diff_text,
            applies_cleanly=validation.applies_cleanly,
            fixes_crash=validation.fixes_crash,
            introduces_regressions=validation.introduces_regressions,
            verified=False,
            simulated=False,
            note="NOT VERIFIED: real apply/build/replay/regression did not fully pass or its artifacts were not preserved.",
        )

    def validate(self, patch: PatchResult, regression_tests_pass: bool = True) -> bool:
        """Validate that a patch is correct and doesn't break things.

        A simulated patch or an unverified patch can never validate as
        confirmed.
        """
        if patch.simulated or not patch.verified:
            return False
        return patch.applies_cleanly and patch.fixes_crash and regression_tests_pass
