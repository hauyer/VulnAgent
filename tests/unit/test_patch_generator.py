"""Patch generator tests."""

from __future__ import annotations

from vulnagent.verification.patch_generator import (
    PatchGenerator,
    PatchValidation,
)


class TestPatchGeneratorMock:
    """Default mock mode: patch is a suggestion, not a verified fix."""

    def test_generate_overflow_patch_is_suggestion(self) -> None:
        gen = PatchGenerator()
        r = gen.generate("buffer overflow in parse", "parse")
        assert r.applies_cleanly is False
        assert r.fixes_crash is False
        assert r.verified is False
        assert r.simulated is True
        assert "if" in r.diff_text
        assert "SIMULATED" in r.note

    def test_unknown_cause_no_patch(self) -> None:
        gen = PatchGenerator()
        r = gen.generate("unknown issue", "parse")
        assert r.applies_cleanly is False
        assert r.verified is False
        assert r.simulated is True

    def test_validate_mock_patch_never_passes(self) -> None:
        gen = PatchGenerator()
        patch = gen.generate("overflow", "parse")
        assert gen.validate(patch, regression_tests_pass=True) is False


class TestPatchGeneratorReal:
    """Real mode without an independent validator: still NOT verified."""

    def test_real_mode_patch_is_unverified_suggestion(self) -> None:
        gen = PatchGenerator(mock=False)
        r = gen.generate("buffer overflow in parse", "parse")
        assert r.applies_cleanly is False
        assert r.fixes_crash is False
        assert r.verified is False
        assert r.simulated is False
        assert "NOT VERIFIED" in r.note

    def test_real_mode_patch_never_validates_without_validation(self) -> None:
        gen = PatchGenerator(mock=False)
        patch = gen.generate("overflow", "parse")
        assert gen.validate(patch, regression_tests_pass=True) is False

    def test_apply_validation_never_claims_verified_from_config(self) -> None:
        """A real-mode suggestion with NO validation artifacts stays false."""
        gen = PatchGenerator(mock=False)
        patch = gen.generate("overflow", "parse")
        # No apply_validation call happened: verified must stay False.
        assert patch.verified is False

    def test_apply_validation_requires_full_real_pipeline(self) -> None:
        gen = PatchGenerator(mock=False)
        patch = gen.generate("buffer overflow in parse", "parse")
        # Partial real outcomes must not promote to verified.
        partial = PatchValidation(
            applies_cleanly=True, fixes_crash=False, introduces_regressions=False,
        )
        out = gen.apply_validation(patch, partial)
        assert out.verified is False
        assert out.fixes_crash is False

    def test_apply_validation_booleans_without_artifacts_are_refused(self) -> None:
        """P0-2 negative: a fabricated PatchValidation(True,True,False) with
        no build/replay/regression refs must NEVER promote to verified."""
        gen = PatchGenerator(mock=False)
        patch = gen.generate("buffer overflow in parse", "parse")
        fabricated = PatchValidation(
            applies_cleanly=True, fixes_crash=True, introduces_regressions=False,
        )  # no refs at all -> the pipeline never produced preserved output
        out = gen.apply_validation(patch, fabricated)
        assert out.verified is False
        assert out.simulated is False
        assert "NOT VERIFIED" in out.note

    def test_apply_validation_missing_build_ref_is_refused(self) -> None:
        """Replay refs alone are not enough; build artifact must be bound."""
        gen = PatchGenerator(mock=False)
        patch = gen.generate("buffer overflow in parse", "parse")
        no_build = PatchValidation(
            applies_cleanly=True, fixes_crash=True, introduces_regressions=False,
            replay_evidence_refs=("replay/crash-1/input.bin",),
            regression_evidence_refs=("replay/regress-1/log.txt",),
        )
        out = gen.apply_validation(patch, no_build)
        assert out.verified is False

    def test_apply_validation_promotes_only_full_success(self) -> None:
        gen = PatchGenerator(mock=False)
        patch = gen.generate("buffer overflow in parse", "parse")
        real = PatchValidation(
            applies_cleanly=True,
            fixes_crash=True,
            introduces_regressions=False,
            build_evidence_ref="build/fixed/target.exe",
            replay_evidence_refs=("replay/crash-1/input.bin", "replay/crash-1/log.txt"),
            regression_evidence_refs=("replay/regress-1/log.txt",),
        )
        out = gen.apply_validation(patch, real)
        assert out.applies_cleanly is True
        assert out.fixes_crash is True
        assert out.verified is True
        assert out.simulated is False
        assert "VERIFIED" in out.note
        assert gen.validate(out, regression_tests_pass=True) is True

    def test_apply_validation_regressions_block_verified(self) -> None:
        gen = PatchGenerator(mock=False)
        patch = gen.generate("overflow", "parse")
        regressed = PatchValidation(
            applies_cleanly=True, fixes_crash=True, introduces_regressions=True,
        )
        out = gen.apply_validation(patch, regressed)
        assert out.verified is False
