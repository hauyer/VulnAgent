"""Settings additions for the research track and model tiers (M2)."""

from __future__ import annotations

import pytest

from vulnagent.settings import Settings


class TestResearchSettings:
    def test_research_track_default_off(self) -> None:
        settings = Settings()
        assert settings.research_track_enabled is False

    def test_tier_defaults(self) -> None:
        # Isolate from a local .env (REASONER_* configured on dev machines);
        # defaults must hold regardless of the file.
        settings = Settings(_env_file=None)
        assert settings.reasoner_provider == "mock"
        assert settings.reasoner_model == ""
        assert settings.local_model_provider == ""

    def test_budget_defaults_section_66(self) -> None:
        settings = Settings()
        assert settings.research_budget_wallclock_hours == 4.0
        assert settings.research_budget_cpu_minutes == 120
        assert settings.research_budget_tokens == 400_000
        assert settings.research_budget_kernel_actions == 200

    def test_env_overrides(self, monkeypatch) -> None:
        monkeypatch.setenv("REASONER_PROVIDER", "deepseek")
        monkeypatch.setenv("RESEARCH_BUDGET_TOKENS", "100000")
        settings = Settings()
        assert settings.reasoner_provider == "deepseek"
        assert settings.research_budget_tokens == 100_000

    def test_vulngym_reasoning_output_budget_is_bounded(self) -> None:
        assert Settings(_env_file=None).vulngym_model_max_output_tokens == 8_192
        settings = Settings(
            _env_file=None, vulngym_model_max_output_tokens=6_144,
        )
        assert settings.vulngym_model_max_output_tokens == 6_144
        with pytest.raises(ValueError):
            Settings(_env_file=None, vulngym_model_max_output_tokens=128)
        with pytest.raises(ValueError):
            Settings(_env_file=None, vulngym_model_max_output_tokens=32_769)

    def test_vulngym_output_budget_accepts_environment_override(
        self, monkeypatch,
    ) -> None:
        monkeypatch.setenv("VULNGYM_MODEL_MAX_OUTPUT_TOKENS", "8192")
        settings = Settings(_env_file=None)
        assert settings.vulngym_model_max_output_tokens == 8_192
