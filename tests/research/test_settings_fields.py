"""Settings additions for the research track and model tiers (M2)."""

from __future__ import annotations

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
