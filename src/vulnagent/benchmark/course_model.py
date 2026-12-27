"""Course benchmark model assembly through the shared provider router.

Course runners receive the same ``BaseLLM`` boundary used by the application.
The helper deliberately resolves DeepSeek by name and never falls back to a
local model when credentials or the provider are unavailable.
"""

from vulnagent.llm.base import BaseLLM, llm_provider_identity


def build_course_deepseek_llm(
    *,
    model_name: str | None = None,
    timeout_seconds: float | None = None,
) -> BaseLLM:
    """Create the configured DeepSeek adapter for an authorized course run.

    The adapter comes from the shared ``LLMRouter`` and uses the existing
    environment-backed settings. Missing API configuration is surfaced by the
    router; this function never switches to Ollama, mock, or another provider.
    """

    from vulnagent.bootstrap import build_research_application
    from vulnagent.settings import get_settings

    settings = get_settings()
    resolved_model = model_name or settings.deepseek_model
    updates: dict[str, object] = {
        "vulnagent_profile": "research",
        "llm_provider": "deepseek",
        "reasoner_provider": "deepseek",
        "reasoner_model": resolved_model,
        "local_model_provider": "",
        "research_assistant_enabled": False,
        "research_critic_enabled": False,
        "research_fact_enabled": False,
    }
    if model_name:
        updates["deepseek_model"] = model_name
    if timeout_seconds is not None:
        updates["deepseek_timeout_seconds"] = timeout_seconds
    configured = settings.model_copy(update=updates)
    provider = build_research_application(settings=configured).llm
    if llm_provider_identity(provider) != "deepseek":
        raise RuntimeError("course model route did not resolve to DeepSeek")
    return provider
