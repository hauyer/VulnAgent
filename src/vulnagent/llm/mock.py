"""Deterministic mock LLM."""

import json

from typing import Any

from vulnagent.llm.base import BaseLLM, LLMCapabilities


class MockLLM(BaseLLM):
    """Deterministic fake that records the latest options for assertions.

    ``last_options`` keeps the exact ``**kwargs`` of the most recent call so
    the P0-1 reasoning-effort passthrough can be verified without a network.
    """

    provider = "mock"

    def __init__(self) -> None:
        self.last_options: dict[str, Any] = {}

    def checkpoint_identity(self) -> dict[str, str]:
        """Return a stable identity independent of prior test call state."""
        return {"provider": "mock", "model": "deterministic-v1"}

    @property
    def capabilities(self) -> LLMCapabilities:
        """Declare only the deterministic controls implemented by this fake."""
        return LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off"}),
            local_only=True,
        )

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.last_options = dict(kwargs)
        if kwargs.get("response_format") == {"type": "json_object"}:
            return json.dumps(
                {
                    "rationale_summary": (
                        "Use the bounded deterministic plan; prioritize "
                        "evidence-producing analysis before verification."
                    ),
                    "risk_focus": [],
                }
            )
        return f"[mock] received {len(prompt)} characters"
