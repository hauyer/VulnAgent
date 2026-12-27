"""Provider-neutral reasoning-budget vocabulary (P0-1).

The V0.2 evolution guide's first conclusion is that reasoning must be a
*graded knob*, not a global switch.  ``ReasoningEffort`` is that knob: it is
the only form business code uses, and each adapter maps it onto the provider's
own control (native ``reasoning_effort`` for DeepSeek and Kimi, cross-provider
``thinking`` switch for GLM, reserved enums for OpenAI/Claude).
"""

from __future__ import annotations

from enum import Enum

from vulnagent.llm.base import BaseLLM

SUPPORTED_VALUES: tuple[str, ...] = ("off", "low", "medium", "high", "max")


class ReasoningEffort(str, Enum):
    """Graded reasoning budget; ``off`` is the legacy whole-switch default."""

    OFF = "off"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    MAX = "max"

    @classmethod
    def parse(cls, value: str | "ReasoningEffort" | None) -> "ReasoningEffort | None":
        """Normalize any user/route value, rejecting unknown budgets loudly."""
        if value is None:
            return None
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).strip().casefold())
        except ValueError as exc:
            raise ValueError(
                "unsupported reasoning effort "
                f"{value!r}; expected one of {list(SUPPORTED_VALUES)}"
            ) from exc

    def as_thinking(self) -> dict[str, str]:
        """Map onto the thinking switch for providers without native effort."""
        return {
            "type": (
                "disabled"
                if self is ReasoningEffort.OFF
                else "enabled"
            )
        }

    def provider_value(self) -> str:
        """Return the wire value for providers with a native effort field."""
        return self.value


# Default per-role mapping from the evolution guide:
#   Supervisor routing = low; SourceAudit/Binary deep analysis = high;
#   Verification = high; Fuzz = medium; Report = low.
def default_effort_for_route(route: str) -> ReasoningEffort:
    """Return the documented default budget for one route name."""
    normalized = str(route).strip().casefold()
    if normalized in {
        "source_analysis",
        "binary_analysis",
        "code_audit",
        "code_deobfuscation",
        "program_restoration",
        "verification",
    }:
        return ReasoningEffort.HIGH
    if normalized == "fuzz":
        return ReasoningEffort.MEDIUM
    if normalized in {"planner", "reviewer", "report", "supervisor"}:
        return ReasoningEffort.LOW
    return ReasoningEffort.LOW


def resolve_effort(
    *,
    explicit: str | ReasoningEffort | None,
    route: str | None = None,
    fallback: ReasoningEffort = ReasoningEffort.OFF,
) -> ReasoningEffort:
    """Resolve the effective budget: explicit value wins, else route default.

    ``route=None`` yields the configured fallback (backward-compatible
    behavior: nothing changes unless a budget is requested).
    """
    if explicit is not None:
        parsed = ReasoningEffort.parse(explicit)
        assert parsed is not None
        return parsed
    if route is not None:
        return default_effort_for_route(route)
    return fallback


__all__ = [
    "ReasoningEffort",
    "SUPPORTED_VALUES",
    "default_effort_for_route",
    "resolve_effort",
]
