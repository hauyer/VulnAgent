"""AUD-12 T5.1: research tools are gated by ``research_tools``, not experiments."""

from __future__ import annotations

from vulnagent.bootstrap import build_mock_capabilities, build_tool_registry

TRANSCENDENCE_TOOL = "analysis.taint_track"
RESEARCH_TOOL = "research.reachability_classify"


def _names(*, research_tools: bool, experimental_tools: bool) -> set[str]:
    registry = build_tool_registry(
        build_mock_capabilities(),
        research_tools=research_tools,
        experimental_tools=experimental_tools,
    )
    return set(registry.names())


def test_research_profile_exposes_research_but_not_transcendence_tools() -> None:
    names = _names(research_tools=True, experimental_tools=False)
    assert RESEARCH_TOOL in names
    assert TRANSCENDENCE_TOOL not in names
    assert "research.entrypoint_coverage" not in names


def test_experimental_profile_exposes_both_bundles() -> None:
    names = _names(research_tools=True, experimental_tools=True)
    assert RESEARCH_TOOL in names
    assert TRANSCENDENCE_TOOL in names


def test_legacy_experimental_default_keeps_research_tools_visible() -> None:
    """``build_tool_registry`` without ``research_tools`` keeps old behaviour."""
    registry = build_tool_registry(build_mock_capabilities())
    assert RESEARCH_TOOL in set(registry.names())
