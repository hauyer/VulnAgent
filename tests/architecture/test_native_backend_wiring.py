"""T10: explicit native profile routing with no automatic Docker fallback."""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from vulnagent import bootstrap
from vulnagent.agent_runtime import AgentRoute, Supervisor
from vulnagent.agent_runtime.state import initial_runtime_state
from vulnagent.contracts import (
    ANALYSIS_MODE_KEY,
    ANALYSIS_MODE_NATIVE_FUZZ,
    ANALYSIS_MODE_RESEARCH,
    AnalysisContext,
    Target,
    TargetType,
    Task,
)
from vulnagent.sandbox.native_toolchain import NativeToolchainUnavailable
from vulnagent.settings import Settings


def _task(mode: str) -> Task:
    return Task(
        task_id="task-native",
        target=Target(
            target_id="target-native",
            path="fixture",
            target_type=TargetType.PROJECT,
            metadata={ANALYSIS_MODE_KEY: mode},
        ),
    )


def _context(task: Task) -> AnalysisContext:
    return AnalysisContext(task=task)


def _state(current: str | None, history: list[str] | None = None) -> dict:
    state = initial_runtime_state("task-native")
    state["current_agent"] = current
    state["route_history"] = history if history is not None else (
        [current] if current else []
    )
    return state


def test_supported_profiles_include_native():
    assert "native" in bootstrap.SUPPORTED_PROFILES
    assert bootstrap.SUPPORTED_PROFILES == {
        "mock", "v03-source", "research", "native",
    }


def test_profile_dispatch_keeps_existing_profiles(monkeypatch):
    monkeypatch.setattr(
        bootstrap, "build_mock_application", lambda settings: "mock"
    )
    monkeypatch.setattr(
        bootstrap, "build_v03_source_application", lambda settings: "v03"
    )
    monkeypatch.setattr(
        bootstrap, "build_research_application", lambda settings: "research"
    )
    monkeypatch.setattr(
        bootstrap, "build_native_application", lambda settings: "native"
    )

    for name, expected in (
        ("mock", "mock"),
        ("v03-source", "v03"),
        ("research", "research"),
        ("native", "native"),
    ):
        settings = SimpleNamespace(vulnagent_profile=name)
        assert bootstrap.build_profile_application(settings) == expected


def test_native_assembly_uses_campaign_engine_and_real_probe():
    source = inspect.getsource(bootstrap.build_native_application)
    assert "probe_native_toolchain(" in source
    assert "NativeCampaignEngine(" in source
    assert "NATIVE_PROFILE" in source
    # Fail closed: no fallback from native to another backend.
    assert "except" not in source
    assert "build_research_application" not in source
    assert "ControlledFuzzEngine(" not in source


def test_native_assembly_refuses_before_constructing(monkeypatch):
    def refuse(settings):
        raise NativeToolchainUnavailable(
            "asan_not_effective",
            "probe never fired",
            "install the pinned LLVM ASan runtime",
        )

    monkeypatch.setattr(bootstrap, "probe_native_toolchain", refuse)
    monkeypatch.setattr(
        bootstrap,
        "NativeCampaignEngine",
        lambda *a, **k: pytest.fail("engine must not be constructed"),
    )
    with pytest.raises(NativeToolchainUnavailable) as raised:
        bootstrap.build_native_application(settings=Settings())
    assert raised.value.code == "asan_not_effective"


def test_supervisor_native_mode_routes_fuzz_then_report():
    supervisor = Supervisor(
        available_routes={
            AgentRoute.PLANNER.value,
            AgentRoute.FUZZ.value,
            AgentRoute.VERIFICATION.value,
            AgentRoute.REPORT.value,
        },
    )
    task = _task(ANALYSIS_MODE_NATIVE_FUZZ)
    context = _context(task)

    assert supervisor.decide(task, context, _state(None)).route is AgentRoute.PLANNER
    assert supervisor.decide(task, context, _state("planner")).route is AgentRoute.FUZZ
    assert supervisor.decide(
        task,
        context,
        _state("verification", ["planner", "fuzz", "verification"]),
    ).route is AgentRoute.REPORT


def test_native_and_research_modes_cannot_be_combined():
    task = Task(
        task_id="task-native",
        target=Target(
            target_id="target-native",
            path="fixture",
            target_type=TargetType.PROJECT,
            metadata={
                ANALYSIS_MODE_KEY: [ANALYSIS_MODE_NATIVE_FUZZ, ANALYSIS_MODE_RESEARCH]
            },
        ),
    )
    decision = Supervisor().decide(
        task, _context(task), _state("planner")
    )
    assert decision.route is AgentRoute.REPORT
    assert "multiple analysis modes" in decision.reason


def test_research_routing_is_unchanged():
    supervisor = Supervisor(
        available_routes={
            AgentRoute.PLANNER.value,
            AgentRoute.FUZZ.value,
            AgentRoute.VERIFICATION.value,
            AgentRoute.REVIEWER.value,
            AgentRoute.REPORT.value,
        },
    )
    task = _task(ANALYSIS_MODE_RESEARCH)
    decision = supervisor.decide(task, _context(task), _state("planner"))
    assert decision.route is AgentRoute.FUZZ
    assert "research" in decision.reason


def test_cli_native_preflight_refuses_with_exit_two(monkeypatch):
    from vulnagent.automation import cli

    def refuse(settings):
        raise NativeToolchainUnavailable(
            "clang_missing", "missing clang", "install LLVM 23.1.2",
        )

    monkeypatch.setattr(cli, "probe_native_toolchain", refuse)
    assert cli._run_native_preflight() == 2


def test_api_native_preflight_returns_structured_503(monkeypatch):
    from vulnagent.api import app as app_module

    def refuse(settings):
        raise NativeToolchainUnavailable(
            "asan_runtime_missing", "missing DLL", "restore the ASan runtime",
        )

    monkeypatch.setattr(app_module, "build_profile_application", refuse)
    application = app_module.create_app(
        settings=Settings(vulnagent_profile="native"),
        services=None,
    )
    assert application.state.services is None
    assert application.state.native_preflight_error == {
        "code": "asan_runtime_missing",
        "message": "missing DLL",
        "repair": "restore the ASan runtime",
        "profile": "native",
    }
