"""R3 / P0-C gap-1: the no-model / template-degraded path must run the SAME
harness legality gate as the LLM path, and record a STRUCTURED smoke result
(real exit code, executed-unit count, and an explicit reason when smoke cannot
run) -- never silently leave SMOKE_UNKNOWN.
"""
from __future__ import annotations

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.fuzz.mock import MockFuzzEngine

from tests.unit.test_discovery_closed_loop import (
    FakeLLM, FakeRunner, _engine, _make_target, _run,
)


def test_template_path_runs_structured_pre_episode_smoke_gate(tmp_path):
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    # llm=None -> the no-model / template-degraded path (build inside episodes).
    engine = _engine(tmp_path, None, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    assert res.executed is True
    stages = res.metadata["stages"]
    hv = stages.get("harness_validity")
    assert hv is not None, "no-model path must record a harness_validity gate"
    assert hv["gate_path"] == "pre_episode"
    # The REAL smoke exit code is recorded (FakeRunner returns rc=0), not a
    # hard-coded guess, and the state is a classified label (never fabricated ok).
    assert hv["smoke_exit_code"] == 0
    assert "smoke" in hv and hv["smoke"] in (
        "smoke_ok", "harness_crash_on_seed", "smoke_unknown")
    # The structured unknown reason field exists (empty when smoke ran).
    if hv["smoke"] == "smoke_unknown":
        assert hv.get("smoke_unavailable_reason")
    # Blocking diagnostics slot is present for the no-model path too.
    assert "blocking_harness_diagnostics" in hv


def test_no_model_candidate_carries_harness_validity_in_replay_context(tmp_path):
    fixed = tmp_path / "fixed-src"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 1;}\n", encoding="utf-8")
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, None, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path),
               extra_metadata={"fixed_source_path": str(fixed)})
    cands = res.metadata["crash_candidates"]
    assert cands
    ctx = cands[-1]["metadata"].get("replay_context") or {}
    # The formal verifier receives the discovery-side harness validity +
    # attribution; unknown is NOT defaulted to True.
    assert "harness_validity" in ctx
    assert "w1_attribution" in ctx
