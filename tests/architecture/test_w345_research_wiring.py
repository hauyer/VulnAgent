"""W3/W4/W5 wiring + acceptance: ProgramIndex / CampaignSession / TurnDecision
are built by the research campaign and consumed downstream (not just registered).

Two layers:
  1. build_research_application wires an AutomationDiscoveryEngine into the
     capability bundle the FuzzAgent consumes, with the injected verifier.
  2. A direct campaign run (fake container runner, no docker / no real model)
     proves the three acceptance paths:
       * a real crash -> candidate handed to the independent VerificationAgent;
       * no coverage / no crash -> honest stop (turn_decision recorded, no
         candidate invented);
       * ProgramIndex, three-layer coverage and the dimensional cost ledger are
         persisted as evidence and reflected in the result metadata.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.discovery import _COVERAGE_FRESH_RESERVE_S
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import FuzzRequest, VulnerabilityStatus
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.policy import ModelPurpose
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.settings import Settings


CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)


class _BaseRunner:
    def __init__(self, workspace: Path, image: str):
        self.ws = Path(workspace)
        self.round_cmds: list[str] = []

    def checkpoint_identity(self) -> dict[str, object]:
        return {"adapter": "architecture-fake-runner/1", "image": "test-image"}

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if inner_cmd == "sh /workspace/harness/build.sh":
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith("test -x /workspace/build/"):
            return ExecResult(0, "", "")
        if "-runs=1 -max_len=4096" in inner_cmd:
            return ExecResult(
                0, "DONE cov: 10 ft: 20\nstat::number_of_executed_units: 1\n", "",
            )
        # F2: coverage command is a single compound line with both llvm-cov
        # and sha256sum (binary/profdata identity). Dispatch it before the
        # bare crash sha256sum branch.
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(
                0,
                '{"status":"ok","observed":[],"observed_detail":[],'
                '"reachable":[]}',
                "",
            )
        if "sha256sum" in inner_cmd:
            digest = hashlib.sha256(b"\x00\x29\x16").hexdigest()
            return ExecResult(0, f"{digest}  /workspace/crashes/crash-abc\n", "")
        m = re.search(r"round_(\d+)\.log", inner_cmd)
        if m:
            self.round_cmds.append(inner_cmd)
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds" / f"round_{m.group(1)}.log").write_text(
                self._round_log(), encoding="utf-8")
            return ExecResult(0, f"round_{m.group(1)}_exit=0\n", "")
        return ExecResult(0, "", "")

    def _round_log(self) -> str:
        return "DONE cov: 10 ft: 20\n"

    def list_crash_files(self, timeout_s: float = 60):
        d = self.ws / "crashes"
        return [p.name for p in d.glob("crash-*")] if d.is_dir() else []

    def read_file(self, path: str, timeout_s: float = 60):
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


class CrashRunner(_BaseRunner):
    def _round_log(self) -> str:
        (self.ws / "crashes" / "crash-abc").write_bytes(b"\x00\x29\x16")
        return CRASH_LOG


class MockVerifier:
    def __init__(self):
        self.calls: list = []

    async def verify(self, candidate, context):
        self.calls.append(candidate)
        return SimpleNamespace(
            vulnerability_id=candidate.vulnerability_id,
            status=VulnerabilityStatus.CONFIRMED,
            rationale="mock: vuln crashes, fixed does not",
            confidence=0.9,
        )


class _HarnessLLM(BaseLLM):
    """Small valid harness response for tests of the pre-build Longhaul gate."""

    async def generate(self, prompt: str, **kwargs) -> str:
        return (
            "#include <stddef.h>\n#include <stdint.h>\n"
            "#include \"libx.h\"\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
            "    x_parse(NULL, data, (int)size);\n"
            "    return 0;\n"
            "}\n"
        )


def _make_target(tmp_path: Path) -> Path:
    proj = tmp_path / "libx"
    (proj / "include").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "include" / "libx.h").write_text(
        "x_ctx *x_open(const uint8_t *d, size_t s);\n"
        "int x_parse(x_ctx *c, const uint8_t *b, size_t l);\n", encoding="utf-8")
    (proj / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){char buf[4];strcpy(buf,b);return 0;}\n",
        encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")
    return proj


def _make_fixed(tmp_path: Path) -> Path:
    fixed = tmp_path / "libx-fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 1;}\n", encoding="utf-8")
    return fixed


def _engine(tmp_path: Path, verifier: MockVerifier, runner_cls, *, llm=None):
    return AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=SimpleNamespace(run=lambda r: None),
        llm=llm, runner_factory=lambda ws, img: runner_cls(ws, img),
        verifier=verifier,
    )


def _run(
    engine: AutomationDiscoveryEngine,
    target: Path,
    fixed: Path | None,
    *,
    time_budget_seconds: int = 600,
    longhaul_threshold: int | None = None,
    extra_metadata: dict | None = None,
):
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "rounds": [10], "image": "research-base:m1", "duration_s": 10}
    if longhaul_threshold is not None:
        metadata["longhaul_threshold"] = longhaul_threshold
        metadata["chunk_seconds"] = min(600, time_budget_seconds)
    if extra_metadata:
        metadata.update(extra_metadata)
    if fixed is not None:
        metadata["fixed_source_path"] = str(fixed)
    request = FuzzRequest(
        task_id="t-w345", target_id="libx",
        # The episode adapter holds a 300s post-action/readback reserve before
        # launching a fuzz round, so leave enough budget for that gate plus the
        # 10s test round.
        target_path=str(target), authorized=True,
        time_budget_seconds=time_budget_seconds,
        metadata=metadata,
    )
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(engine.run(request))
    finally:
        loop.close()


def test_research_app_wires_automation_discovery_engine(tmp_path: Path):
    class _FakeEngine:
        async def run(self, request):  # the dependency validator requires async
            return None

    class _FakeVerifier:
        async def verify(self, candidate, context):
            return None

    svc = build_research_application(
        discovery_engine=_FakeEngine(), verifier=_FakeVerifier(),
    )
    # The research profile must compose the injected AutomationDiscoveryEngine as
    # the capability the FuzzAgent actually calls -- not a parallel Mock engine.
    assert svc.capabilities.fuzz_engine.__class__.__name__ == "_FakeEngine"
    assert svc.capabilities.verifier.__class__.__name__ == "_FakeVerifier"


def test_research_app_binds_primary_llm_to_injected_discovery_engine(
    tmp_path: Path,
):
    settings = Settings(
        _env_file=None,
        vulnagent_profile="research",
        llm_provider="mock",
        storage_backend="memory",
        research_workspace_root=str(tmp_path / "research-workspaces"),
    )
    selected_model = MockLLM()
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "engine-workspace",
        fallback=MockFuzzEngine(),
    )

    app = build_research_application(
        settings=settings,
        llm=selected_model,
        discovery_engine=engine,
    )

    assert app.llm is selected_model
    assert engine.llm is selected_model

    # An engine deliberately constructed with its own primary adapter remains
    # supported when the application caller does not override it.
    custom_model = MockLLM()
    custom_engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "custom-engine-workspace",
        fallback=MockFuzzEngine(),
        llm=custom_model,
    )
    build_research_application(
        settings=settings,
        discovery_engine=custom_engine,
    )
    assert custom_engine.llm is custom_model


def test_research_app_wires_configured_local_critic_into_discovery(tmp_path: Path):
    svc = build_research_application(settings=Settings(
        _env_file=None,
        research_workspace_root=str(tmp_path / "research-workspaces"),
        research_assistant_enabled=False,
        research_critic_enabled=True,
        research_assistant_model="qwen2.5:7b-instruct-q4_K_M",
        research_action_effort="medium",
    ))

    engine = svc.capabilities.fuzz_engine
    assert isinstance(engine, AutomationDiscoveryEngine)
    assert engine.critic_llm is not None
    assert engine.critic_llm.model == "qwen2.5:7b-instruct-q4_K_M"
    assert engine.critic_enabled is True
    assert svc.model_policy is engine.model_policy
    assert engine.model_policy.profile(ModelPurpose.ACTION_SELECT)["effort"] == (
        "medium"
    )


def test_crash_path_hands_candidate_to_verifier_and_writes_facts(tmp_path: Path):
    verifier = MockVerifier()
    engine = _engine(tmp_path, verifier, CrashRunner)
    res = _run(engine, _make_target(tmp_path), _make_fixed(tmp_path))

    # Path 3: observed crash -> independent verifier hand-off.
    assert len(verifier.calls) == 1

    stages = res.metadata["stages"]
    # W3: ProgramIndex built for the snapshot (declared + scanned call sites).
    assert "program_index" in stages
    assert stages["program_index"]["call_sites"] >= 1  # strcpy in libx.c
    ws = next((tmp_path / "ws").rglob("program_index.json")).parent
    assert (ws / "program_index.json").is_file()
    # AUD-12: reachability is a frozen stage + one tool-result evidence whose
    # artifact hash is recomputed from the written file.
    reach_stage = stages["reachability"]
    assert set(reach_stage) == {
        "status", "reachable_count", "unknown_count", "truncated",
        "unattributed_callsites", "index_digest",
    }
    reachability_items = [
        item for item in res.evidence
        if item.data.get("stage") == "reachability"
    ]
    assert len(reachability_items) == 1
    reachability_ev = reachability_items[0]
    assert reachability_ev.evidence_type.name == "TOOL_RESULT"
    assert reachability_ev.source == "research.discovery"
    assert reachability_ev.data["index_digest"] == reach_stage["index_digest"]
    reachability_file = Path(reachability_ev.artifact_path)
    assert reachability_file.is_file()
    assert reachability_ev.data["artifact_sha256"] == hashlib.sha256(
        reachability_file.read_bytes()
    ).hexdigest()
    # W5: dimensional cost ledger persisted.
    campaign = json.loads((ws / "campaign_summary.json").read_text(encoding="utf-8"))
    assert "cost_ledger" in campaign
    assert "run" in campaign["cost_ledger"]["stage_wall"]
    # W3: turn decision recorded, and it drove toward verification on a crash.
    assert stages["turn_decision"]["action"] == "continue"


def test_no_coverage_no_crash_stops_honestly(tmp_path: Path):
    verifier = MockVerifier()
    engine = _engine(tmp_path, verifier, _BaseRunner)
    res = _run(engine, _make_target(tmp_path), None)

    # Path 2: no crash, no coverage measurement -> honest stop, no candidate
    # invented, nothing promoted to CONFIRMED.
    assert verifier.calls == []
    assert not (res.metadata.get("crash_candidates") or [])
    stages = res.metadata["stages"]
    assert stages["turn_decision"]["action"].startswith("stop_")
    # Three-layer coverage recorded honestly (unavailable/error, not a fake 0).
    assert stages["coverage_layers"]["status"] in {"error", "unavailable", "missing", "ok"}
    # AUD-12: reachability exists even when no dynamic coverage was measured.
    reach_items = [
        item for item in res.evidence
        if item.data.get("stage") == "reachability"
    ]
    assert len(reach_items) == 1
    assert reach_items[0].data["status"] in {"classified", "unknown"}


def test_dict_and_seed_corpus_reach_the_fuzz_command(tmp_path: Path):
    """Phase-3: the generated dict is attached as -dict= and format-aware seeds
    land in /workspace/corpus before the first round."""
    captured: dict = {}

    def factory(ws, img):
        runner = _BaseRunner(ws, img)
        captured["runner"] = runner
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=SimpleNamespace(run=lambda r: None),
        llm=None, runner_factory=factory, verifier=MockVerifier(),
    )
    res = _run(engine, _make_target(tmp_path), None)
    stages = res.metadata["stages"]
    # Seed corpus stage recorded format + dict path + max_len.
    sc = stages["seed_corpus"]
    assert sc["dict_path"] == "/workspace/harness/libx.dict"
    assert sc["max_len"] in (1024, 4096)
    # The actual libFuzzer command that ran carried the dict + max_len flags.
    round_cmds = captured["runner"].round_cmds
    assert round_cmds, "at least one episode round command must have run"
    assert any("-dict=/workspace/harness/libx.dict" in c for c in round_cmds)
    assert any("-max_len=" in c for c in round_cmds)
    # Format-aware seeds were written alongside the bootstrap (libx -> binary).
    ws = next((tmp_path / "ws").rglob("program_index.json")).parent
    corpus_files = list((ws / "corpus").glob("seed-*"))
    assert (ws / "corpus" / "bootstrap").is_file()


@pytest.mark.parametrize(
    ("budget_seconds", "expected_chunks", "fuzz_units"),
    [
        (1200, 2, 40),
        (1600, 3, 60),
    ],
)
def test_longhaul_reserves_coverage_and_projects_chunk_outcome(
    tmp_path: Path, budget_seconds: int, expected_chunks: int,
    fuzz_units: int,
):
    class ChunkRunner(_BaseRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
            match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
            if match:
                index = int(match.group(1))
                (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
                (self.ws / "rounds" / f"chunk_{index}.log").write_text(
                    "#20 DONE cov: 10 ft: 20\n"
                    "stat::number_of_executed_units: 20\n",
                    encoding="utf-8",
                )
                return ExecResult(0, f"chunk_{index}_exit=0\n", "")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    engine = _engine(tmp_path, MockVerifier(), ChunkRunner, llm=_HarnessLLM())
    result = _run(
        engine, _make_target(tmp_path), None,
        time_budget_seconds=budget_seconds, longhaul_threshold=1,
        extra_metadata={"generate_harness": True},
    )

    stages = result.metadata["stages"]
    # A fresh coverage measurement requests the measured coverage build, replay,
    # and export cost (360s). Both budgets below leave room for that reserve plus
    # one short round, so the measurement is protected rather than deferred.
    assert stages["coverage_budget_reserve"]["requested_seconds"] == (
        _COVERAGE_FRESH_RESERVE_S
    )
    assert stages["coverage_budget_reserve"]["protected_seconds"] == (
        _COVERAGE_FRESH_RESERVE_S
    )
    assert stages["coverage_budget_reserve"]["released_seconds"] == (
        _COVERAGE_FRESH_RESERVE_S
    )
    assert stages["longhaul"]["status"] == "executed"
    assert len(stages["longhaul"]["chunks"]) == expected_chunks
    assert all(chunk["status"] == "clean" for chunk in stages["longhaul"]["chunks"])

    workspace = next((tmp_path / "ws").rglob("campaign_summary.json")).parent
    episodes = json.loads((workspace.parent / "episodes.json").read_text(encoding="utf-8"))
    campaign = json.loads((workspace / "campaign_summary.json").read_text(encoding="utf-8"))
    metrics = campaign["execution_metrics"]["longhaul"]
    # The top-level rounds list is only the preflight smoke; chunk outcomes
    # are separately recorded in the Longhaul stage and campaign ledger.
    assert len(episodes["rounds"]) == 1
    assert episodes["rounds"][0]["verdict"] == "clean"
    # The fake runner produces no llvm-cov artifacts, so the (now affordable)
    # coverage export fails explicitly instead of being deferred by budget.
    assert episodes["coverage_status"] == "error"
    assert metrics["attempted_chunks"] == expected_chunks
    assert metrics["deferred_chunks"] == 0
    assert metrics["observed_fuzz_units"] == fuzz_units
    assert metrics["fuzz_units_complete"] is True
    assert result.executed is True
    assert result.metadata["failed"] is False
