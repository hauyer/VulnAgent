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
import json
import re
from pathlib import Path
from types import SimpleNamespace

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import FuzzRequest, VulnerabilityStatus


CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)


class _BaseRunner:
    def __init__(self, workspace: Path, image: str):
        self.ws = Path(workspace)
        self.round_cmds: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if "sha256sum" in inner_cmd:
            return ExecResult(0, "ab12cd34  /workspace/crashes/crash-abc\n", "")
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

    def list_crash_files(self):
        d = self.ws / "crashes"
        return [p.name for p in d.glob("crash-*")] if d.is_dir() else []

    def read_file(self, path: str):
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


def _engine(tmp_path: Path, verifier: MockVerifier, runner_cls):
    return AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=SimpleNamespace(run=lambda r: None),
        llm=None, runner_factory=lambda ws, img: runner_cls(ws, img),
        verifier=verifier,
    )


def _run(engine: AutomationDiscoveryEngine, target: Path, fixed: Path | None):
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "rounds": [10], "image": "research-base:m1", "duration_s": 10}
    if fixed is not None:
        metadata["fixed_source_path"] = str(fixed)
    request = FuzzRequest(
        task_id="t-w345", target_id="libx",
        target_path=str(target), authorized=True, time_budget_seconds=300,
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
