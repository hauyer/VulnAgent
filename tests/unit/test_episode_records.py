"""P0 combination test: every action block immediately seals its own immutable
EpisodeRecord, and the crash candidate universe is the append-only union of ALL
records -- probe/fuzz/REJECTED-improvement crashes previously vanished because
only ep1 + the ACCEPTED ep2 ever fed clustering, and early ep1 logs were
re-read from the then-active rounds/ dir which a later block had overwritten.

Drives the REAL AutomationDiscoveryEngine closed loop with faked runner/LLM.
No docker / no network / no real model.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest, VulnerabilityStatus
from vulnagent.fuzz.mock import MockFuzzEngine

from tests.unit.test_discovery_closed_loop import FakeLLM, _make_target
from tests.unit.test_r2_improvement_isolation import coverage_blob_for_command


@pytest.fixture(autouse=True)
def _offline_osv_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep discovery tests on a deterministic local upstream-audit port."""
    from vulnagent.automation import discovery as discovery_module

    monkeypatch.setattr(discovery_module, "_osv_http_post", lambda *_args: "{}")


CRASH_LOG_TMPL = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000{addr}\n"
    "#0 0x41b2c{addr} in fault_fn_{tag} /workspace/src/libx.c:{line}:13\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow libx.c:{line}:13\n"
    "DONE cov: 10 ft: {ft} exec/s: 205\n"
)


class ScriptedRunner:
    """Every round call writes a scripted log + crash input.

    ``calls`` is a list of (crash_tag|None, ft) entries, in the order round
    blocks actually execute (ep1 first, then whatever the turn loop picks).
    The runner never has to know which action a block belongs to.
    """

    def __init__(self, ws: Path, calls: list[tuple[str | None, int]]) -> None:
        self.ws = Path(ws)
        self.calls = list(calls)
        self.idx = -1

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        if inner_cmd.startswith("sh /workspace/harness/build.sh"):
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith("sh /workspace/harness/build_cov.sh"):
            return ExecResult(0, "BUILD_OK\n", "")
        if "-runs=1" in inner_cmd:
            return ExecResult(
                0,
                "stat::number_of_executed_units: 1\nDone 1 runs in 0 second(s)\n",
                "",
            )
        # NOTE: the libFuzzer round command itself contains ``test -x`` and
        # ``sha256sum`` substrings -- dispatch the round log writer FIRST.
        m = re.search(r"round_(\d+)", inner_cmd)
        if m:
            self.idx += 1
            tag, ft = self.calls[self.idx]
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            if tag is not None:
                name = f"crash-{tag}"
                (self.ws / "crashes" / name).write_bytes(tag.encode() * 8)
                # distinct file:line per tag so the LCS fingerprints differ
                line = 42 + self.idx
                log = CRASH_LOG_TMPL.format(addr=hex(self.idx + 1)[2:], tag=tag,
                                            line=line, ft=ft)
            else:
                log = f"DONE cov: 10 ft: {ft} exec/s: 205\n" \
                      f"stat::number_of_executed_units: 100\n"
            (self.ws / "rounds" / f"round_{m.group(1)}.log").write_text(
                log, encoding="utf-8")
            return ExecResult(0, f"round_{m.group(1)}_exit=0\n", "")
        if "test -" in inner_cmd:
            return ExecResult(0, "", "")
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            target_observed = (
                self.idx > 0
                and self.calls[self.idx][1] > self.calls[0][1]
            )
            return ExecResult(0, coverage_blob_for_command(
                inner_cmd, target_observed=target_observed,
            ), "")
        if "sha256sum" in inner_cmd:
            import hashlib
            m = re.search(r"sha256sum\s+([A-Za-z0-9_.-]+)", inner_cmd)
            if m:
                p = self.ws / "crashes" / m.group(1)
                if p.is_file():
                    digest = hashlib.sha256(p.read_bytes()).hexdigest()
                    return ExecResult(0, f"{digest}  {m.group(1)}\n", "")
            return ExecResult(0, "ab12cd34  x\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60):
        d = self.ws / "crashes"
        return sorted(p.name for p in d.glob("crash-*")) if d.is_dir() else []

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


class MockVerifier:
    def __init__(self):
        self.calls: list = []

    async def verify(self, candidate, context):
        self.calls.append(candidate)
        return SimpleNamespace(
            vulnerability_id=candidate.vulnerability_id,
            status=VulnerabilityStatus.CONFIRMED,
            rationale="mock", confidence=0.9,
        )


def _run(tmp_path: Path, calls: list[tuple[str | None, int]],
         research_turns: int = 3):
    fixed = tmp_path / "fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(
        "int x_parse(void*c,const void*b,int l){return 1;}\n", encoding="utf-8")
    runner = ScriptedRunner(tmp_path / "runner-ws", calls)
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=lambda ws, img: ScriptedRunner(ws, calls), verifier=MockVerifier(),
    )
    target = _make_target(tmp_path)
    (target / "src" / "libx.c").write_text(
        "#include <string.h>\n"
        "int x_parse(void *c,const void *b,int l){memcpy(c,b,(size_t)l);return 0;}\n"
        "void *x_open(const void *b,size_t n){void *c=0;memcpy(c,b,n);return c;}\n",
        encoding="utf-8",
    )
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 5000,
                "longhaul_threshold": 99999,
                "research_turns": research_turns,
                "fixed_source_path": str(fixed)}
    request = FuzzRequest(task_id="t-ep", target_id="libx",
                          target_path=str(target), authorized=True,
                          time_budget_seconds=5000, metadata=metadata)
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(engine.run(request))
    finally:
        loop.close()
    run_id = res.metadata["run_id"]
    return res, tmp_path / "ws" / run_id / "workspace", engine.verifier


def test_initial_and_accepted_improvement_both_crashes_reach_verifier(tmp_path):
    # ep1 crashes (tag ep1); the forced improvement block ALSO crashes with a
    # distinct frame and grows ft (300 > 20) -> accepted.  Pre-fix both were
    # already in the universe; the assertions here pin the new sealed-record
    # layout: two EpisodeRecords, two sealed round logs, two verifier inputs.
    res, ws, verifier = _run(tmp_path, calls=[
        ("ep1", 20),     # ep1: crash on fault_fn_ep1
        ("imp", 300),    # accepted improvement block: crash on fault_fn_imp
    ])
    assert len(verifier.calls) == 2, f"expected 2 verifier inputs, got {len(verifier.calls)}"
    rec_dirs = sorted(p for p in (ws / "episodes").iterdir() if p.is_dir())
    assert len(rec_dirs) == 2, f"expected 2 sealed episode records, got {len(rec_dirs)}"
    # repeated round_0.log names must NOT have overwritten each other: the two
    # sealed logs carry DIFFERENT crash frames (order-independent: episode ids
    # are random hex).
    logs = [
        (p / "rounds" / "round_0.log").read_text(encoding="utf-8")
        for p in rec_dirs
    ]
    assert any("fault_fn_ep1" in t for t in logs)
    assert any("fault_fn_imp" in t for t in logs)
    assert logs[0] != logs[1]


def test_rejected_improvement_crash_enters_candidate_universe(tmp_path):
    # ep1 and the paired baseline are clean; the rejected improvement candidate
    # crashes on a fresh frame. Its sealed record must still reach verification.
    res, ws, verifier = _run(tmp_path, calls=[
        (None, 20),
        (None, 20),
        ("late0", 20),
    ], research_turns=4)
    clustering = res.metadata["stages"]["crash_clustering"]
    assert clustering["episode_records"] >= 2, clustering
    # The rejected pair's crash must become a verifier input.
    assert len(verifier.calls) >= 1, (
        "rejected improvement crash never reached the independent verifier: "
        f"clustering={clustering}, descriptors="
        f"{[d['metadata'].get('root_cause_key') for d in res.metadata['crash_candidates']]}"
    )
    rec_dirs = sorted(p for p in (ws / "episodes").iterdir() if p.is_dir())
    logs = {}
    for p in rec_dirs:
        lp = p / "rounds" / "round_0.log"
        if lp.is_file():
            logs[p.name] = lp.read_text(encoding="utf-8")
    assert len(logs) == len(rec_dirs), "a sealed round log was overwritten across blocks"
    # at least one sealed log carries a later-block frame.
    assert any("fault_fn_late0" in t for t in logs.values())
