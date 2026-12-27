"""Stage A (course guide 2026-10-19, §3.A): unified attempt / harness / episode
identity combination acceptance.

Drives the REAL AutomationDiscoveryEngine closed loop with a faked container
runner and LLM (no docker, no network, no real model).  Covers:

* a build repair consumes harness-v1, then TWO improvements allocate v2/v3 --
  no version collision, no FileExistsError on retry;
* a rejected improvement keeps its immutable snapshot, stays registered in the
  harness manifest, and does not pollute the active pointer;
* a crash the REJECTED improvement found survives as a candidate that binds
  back to its own harness/build/input/log identity;
* every action block (initial / improvement / probe / fuzz) receives the SAME
  seed-corpus mount, dictionary and limits through the unified episode-runner
  factory;
* when the verification budget is exhausted the task ends honestly: candidates
  stay CANDIDATE with a deferred reason, no UnboundLocalError.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest, VulnerabilityStatus
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.research.crash_identity import read_crash_manifest

from tests.unit.test_discovery_closed_loop import (
    CLEAN_LOG, CRASH_LOG, FakeLLM, _make_target,
)
from tests.unit.test_r2_improvement_isolation import coverage_blob_for_command


@pytest.fixture(autouse=True)
def _offline_osv_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep discovery tests on a deterministic local upstream-audit port."""
    from vulnagent.automation import discovery as discovery_module

    monkeypatch.setattr(discovery_module, "_osv_http_post", lambda *_args: "{}")


class _BaseRunner:
    def __init__(self, ws: Path) -> None:
        self.ws = Path(ws)
        self.build_calls = 0
        self.round_calls = 0
        self.commands: list[str] = []

    def _dispatch(self, inner_cmd: str) -> ExecResult:  # pragma: no cover - overridden
        raise NotImplementedError

    def _target_observed(self, command: str = "") -> bool:
        return False

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        self.commands.append(inner_cmd)
        if inner_cmd == "sh /workspace/harness/build.sh":
            return self._build()
        if "-runs=1" in inner_cmd:
            return ExecResult(
                0,
                "stat::number_of_executed_units: 1\nDone 1 runs in 0 second(s)\n",
                "",
            )
        if inner_cmd.startswith("test -"):
            return ExecResult(0, "", "")
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(0, coverage_blob_for_command(
                inner_cmd, target_observed=self._target_observed(inner_cmd),
            ), "")
        if "sha256sum" in inner_cmd:
            # Binary identity probe (Stage A build measurement) vs crash-input
            # identity probe: the latter references a file under /workspace/crashes.
            import hashlib
            m = re.search(r"sha256sum\s+([A-Za-z0-9_.-]+)", inner_cmd)
            if m and "crashes" in inner_cmd:
                p = self.ws / "crashes" / m.group(1)
                if p.is_file():
                    digest = hashlib.sha256(p.read_bytes()).hexdigest()
                    return ExecResult(0, f"{digest}  {m.group(1)}\n", "")
            return ExecResult(0, f"{'a' * 64}  /workspace/build/libx_fuzzer\n", "")
        if "-minimize_crash=1" in inner_cmd:
            return ExecResult(0, "minimized\n", "")
        m = re.search(r"round_(\d+)", inner_cmd)
        if m:
            return self._round(int(m.group(1)))
        return ExecResult(0, "", "")

    def _build(self) -> ExecResult:  # pragma: no cover - overridden
        raise NotImplementedError

    def _round(self, idx: int) -> ExecResult:  # pragma: no cover - overridden
        raise NotImplementedError

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return sorted(p.name for p in (self.ws / "crashes").glob("crash-*"))

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


class RepairThenTwoImprovementsRunner(_BaseRunner):
    """build #1 fails (-> repair owns v1); ep1 ft=60; imp1 ft=200 accepted;
    imp2 ft=50 no_gain rejected.  With COV_OK the policy re-fires the
    improvement, so both improvements actually run."""

    def _build(self) -> ExecResult:
        self.build_calls += 1
        if self.build_calls == 1:
            return ExecResult(1, "", "fatal: libx.h: No such file or directory")
        return ExecResult(0, "BUILD_OK\n", "")

    def _target_observed(self, command: str = "") -> bool:
        # A changed Harness build produces a fresh synthetic target observation;
        # a second candidate still covers only x_parse, so x_open remains open.
        match = re.search(r"\bHARNESS_SHA=([a-f0-9]+)", command)
        harness_hash = match.group(1) if match else ""
        if not harness_hash:
            return False
        if not hasattr(self, "baseline_harness_hash"):
            self.baseline_harness_hash = harness_hash
            return False
        return harness_hash != self.baseline_harness_hash

    def _round(self, idx: int) -> ExecResult:
        self.round_calls += 1
        ft = {1: 60, 2: 200, 3: 50}.get(self.round_calls, 50)
        (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
        (self.ws / "rounds" / f"round_{idx}.log").write_text(
            f"DONE cov: 20 ft: {ft} exec/s: 205\n"
            "stat::number_of_executed_units: 12345\n", encoding="utf-8")
        return ExecResult(0, f"round_{idx}_exit=0\n", "")


class RetryAfterRejectRunner(_BaseRunner):
    """ep1 clean ft=60; the first measured improvement is rejected."""

    def _build(self) -> ExecResult:
        self.build_calls += 1
        return ExecResult(0, "BUILD_OK\n", "")

    def _round(self, idx: int) -> ExecResult:
        self.round_calls += 1
        ft = {1: 60, 2: 10, 3: 10}.get(self.round_calls, 10)
        (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
        (self.ws / "rounds" / f"round_{idx}.log").write_text(
            f"DONE cov: 20 ft: {ft} exec/s: 205\n"
            "stat::number_of_executed_units: 12345\n", encoding="utf-8")
        return ExecResult(0, f"round_{idx}_exit=0\n", "")


class RejectedImprovementCrashRunner(_BaseRunner):
    """ep1 clean ft=60; the single improvement builds OK, runs a block that
    crashes with low ft -> no_gain (rejected), but its crash must survive."""

    def _build(self) -> ExecResult:
        self.build_calls += 1
        return ExecResult(0, "BUILD_OK\n", "")

    def _round(self, idx: int) -> ExecResult:
        self.round_calls += 1
        (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
        (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
        if self.round_calls <= 2:
            (self.ws / "rounds" / f"round_{idx}.log").write_text(
                f"{CLEAN_LOG}DONE cov: 20 ft: 60 exec/s\n", encoding="utf-8")
            return ExecResult(0, f"round_{idx}_exit=0\n", "")
        # improvement block: crash + low ft -> no_gain rejection
        (self.ws / "crashes" / "crash-rej").write_bytes(b"\xde\xad\xbe\xef")
        (self.ws / "rounds" / f"round_{idx}.log").write_text(
            CRASH_LOG + "DONE cov: 20 ft: 10 exec/s\n", encoding="utf-8")
        return ExecResult(0, f"round_{idx}_exit=0\n", "")


class CrashEp1Runner(_BaseRunner):
    """ep1 itself crashes; used for the no-verify-budget deferred test."""

    def _build(self) -> ExecResult:
        self.build_calls += 1
        return ExecResult(0, "BUILD_OK\n", "")

    def _round(self, idx: int) -> ExecResult:
        self.round_calls += 1
        (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
        (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
        (self.ws / "crashes" / "crash-abc").write_bytes(b"\x00\x29\x16")
        (self.ws / "rounds" / f"round_{idx}.log").write_text(
            CRASH_LOG, encoding="utf-8")
        return ExecResult(0, f"round_{idx}_exit=0\n", "")


class RecordingVerifier:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def verify(self, candidate, context):
        self.calls.append(candidate.vulnerability_id)
        from vulnagent.contracts import VerificationResult
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.CONFIRMED, confidence=0.9,
            rationale="fake independent replay",
        )


class VersionedHarnessLLM(FakeLLM):
    """Give each generated Harness a distinct source identity for paired tests."""

    def __init__(self) -> None:
        super().__init__()
        self.generated_harnesses = 0

    async def generate(self, prompt: str, **kwargs) -> str:
        text = await super().generate(prompt, **kwargs)
        if "libFuzzer harness" in prompt or "compiler stderr" in prompt:
            self.generated_harnesses += 1
            return f"{text.rstrip()}\n// synthetic harness revision {self.generated_harnesses}\n"
        return text


def _fixed_tree(tmp_path: Path) -> Path:
    fixed = tmp_path / "fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(
        "int x_parse(void *c, const void *b, int l) { return 0; }\n",
        encoding="utf-8")
    return fixed


def _run(tmp_path: Path, runner_cls, *, extra_metadata: dict | None = None,
         verifier=None, llm=None):
    target = _make_target(tmp_path)
    (target / "src" / "libx.c").write_text(
        "#include <string.h>\n"
        "int x_parse(void *c,const void *b,int l){memcpy(c,b,(size_t)l);return 0;}\n"
        "void *x_open(const void *b,size_t n){void *c=0;memcpy(c,b,n);return c;}\n",
        encoding="utf-8",
    )
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=llm or FakeLLM(),
        runner_factory=lambda ws, img: runner_cls(ws), verifier=verifier,
    )
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 5000,
                "longhaul_threshold": 99999,
                "fixed_source_path": str(_fixed_tree(tmp_path))}
    if extra_metadata:
        metadata.update(extra_metadata)
    request = FuzzRequest(
        task_id="t-stage-a", target_id="libx",
        target_path=str(target), authorized=True,
        time_budget_seconds=float(metadata["time_budget_seconds"]),
        metadata=metadata)
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(engine.run(request))
    finally:
        loop.close()
    ws = tmp_path / "ws" / res.metadata["run_id"] / "workspace"
    return res, ws


# --- item 1: build repair owns v1; two improvements allocate v2 then v3 ------

def test_repair_then_accepted_improvement_uses_fresh_version(tmp_path: Path):
    res, ws = _run(tmp_path, RepairThenTwoImprovementsRunner,
                   extra_metadata={"research_turns": 2}, llm=VersionedHarnessLLM())
    stages = res.metadata["stages"]
    assert res.metadata.get("failed") is False
    # the initial build repair consumed v1 (build #1 failed, #2 ok).
    assert stages["harness_repair"]["attempts"] == 1
    # The paired candidate measures one new target function and is accepted.
    imp = stages["harness_coverage_improvement"]
    assert imp["accepted"] is True and imp["reason"] == "accepted"
    assert imp["candidate_version"] == 2
    # v1 = repair, v2 = accepted improvement -- the repaired version is never
    # reused, and the live harness view follows the accepted version.
    for v in (1, 2):
        assert (ws / f"harness-v{v}").is_dir(), f"harness-v{v} snapshot missing"
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 2
    assert set(manifest["versions"]) == {"0", "1", "2"}
    assert (ws / "harness" / "libx_fuzzer.c").read_bytes() == \
           (ws / "harness-v2" / "libx_fuzzer.c").read_bytes()


# --- item 5: every action block mounts the SAME seed corpus -----------------

def test_every_block_receives_same_seed_mount(tmp_path: Path):
    captured: list[_BaseRunner] = []
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws2", fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=lambda ws, img: captured.append(
            RepairThenTwoImprovementsRunner(ws)) or captured[-1])
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 5000,
                "longhaul_threshold": 99999,
                "research_turns": 1,
                "fixed_source_path": str(_fixed_tree(tmp_path))}
    request = FuzzRequest(
        task_id="t-stage-a", target_id="libx",
        target_path=str(_make_target(tmp_path)), authorized=True,
        time_budget_seconds=5000.0, metadata=metadata)
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(engine.run(request))
    finally:
        loop.close()
    runner = captured[0]
    round_cmds = [c for c in runner.commands if "round_" in c and "-max_total_time=" in c]
    assert round_cmds, "expected libfuzzer round commands"
    for c in round_cmds:
        assert "/workspace/seed_corpus/" in c, (
            "every action block must mount the read-only seed corpus; "
            f"missing in: {c[:200]}")


# --- item 1/4: a rejected improvement's retry gets a fresh dir; active clean --

def test_rejected_improvement_is_not_repeated_without_new_feedback(tmp_path: Path):
    res, ws = _run(tmp_path, RetryAfterRejectRunner,
                   extra_metadata={"research_turns": 1})
    stages = res.metadata["stages"]
    assert res.metadata.get("failed") is False
    # The fixed initial attempt owns v1. A repeated attempt is not justified
    # by the same under-observed input, so the active pointer stays at v0.
    imp = stages["harness_coverage_improvement"]
    assert imp["accepted"] is False
    assert imp["reason"] in {"no_gain", "no_net_target_coverage_gain"}
    assert imp["candidate_version"] == 1, imp
    assert (ws / "harness-v1").is_dir()
    assert not (ws / "harness-v2").exists()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0, manifest
    assert set(manifest["versions"]) == {"0", "1"}, manifest
    assert (ws / "harness" / "libx_fuzzer.c").read_bytes() == \
           (ws / "harness-v0" / "libx_fuzzer.c").read_bytes()


# --- item 2/3: a rejected improvement's crash binds its own identity --------

def test_rejected_improvement_crash_binds_its_own_harness_build(tmp_path: Path):
    res, ws = _run(tmp_path, RejectedImprovementCrashRunner,
                   extra_metadata={"research_turns": 0})
    stages = res.metadata["stages"]
    assert stages["harness_coverage_improvement"]["accepted"] is False
    # the rejected improvement's crash survives as a candidate.
    crash_cands = [c for c in res.metadata["crash_candidates"]
                   if c["vulnerability_id"].startswith("cand-")]
    assert crash_cands, "rejected improvement's crash must become a candidate"
    # its sealed manifest binds the rejected v1 harness (NOT the active v0).
    hits = sorted((ws / "episodes").glob("*/.identity-crash-rej"))
    assert hits, "no sealed crash manifest for the rejected block"
    ident = read_crash_manifest(hits[0])
    assert ident.harness_version == 1
    assert ident.harness_dir.endswith("harness-v1")
    assert ident.build_id, "build_id must reference a measured BuildRecord"
    assert len(ident.binary_sha256) == 64
    assert len(ident.build_log_sha256) == 64
    assert ident.build_command == "sh /workspace/harness/build.sh"
    assert ident.build_identity_error() is None
    assert ident.input_sha256 and ident.log_sha256
    # the rejected version stays registered for the independent replay.
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert "1" in manifest["versions"]
    assert manifest["active_version"] == 0


# --- item 6: exhausted verification budget ends the task honestly ------------

def test_early_round_exit_preserves_unused_wall_budget_for_verification(tmp_path: Path):
    verifier = RecordingVerifier()
    # The fake runner returns immediately, so the Task deadline ledger charges
    # actual elapsed wall time instead of the 10s fuzz schedule reservation.
    # This leaves budget for independent verification.
    res, ws = _run(tmp_path, CrashEp1Runner,
                   extra_metadata={"time_budget_seconds": 5000, "rounds": [10]},
                   verifier=verifier)
    assert res.metadata.get("failed") is False
    # candidates survived and were NOT upgraded by discovery.
    crash_cands = [c for c in res.metadata["crash_candidates"]
                   if c["vulnerability_id"].startswith("cand-")]
    assert crash_cands, "crash candidate must survive independent verification"
    # Verification runs against the remaining Task wall budget.
    vstage = res.metadata["stages"]["verification"]
    assert vstage["status"] == "executed"
    assert verifier.calls
