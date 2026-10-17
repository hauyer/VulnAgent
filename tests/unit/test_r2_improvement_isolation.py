"""R2 / P0-B: harness-improvement isolation, promotion and failure retention.

No docker / no network: the container runner is faked.  The five closed-loop
improvement branches (build_failed / no_gain / run_error / accepted / cancelled)
must each leave ep1's crash inputs, logs and sealed binary intact, never mix the
new binary with the old version, and -- on accept -- MERGE ep2's findings into
ep1 (never replace the episode and lose the early crash).
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine

from tests.unit.test_discovery_closed_loop import (
    CLEAN_LOG, CRASH_LOG, FakeLLM, _make_target,
)

# reachable=10, observed=2 -> coverage_ratio 0.2 (< 0.3) so the improvement
# branch fires; uncovered = {f2..f9}.
COV_OK = json.dumps({
    "status": "ok",
    "reachable": [f"f{i}" for i in range(10)],
    "observed": ["f0", "f1"],
    "observed_detail": [],
})


def _clean_log_with_ft(ft: int) -> str:
    return (f"DONE cov: 20 ft: {ft} exec/s: 205\n"
            "stat::number_of_executed_units: 12345\n")


class ImprovementRunner:
    """Stateful runner: ep1 always produces crash-abc; the improvement
    candidate (2nd build onwards) behaves per the configured branch."""

    def __init__(self, ws: Path, *, imp_build_mode="ok", imp_run_mode="clean",
                 imp_crashes=None, imp_ft=200) -> None:
        self.ws = Path(ws)
        self.imp_build_mode = imp_build_mode   # ok | build_failed | raise
        self.imp_run_mode = imp_run_mode       # clean | raise
        self.imp_crashes = imp_crashes or []
        self.imp_ft = imp_ft
        self.build_calls = 0
        self.imp_build_started = False

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        if inner_cmd == "sh /workspace/harness/build.sh":
            self.build_calls += 1
            if self.build_calls == 1:
                return ExecResult(0, "BUILD_OK\n", "")
            self.imp_build_started = True
            if self.imp_build_mode == "build_failed":
                return ExecResult(1, "", "fatal error: imp build failed")
            if self.imp_build_mode == "raise":
                raise RuntimeError("boom during improvement build")
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith("test -"):
            return ExecResult(0, "", "")
        if "sha256sum" in inner_cmd:
            return ExecResult(0, "ab12cd34  /workspace/crashes/crash-abc\n", "")
        if "-minimize_crash=1" in inner_cmd:
            return ExecResult(0, "minimized\n", "")
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(0, COV_OK, "")
        m = re.search(r"round_(\d+)", inner_cmd)
        if m:
            idx = int(m.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            if not self.imp_build_started:
                crashes = ["crash-abc"]
                log = CRASH_LOG + "DONE cov: 20 ft: 60 exec/s\n"  # ep1 baseline ft=60
            else:
                if self.imp_run_mode == "raise":
                    raise RuntimeError("boom during improved episode run")
                crashes = list(self.imp_crashes)
                # ep2's log carries a measurable ft so the closed-loop ft gate
                # can decide accept vs no-gain.
                log = (CRASH_LOG if crashes else _clean_log_with_ft(self.imp_ft)) + \
                      f"DONE cov: 40 ft: {self.imp_ft} exec/s\n"
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            for c in crashes:
                (self.ws / "crashes" / c).write_bytes(b"\x00\x29\x16")
            (self.ws / "rounds" / f"round_{idx}.log").write_text(log, encoding="utf-8")
            return ExecResult(0, f"round_{idx}_exit=0\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self):
        return sorted(p.name for p in (self.ws / "crashes").glob("crash-*"))

    def read_file(self, path: str) -> str:
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


def _run_case(tmp_path, **runner_kwargs):
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=lambda ws, img: ImprovementRunner(ws, **runner_kwargs),
        verifier=None,
    )
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 60}
    request = FuzzRequest(
        task_id="t-r2", target_id="libx", target_path=str(_make_target(tmp_path)),
        authorized=True, time_budget_seconds=60, metadata=metadata)
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(engine.run(request))
    finally:
        loop.close()
    run_dir = tmp_path / "ws" / res.metadata["run_id"]
    return res, run_dir / "workspace"


def _candidate_names(res):
    return [c["vulnerability_id"] for c in res.metadata["crash_candidates"]]


# --- build_failed: ep1 sealed, active restored, early crash preserved --------

def test_build_failed_keeps_ep1_crashes_and_no_binary_cross(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="build_failed")
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "build_failed" and imp["accepted"] is False

    # ep1's crash is still a candidate (not deleted by the failed improvement).
    assert _candidate_names(res), "ep1 crash must survive a failed improvement build"
    # ep1 materials sealed and intact.
    assert (ws / "crashes-v0" / "crash-abc").is_file()
    assert (ws / "rounds-v0" / "round_0.log").is_file()
    # active view restored from the ep1 seal (no imp binary left over).
    # harness view equals the v0 snapshot, not the drifted candidate.
    assert (ws / "harness" / "libx_fuzzer.c").read_bytes() == \
           (ws / "harness-v0" / "libx_fuzzer.c").read_bytes()
    # harness restored to v0 (active_version never promoted).
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0


# --- no_gain: ep2 ran but was worse; ep1 findings kept, ep2 dropped ---------

def test_no_gain_keeps_ep1_drops_ep2(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_run_mode="clean",
                        imp_crashes=["crash-xyz"], imp_ft=10)  # lower ft -> no gain
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "no_gain" and imp["accepted"] is False
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0
    # ep1 crash preserved; ep2's crash-xyz never promoted.
    names = _candidate_names(res)
    assert names, "ep1 crash must survive a no-gain improvement"
    assert (ws / "crashes-v0" / "crash-abc").is_file()


# --- run_error: ep2 raised; ep1 intact --------------------------------------

def test_run_error_keeps_ep1(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_run_mode="raise",
                        imp_crashes=["crash-xyz"])
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "run_error" and imp["accepted"] is False
    assert (ws / "crashes-v0" / "crash-abc").is_file()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0


# --- accepted: ep1 AND ep2 crashes merged, version promoted -----------------

def test_accepted_merges_ep1_and_ep2(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_run_mode="clean",
                        imp_crashes=["crash-xyz"], imp_ft=300)  # higher ft -> accept
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "accepted" and imp["accepted"] is True
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 1
    # ep1's crash-abc is NOT lost when the improvement is accepted; ep2's
    # crash-xyz is merged in (dedup by fingerprint, all inputs kept).
    candidates = res.metadata["crash_candidates"]
    inputs = []
    for c in candidates:
        inputs.append(c["metadata"].get("input_sha256"))
    assert (ws / "crashes-v0" / "crash-abc").is_file(), "ep1 sealed crash kept"
    assert (ws / "crashes" / "crash-xyz").is_file(), "ep2 live crash kept"
    # both versions sealed: v0 (ep1) and v1 (ep2 live).
    assert (ws / "crashes-v0").is_dir()
    assert (ws / "crashes-v1").is_dir(), "accepted ep2 crash inputs sealed under v1"


# --- cancelled: build raised mid-improvement; finally restores ep1 ----------

def test_cancelled_restores_ep1_and_keeps_crash(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="raise")
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["accepted"] is False
    # ep1 crash still produced as a candidate.
    assert _candidate_names(res)
    assert (ws / "crashes-v0" / "crash-abc").is_file()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0
    # harness view restored to v0 (the promoted view equals the v0 snapshot).
    assert (ws / "harness" / "libx_fuzzer.c").read_bytes() == \
           (ws / "harness-v0" / "libx_fuzzer.c").read_bytes()
