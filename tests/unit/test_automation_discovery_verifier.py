"""Crash candidates bind an independent replay; fixed-source replay is optional.

No docker: the container runner is faked so the round command writes the crash
input and sanitizer log that discovery then reads back from the mounted workspace.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import (
    EpisodeExecutionError, ExecResult, RunVerdict,
)
from vulnagent.contracts import FuzzRequest, VulnerabilityStatus
from vulnagent.fuzz.mock import MockFuzzEngine


@pytest.fixture(autouse=True)
def _offline_osv_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep discovery tests on a deterministic local upstream-audit port."""
    from vulnagent.automation import discovery as discovery_module

    monkeypatch.setattr(discovery_module, "_osv_http_post", lambda *_args: "{}")


CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)
CRASH_INPUT = b"\x00\x29\x16"
CRASH_INPUT_SHA256 = hashlib.sha256(CRASH_INPUT).hexdigest()


class FakeContainerRunner:
    """Stands in for the docker runner: round 0 produces one ASAN crash whose
    bytes and log are materialised on the mounted host workspace."""

    def __init__(self, workspace: Path, image: str):
        self.ws = Path(workspace)

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if inner_cmd == "sh /workspace/harness/build.sh":
            return ExecResult(0, "BUILD_OK\n", "")
        if "-runs=1" in inner_cmd:
            return ExecResult(
                0,
                "stat::number_of_executed_units: 1\nDone 1 runs in 0 second(s)\n",
                "",
            )
        # F2: coverage command is a single compound line with both llvm-cov
        # and sha256sum; dispatch it before the bare crash sha256sum branch.
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(0, '{"status":"ok","observed":[],"observed_detail":[]}', "")
        if "sha256sum" in inner_cmd:
            return ExecResult(
                0, f"{CRASH_INPUT_SHA256}  /workspace/crashes/crash-abc\n", "",
            )
        m = re.search(r"round_(\d+)\.log", inner_cmd)
        if m:
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            (self.ws / "crashes" / "crash-abc").write_bytes(CRASH_INPUT)
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds" / f"round_{m.group(1)}.log").write_text(
                CRASH_LOG, encoding="utf-8")
            return ExecResult(0, f"round_{m.group(1)}_exit=0\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60):
        d = self.ws / "crashes"
        return [p.name for p in d.glob("crash-*")] if d.is_dir() else []

    def read_file(self, path: str, timeout_s: float = 60):
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


class NoCrashRunner(FakeContainerRunner):
    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if inner_cmd == "sh /workspace/harness/build.sh":
            return ExecResult(0, "BUILD_OK\n", "")
        if "-runs=1" in inner_cmd:
            return ExecResult(
                0,
                "stat::number_of_executed_units: 1\nDone 1 runs in 0 second(s)\n",
                "",
            )
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(0, '{"status":"unavailable"}', "")
        if "sha256sum" in inner_cmd:
            return ExecResult(0, "", "")
        m = re.search(r"round_(\d+)\.log", inner_cmd)
        if m:
            return ExecResult(0, f"round_{m.group(1)}_exit=0\nDONE cov: 10 ft: 20\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60):
        return []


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
        "int x_parse(x_ctx *c, const uint8_t *b, size_t l);\n",
        encoding="utf-8")
    (proj / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 0;}\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")
    return proj


def _make_fixed(tmp_path: Path) -> Path:
    fixed = tmp_path / "libx-fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 1;}\n", encoding="utf-8")
    return fixed


def _run(
    engine: AutomationDiscoveryEngine, target: Path, fixed: Path | None,
    *, rounds=(10,),
):
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "rounds": list(rounds), "image": "research-base:m1", "duration_s": 600}
    if fixed is not None:
        metadata["fixed_source_path"] = str(fixed)
    request = FuzzRequest(
        task_id="t-ver", target_id="libx",
        target_path=str(target), authorized=True, time_budget_seconds=600,
        metadata=metadata,
    )
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(engine.run(request))
    finally:
        loop.close()


def _engine(tmp_path: Path, verifier: MockVerifier, runner_cls=FakeContainerRunner):
    return AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        llm=None, runner_factory=lambda ws, img: runner_cls(ws, img),
        verifier=verifier,
    )


def test_crash_with_fixed_source_calls_verifier(tmp_path: Path):
    verifier = MockVerifier()
    res = _run(_engine(tmp_path, verifier), _make_target(tmp_path), _make_fixed(tmp_path))
    # the independent replay was invoked on the observed crash
    assert len(verifier.calls) == 1
    cand = verifier.calls[0]
    assert cand.metadata["verification_handoff"] == "project_replay_vuln_vs_fixed"
    assert "project_replay" in cand.metadata
    assert cand.metadata["project_replay"]["fixed_workspace"]
    # verdict evidence landed in the result
    assert any(e.evidence_type.value == "verification_result" for e in res.evidence)


def test_crash_without_fixed_source_still_binds_vulnerable_only_replay(tmp_path: Path):
    verifier = MockVerifier()
    res = _run(_engine(tmp_path, verifier), _make_target(tmp_path), None)
    # The optional Discovery-side verifier remains inactive; the formal
    # VerificationAgent consumes this identity-bound job.  No fixed source is
    # required to independently rebuild and replay the vulnerable target.
    assert verifier.calls == []
    desc = res.metadata.get("crash_candidates") or []
    assert desc
    for item in desc:
        metadata = item["metadata"]
        assert metadata["verification_handoff"] == (
            "project_replay_vulnerable_only_fix_not_provided"
        )
        assert metadata["project_replay"]["authorized"] is True
        assert "fixed_workspace" not in metadata["project_replay"]
        replay = metadata["replay_context"]
        assert replay["replay_job_id"]
        assert replay["from_crash_manifest"] is True
        assert replay["input_sha256"] == CRASH_INPUT_SHA256
        assert replay["vuln_sources"]
        assert replay["vuln_sources_sha256"]
        assert replay["fixed_sources"] == []
        assert replay["fixed_sources_sha256"] == {}


def test_crash_with_empty_fixed_tree_does_not_claim_fix_comparison(tmp_path: Path):
    verifier = MockVerifier()
    empty_fixed = tmp_path / "empty-fixed"
    empty_fixed.mkdir()

    res = _run(_engine(tmp_path, verifier), _make_target(tmp_path), empty_fixed)

    # An empty directory is not a fixed source identity and must not enter the
    # optional vulnerable-vs-fixed direct-verifier path.
    assert verifier.calls == []
    descriptors = res.metadata.get("crash_candidates") or []
    assert descriptors
    for item in descriptors:
        metadata = item["metadata"]
        assert metadata["verification_handoff"] == (
            "project_replay_vulnerable_only_fixed_tree_empty"
        )
        assert metadata["project_replay"]["fixed_workspace"] == str(empty_fixed)
        assert metadata["replay_context"]["fixed_sources"] == []
        assert metadata["replay_context"]["fixed_sources_sha256"] == {}


def test_no_crash_does_not_call_verifier(tmp_path: Path):
    verifier = MockVerifier()
    res = _run(_engine(tmp_path, verifier, NoCrashRunner), _make_target(tmp_path), _make_fixed(tmp_path))
    assert verifier.calls == []
    assert not (res.metadata.get("crash_candidates") or [])


def test_later_round_timeout_keeps_prior_crash_candidate_and_failure(tmp_path: Path):
    class CrashThenTimeoutRunner(FakeContainerRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
            match = re.search(r"round_(\d+)\.log", inner_cmd)
            if match and int(match.group(1)) == 1:
                raise EpisodeExecutionError(RunVerdict.TIMEOUT, "round 1 timeout")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    verifier = MockVerifier()
    res = _run(
        _engine(tmp_path, verifier, CrashThenTimeoutRunner),
        _make_target(tmp_path), None, rounds=(10, 10),
    )

    descriptors = res.metadata.get("crash_candidates") or []
    assert len(descriptors) == 1
    assert res.metadata["failed"] is True
    assert res.metadata["reason"].startswith("timeout:")
    assert descriptors[0]["metadata"]["input_sha256"]
    crash_evidence = [
        item for item in res.evidence
        if item.evidence_type.value == "crash_log"
    ]
    input_evidence = [
        item for item in res.evidence
        if item.evidence_type.value == "fuzz_input"
    ]
    assert crash_evidence and Path(crash_evidence[0].artifact_path).is_file()
    assert input_evidence and Path(input_evidence[0].artifact_path).is_file()
