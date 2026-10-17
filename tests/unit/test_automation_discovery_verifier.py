"""e2e problem 4: crash + fixed-source auto-triggers the independent replay
verifier; crash without fixed-source stays deferred; no crash does nothing.

No docker: the container runner is faked so the round command writes the crash
input and sanitizer log that discovery then reads back from the mounted workspace.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from types import SimpleNamespace

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest, VulnerabilityStatus
from vulnagent.fuzz.mock import MockFuzzEngine


CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)


class FakeContainerRunner:
    """Stands in for the docker runner: round 0 produces one ASAN crash whose
    bytes and log are materialised on the mounted host workspace."""

    def __init__(self, workspace: Path, image: str):
        self.ws = Path(workspace)

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if "sha256sum" in inner_cmd:
            return ExecResult(0, "ab12cd34  /workspace/crashes/crash-abc\n", "")
        m = re.search(r"round_(\d+)\.log", inner_cmd)
        if m:
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            (self.ws / "crashes" / "crash-abc").write_bytes(b"\x00\x29\x16")
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds" / f"round_{m.group(1)}.log").write_text(
                CRASH_LOG, encoding="utf-8")
            return ExecResult(0, f"round_{m.group(1)}_exit=0\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self):
        d = self.ws / "crashes"
        return [p.name for p in d.glob("crash-*")] if d.is_dir() else []

    def read_file(self, path: str):
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


class NoCrashRunner(FakeContainerRunner):
    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if "sha256sum" in inner_cmd:
            return ExecResult(0, "", "")
        m = re.search(r"round_(\d+)\.log", inner_cmd)
        if m:
            return ExecResult(0, f"round_{m.group(1)}_exit=0\nDONE cov: 10 ft: 20\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self):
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


def _run(engine: AutomationDiscoveryEngine, target: Path, fixed: Path | None):
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "rounds": [10], "image": "research-base:m1", "duration_s": 10}
    if fixed is not None:
        metadata["fixed_source_path"] = str(fixed)
    request = FuzzRequest(
        task_id="t-ver", target_id="libx",
        target_path=str(target), authorized=True, time_budget_seconds=300,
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


def test_crash_without_fixed_source_stays_deferred(tmp_path: Path):
    verifier = MockVerifier()
    res = _run(_engine(tmp_path, verifier), _make_target(tmp_path), None)
    # crash observed, but the verifier is NOT called -- no fixed tree to compare
    assert verifier.calls == []
    # descriptors still carry the deferred hand-off marker
    desc = res.metadata.get("crash_candidates") or []
    assert desc
    assert all(d["metadata"]["verification_handoff"] == "deferred_no_fixed_source" for d in desc)


def test_no_crash_does_not_call_verifier(tmp_path: Path):
    verifier = MockVerifier()
    res = _run(_engine(tmp_path, verifier, NoCrashRunner), _make_target(tmp_path), _make_fixed(tmp_path))
    assert verifier.calls == []
    assert not (res.metadata.get("crash_candidates") or [])
