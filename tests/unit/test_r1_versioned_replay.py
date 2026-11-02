"""R1 / P0-A: a versioned harness-v{N} candidate produced by the FORMAL
Discovery assembly path must be consumable by the actually-wired
ProjectReplayVerifier through substitute compile/run ports.

No docker / no real model: the discovery container runner is faked to produce
one ASAN crash, and the independent replay's compile/run is faked to emit the
vuln binary and the sanitizer log.  The assertions prove:

* the candidate's replay_context carries the harness-v{N} identity (version id
  + harness dir + per-file sha256 manifest), not the old promoted-view path;
* the independent verifier is ACTUALLY invoked (its runner factory builds a
  private clean workspace), and that workspace's harness view was mapped from
  the hash-bound harness-v{N} snapshot;
* the independent verdict evidence is written back into the FuzzResult;
* a drifted promoted ``workspace/harness/`` view is IGNORED -- the rebuild uses
  the immutable snapshot bytes.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import (
    FuzzRequest, VerificationContext, VerificationResult, VulnerabilityCandidate,
    VulnerabilityLocation, VulnerabilityStatus,
)
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.verification.project_replay import ProjectReplayVerifier

from tests.unit.test_discovery_closed_loop import (
    CRASH_LOG, FakeLLM, FakeRunner, _make_target,
)


@pytest.fixture(autouse=True)
def _offline_osv_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep discovery tests on a deterministic local upstream-audit port."""
    from vulnagent.automation import discovery as discovery_module

    monkeypatch.setattr(discovery_module, "_osv_http_post", lambda *_args: "{}")


VULN_STDERR = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)


class _ReplayRunner:
    """Substitute container runner for the independent clean workspace."""

    def __init__(self, root: Path, factory: "_ReplayFactory") -> None:
        self.root = Path(root)
        self.factory = factory

    def run_shell(self, command: str, timeout_s: int = 3600) -> ExecResult:
        self.factory.commands.append(command)
        logs = self.root / "verification"
        logs.mkdir(parents=True, exist_ok=True)
        if "sh /workspace/harness/build.sh" in command:
            phase, rc = "build", self.factory.build_rc
            stdout, stderr = "replay build ok", ""
            if rc == 0:
                out = self.root / "build" / "libx_fuzzer"
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(b"independent instrumented target")
        else:
            phase = "replay"
            fixed = self.root.parent.name == "fixed"
            rc = self.factory.fixed_rc if fixed else self.factory.vuln_rc
            stdout = "x" * 20_000
            stderr = self.factory.fixed_stderr if fixed else self.factory.vuln_stderr
        (logs / f"{phase}.exit_code").write_text(str(rc), encoding="utf-8")
        (logs / f"{phase}.stdout.log").write_text(stdout, encoding="utf-8")
        (logs / f"{phase}.stderr.log").write_text(stderr, encoding="utf-8")
        return ExecResult(0, "", "")


class _ReplayFactory:
    def __init__(self, *, vuln_rc=1, vuln_stderr=VULN_STDERR,
                 fixed_rc=0, fixed_stderr="") -> None:
        self.build_rc = 0
        self.vuln_rc, self.vuln_stderr = vuln_rc, vuln_stderr
        self.fixed_rc, self.fixed_stderr = fixed_rc, fixed_stderr
        self.roots: list[Path] = []
        self.commands: list[str] = []

    def __call__(self, root: Path, image: str) -> _ReplayRunner:
        self.roots.append(Path(root))
        return _ReplayRunner(root, self)


class _ConfirmBase:
    """Rule-layer first opinion that always confirms (so replay runs), like the
    existing project_replay tests use."""

    async def verify(self, candidate, context):
        return VerificationResult(
            task_id=candidate.task_id, vulnerability_id=candidate.vulnerability_id,
            status=VulnerabilityStatus.CONFIRMED, confidence=0.9,
            rationale="rule layer: crash-log evidence present",
        )


def _make_fixed(tmp_path: Path) -> Path:
    fixed = tmp_path / "libx-fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 1;}\n", encoding="utf-8")
    return fixed


def _wire_engine(tmp_path: Path, replay_factory: _ReplayFactory):
    verifier = ProjectReplayVerifier(
        base=_ConfirmBase(), runner_factory=replay_factory,
        work_root=tmp_path / "independent",
    )
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        llm=FakeLLM(), runner_factory=lambda ws, img: FakeRunner(ws, crashes_per_round={0: ["crash-abc"]}),
        verifier=verifier,
    )
    return engine


def test_discovery_versioned_candidate_replays_through_project_replay(tmp_path: Path):
    replay_factory = _ReplayFactory()
    engine = _wire_engine(tmp_path, replay_factory)
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 600,
                "fixed_source_path": str(_make_fixed(tmp_path))}
    request = FuzzRequest(
        task_id="t-r1", target_id="libx", target_path=str(_make_target(tmp_path)),
        authorized=True, time_budget_seconds=600, metadata=metadata,
    )
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(engine.run(request))
    finally:
        loop.close()

    # Discovery produced a versioned crash candidate.
    run_dir = tmp_path / "ws" / res.metadata["run_id"]
    ws = run_dir / "workspace"
    cands = [c for c in res.metadata["crash_candidates"]
             if c["vulnerability_id"].startswith("cand-") and "variant" not in c["vulnerability_id"]]
    assert cands, "expected a crash candidate from the formal discovery path"
    replay_ctx = cands[-1]["metadata"]["replay_context"]
    # R1: the replay job binds the harness-v0 snapshot identity.
    assert replay_ctx["harness_version"] == 0
    assert "harness-v0" in replay_ctx["harness_dir"]
    assert replay_ctx["harness_files_sha256"], "per-file harness manifest must be recorded"

    # The independent ProjectReplayVerifier was ACTUALLY invoked: it built a
    # private clean workspace (separate from the discovery workspace).
    assert replay_factory.roots, (
        "ProjectReplayVerifier runner factory was never called; "
        f"replay_context={replay_ctx!r}; "
        f"verification={[e.data for e in res.evidence if e.evidence_type.value == 'verification_result']!r}"
    )
    clean_vuln = replay_factory.roots[0]
    assert clean_vuln != ws

    # The independent build used the bound harness-v0 snapshot, not the old
    # guessed promoted view: the execution-view harness file bytes equal the
    # immutable harness-v0 snapshot bytes.
    snap_c = ws / "harness-v0" / "libx_fuzzer.c"
    assert snap_c.is_file()
    assert (clean_vuln / "harness" / "libx_fuzzer.c").read_bytes() == snap_c.read_bytes()
    # The build command was the re-materialized execution view.
    assert any("sh /workspace/harness/build.sh" in c for c in replay_factory.commands)

    # Verdict evidence was written back into the FuzzResult (generated evidence
    # flows through VerificationAgent -> the shared evidence repository).
    assert any(e.evidence_type.value == "verification_result" for e in res.evidence)
    # The independent run produced its own replay log evidence.
    assert any((clean_vuln / "verification" / f).is_file()
               for f in ("replay.exit_code", "replay.stderr.log"))


def test_promoted_view_drift_is_ignored_rebuild_uses_snapshot(tmp_path: Path):
    """After discovery, a later improvement may have re-pointed the promoted
    workspace/harness/ view.  The independent replay must NOT trust it: it maps
    the hash-bound harness-v{N} snapshot into the clean workspace instead."""
    # 1) Run discovery WITHOUT a wired verifier, just to materialize the candidate.
    no_verify = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=lambda ws, img: FakeRunner(ws, crashes_per_round={0: ["crash-abc"]}),
        verifier=None,
    )
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 600,
                "fixed_source_path": str(_make_fixed(tmp_path))}
    request = FuzzRequest(
        task_id="t-r1b", target_id="libx", target_path=str(_make_target(tmp_path)),
        authorized=True, time_budget_seconds=600, metadata=metadata,
    )
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(no_verify.run(request))
    finally:
        loop.close()
    run_dir = tmp_path / "ws" / res.metadata["run_id"]
    ws = run_dir / "workspace"
    cand = [c for c in res.metadata["crash_candidates"]
            if c["vulnerability_id"].startswith("cand-") and "variant" not in c["vulnerability_id"]][-1]

    # 2) Simulate a later improvement re-pointing the PROMOTED harness/ view to
    #    DIFFERENT bytes (drift).  The immutable harness-v0 snapshot is untouched.
    promoted = ws / "harness"
    assert promoted.is_dir()
    (promoted / "libx_fuzzer.c").write_text("/* DRIFTED promoted view */\n", encoding="utf-8")
    snap_c = ws / "harness-v0" / "libx_fuzzer.c"
    assert b"DRIFTED" not in snap_c.read_bytes()

    # 3) Rebuild the frozen candidate from discovery metadata and feed the REAL
    #    ProjectReplayVerifier (substitute compile/run port).
    from vulnagent.contracts import VulnerabilityCandidate, VulnerabilityLocation
    location = VulnerabilityLocation(**(cand["location"] or {"file_path": None}))
    candidate = VulnerabilityCandidate(
        vulnerability_id=cand["vulnerability_id"], task_id="t-r1b", target_id="libx",
        title=cand["title"], vulnerability_type="fuzz_crash", cwe_id=cand.get("cwe_id"),
        description="drift test", location=location,
        source_agent="research.discovery", source_type="dynamic",
        producer="AutomationDiscoveryEngine", confidence=0.5,
        evidence_ids=cand["evidence_ids"], metadata=cand["metadata"],
    )
    replay_factory = _ReplayFactory()
    verifier = ProjectReplayVerifier(
        base=_ConfirmBase(), runner_factory=replay_factory, work_root=tmp_path / "independent",
    )
    vloop = asyncio.new_event_loop()
    try:
        verdict = vloop.run_until_complete(
            verifier.verify(candidate, VerificationContext(task_id="t-r1b")))
    finally:
        vloop.close()

    # The independent build happened and used the SNAPSHOT bytes, not the
    # drifted promoted view.
    assert replay_factory.roots, (
        f"independent replay never ran: rationale={verdict.rationale!r}; "
        f"metadata={verdict.metadata!r}"
    )
    clean_vuln = replay_factory.roots[0]
    rebuilt_c = (clean_vuln / "harness" / "libx_fuzzer.c").read_bytes()
    assert rebuilt_c == snap_c.read_bytes(), "independent build must use the immutable snapshot"
    assert b"DRIFTED" not in rebuilt_c
    # The recorded harness version identity is surfaced on the verdict.
    assert verdict.metadata["project_replay"]["harness_version"] == 0


def _versioned_fixture(tmp_path, *, tamper_hash=False, wrong_version=False,
                       escape_dir=False):
    """Build a versioned discovery workspace + a versioned ReplayJob by hand to
    exercise the fail-closed binding checks (no discovery run needed)."""
    from vulnagent.verification.replay_job_builder import build_replay_job
    root = tmp_path / "ws"
    (root / "src").mkdir(parents=True)
    src = root / "src" / "libx.c"
    src.write_text("int x_parse(void*c,const void*b,int l){return 0;}\n", encoding="utf-8")
    snap = root / "harness-v0"
    snap.mkdir()
    harness_c = snap / "libx_fuzzer.c"
    harness_c.write_text("int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){return 0;}\n", encoding="utf-8")
    build_sh = snap / "build.sh"
    build_sh.write_text("# build\n", encoding="utf-8")
    inp = root / "crashes" / "crash-abc"
    inp.parent.mkdir()
    inp.write_bytes(b"\x00\x29\x16")
    harness_dir = str(snap)
    if escape_dir:
        harness_dir = str(root / "src")  # real dir, but NOT a harness-vN snapshot
    job = build_replay_job(
        task_id="t", vulnerability_id="v", target_id="libx", discovery_run_id="d1",
        vuln_sources=[str(src), str(harness_c), str(build_sh)],
        input_path=str(inp), expected_signature="heap-buffer-overflow",
        expected_location="libx.c:42", expected_access="write",
        harness_version=0, harness_dir=harness_dir,
        harness_files=[str(harness_c), str(build_sh)],
    )
    ctx = job.to_replay_context_dict()
    if wrong_version:
        ctx["harness_version"] = 99
    if tamper_hash:
        ctx["harness_files_sha256"]["libx_fuzzer.c"] = "0" * 16
    project = {"workspace": str(root), "binary_name": "libx_fuzzer",
               "image": "research-base:m1", "authorized": True}
    cand = VulnerabilityCandidate(
        task_id="t", vulnerability_id="v", target_id="libx", title="v",
        vulnerability_type="fuzz_crash", cwe_id="CWE-122", description="",
        location=VulnerabilityLocation(file_path="libx.c", line_start=42),
        source_agent="x", confidence=0.5,
        metadata={"project_replay": project, "replay_context": ctx},
    )
    return root, cand


@pytest.mark.parametrize("case", ["tamper_hash", "wrong_version", "escape_dir"])
def test_broken_versioned_binding_is_refused_before_any_run(tmp_path, case):
    from vulnagent.contracts import VulnerabilityCandidate, VulnerabilityLocation
    _, cand = _versioned_fixture(
        tmp_path,
        tamper_hash=(case == "tamper_hash"),
        wrong_version=(case == "wrong_version"),
        escape_dir=(case == "escape_dir"),
    )
    factory = _ReplayFactory()
    verifier = ProjectReplayVerifier(
        base=_ConfirmBase(), runner_factory=factory, work_root=tmp_path / "independent")
    loop = asyncio.new_event_loop()
    try:
        result = loop.run_until_complete(
            verifier.verify(cand, VerificationContext(task_id="t")))
    finally:
        loop.close()
    # Fail closed: the broken versioned manifest is refused; the runner is
    # never invoked (no clean workspace built).
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert factory.roots == []
