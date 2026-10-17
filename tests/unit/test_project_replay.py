"""Project replay uses fake build/runner I/O; no target or Docker is run."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import (
    Evidence, EvidenceType, VerificationContext, VerificationResult,
    VulnerabilityCandidate, VulnerabilityStatus,
)
from vulnagent.verification.project_replay import ProjectReplayVerifier
from vulnagent.verification.replay_job_builder import build_replay_job

ASAN = (
    "ERROR: AddressSanitizer: heap-buffer-overflow\n"
    "WRITE of size 1\n#0 0x123 in parse /workspace/src/parser.c:12:3\n"
)


class _RuleOpinion:
    async def verify(self, candidate, context):
        return VerificationResult(
            task_id=candidate.task_id, vulnerability_id=candidate.vulnerability_id,
            status=VulnerabilityStatus.CONFIRMED, confidence=0.9, rationale="fake rule opinion",
        )


class _FakeRunner:
    def __init__(self, root, factory):
        self.root = root
        self.factory = factory

    def run_shell(self, command, timeout_s=3600):
        self.factory.commands.append(command)
        logs = self.root / "verification"
        logs.mkdir(exist_ok=True)
        if "sh /workspace/build.sh" in command or "sh /workspace/harness/build.sh" in command:
            phase, rc = "build", self.factory.build_rc
            stdout, stderr = "fake build output", "fake build stderr"
            if rc == 0 and self.factory.emit_binary:
                out = self.root / "build" / "project_fuzzer"
                out.parent.mkdir(exist_ok=True)
                out.write_bytes(b"fake instrumented target")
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


class _RunnerFactory:
    def __init__(self, *, build_rc=0, emit_binary=True, vuln_rc=1,
                 vuln_stderr=ASAN, fixed_rc=0, fixed_stderr=""):
        self.build_rc, self.emit_binary = build_rc, emit_binary
        self.vuln_rc, self.vuln_stderr = vuln_rc, vuln_stderr
        self.fixed_rc, self.fixed_stderr = fixed_rc, fixed_stderr
        self.roots = []
        self.commands = []

    def __call__(self, root, image):
        self.roots.append(root)
        assert image == "research-base:m1"
        return _FakeRunner(root, self)


def _project(tmp_path, *, with_fixed=False, build_layout="root"):
    root = tmp_path / "discovery"
    (root / "src").mkdir(parents=True)
    (root / "harness").mkdir()
    source = root / "src" / "parser.c"
    source.write_text("/* discovery source fixture */", encoding="utf-8")
    harness = root / "harness" / "project_fuzzer.c"
    harness.write_text("/* harness identity fixture */", encoding="utf-8")
    build = root / ("harness/build.sh" if build_layout == "harness" else "build.sh")
    build.write_text("# build identity fixture; never executed", encoding="utf-8")
    (root / "build").mkdir()
    (root / "build" / "project_fuzzer").write_bytes(b"stale discovery binary")
    inp = root / "trigger.input"
    inp.write_bytes(b"original input bytes")
    fixed = tmp_path / "fixed-source"
    fixed_sources = []
    if with_fixed:
        fixed.mkdir()
        fix = fixed / "parser.c"
        fix.write_text("/* explicit fixed source fixture */", encoding="utf-8")
        fixed_sources = [str(fix)]
    job = build_replay_job(
        task_id="t", vulnerability_id="v", target_id="target", discovery_run_id="discovery-1",
        vuln_sources=[str(source), str(harness), str(build)], fixed_sources=fixed_sources,
        fixed_commit="explicit-fixed-tree" if with_fixed else "", input_path=str(inp),
        expected_signature="heap-buffer-overflow", expected_location="parser.c:12", expected_access="write",
    )
    project = {"workspace": str(root), "binary_name": "project_fuzzer", "image": "research-base:m1", "authorized": True}
    if with_fixed:
        project["fixed_workspace"] = str(fixed)
    ctx = job.to_replay_context_dict()
    candidate = VulnerabilityCandidate(
        task_id="t", vulnerability_id="v", target_id="target", title="fixture candidate",
        vulnerability_type="heap-buffer-overflow", cwe_id="CWE-122", description="test only",
        source_agent="fake-discovery", confidence=0.5,
        metadata={"project_replay": project, "replay_context": ctx},
    )
    return root, candidate


def _verify(tmp_path, candidate, factory):
    verifier = ProjectReplayVerifier(
        base=_RuleOpinion(), runner_factory=factory, work_root=tmp_path / "independent",
    )
    return asyncio.run(verifier.verify(candidate, VerificationContext(task_id="t")))


def test_without_fixed_source_reproduces_but_stays_uncertain(tmp_path):
    root, candidate = _project(tmp_path)
    factory = _RunnerFactory()
    result = _verify(tmp_path, candidate, factory)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["verification_record"]["fault_reproduced"] is True
    assert result.metadata["verification_record"]["fix_validated"] is None
    assert len(factory.roots) == 1
    assert factory.roots[0] != root
    assert (root / "build" / "project_fuzzer").read_bytes() == b"stale discovery binary"
    assert (factory.roots[0] / "build" / "project_fuzzer").read_bytes() != b"stale discovery binary"
    assert len((factory.roots[0] / "verification" / "replay.stdout.log").read_text()) == 20_000
    assert result.metadata["project_replay"]["artifacts"]


@pytest.mark.parametrize("build_rc,emit_binary", [(2, True), (0, False)])
def test_failed_build_or_missing_binary_is_uncertain(tmp_path, build_rc, emit_binary):
    _, candidate = _project(tmp_path)
    factory = _RunnerFactory(build_rc=build_rc, emit_binary=emit_binary)
    result = _verify(tmp_path, candidate, factory)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert len(factory.commands) == 1
    assert (factory.roots[0] / "verification/build.exit_code").read_text() == str(build_rc)


def test_explicit_fixed_sources_use_same_harness_and_formal_rules(tmp_path):
    root, candidate = _project(tmp_path, with_fixed=True)
    factory = _RunnerFactory()
    result = _verify(tmp_path, candidate, factory)
    # R3 / P0-D: fixed exits normally on the PoV but no legal regression sample
    # was wired through the isolated rebuild, so the fix is NOT credited (the
    # isolated-rebuild machinery below is still fully exercised).
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["verification_record"]["fix_validated"] is None
    fixed_copy = factory.roots[1]
    assert (fixed_copy / "src" / "parser.c").read_text() == "/* explicit fixed source fixture */"
    assert (fixed_copy / "harness" / "project_fuzzer.c").read_bytes() == (root / "harness" / "project_fuzzer.c").read_bytes()
    assert not any("apply_fix" in command or "build_fixed" in command for command in factory.commands)


def test_production_harness_layout_with_default_evidence_verifier(tmp_path):
    """Exercise the real rule/replay composition with only execution faked."""
    root, candidate = _project(tmp_path, with_fixed=True, build_layout="harness")
    # A legacy root recipe must not shadow the discovery-bound actual recipe.
    (root / "build.sh").write_text("# unbound legacy recipe", encoding="utf-8")
    (root / "rounds").mkdir()
    crash_log = root / "rounds" / "round_0.log"
    crash_log.write_text(ASAN, encoding="utf-8")
    candidate.evidence_ids = ["discovery-crash"]
    evidence = Evidence(
        evidence_id="discovery-crash", task_id="t", evidence_type=EvidenceType.CRASH_LOG,
        source="automation_fuzz", description="recorded discovery fixture",
        artifact_path=str(crash_log), reliability=0.9, created_by="automation_fuzz",
        data={
            "artifact_sha256": hashlib.sha256(crash_log.read_bytes()).hexdigest(),
            "input_sha256": candidate.metadata["replay_context"]["input_sha256"],
            "run_id": "discovery-1",
            "provenance": {
                "engine": "automation_fuzz", "independence_group": "discovery:discovery-1",
                "run_id": "discovery-1",
            },
        },
    )
    factory = _RunnerFactory()
    verifier = ProjectReplayVerifier(
        artifact_root=tmp_path, runner_factory=factory, work_root=tmp_path / "independent",
    )
    result = asyncio.run(verifier.verify(candidate, VerificationContext(task_id="t", evidence=[evidence])))
    # R3 / P0-D: no legal regression sample wired -> fault reproduced but fix
    # NOT credited; the isolated rebuild + evidence handoff below still hold.
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "runtime_proof"
    assert result.metadata["verification_record"]["fault_reproduced"] is True
    assert result.metadata["verification_record"]["fix_validated"] is None
    assert result.metadata["project_replay"]["build_script"] == str(root / "harness/build.sh")
    build_commands = [command for command in factory.commands if "build.sh" in command]
    assert len(build_commands) == 2
    assert all("sh /workspace/harness/build.sh" in command for command in build_commands)
    assert "discovery-crash" in result.evidence_ids
    # The independent replay ran (vuln + fixed rebuilds); its raw logs are
    # surfaced in the replay metadata even though the verdict stays UNCERTAIN
    # (no legal regression evidence credited the fix).
    assert result.metadata.get("independent_run_id")


def test_fixed_abnormal_exit_without_asan_is_not_clean(tmp_path):
    _, candidate = _project(tmp_path, with_fixed=True)
    result = _verify(tmp_path, candidate, _RunnerFactory(fixed_rc=127, fixed_stderr="loader failed"))
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["verification_record"]["fix_validated"] is False


@pytest.mark.parametrize("rc,stderr,status", [
    (137, "Killed", VulnerabilityStatus.UNCERTAIN),
    (3, "unexpected target failure", VulnerabilityStatus.UNCERTAIN),
    (134, "assertion failed", VulnerabilityStatus.UNCERTAIN),
    (127, "could not load shared library", VulnerabilityStatus.UNCERTAIN),
    (0, "normal completion", VulnerabilityStatus.REJECTED),
])
def test_vulnerable_exit_preserves_execution_facts(tmp_path, rc, stderr, status):
    _, candidate = _project(tmp_path)
    factory = _RunnerFactory(vuln_rc=rc, vuln_stderr=stderr)
    result = _verify(tmp_path, candidate, factory)
    assert result.status is status
    # Invocation completed even when the target/loader returned an error;
    # classification must never hide that fact by rewriting executed=False.
    replay_log = (factory.roots[0].parent / "replay.log").read_text(encoding="utf-8")
    assert "executed: True" in replay_log
    assert f"return_code: {rc}" in replay_log


def test_authorization_and_identity_fail_before_any_runner(tmp_path):
    _, candidate = _project(tmp_path)
    factory = _RunnerFactory()
    candidate.metadata["project_replay"]["authorized"] = False
    result = _verify(tmp_path, candidate, factory)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert factory.roots == []
    candidate.metadata["project_replay"]["authorized"] = True
    candidate.metadata["replay_context"]["vuln_sources_sha256"] = {}
    result = _verify(tmp_path, candidate, factory)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert factory.roots == []


def test_missing_project_metadata_delegates_to_fallback(tmp_path):
    _, candidate = _project(tmp_path)
    del candidate.metadata["project_replay"]
    verifier = ProjectReplayVerifier(fallback=_RuleOpinion())
    result = asyncio.run(verifier.verify(candidate, VerificationContext(task_id="t")))
    assert result.status is VulnerabilityStatus.CONFIRMED


def test_automation_compatibility_has_no_terminal_verdict_writer():
    root = Path(__file__).resolve().parents[2]
    code = (root / "src/vulnagent/automation/crash_verify.py").read_text(encoding="utf-8")
    assert "VulnerabilityStatus.CONFIRMED" not in code
    assert "VulnerabilityStatus.REJECTED" not in code
    assert "VerificationResult(" not in code
    assert "run_shell(" not in code
