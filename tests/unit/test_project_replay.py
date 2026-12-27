"""Project replay uses fake build/runner I/O; no target or Docker is run."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.cases.case_pack import (
    CasePackValidationError,
    build_case_pack_from_context,
    validate_case_pack_or_raise,
)
from vulnagent.agents.verification_agent import VerificationAgent
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import (
    Evidence, EvidenceType, VerificationContext, VerificationResult,
    AnalysisContext, Target, TargetType, Task, VulnerabilityCandidate,
    VulnerabilityLocation, VulnerabilityStatus,
)
from vulnagent.verification.project_replay import ProjectReplayVerifier
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.mock import MockLLM
from vulnagent.settings import Settings
from vulnagent.utils.build_identity import build_identity_id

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
        self.factory.timeouts.append(timeout_s)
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
        self.timeouts = []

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
    # Stage D: a sourced VALID harness lets the independent replay reach the
    # formal rules; these tests intentionally wire NO behavior_oracle, so a
    # fixed build that merely exits 0 stays fix-unvalidated (UNCERTAIN).
    ctx["harness_validity"] = {
        "build_valid": True,
        "preconditions_ok": True,
        "input_reached_entry": True,
        "smoke": "smoke_ok",
    }
    candidate = VulnerabilityCandidate(
        task_id="t", vulnerability_id="v", target_id="target", title="fixture candidate",
        vulnerability_type="heap-buffer-overflow", cwe_id="CWE-122", description="test only",
        source_agent="fake-discovery", confidence=0.5,
        metadata={"project_replay": project, "replay_context": ctx},
    )
    return root, candidate


def _verify(tmp_path, candidate, factory, *, context=None):
    verifier = ProjectReplayVerifier(
        base=_RuleOpinion(), runner_factory=factory, work_root=tmp_path / "independent",
    )
    return asyncio.run(verifier.verify(
        candidate, context or VerificationContext(task_id="t"),
    ))


def test_subsecond_budget_reaches_project_build_and_replay_wrapper(tmp_path):
    _, candidate = _project(tmp_path)
    factory = _RunnerFactory()
    result = _verify(
        tmp_path, candidate, factory,
        context=VerificationContext(
            task_id="t", metadata={"verification_reserve_ms": 500},
        ),
    )

    assert factory.timeouts
    assert all(0 < timeout <= 0.5 for timeout in factory.timeouts)
    assert 0 <= result.metadata["verification_budget_remaining_ms"] <= 500


def test_zero_budget_does_not_create_project_runner_or_build(tmp_path):
    _, candidate = _project(tmp_path)
    factory = _RunnerFactory()
    result = _verify(
        tmp_path, candidate, factory,
        context=VerificationContext(
            task_id="t", metadata={"verification_reserve_ms": 0},
        ),
    )

    assert factory.commands == []
    assert result.metadata["verification_budget_remaining_ms"] == 0


def test_verification_agent_keeps_shared_budget_across_project_candidates(tmp_path):
    root, first = _project(tmp_path)
    # R4: a replay-backed lead still needs a concrete file/line on the candidate
    # before it may reach the independent verifier.
    first.location = VulnerabilityLocation(
        file_path="src/parser.c", function_name="parse", line_start=12,
    )
    second = first.model_copy(deep=True)
    second.vulnerability_id = "v2"
    second.location = VulnerabilityLocation(
        file_path="src/parser.c", function_name="parse_v2", line_start=12,
    )
    factory = _RunnerFactory()
    verifier = ProjectReplayVerifier(
        base=_RuleOpinion(), runner_factory=factory,
        work_root=tmp_path / "independent",
    )
    services = build_research_application(
        settings=Settings(
            _env_file=None, vulnagent_profile="research", llm_provider="mock",
            storage_backend="memory", binary_reverse_enabled=False,
        ),
        llm=MockLLM(), discovery_engine=MockFuzzEngine(), verifier=verifier,
    )
    agent = services.agent_registry.get("verification")
    assert isinstance(agent, VerificationAgent)
    assert agent.verifier is services.capabilities.verifier is verifier
    task = Task(
        task_id="t", target=Target(
            target_id="target", path=str(root), target_type=TargetType.SOURCE,
        ),
    )
    context = AnalysisContext(
        task=task, findings=[first, second],
        metadata={"verification_reserve_ms": 5000},
    )

    result = asyncio.run(agent.run(task, context))

    assert len(result.verifications) == 2
    # Each candidate reaches the actual ProjectReplay build and replay adapter.
    assert len(factory.commands) == 4
    assert len(factory.roots) == 2
    assert all(timeout > 0 for timeout in factory.timeouts)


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

    # Feed the real ProjectReplay-produced Evidence DTOs into the CasePack
    # identity gate. The discovery log and both independent replay logs may be
    # mixed in one case, but each artifact must retain its own run identity.
    replay_metadata = result.metadata.get("replay_metadata", result.metadata)
    produced = [
        Evidence.model_validate(item)
        for item in replay_metadata["generated_evidence"]
    ]
    assert produced
    independent_run_id = result.metadata["independent_run_id"]
    assert all(item.data["run_id"] == independent_run_id for item in produced)
    pack_evidence = [evidence, *produced]
    pack = build_case_pack_from_context(candidate, result, pack_evidence)
    verification_ids = result.metadata["verification_record"][
        "verification_evidence_ids"
    ]
    validate_case_pack_or_raise(
        pack,
        evidence=pack_evidence,
        expected_task_id="t",
        discovery_run_id="discovery-1",
        verification_run_id=independent_run_id,
        discovery_evidence_ids=["discovery-crash"],
        verification_evidence_ids=verification_ids,
    )
    conflicting = produced[0].model_copy(update={
        "data": {**produced[0].data, "run_id": "discovery-1"},
    })
    with pytest.raises(CasePackValidationError, match="verification run identity conflict"):
        validate_case_pack_or_raise(
            pack,
            evidence=[evidence, conflicting, *produced[1:]],
            expected_task_id="t",
            discovery_run_id="discovery-1",
            verification_run_id=independent_run_id,
            discovery_evidence_ids=["discovery-crash"],
            verification_evidence_ids=verification_ids,
        )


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


@pytest.mark.parametrize("tamper", ["missing_material", "id_mismatch", "unbound_harness"])
def test_crash_manifest_build_material_is_rejected_before_runner(tmp_path, tamper):
    root, candidate = _project(tmp_path)
    snapshot = root / "harness-v0"
    snapshot.mkdir()
    harness_source = root / "harness" / "project_fuzzer.c"
    build_script = root / "build.sh"
    (snapshot / harness_source.name).write_bytes(harness_source.read_bytes())
    (snapshot / build_script.name).write_bytes(build_script.read_bytes())
    files_sha256 = {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in snapshot.iterdir() if item.is_file()
    }
    binary_sha = hashlib.sha256(b"discovery binary").hexdigest()
    log_sha = hashlib.sha256(b"discovery build log").hexdigest()
    harness_sha = files_sha256[harness_source.name]
    command = "sh /workspace/harness/build.sh"
    source_snapshot = "fixture-source-tree:v1"
    build_id = build_identity_id(
        binary_sha256=binary_sha, harness_sha256=harness_sha,
        build_log_sha256=log_sha, source_snapshot_id=source_snapshot,
        build_command=command,
    )
    replay = candidate.metadata["replay_context"]
    replay.update({
        "from_crash_manifest": True,
        "harness_version": 0,
        "harness_dir": str(snapshot),
        "harness_files_sha256": files_sha256,
        "source_snapshot_id": source_snapshot,
        "build_id": build_id,
        "build_material": {
            "binary_sha256": binary_sha,
            "harness_sha256": harness_sha,
            "build_log_sha256": log_sha,
            "command": command,
        },
    })
    if tamper == "missing_material":
        replay.pop("build_material")
    elif tamper == "id_mismatch":
        replay["build_material"]["binary_sha256"] = "f" * 64
    else:
        replay["build_material"]["harness_sha256"] = "c" * 64
        replay["build_id"] = build_identity_id(
            binary_sha256=binary_sha, harness_sha256="c" * 64,
            build_log_sha256=log_sha, source_snapshot_id=source_snapshot,
            build_command=command,
        )

    factory = _RunnerFactory()
    result = _verify(tmp_path, candidate, factory)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == "insufficient_replay_identity"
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
