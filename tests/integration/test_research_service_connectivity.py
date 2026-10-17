"""One service graph across CLI/API/discovery/verification/report; no targets run."""
import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.automation.cli import run_pipeline
from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import Target, TargetType, TaskStatus
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.mock import MockLLM
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.settings import Settings
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome

FAULT = ('ERROR: AddressSanitizer: heap-buffer-overflow\nREAD of size 1\n'
         '#0 0x123 in parse /src/input.c:3:1\n cov: 5 ft: 7\n')


def project(tmp_path: Path) -> Path:
    source = tmp_path / 'input'
    source.mkdir()
    (source / 'input.c').write_text('int parse(const char *p, int n) { return 0; }\n')
    (source / 'input.h').write_text('int parse(const char *p, int n);\n')
    (source / 'CMakeLists.txt').write_text('project(input C)\n')
    return source


class RecordingRunner:
    def __init__(self, workspace: Path, *, fail_build: bool = False):
        self.workspace, self.fail_build = workspace, fail_build
        self.commands = []

    def run_shell(self, command, timeout_s=3600):
        self.commands.append(command)
        if command == 'sh /workspace/harness/build.sh':
            if self.fail_build:
                return ExecResult(1, '', 'compile failure')
            (self.workspace / 'build').mkdir(exist_ok=True)
            (self.workspace / 'build' / 'input_fuzzer').write_bytes(b'fake-binary')
            return ExecResult(0, 'BUILD_OK', '')
        if 'round_0.log' in command:
            (self.workspace / 'rounds').mkdir(exist_ok=True)
            (self.workspace / 'rounds' / 'round_0.log').write_text(FAULT)
            (self.workspace / 'crashes').mkdir(exist_ok=True)
            (self.workspace / 'crashes' / 'crash-one').write_bytes(b'internal-test-input')
            return ExecResult(0, 'round_0_exit=1', '')
        return ExecResult(0, '{}', '')

    def list_crash_files(self):
        folder = self.workspace / 'crashes'
        return sorted(p.name for p in folder.glob('crash-*'))

    def read_file(self, path):
        return (self.workspace / path.removeprefix('/workspace/')).read_text()


def services(tmp_path, *, fail_build=False, llm=None):
    settings = Settings(_env_file=None, vulnagent_profile='research', llm_provider='mock',
                        storage_backend='memory', binary_reverse_enabled=False)
    runners = []

    def factory(workspace, image):
        runner = RecordingRunner(workspace, fail_build=fail_build)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(workspace_root=tmp_path / 'runs',
        fallback=MockFuzzEngine(), runner_factory=factory)

    def compile_port(sources, output):
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b'internal-test-build')
        return CompileResult(compiled=True, binary_path=str(output))

    def run_port(binary, input_path, cwd):
        assert input_path.read_bytes() == b'internal-test-input'
        return RunOutcome(executed=True, timed_out=False,
                          return_code=0 if 'fixed' in binary.parts else 1,
                          stderr='' if 'fixed' in binary.parts else FAULT, stdout='')

    app = build_research_application(settings=settings, llm=llm or MockLLM(), discovery_engine=engine,
        verifier=ReplayVerifier(compile_fn=compile_port, run_fn=run_port, work_root=tmp_path / 'verify'))
    return app, runners


@pytest.mark.asyncio
async def test_formal_task_builds_discovers_verifies_persists_and_reports(tmp_path):
    source = project(tmp_path)
    app, runners = services(tmp_path)
    task = app.task_manager.create_task(Target(target_id='target-internal', path=str(source),
        target_type=TargetType.PROJECT, metadata={'analysis_mode': 'research', 'execute': True,
          'local_authorized': True, 'fuzz_authorized': True, 'dynamic_validation': True,
          'rounds': [1], 'time_budget_seconds': 1, 'fixed_source_path': str(source)}))
    context = await app.orchestrator.run(task.task_id)
    assert context.task.status is TaskStatus.COMPLETED
    assert runners[0].commands[0] == 'sh /workspace/harness/build.sh'
    assert len(context.findings) == len(context.verifications) == 1
    assert context.verifications[0].status.value == 'confirmed'
    job = context.findings[0].metadata['replay_context']
    assert context.findings[0].task_id == task.task_id
    assert job['discovery_run_id'] == context.findings[0].metadata['run_id']
    assert job['input_sha256'] == hashlib.sha256(b'internal-test-input').hexdigest()[:16]
    report = context.reports[-1].content
    assert report['limitations']['missing_evidence_ids'] == []
    assert report['summary']['verification_count'] == 1
    saved = app.context_repository.get_context(task.task_id)
    ids = {e.evidence_id for e in saved.evidence}
    assert set(saved.verifications[0].evidence_ids) <= ids
    assert all(app.evidence_store.get(eid) is not None for eid in ids)


@pytest.mark.parametrize('execute,authorized,fail_build', [(False, False, False), (True, False, False), (True, True, True)])
@pytest.mark.asyncio
async def test_preparation_authorization_and_build_failure_do_not_claim_execution(tmp_path, execute, authorized, fail_build):
    source = project(tmp_path)
    app, runners = services(tmp_path, fail_build=fail_build)
    task = app.task_manager.create_task(Target(target_id='target-internal', path=str(source),
        target_type=TargetType.PROJECT, metadata={'analysis_mode': 'research', 'execute': execute,
          'local_authorized': authorized, 'fuzz_authorized': authorized,
          'dynamic_validation': authorized, 'rounds': [1], 'time_budget_seconds': 1}))
    context = await app.orchestrator.run(task.task_id)
    assert not context.findings and not context.verifications
    assert context.task.status is (TaskStatus.COMPLETED if not execute else TaskStatus.FAILED)
    if not execute or not authorized:
        assert not runners
    else:
        assert runners[0].commands == ['sh /workspace/harness/build.sh']


def test_cli_and_api_use_the_same_task_report_and_stored_evidence(tmp_path):
    source = project(tmp_path)
    app, runners = services(tmp_path)
    output = tmp_path / 'export'
    assert run_pipeline(['--target', str(source), '--out', str(output)], services=app) == 0
    verdict = json.loads((output / 'verdict.json').read_text(encoding='utf-8'))
    report = json.loads((output / 'report.json').read_text(encoding='utf-8'))
    with TestClient(create_app(services=app, settings=app.settings)) as client:
        response = client.get(f'/api/tasks/{verdict["task_id"]}/report')
        assert response.status_code == 200
        assert response.json()['content']['summary'] == report['content']['summary']
        assert client.get(f'/api/tasks/{verdict["task_id"]}').json()['status'] == 'completed'
    assert not runners


@pytest.mark.asyncio
async def test_preparation_does_not_call_a_configured_model(tmp_path):
    class RecordingModel(MockLLM):
        calls = 0

        async def generate(self, prompt, **kwargs):
            self.calls += 1
            return await super().generate(prompt, **kwargs)

    source = project(tmp_path)
    model = RecordingModel()
    app, runners = services(tmp_path, llm=model)
    task = app.task_manager.create_task(Target(target_id='prepare-only', path=str(source),
        target_type=TargetType.PROJECT, metadata={'analysis_mode': 'research', 'execute': False}))
    result = await app.orchestrator.run(task.task_id)
    assert result.task.status is TaskStatus.COMPLETED
    assert model.calls == 0
    assert not runners
