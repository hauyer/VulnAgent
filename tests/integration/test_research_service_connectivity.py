"""One service graph across CLI/API/discovery/verification/report; no targets run."""
import hashlib
import json
import re
from dataclasses import replace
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
    def __init__(
        self, workspace: Path, *, fail_build: bool = False,
        provide_coverage: bool = False,
        clean_fuzz: bool = False,
    ):
        self.workspace, self.fail_build = workspace, fail_build
        self.provide_coverage = provide_coverage
        self.clean_fuzz = clean_fuzz
        self.coverage_corpus_path = "/workspace/corpus"
        self.commands = []

    def checkpoint_identity(self) -> dict[str, object]:
        """Stable synthetic identity for longhaul checkpoint tests."""
        return {
            "adapter": "recording-runner/1",
            "image": "synthetic@sha256:" + "ab" * 32,
            "host_workspace": str(self.workspace.resolve()),
            "fail_build": self.fail_build,
            "provide_coverage": self.provide_coverage,
            "clean_fuzz": self.clean_fuzz,
        }

    def run_shell(self, command, timeout_s=3600):
        self.commands.append(command)
        if command == 'sh /workspace/harness/build.sh':
            if self.fail_build:
                return ExecResult(1, '', 'compile failure')
            (self.workspace / 'build').mkdir(exist_ok=True)
            (self.workspace / 'build' / 'input_fuzzer').write_bytes(b'fake-binary')
            return ExecResult(0, 'BUILD_OK', '')
        if 'sha256sum' in command and '/workspace/crashes' in command:
            names = command.split('sha256sum', 1)[1].split('2>/dev/null', 1)[0]
            rows = []
            for name in names.split():
                artifact = self.workspace / 'crashes' / name
                if artifact.is_file():
                    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    rows.append(f'{digest}  {name}')
            return ExecResult(0, '\n'.join(rows), '')
        if 'sha256sum /workspace/build/' in command:
            rows = []
            for container_path in re.findall(
                r'sha256sum\s+(/workspace/build/[A-Za-z0-9_./-]+)', command,
            ):
                artifact = self.workspace / Path(container_path).relative_to('/workspace')
                if artifact.is_file():
                    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    rows.append(f'{digest}  {container_path}')
            return ExecResult(0, '\n'.join(rows), '')
        if '-minimize_crash=1' in command:
            match = re.search(r'-exact_artifact_path=([^\s]+)', command)
            assert match, f'minimizer command has no explicit output path: {command}'
            relative = Path(match.group(1)).relative_to('/workspace')
            output = self.workspace / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(b'internal-test-input')
            return ExecResult(0, 'MINIMIZE_OK', '')
        if self.provide_coverage and command == 'sh /workspace/harness/build_cov.sh':
            (self.workspace / 'build').mkdir(exist_ok=True)
            (self.workspace / 'build' / 'input_fuzzer_cov').write_bytes(b'fake-cov-binary')
            return ExecResult(0, 'COVERAGE_BUILD_OK', '')
        if (self.provide_coverage
                and 'LLVM_PROFILE_FILE=/workspace/coverage/' in command):
            match = re.search(r"find ('/workspace/[^']+') /workspace/seed_corpus", command)
            if match:
                self.coverage_corpus_path = match.group(1).strip("'")
            return ExecResult(0, 'COVERAGE_REPLAY_OK', '')
        if self.provide_coverage and 'llvm-profdata-18 merge' in command:
            def env_value(name):
                match = re.search(rf"{name}=(?:'([^']*)'|([^ ;]+))", command)
                return (match.group(1) or match.group(2)) if match else ''

            identity = {
                'binary_hash': 'a' * 64,
                'profile_hash': 'b' * 64,
                'profraw_hash': 'c' * 64,
                'build_hash': env_value('BUILD_SHA'),
                'source_hash': env_value('SOURCE_SHA'),
                'harness_hash': env_value('HARNESS_SHA'),
                'corpus_id': env_value('CORPUS_ID'),
                'corpus_hash': env_value('CORPUS_SHA'),
                'measurement_id': env_value('MEASUREMENT_ID'),
            }
            observed = ['x_parse_a', 'x_parse_b']
            payload = {
                'status': 'ok', 'reachable': observed,
                'instrumented': observed, 'observed': observed,
                'observed_detail': [
                    {'name': name, 'filename': 'src/libx.c'}
                    for name in observed
                ],
                'identity': identity,
            }
            return ExecResult(0, json.dumps(payload), '')
        # W1 smoke: one executed unit + no sanitizer fault -> SMOKE_OK, so the
        # harness-validity gate normalizes to VALID (without this the confirmed
        # target-fault path stays UNCERTAIN by design).
        if '-runs=1 -max_len=4096' in command or command.startswith('/workspace/build/input_fuzzer'):
            return ExecResult(0, 'stat::number_of_executed_units: 1\n', '')
        if '/workspace/rounds/chunk_' in command and 'chunk_' in command:
            chunk_match = re.search(r'/workspace/rounds/chunk_(\d+)\.log', command)
            chunk_index = int(chunk_match.group(1)) if chunk_match else 0
            self.workspace.joinpath('rounds').mkdir(exist_ok=True)
            chunk_log = self.workspace / 'rounds' / f'chunk_{chunk_index}.log'
            if self.clean_fuzz:
                chunk_log.write_text(
                    'DONE cov: 5 ft: 7\nstat::number_of_executed_units: 1\n'
                )
                return ExecResult(0, f'chunk_{chunk_index}_exit=0\n', '')
            chunk_log.write_text(FAULT)
            self.workspace.joinpath('crashes').mkdir(exist_ok=True)
            self.workspace.joinpath('crashes', 'crash-one').write_bytes(
                b'internal-test-input'
            )
            return ExecResult(0, f'chunk_{chunk_index}_exit=1\n', '')
        if 'round_0.log' in command:
            (self.workspace / 'rounds').mkdir(exist_ok=True)
            if self.clean_fuzz:
                (self.workspace / 'rounds' / 'round_0.log').write_text(
                    '#0 INITED cov: 5 ft: 7\n'
                    '#1 cov: 5 ft: 7\n#2 cov: 5 ft: 7\nDONE cov: 5 ft: 7\n'
                )
                return ExecResult(0, 'round_0_exit=0', '')
            (self.workspace / 'rounds' / 'round_0.log').write_text(FAULT)
            (self.workspace / 'crashes').mkdir(exist_ok=True)
            (self.workspace / 'crashes' / 'crash-one').write_bytes(b'internal-test-input')
            return ExecResult(0, 'round_0_exit=1', '')
        return ExecResult(0, '{}', '')

    def list_crash_files(self, timeout_s: float = 60):
        folder = self.workspace / 'crashes'
        return sorted(p.name for p in folder.glob('crash-*'))

    def read_file(self, path, timeout_s: float = 60):
        return (self.workspace / path.removeprefix('/workspace/')).read_text()


def services(
    tmp_path, *, fail_build=False, llm=None, provide_coverage=False,
    clean_fuzz=False,
):
    settings = Settings(_env_file=None, vulnagent_profile='research', llm_provider='mock',
                        storage_backend='memory', binary_reverse_enabled=False)
    runners = []

    def factory(workspace, image):
        runner = RecordingRunner(
            workspace, fail_build=fail_build,
            provide_coverage=provide_coverage,
            clean_fuzz=clean_fuzz,
        )
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(workspace_root=tmp_path / 'runs',
        fallback=MockFuzzEngine(), runner_factory=factory)

    def compile_port(sources, output, timeout_s=None):
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b'internal-test-build')
        return CompileResult(compiled=True, binary_path=str(output))

    def run_port(binary, input_path, cwd, timeout_s=None):
        data = input_path.read_bytes()
        if data == b'legal regression input':
            # benign regression sample on the fixed build: exit 0 with output.
            return RunOutcome(executed=True, timed_out=False, return_code=0,
                              stderr='', stdout='legal sample ok')
        assert data == b'internal-test-input'
        return RunOutcome(executed=True, timed_out=False,
                          return_code=0 if 'fixed' in binary.parts else 1,
                          stderr='' if 'fixed' in binary.parts else FAULT, stdout='')

    app = build_research_application(settings=settings, llm=llm or MockLLM(), discovery_engine=engine,
        verifier=ReplayVerifier(compile_fn=compile_port, run_fn=run_port, work_root=tmp_path / 'verify'))
    return app, runners


@pytest.mark.parametrize(
    'resume_args',
    [('--longhaul-resume',), ('--resume-run-id', 'prior-run')],
)
def test_cli_resume_request_without_time_budget_is_forwarded_and_blocked_before_ingest(
    tmp_path, monkeypatch, resume_args,
):
    source = project(tmp_path)
    app, runners = services(tmp_path)
    ingest_calls = []

    from vulnagent.automation import discovery as discovery_module

    original_ingest = discovery_module.TargetIngestor.ingest
    campaign_calls = []

    def record_campaign(self, *args, **kwargs):
        campaign_calls.append((args, kwargs))
        raise AssertionError("formal resume rejection must precede checkpoint access")

    monkeypatch.setattr(discovery_module.LonghaulCampaign,
                        'run_campaign', record_campaign)

    def record_ingest(self, *args, **kwargs):
        ingest_calls.append((args, kwargs))
        return original_ingest(self, *args, **kwargs)

    monkeypatch.setattr(discovery_module.TargetIngestor, 'ingest', record_ingest)
    output = tmp_path / 'cli-output'
    exit_code = run_pipeline(
        [
            '--target', str(source), '--out', str(output), '--execute',
            *resume_args,
        ],
        services=app,
    )

    verdict = json.loads((output / 'verdict.json').read_text(encoding='utf-8'))
    context = json.loads((output / 'context.json').read_text(encoding='utf-8'))
    stages = verdict['stages']
    assert exit_code == 3  # a fail-closed request is reported as a failed task
    assert verdict['task_status'] == 'failed'
    assert stages['longhaul_resume']['status'] == 'blocked'
    assert 'before target ingestion, build, or execution' in stages['longhaul_resume']['reason']
    assert 'ingest' not in stages
    assert 'build' not in stages
    fuzz_messages = [message for message in context['messages']
                     if message['message_type'] == 'fuzz_result']
    assert len(fuzz_messages) == 1
    assert fuzz_messages[0]['payload']['metadata']['stages']['longhaul_resume']['status'] == 'blocked'
    assert context['reports'][-1]['content']['risk_summary']['conclusion'] == 'task_failed'
    assert any(
        evidence['data'].get('reason') == stages['longhaul_resume']['reason']
        for evidence in context['evidence']
    )
    assert ingest_calls == []
    assert runners == []
    assert campaign_calls == []


@pytest.mark.asyncio
async def test_formal_task_builds_discovers_verifies_persists_and_reports(tmp_path):
    source = project(tmp_path)
    # G0 positive path: a benign regression input + a declared exit-code oracle
    # lets the independent verifier measure fix-preserves-functionality.
    legal_path = tmp_path / 'legal.bin'
    legal_path.write_bytes(b'legal regression input')
    legal_sha256 = hashlib.sha256(legal_path.read_bytes()).hexdigest()
    app, runners = services(tmp_path)
    task = app.task_manager.create_task(Target(target_id='target-internal', path=str(source),
        target_type=TargetType.PROJECT, metadata={'analysis_mode': 'research', 'execute': True,
          'local_authorized': True, 'fuzz_authorized': True, 'dynamic_validation': True,
          'rounds': [1], 'time_budget_seconds': 3600, 'fixed_source_path': str(source),
          'legal_samples': [{'path': str(legal_path), 'sha256': legal_sha256,
                             'required': True,
                             'oracle': {'oracle_type': 'exit_code', 'allowed_codes': [0]}}],
          'behavior_oracles': [{'oracle_type': 'exit_code', 'allowed_codes': [0]}]}))
    context = await app.orchestrator.run(task.task_id)
    assert context.task.status is TaskStatus.COMPLETED
    all_commands = [command for runner in runners for command in runner.commands]
    assert 'sh /workspace/harness/build.sh' in all_commands
    assert context.findings  # the bounded fallback built and analyzed the target
    fuzz_message = next(
        message for message in context.messages
        if message.message_type == 'fuzz_result'
    )
    task_run_id = context.metadata['task_execution']['run_id']
    task_execution = context.metadata['task_execution']
    assert task_execution['schema'] == 'task-execution/2'
    assert task_execution['task_id'] == task.task_id
    assert fuzz_message.payload['metadata']['run_id'] == task_run_id
    assert context.metadata['task_budget']['run_id'] == task_run_id
    assert context.metadata['task_budget']['task_id'] == task.task_id
    discovery_progress = [
        item for item in context.evidence
        if item.source == 'research.discovery'
    ]
    assert discovery_progress
    budget_caps = set()
    for item in discovery_progress:
        snapshot = item.data['task_budget_snapshot']
        assert snapshot['schema'] == 'research-task-budget-snapshot/3'
        assert snapshot['task_id'] == task.task_id
        assert snapshot['task_run_id'] == task_run_id
        assert snapshot['task_execution_identity_status'] == 'verified'
        assert snapshot['task_deadline_at'] == task_execution['deadline_at']
        assert snapshot['requested_task_budget_seconds'] == 3600
        budget_caps.add(snapshot['wall_cap'])
        assert 0 < snapshot['wall_cap'] <= 3600.0
        assert snapshot['available'] <= snapshot['wall_cap']
        assert snapshot['available'] >= 0
        assert snapshot['elapsed_wall_seconds'] >= 0
        assert snapshot['snapshot_at']
        assert isinstance(snapshot['reserved'], dict)
    assert len(budget_caps) == 1
    run_identity_evidence = next(
        item for item in discovery_progress
        if item.data.get('stage') == 'run_identity'
    )
    run_identity = json.loads(
        Path(run_identity_evidence.artifact_path).read_text(encoding='utf-8')
    )
    assert run_identity['task_id'] == task.task_id
    assert run_identity['task_execution_schema'] == 'task-execution/2'
    assert run_identity['task_execution_started_at'] == task_execution['started_at']
    assert run_identity['task_deadline_at'] == task_execution['deadline_at']
    assert run_identity['requested_task_budget_seconds'] == 3600
    assert run_identity['runner_identity_status'] == 'available'
    assert run_identity['runner_identity']['adapter'] == 'task-budgeted-container/1'
    assert run_identity['runner_identity']['runner']['adapter'] == 'recording-runner/1'
    assert 'host_workspace' not in run_identity['runner_identity']['runner']
    assert len(run_identity['runner_identity_sha256']) == 64
    assert run_identity['runner_identity_sha256'] == hashlib.sha256(
        json.dumps(
            run_identity['runner_identity'], sort_keys=True, separators=(',', ':'),
            ensure_ascii=True,
        ).encode('utf-8')
    ).hexdigest()
    longhaul = fuzz_message.payload['metadata']['stages']['longhaul']
    # The generated Harness now passes the same build + isolated smoke gate as
    # every other dynamic path, so the bounded Longhaul plan is admissible.
    assert longhaul['status'] == 'executed'
    assert any('/workspace/rounds/chunk_' in command for command in all_commands)
    coverage_replays = [
        command for command in all_commands
        if "LLVM_PROFILE_FILE=/workspace/coverage/" in command
    ]
    assert coverage_replays, "formal Discovery must replay corpus with a fresh profile"
    assert "xargs -0 /workspace/build/input_fuzzer_cov" in coverage_replays[0]
    assert len(context.findings) == len(context.verifications) == 1
    assert context.verifications[0].status.value == 'confirmed', context.verifications[0].rationale
    job = context.findings[0].metadata['replay_context']
    assert job['legal_inputs_identity'][0]['sha256'] == legal_sha256
    assert context.findings[0].task_id == task.task_id
    assert job['discovery_run_id'] == context.findings[0].metadata['run_id']
    assert job['input_sha256'] == hashlib.sha256(b'internal-test-input').hexdigest()
    minimized = context.findings[0].metadata['minimized_poc']
    assert minimized['identity_status'] == 'verified'
    assert job['replay_input_sha256'] == minimized['artifact_sha256']
    assert job['replay_input_evidence_id'] == minimized['evidence_id']
    assert job['replay_input_source_sha256'] == job['input_sha256']
    lifecycle = context.verifications[0].metadata['crash_lifecycle']
    assert lifecycle['completion_status'] == 'closed'
    assert lifecycle['stages']['independent_replay']['input_role'] == 'minimized_poc'
    assert lifecycle['stages']['fixed_comparison']['input_role'] == 'minimized_poc'
    report = context.reports[-1].content
    assert report['limitations']['missing_evidence_ids'] == []
    assert report['summary']['verification_count'] == 1
    tracked_runner_operations = [
        item for item in report['research_activity']['operations']
        if item['adapter_action'] in {
            'Discovery.build_coverage',
            'Discovery.replay_coverage',
            'Discovery.export_coverage',
            'Discovery.build_harness',
            'Discovery.check_harness_binary',
            'Discovery.inspect_custom_mutator',
        }
    ]
    assert tracked_runner_operations
    assert {
        'harness_build', 'harness_binary_check', 'coverage_replay',
    } <= {
        item['requested_action'] for item in tracked_runner_operations
    }
    assert all(item['state'] == 'observed' for item in tracked_runner_operations)
    assert all(
        item['result_evidence_status'] == 'verified'
        for item in tracked_runner_operations
    )
    assert report['findings'][0]['verification_assessment']['crash_lifecycle'][
        'completion_status'
    ] == 'closed'
    saved = app.context_repository.get_context(task.task_id)
    ids = {e.evidence_id for e in saved.evidence}
    assert set(saved.verifications[0].evidence_ids) <= ids
    assert all(app.evidence_store.get(eid) is not None for eid in ids)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("project_name", "constraint_a", "constraint_b", "expected_recipe_prefix"),
    [
        (
            "json-parser",
            "json_field=data; capacity=8; length_unit=utf8_bytes",
            "json_field=payload; capacity=16; length_unit=utf8_bytes",
            "json-capacity:",
        ),
        (
            "binary-parser",
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=8; payload_offset=3; magic_hex=4c58; length_unit=bytes",
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=16; payload_offset=3; magic_hex=4c58; length_unit=bytes",
            "binary-length:",
        ),
    ],
)
async def test_formal_task_consumes_experiment_spec_and_persists_observation(
    tmp_path, monkeypatch, project_name, constraint_a, constraint_b,
    expected_recipe_prefix,
):
    """The ExperimentSpec gate and observation traverse the real Task graph."""
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.coverage_layers import CoverageLayers
    from vulnagent.research.turn_loop import TurnLoopResult

    source = tmp_path / project_name
    (source / 'include').mkdir(parents=True)
    (source / 'src').mkdir()
    (source / 'include' / 'libx.h').write_text(
        '#include <stddef.h>\n#include <stdint.h>\n'
        'void x_parse_a(const uint8_t *data, size_t size);\n'
        'void x_parse_b(const uint8_t *data, size_t size);\n',
        encoding='utf-8',
    )
    if project_name == 'binary-parser':
        source_text = (
            '#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n'
            'void x_parse_a(const uint8_t *data, size_t size) {\n'
            '    char dst[8];\n'
            '    int state = STATE_HEADER;\n'
            '    if (state != STATE_HEADER) return;\n'
            '    state = STATE_PAYLOAD;\n'
            '    if (size < 3) return;\n'
            '    uint8_t length = data[2];\n'
            '    if (length > 9) return;\n'
            '    memcpy(dst, data + 3, length);\n'
            '    reset_state(&state);\n'
            '}\n'
            'void x_parse_b(const uint8_t *data, size_t size) {\n'
            '    char dst[8];\n'
            '    if (size < 3) return;\n'
            '    uint8_t length = data[2];\n'
            '    if (length > 9) return;\n'
            '    memcpy(dst, data + 3, length);\n'
            '}\n'
        )
    else:
        source_text = (
            '#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n'
            'void x_parse_a(const uint8_t *data, size_t size) {\n'
            '    char dst[8];\n'
            '    memcpy(dst, data, size);\n'
            '}\n'
            'void x_parse_b(const uint8_t *data, size_t size) {\n'
            '    char dst[8];\n'
            '    memcpy(dst, data, size);\n'
            '}\n'
        )
    (source / 'src' / 'libx.c').write_text(source_text, encoding='utf-8')
    cmake_name = project_name.replace('-', '_')
    (source / 'CMakeLists.txt').write_text(
        f'project({cmake_name} C)\n', encoding='utf-8',
    )

    monkeypatch.setattr(
        discovery_module, 'recompute_round_layers',
        lambda *args, **kwargs: CoverageLayers(
            status='ok', instrumented_universe=frozenset({'x_parse_a'}),
            static_reachable=frozenset({'x_parse_a'}),
            dynamic_observed=frozenset({'x_parse_a'}),
            target_observed=frozenset({'x_parse_a'}),
        ),
    )
    targeted_outcomes = []

    def force_targeted_probe(obs, **kwargs):
        lead_id = kwargs['ledger'].lead()
        reached, precision, callsite_id = kwargs[
            'callsite_reached_provider'](lead_id)
        assert reached is True
        outcome = kwargs['targeted_probe'](replace(
            obs, callsite_reached=True, callsite_precision=precision,
            callsite_id=callsite_id,
        ))
        targeted_outcomes.append(outcome)
        return TurnLoopResult(
            steps=(), final_observation=outcome.observation,
            stopped_reason='single_test_turn',
        )

    if project_name != 'binary-parser':
        monkeypatch.setattr(
            discovery_module, 'run_research_turns', force_targeted_probe,
        )
    original_build_spec = discovery_module.build_experiment_spec
    tamper_snapshot = {'enabled': True}

    def maybe_stale_spec(*args, **kwargs):
        spec = original_build_spec(*args, **kwargs)
        return replace(spec, source_snapshot_id='stale-snapshot') if tamper_snapshot['enabled'] else spec

    monkeypatch.setattr(discovery_module, 'build_experiment_spec', maybe_stale_spec)
    spec_runner_calls = []
    original_run_spec = discovery_module.run_spec

    def record_spec_runner_call(spec, runner, **kwargs):
        def record_and_run(executable_spec):
            spec_runner_calls.append(executable_spec.target_callsite_id)
            return runner(executable_spec)

        return original_run_spec(spec, record_and_run, **kwargs)

    monkeypatch.setattr(discovery_module, 'run_spec', record_spec_runner_call)
    app, runners = services(
        tmp_path,
        provide_coverage=True,
        clean_fuzz=project_name == 'binary-parser',
    )
    def new_task(target_id):
        return app.task_manager.create_task(Target(
            target_id=target_id, path=str(source),
            target_type=TargetType.PROJECT,
            metadata={
                'analysis_mode': 'research', 'execute': True,
                'local_authorized': True, 'fuzz_authorized': True,
                'dynamic_validation': True, 'rounds': [1],
                'time_budget_seconds': 3600,
                    'target_input_constraints': (
                        {'default': constraint_a}
                        if project_name == 'binary-parser'
                        else {
                            'src/libx.c:6': constraint_a,
                            'src/libx.c:10': constraint_b,
                        }
                    ),
            },
        ))

    # A stale ExperimentSpec snapshot must stop before the targeted EpisodeRunner.
    rejected_task = new_task(f'target-{project_name}-stale-spec')
    rejected_context = await app.orchestrator.run(rejected_task.task_id)
    assert spec_runner_calls == []
    rejected_messages = [
        message for message in rejected_context.messages
        if message.message_type == 'fuzz_result'
    ]
    assert len(rejected_messages) == 1
    rejected_stage = rejected_messages[0].payload['metadata']['stages']['targeted_probe']
    rejected_observation = rejected_stage['experiment_observation']
    assert rejected_stage['status'] == 'skipped_unresolved_callsite'
    assert rejected_observation['executed'] is False
    if project_name != 'binary-parser':
        assert targeted_outcomes[0].status == 'skipped_unresolved_callsite'
    # Staging a private candidate fixture is allowed for audit, but an
    # unresolved ExperimentSpec must never add it to the active fuzz corpus.
    assert not list((runners[0].workspace / 'corpus').glob('targeted-*'))

    # The same production task succeeds when the spec and ProgramIndex share
    # the authoritative source snapshot; the observation then reaches context.
    tamper_snapshot['enabled'] = False
    accepted_task = new_task(f'target-{project_name}-matched-spec')
    accepted_context = await app.orchestrator.run(accepted_task.task_id)
    accepted_messages = [
        message for message in accepted_context.messages
        if message.message_type == 'fuzz_result'
    ]
    assert len(accepted_messages) == 1
    targeted_stage = accepted_messages[0].payload['metadata']['stages']['targeted_probe']
    observation = targeted_stage['experiment_observation']
    assert observation['executed'] is True
    assert observation['run_class'] == 'hypothesis_test'
    # The readback must bind to the post-run private candidate corpus and its
    # exact coverage profile, not to a previously measured active corpus.
    pair_manifest = json.loads(Path(targeted_stage['pair_manifest']).read_text())
    assert pair_manifest['inputs'][0]['recipe_id'].startswith(expected_recipe_prefix)
    extension = '.json' if project_name == 'json-parser' else '.bin'
    targeted_files = list(
        Path(targeted_stage['pair_manifest']).parent.glob(
            f'candidate/targeted-*{extension}'
        )
    )
    assert len(targeted_files) == 3
    if project_name == 'binary-parser':
        # No callsite or vulnerable line is supplied in Task metadata. The
        # configured default describes only the authorized binary input layout.
        assert set(accepted_task.target.metadata['target_input_constraints']) == {
            'default',
        }
        workspace = Path(targeted_stage['pair_manifest']).parents[2]
        pre_execution = json.loads(
            (workspace / 'pre_execution_hypotheses.json').read_text(
                encoding='utf-8',
            ),
        )
        semantic_contexts = [
            item['semantic_context']
            for item in pre_execution['evidence_refs']
            if item['callsite_id'] == pair_manifest['target_callsite_id']
        ]
        assert len(semantic_contexts) == 1
        semantics = semantic_contexts[0]
        assert semantics['callsite']['callee'] == 'memcpy'
        assert semantics['length_semantics']['status'] == 'connected'
        extent_projection = semantics['length_semantics'][
            'input_extent_projection'
        ]
        assert extent_projection['status'] == 'available'
        assert len(extent_projection['field_candidates']) == 1
        extent_candidate = extent_projection['field_candidates'][0]
        assert 'data' in extent_candidate['entry_parameter']['declarator']
        assert extent_candidate['required_input_bytes_candidate'] == 3
        assert extent_candidate['sufficiency'] == 'unknown'
        assert extent_candidate['extent_check_status'] == 'available'
        extent_guard = extent_candidate['extent_check_candidates'][0]
        field_read_flow = extent_guard['field_read_control_flow']
        assert field_read_flow['status'] == 'bounded_syntax_cfg_candidate'
        assert field_read_flow['true_branch_reaches_field_read'] is False
        assert field_read_flow['false_branch_reaches_field_read'] is True
        assert field_read_flow[
            'entry_reaches_field_read_without_condition'
        ] is False
        assert field_read_flow['dominance'] == 'not_proven'
        assert any(
            'data[2]' in item['expression']
            for item in semantics['length_semantics']['source_assignments']
        )
        assert any(
            item['origin_status'] == 'entry_function_parameter_candidate'
            and item['name'] == 'data'
            for item in semantics['length_semantics']['input_parameter_origins']
        )
        assert any(
            item['declared_capacity_literal'] == 8
            for item in semantics['length_semantics']['destination_declarations']
        )
        cfg_candidate = next(
            item for item in semantics['control_flow_projection']['candidates']
            if 'length > 9' in item['condition']
        )
        assert cfg_candidate['false_branch_reaches_sink'] is True
        assert cfg_candidate['true_branch_reaches_sink'] is False
        assert cfg_candidate['entry_reaches_sink_without_condition'] is False
        state_lifecycle = semantics['state_lifecycle_projection']
        assert state_lifecycle['schema'] == 'state-lifecycle-candidates/1'
        assert state_lifecycle['status'] == 'available'
        assert state_lifecycle['source_snapshot_id'] == semantics[
            'source_snapshot_id'
        ]
        assert state_lifecycle['callsite_id'] == pair_manifest[
            'target_callsite_id'
        ]
        assert any(
            item['state_identifier'] == 'state'
            and item['compared_value'] == 'STATE_HEADER'
            and item['write_expression'] == 'STATE_HEADER'
            and item['condition_to_sink_control_flow']['status']
            == 'bounded_syntax_candidate'
            and item['condition_to_sink_control_flow'][
                'entry_reaches_condition'
            ] is True
            and item['condition_to_sink_control_flow'][
                'true_branch_reaches_sink'
            ] is False
            and item['condition_to_sink_control_flow'][
                'false_branch_reaches_sink'
            ] is True
            for item in state_lifecycle['state_write_guard_candidates']
        )
        assert any(
            item['callee'] == 'reset_state'
            and item['name_hint'] == 'reset_name_candidate'
            and item['related_identifiers'] == ['state']
            for item in state_lifecycle['related_call_candidates']
        )
        assert all(
            item['file_hash'] == semantics['callsite']['file_hash']
            for item in (
                state_lifecycle['state_write_guard_candidates']
                + state_lifecycle['related_call_candidates']
            )
        )

        for path in targeted_files:
            data = path.read_bytes()
            declared = int.from_bytes(data[2:3], 'little', signed=False)
            assert data[:2] == bytes.fromhex('4c58')
            assert len(data) == 3 + declared
            assert data[3:] == b'A' * declared
        assert pair_manifest['length_semantics_status'] == 'connected'
        assert re.fullmatch(
            r'[0-9a-f]{64}', pair_manifest['semantic_context_sha256'],
        )
        assert pair_manifest['experiment_spec']['status'] == 'ready'
        assert pair_manifest['experiment_spec']['falsification_condition']
    candidate_coverage = pair_manifest['coverage_readback']
    assert candidate_coverage['status'] == 'ok'
    assert candidate_coverage['corpus_identity_matches'] is True
    assert candidate_coverage['identity']['corpus_hash'] == candidate_coverage[
        'coverage_corpus_sha256'
    ]
    assert observation['callsite_reached'] is True
    assert observation['condition_met'] is None
    assert observation['mechanism_matched'] is None
    assert observation['hypothesis_tested'] is False
    assert targeted_stage['source_snapshot_id']
    assert len(spec_runner_calls) == 1
    if project_name != 'binary-parser':
        assert targeted_outcomes[1].status in {
            'targeted_probe_accepted', 'targeted_probe_rejected',
        }
        assert targeted_outcomes[1].facts['experiment_observation'] == observation
    else:
        turn_decision = accepted_messages[0].payload['metadata']['stages'][
            'turn_decision'
        ]
        assert any(
            step['action'] == 'targeted_probe'
            and step['status'] in {
                'targeted_probe_accepted', 'targeted_probe_rejected',
            }
            for step in turn_decision['steps']
        )
    assert any('round_0.log' in command for command in runners[1].commands)


@pytest.mark.asyncio
async def test_formal_task_turn_loop_switches_lead_a_to_b_and_keeps_evidence_separate(
    tmp_path, monkeypatch,
):
    """The formal Task uses the switched lead's callsite and probe inputs."""
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.turn_loop import TurnAction, run_research_turns

    source = tmp_path / 'json-parser'
    (source / 'include').mkdir(parents=True)
    (source / 'src').mkdir()
    (source / 'include' / 'libx.h').write_text(
        '#include <stddef.h>\n#include <stdint.h>\n'
        'void x_parse_a(const uint8_t *data, size_t size);\n'
        'void x_parse_b(const uint8_t *data, size_t size);\n',
        encoding='utf-8',
    )
    (source / 'src' / 'libx.c').write_text(
        '#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n'
        'void x_parse_a(const uint8_t *data, size_t size) {\n'
        '    char dst[8];\n'
        '    memcpy(dst, data, size);\n'
        '}\n'
        'void x_parse_b(const uint8_t *data, size_t size) {\n'
        '    char dst[8];\n'
        '    memcpy(dst, data, size);\n'
        '}\n',
        encoding='utf-8',
    )
    (source / 'CMakeLists.txt').write_text('project(json_parser C)\n', encoding='utf-8')

    # Seed a flat initial observation so the real policy traverses its normal
    # plateau ladder. All actions and targeted probes below remain the
    # production Discovery callbacks inside one formal Application Task.
    turn_results = []
    ledgers = []

    def run_flat_observation(obs, **kwargs):
        ledgers.append(kwargs['ledger'])
        result = run_research_turns(
            replace(
                obs, prev_ft=7, current_ft=7, coverage_state='ok',
                target_effectively_tested=True,
            ),
            **kwargs,
        )
        turn_results.append(result)
        return result

    monkeypatch.setattr(discovery_module, 'run_research_turns', run_flat_observation)
    app, runners = services(
        tmp_path, provide_coverage=True, clean_fuzz=True,
    )
    constraints = {
        'src/libx.c:6': 'json_field=data; capacity=8; length_unit=utf8_bytes',
        'src/libx.c:10': 'json_field=payload; capacity=16; length_unit=utf8_bytes',
    }
    task = app.task_manager.create_task(Target(
        target_id='target-json-parser-a-to-b', path=str(source),
        target_type=TargetType.PROJECT,
        metadata={
            'analysis_mode': 'research', 'execute': True,
            'local_authorized': True, 'fuzz_authorized': True,
            'dynamic_validation': True, 'rounds': [1],
            'research_turns': 4, 'longhaul_threshold': 99999,
            'time_budget_seconds': 3600,
            'target_input_constraints': constraints,
        },
    ))
    context = await app.orchestrator.run(task.task_id)

    assert context.task.status is TaskStatus.COMPLETED
    assert len(turn_results) == len(ledgers) == 1
    result = turn_results[0]
    assert [step.action for step in result.steps] == [
        TurnAction.PROBE_SEED, TurnAction.TARGETED_PROBE,
        TurnAction.FUZZ, TurnAction.TARGETED_PROBE,
    ]
    manifests = [
        json.loads(path.read_text(encoding='utf-8'))
        for path in runners[0].workspace.glob('targeted_probes/*/pair_manifest.json')
    ]
    by_recipe = {
        manifest['inputs'][0]['recipe_id']: manifest
        for manifest in manifests
    }
    pair_a = by_recipe['json-capacity:data:8']
    pair_b = by_recipe['json-capacity:payload:16']
    assert pair_a['hypothesis_id'] != pair_b['hypothesis_id']
    assert pair_a['target_callsite_id'] != pair_b['target_callsite_id']
    assert pair_a['coverage_readback']['corpus_identity_matches'] is True
    assert pair_b['coverage_readback']['corpus_identity_matches'] is True

    switch_step = next(
        step for step in result.steps
        if step.action == TurnAction.FUZZ and step.hypothesis_id == pair_b['hypothesis_id']
    )
    assert switch_step.facts['lead_callsite']['hypothesis_id'] == pair_a['hypothesis_id']
    assert switch_step.facts['result_callsite']['hypothesis_id'] == pair_b['hypothesis_id']
    probe_b_step = result.steps[-1]
    assert probe_b_step.action == TurnAction.TARGETED_PROBE
    assert probe_b_step.hypothesis_id == pair_b['hypothesis_id']
    assert probe_b_step.facts['lead_callsite']['callsite_id'] == pair_b['target_callsite_id']
    assert ledgers[0].state(pair_a['hypothesis_id']).status == 'switched'
    assert pair_b['experiment_observation']['callsite_reached'] is True
    assert pair_b['experiment_observation']['condition_met'] is None
    assert pair_b['experiment_observation']['mechanism_matched'] is None
    assert pair_b['experiment_observation']['hypothesis_tested'] is False


@pytest.mark.parametrize('execute,authorized,fail_build', [(False, False, False), (True, False, False), (True, True, True)])
@pytest.mark.asyncio
async def test_preparation_authorization_and_build_failure_do_not_claim_execution(tmp_path, execute, authorized, fail_build):
    source = project(tmp_path)
    app, runners = services(tmp_path, fail_build=fail_build)
    task = app.task_manager.create_task(Target(target_id='target-internal', path=str(source),
        target_type=TargetType.PROJECT, metadata={'analysis_mode': 'research', 'execute': execute,
          'local_authorized': authorized, 'fuzz_authorized': authorized,
          'dynamic_validation': authorized, 'rounds': [1], 'time_budget_seconds': 120}))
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
