"""CLI smoke test: stage 1+2 end-to-end on a local synthetic target, no docker."""
from __future__ import annotations

import json
import hashlib
from pathlib import Path

import pytest

import vulnagent.automation.cli as cli
from vulnagent.core.orchestrator import TaskLeaseBusyError
from vulnagent.automation.cli import (
    _harness_generation_requested,
    _research_settings,
    build_parser,
    run_pipeline,
)
from vulnagent.settings import Settings


def test_disable_aslr_is_opt_in_and_auditable() -> None:
    """ASLR is off by default: containers cannot honour it (seccomp)."""
    parser = build_parser()
    assert parser.parse_args([]).disable_aslr is False
    assert parser.parse_args(['--disable-aslr']).disable_aslr is True
    assert parser.parse_args(['--no-disable-aslr']).disable_aslr is False
    assert 'setarch x86_64 -R' in parser.format_help()
    assert 'unsupported_in_container_seccomp' in ' '.join(
        parser.format_help().split())


def test_time_budget_help_states_it_bounds_only_the_fuzz_campaign() -> None:
    """T4: --time-budget is the fuzz budget, not preparation/build/triage."""
    help_text = build_parser().format_help()
    normalized = ' '.join(help_text.split())

    assert 'Fuzz campaign wall-clock budget' in normalized
    assert 'Preparation, harness build and direction triage are NOT charged' in normalized


def test_cli_can_explicitly_select_deepseek_as_core_provider(
    tmp_path: Path, monkeypatch,
):
    monkeypatch.setattr(
        'vulnagent.automation.cli.get_settings',
        lambda: Settings(
            _env_file=None,
            llm_provider='ollama',
            reasoner_provider='ollama',
            deepseek_api_key='test-only-key',
        research_critic_enabled=True,
        research_fact_enabled=True,
        research_assistant_enabled=True,
        ),
    )
    args = build_parser().parse_args([
        '--provider', 'deepseek', '--model', 'deepseek-v4-flash',
    ])

    settings = _research_settings(args, tmp_path)

    assert settings.llm_provider == 'deepseek'
    assert settings.reasoner_provider == 'deepseek'
    assert settings.deepseek_model == 'deepseek-v4-flash'
    assert settings.reasoner_model == 'deepseek-v4-flash'
    assert settings.research_critic_enabled is False
    assert settings.research_fact_enabled is False
    assert settings.research_assistant_enabled is False


def test_configured_deepseek_default_also_disables_local_helpers(
    tmp_path: Path, monkeypatch,
):
    monkeypatch.setattr(
        'vulnagent.automation.cli.get_settings',
        lambda: Settings(
            _env_file=None,
            llm_provider='deepseek',
            reasoner_provider='mock',
            deepseek_api_key='test-only-key',
            research_critic_enabled=True,
            research_fact_enabled=True,
            research_assistant_enabled=True,
        ),
    )
    settings = _research_settings(build_parser().parse_args([]), tmp_path)

    assert settings.llm_provider == 'deepseek'
    assert settings.research_critic_enabled is False
    assert settings.research_fact_enabled is False
    assert settings.research_assistant_enabled is False


def test_explicit_provider_switch_clears_stale_reasoner_model(
    tmp_path: Path, monkeypatch,
):
    monkeypatch.setattr(
        'vulnagent.automation.cli.get_settings',
        lambda: Settings(
            _env_file=None,
            llm_provider='ollama',
            reasoner_provider='ollama',
            reasoner_model='qwen2.5:7b-instruct-q4_K_M',
            deepseek_api_key='test-only-key',
        ),
    )
    args = build_parser().parse_args(['--provider', 'deepseek'])

    settings = _research_settings(args, tmp_path)

    assert settings.llm_provider == 'deepseek'
    assert settings.reasoner_provider == 'deepseek'
    assert settings.reasoner_model == ''
    assert settings.deepseek_model == 'deepseek-flash'


def test_cli_model_option_without_provider_keeps_ollama_compatibility(
    tmp_path: Path, monkeypatch,
):
    monkeypatch.setattr(
        'vulnagent.automation.cli.get_settings',
        lambda: Settings(_env_file=None, llm_provider='deepseek'),
    )
    args = build_parser().parse_args(['--model', 'qwen2.5:7b'])

    settings = _research_settings(args, tmp_path)

    assert settings.llm_provider == 'ollama'
    assert settings.reasoner_provider == 'ollama'
    assert settings.reasoner_model == 'qwen2.5:7b'


def test_cli_preserves_configured_persistent_storage(
    tmp_path: Path, monkeypatch,
):
    configured = Settings(
        _env_file=None,
        storage_backend='sqlite',
        sqlite_path=str(tmp_path / 'vulnagent.db'),
        research_workspace_root=str(tmp_path / 'stable-research-workspaces'),
    )
    monkeypatch.setattr(
        'vulnagent.automation.cli.get_settings', lambda: configured,
    )
    resolved = _research_settings(build_parser().parse_args([]), tmp_path)

    assert resolved.storage_backend == 'sqlite'
    assert resolved.sqlite_path == configured.sqlite_path
    assert resolved.research_workspace_root == configured.research_workspace_root


def test_atomic_cli_artifact_replacement_keeps_previous_file_on_failure(
    tmp_path: Path, monkeypatch,
):
    path = tmp_path / 'verdict.json'
    path.write_text('previous-complete-value', encoding='utf-8')

    def fail_replace(_source, _destination):
        raise OSError('simulated atomic replace failure')

    monkeypatch.setattr(cli.os, 'replace', fail_replace)
    with pytest.raises(OSError, match='simulated atomic replace failure'):
        cli._write_text_atomically(path, 'partial-new-value')

    assert path.read_text(encoding='utf-8') == 'previous-complete-value'
    assert list(tmp_path.glob('.verdict.json.*.tmp')) == []


def test_provider_selection_does_not_enable_harness_generation():
    args = build_parser().parse_args(['--provider', 'mock'])
    assert _harness_generation_requested(args) is False
    seed_args = build_parser().parse_args([
        '--provider', 'deepseek', '--model', 'deepseek-flash',
        '--no-generate-harness', '--no-llm-guided-seeds',
    ])
    assert seed_args.no_llm_guided_seeds is True

    args = build_parser().parse_args(['--provider', 'deepseek'])
    assert _harness_generation_requested(args) is False

    args = build_parser().parse_args(['--provider', 'mock', '--generate-harness'])
    assert _harness_generation_requested(args) is True

    args = build_parser().parse_args(['--model', 'qwen2.5:7b'])
    assert _harness_generation_requested(args) is True

    args = build_parser().parse_args([
        '--provider', 'deepseek', '--model', 'deepseek-flash',
        '--no-generate-harness',
    ])
    assert _harness_generation_requested(args) is False
    with pytest.raises(SystemExit):
        build_parser().parse_args([
            '--generate-harness', '--no-generate-harness',
        ])


def test_cli_accepts_an_explicit_research_random_seed():
    args = build_parser().parse_args(['--random-seed', '12345'])
    assert args.random_seed == 12345


def test_cli_accepts_context_manifest_course_retest_scope():
    args = build_parser().parse_args([
        '--course-dataset', 'vulngym',
        '--course-task-dir', 'D:/course/tasks/01-vulngym',
        '--course-retest-context-manifest',
        '--provider', 'deepseek',
        '--execute',
    ])

    assert args.course_retest_context_manifest is True


def test_cli_accepts_output_budget_course_retest_scope():
    args = build_parser().parse_args([
        '--course-dataset', 'vulngym',
        '--course-task-dir', 'D:/course/tasks/01-vulngym',
        '--course-retest-output-budget',
        '--provider', 'deepseek',
        '--execute',
    ])

    assert args.course_retest_output_budget is True


def test_target_input_constraints_are_bounded_and_strict(tmp_path: Path):
    path = tmp_path / 'constraints.json'
    path.write_text(json.dumps({
        'default': 'json_field=data; capacity=32; length_unit=utf8_bytes',
        'src/parser.c:42': 'json_field=payload; capacity=64; length_unit=utf8_bytes',
        'cs-0123456789ab': 'json_field=blob; capacity=128; length_unit=utf8_bytes',
        'src/record.c:17': (
            'binary_length_field_offset=2; width=1; endian=little; '
            'capacity=8; payload_offset=3; magic_hex=5243; length_unit=bytes'
        ),
    }), encoding='utf-8')

    assert cli._load_target_input_constraints(path) == {
        'default': 'json_field=data; capacity=32; length_unit=utf8_bytes',
        'src/parser.c:42': 'json_field=payload; capacity=64; length_unit=utf8_bytes',
        'cs-0123456789ab': 'json_field=blob; capacity=128; length_unit=utf8_bytes',
        'src/record.c:17': (
            'binary_length_field_offset=2; width=1; endian=little; '
            'capacity=8; payload_offset=3; magic_hex=5243; length_unit=bytes'
        ),
    }


@pytest.mark.parametrize(
    ('payload', 'message'),
    [
        ('{"default":"json_field=data; capacity=8; length_unit=utf8_bytes",'
         '"default":"json_field=data; capacity=9; length_unit=utf8_bytes"}',
         'duplicate JSON key'),
        ('{"../outside.c:1":"json_field=data; capacity=8; length_unit=utf8_bytes"}',
         'relative file:positive-line'),
        ('{"src\\\\parser.c:01":"json_field=data; capacity=8; length_unit=utf8_bytes",'
         '"src/parser.c:1":"json_field=data; capacity=8; length_unit=utf8_bytes"}',
         'duplicate normalized constraint key'),
        ('{"default":"the parser copies user data"}', 'unsupported recipe'),
        ('{"default":NaN}', 'non-standard JSON constant'),
    ],
)
def test_target_input_constraints_reject_ambiguous_or_unsupported_content(
    tmp_path: Path, payload: str, message: str,
):
    path = tmp_path / 'bad-constraints.json'
    path.write_text(payload, encoding='utf-8')
    with pytest.raises(ValueError, match=message):
        cli._load_target_input_constraints(path)


def test_target_input_constraints_reject_oversized_file(tmp_path: Path):
    path = tmp_path / 'large-constraints.json'
    path.write_bytes(b' ' * (cli._MAX_TARGET_INPUT_CONSTRAINTS_BYTES + 1))
    with pytest.raises(ValueError, match='exceed 32768 bytes'):
        cli._load_target_input_constraints(path)


def _write_legal_samples_manifest(path: Path, sample_path: str = 'fixtures/legal.bin') -> Path:
    (path.parent / 'fixtures').mkdir(parents=True, exist_ok=True)
    (path.parent / 'fixtures' / 'legal.bin').write_bytes(b'legal input')
    path.write_text(json.dumps({
        'samples': [{
            'path': sample_path,
            'expected_behavior': 'successful parse',
            'oracle': {'oracle_type': 'exit_code', 'allowed_codes': [0]},
            'required': True,
        }],
    }), encoding='utf-8')
    return path


def test_legal_samples_manifest_binds_full_content_and_semantics(tmp_path: Path):
    manifest = _write_legal_samples_manifest(tmp_path / 'legal.json')

    samples = cli._load_legal_samples_manifest(manifest)

    expected_content = hashlib.sha256(b'legal input').hexdigest()
    assert samples == [{
        'path': str((tmp_path / 'fixtures' / 'legal.bin').resolve()),
        'sha256': expected_content,
        'expected_behavior': 'successful parse',
        'oracle': {'oracle_type': 'exit_code', 'allowed_codes': [0]},
        'required': True,
    }]


@pytest.mark.parametrize(
    ('sample_path', 'oracle', 'message'),
    [
        ('../outside.bin', {'oracle_type': 'exit_code', 'allowed_codes': [0]}, 'safe relative path'),
        ('fixtures/legal.bin', {'oracle_type': 'exit_code'}, 'requires declared allowed_codes'),
        ('fixtures/legal.bin', {'oracle_type': 'unknown'}, 'unknown behavior oracle type'),
    ],
)
def test_legal_samples_manifest_rejects_escape_and_unexecutable_oracles(
    tmp_path: Path, sample_path: str, oracle: dict[str, object], message: str,
):
    manifest = _write_legal_samples_manifest(tmp_path / 'legal.json')
    value = json.loads(manifest.read_text(encoding='utf-8'))
    value['samples'][0]['path'] = sample_path
    value['samples'][0]['oracle'] = oracle
    manifest.write_text(json.dumps(value), encoding='utf-8')

    with pytest.raises(ValueError, match=message):
        cli._load_legal_samples_manifest(manifest)


def test_legal_samples_manifest_rejects_duplicate_json_keys_and_large_inputs(tmp_path: Path):
    duplicate = tmp_path / 'duplicate.json'
    duplicate.write_text(
        '{"samples":[],"samples":[]}', encoding='utf-8',
    )
    with pytest.raises(ValueError, match='duplicate JSON key'):
        cli._load_legal_samples_manifest(duplicate)

    manifest = _write_legal_samples_manifest(tmp_path / 'large.json')
    sample = tmp_path / 'fixtures' / 'legal.bin'
    sample.write_bytes(b'x' * (cli._MAX_LEGAL_SAMPLE_BYTES + 1))
    with pytest.raises(ValueError, match='legal sample exceeds'):
        cli._load_legal_samples_manifest(manifest)


def test_cli_rejects_bad_recipe_before_service_or_output_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    constraints_path = tmp_path / 'invalid-constraints.json'
    constraints_path.write_text(
        '{"default":"guess a binary format from the source"}',
        encoding='utf-8',
    )
    output = tmp_path / 'must-not-exist'

    def unexpected_application(*args, **kwargs):
        raise AssertionError('invalid constraints must fail before app assembly')

    monkeypatch.setattr(cli, 'build_research_application', unexpected_application)
    with pytest.raises(SystemExit) as error:
        run_pipeline([
            '--target', str(tmp_path / 'authorized-source'),
            '--out', str(output),
            '--target-input-constraints', str(constraints_path),
        ])
    assert error.value.code == 2
    assert not output.exists()


def test_cli_rejects_bad_legal_samples_before_service_or_output_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    manifest = tmp_path / 'bad-legal.json'
    manifest.write_text(json.dumps({
        'samples': [{
            'path': 'fixtures/legal.bin',
            'oracle': {'oracle_type': 'exit_code'},
        }],
    }), encoding='utf-8')
    (tmp_path / 'fixtures').mkdir()
    (tmp_path / 'fixtures' / 'legal.bin').write_bytes(b'input')
    output = tmp_path / 'must-not-exist'

    def unexpected_application(*args, **kwargs):
        raise AssertionError('invalid legal sample oracle must fail before app assembly')

    monkeypatch.setattr(cli, 'build_research_application', unexpected_application)
    with pytest.raises(SystemExit) as error:
        run_pipeline([
            '--target', str(tmp_path / 'authorized-source'),
            '--out', str(output),
            '--legal-samples', str(manifest),
        ])
    assert error.value.code == 2
    assert not output.exists()


@pytest.mark.asyncio
async def test_resume_wait_retries_only_lease_contention(monkeypatch):
    class Orchestrator:
        calls = 0

        async def run(self, task_id):
            self.calls += 1
            if self.calls < 3:
                raise TaskLeaseBusyError("lease busy")
            return task_id

    sleeps = []

    async def fast_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(cli.asyncio, "sleep", fast_sleep)
    orchestrator = Orchestrator()
    assert await cli._resume_with_lease_wait(orchestrator, "original-task", 10.0) == "original-task"
    assert orchestrator.calls == 3
    assert len(sleeps) == 2

    class BrokenOrchestrator:
        async def run(self, task_id):
            raise RuntimeError("invalid checkpoint")

    with pytest.raises(RuntimeError, match="invalid checkpoint"):
        await cli._resume_with_lease_wait(BrokenOrchestrator(), "original-task", 10.0)

    always_busy = Orchestrator()
    with pytest.raises(TaskLeaseBusyError):
        await cli._resume_with_lease_wait(always_busy, "original-task", 0.0)
    assert always_busy.calls == 1


@pytest.mark.asyncio
async def test_resume_wait_does_not_acquire_task_after_timeout(monkeypatch):
    class Clock:
        now = 0.0

        def time(self):
            return self.now

    class BusyOnce:
        calls = 0

        async def run(self, task_id):
            self.calls += 1
            if self.calls == 1:
                raise TaskLeaseBusyError("lease busy")
            return task_id

    clock = Clock()
    orchestrator = BusyOnce()

    async def delayed_sleep(seconds):
        clock.now += seconds + 0.5

    monkeypatch.setattr(cli.asyncio, "get_running_loop", lambda: clock)
    monkeypatch.setattr(cli.asyncio, "sleep", delayed_sleep)
    with pytest.raises(TaskLeaseBusyError):
        await cli._resume_with_lease_wait(orchestrator, "original-task", 1.0)
    assert orchestrator.calls == 1


@pytest.mark.parametrize("value", ["-1", "nan", "inf", "3601"])
def test_resume_wait_rejects_invalid_limits(value: str):
    with pytest.raises(SystemExit):
        run_pipeline(["--resume-task-id", "task-existing", "--out", "output",
                      "--resume-wait-seconds", value])


@pytest.mark.parametrize(
    "extra",
    [
        ["--target", "new-target"],
        ["--legal-samples", "new-legal-samples.json"],
        ["--chunk-seconds", "900"],
    ],
)
def test_cli_resume_task_rejects_new_task_overrides(extra: list[str]):
    with pytest.raises(SystemExit) as error:
        run_pipeline([
            "--resume-task-id", "task-existing", *extra, "--out", "output",
        ])
    assert error.value.code == 2


def test_standalone_cli_resume_requires_persistent_sqlite(
    tmp_path: Path, monkeypatch,
):
    monkeypatch.setattr(
        "vulnagent.automation.cli.get_settings",
        lambda: Settings(_env_file=None, storage_backend="memory"),
    )
    with pytest.raises(RuntimeError, match="requires STORAGE_BACKEND=sqlite"):
        run_pipeline([
            "--resume-task-id", "task-existing", "--out", str(tmp_path / "out"),
        ])


def test_cli_no_execute_writes_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, git_repo: Path,
):
    proj = tmp_path / "libx-1.0"
    (proj / "include").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "include" / "libx.h").write_text(
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *buf, size_t len);\n",
        encoding="utf-8",
    )
    (proj / "src" / "libx.c").write_text("int x_parse(void *c,const void *b,int l){return 0;}\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    out = tmp_path / "auto_libx"
    constraints_path = tmp_path / 'target-input-constraints.json'
    constraints = {
        'default': 'json_field=data; capacity=32; length_unit=utf8_bytes',
    }
    constraints_path.write_text(
        json.dumps(constraints), encoding='utf-8',
    )
    legal_manifest = _write_legal_samples_manifest(tmp_path / 'legal-samples.json')
    captured: dict[str, object] = {}
    build_application = cli.build_research_application

    def observing_application(*, settings):
        app = build_application(settings=settings)
        create_task = app.task_manager.create_task

        def observe_task(target):
            task = create_task(target)
            captured['task'] = task
            return task

        monkeypatch.setattr(app.task_manager, 'create_task', observe_task)
        return app

    monkeypatch.setattr(cli, 'build_research_application', observing_application)
    rc = run_pipeline([
        "--target", str(proj), "--out", str(out),
        "--focus-symbol", "x_parse", "--exclude-symbol", "x_serialize",
        "--random-seed", "12345",
        '--target-input-constraints', str(constraints_path),
        '--legal-samples', str(legal_manifest),
    ])
    assert rc == 0
    verdict = json.loads((out / "verdict.json").read_text(encoding="utf-8"))
    assert verdict["stages"]["ingest"]["ok"] is True
    assert verdict["stages"]["harness"]["ok"] is True
    assert verdict["stages"]["episodes"]["status"] == "deferred (pass --execute to run docker)"
    assert (out / "conclusion.md").is_file()
    workspace = Path(verdict["artifact_directory"]) / "workspace"
    identity = json.loads(
        (Path(verdict["artifact_directory"]) / "run_identity.json")
        .read_text(encoding="utf-8")
    )
    assert identity["target_tree_hash"]
    assert identity["target_commit_known"] is True
    assert identity["target_repo_root"]
    assert identity["model_generation_enabled"] is False
    assert identity["research_random_seed"] == 12345
    canonical_constraints = json.dumps(
        constraints, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
    )
    expected_constraints_digest = hashlib.sha256(
        ('vulnagent-target-input-constraints/1\0' + canonical_constraints)
        .encode('utf-8')
    ).hexdigest()
    assert identity['target_input_constraints_status'] == 'available'
    assert identity['target_input_constraints_sha256'] == expected_constraints_digest
    task = captured['task']
    legal = task.target.metadata['legal_samples'][0]
    assert legal['path'] == str((tmp_path / 'fixtures' / 'legal.bin').resolve())
    assert legal['sha256'] == hashlib.sha256(b'legal input').hexdigest()
    assert (workspace / "harness" / "build.sh").is_file()
    assert (workspace / "harness" / "build_fixed.sh").is_file()
    # Shell scripts must be LF (dash rejects CRLF)
    sh_bytes = (workspace / "harness" / "build.sh").read_bytes()
    assert b"\r" not in sh_bytes
    # Single canonical source layout: out/workspace/src, not workspace/workspace/src
    assert (workspace / "src" / "CMakeLists.txt").is_file()
    assert not (workspace / "workspace").exists()
    assert verdict["task_id"]
    assert (out / "context.json").is_file()
    assert (out / "report.json").is_file()
    scope = json.loads((out / "research_scope.json").read_text(encoding="utf-8"))
    assert scope == {
        "focus_symbols": ["x_parse"],
        "excluded_symbols": ["x_serialize"],
    }
    # No CVE id anywhere in run-side artifacts.
    blob = (out / "verdict.json").read_text(encoding="utf-8") + (out / "conclusion.md").read_text(encoding="utf-8")
    assert "CVE-" not in blob
