"""WP1 combined acceptance: CLI and API read the same formal task.

The CLI entry point creates one Task through the shared Orchestrator and
exports the stored ContextRepository records. The same task_id must then be
readable through the API path (task / report / events endpoints backed by the
same application services). In prepare-only mode the run must:

* create no container (runner factory never invoked),
* call no model,
* never claim dynamic testing (no ``dynamic_testing`` lifecycle status),
* produce no confirmed finding.
"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.automation.cli import run_pipeline
from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.bootstrap import build_research_application
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.mock import MockLLM
from vulnagent.settings import Settings


class RecordingModel(MockLLM):
    """Count every generate() call so prepare-only provably touches no model."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    async def generate(self, prompt: str, **kwargs):
        self.calls += 1
        return await super().generate(prompt, **kwargs)


def _make_services(tmp_path: Path):
    settings = Settings(_env_file=None, vulnagent_profile='research', llm_provider='mock',
                        storage_backend='memory', binary_reverse_enabled=False)
    model = RecordingModel()
    runner_invocations: list[tuple[Path, str]] = []

    def recording_factory(workspace: Path, image: str):
        runner_invocations.append((workspace, image))
        raise AssertionError('prepare-only research mode must never start a container runner')

    engine = AutomationDiscoveryEngine(workspace_root=tmp_path / 'runs',
                                      fallback=MockFuzzEngine(),
                                      runner_factory=recording_factory)
    app = build_research_application(settings=settings, llm=model, discovery_engine=engine)
    return app, model, runner_invocations


def _project(tmp_path: Path) -> Path:
    source = tmp_path / 'input'
    source.mkdir()
    (source / 'input.c').write_text('int parse(const char *p, int n) { return 0; }\n',
                                    encoding='utf-8')
    (source / 'input.h').write_text('int parse(const char *p, int n);\n', encoding='utf-8')
    (source / 'CMakeLists.txt').write_text('project(input C)\n', encoding='utf-8')
    return source


def test_wp1_cli_prepare_only_task_is_read_identically_via_api(tmp_path: Path):
    source = _project(tmp_path)
    app, model, runner_invocations = _make_services(tmp_path)

    output = tmp_path / 'export'
    rc = run_pipeline(['--target', str(source), '--out', str(output)], services=app)
    assert rc == 0

    verdict = json.loads((output / 'verdict.json').read_text(encoding='utf-8'))
    report = json.loads((output / 'report.json').read_text(encoding='utf-8'))
    export_manifest = json.loads(
        (output / 'export_manifest.json').read_text(encoding='utf-8')
    )
    task_id = verdict['task_id']
    assert task_id
    assert export_manifest['schema'] == 'vulnagent-cli-export/1'
    assert export_manifest['identity']['task_id'] == task_id
    assert 'evidence.json' in export_manifest['files']

    # --- Prepare-only discipline: no container, no model, no dynamic claim. ---
    assert runner_invocations == []
    assert model.calls == 0
    assert verdict['stages']['episodes']['status'].startswith('deferred')
    assert verdict['stages'].get('build', {}).get('status') == 'deferred'
    assert verdict['verification']['count'] == 0
    assert report['content']['summary']['finding_count'] == 0
    assert report['content']['summary']['verification_count'] == 0
    assert report['content']['risk_summary']['counts']['confirmed'] == 0

    # --- Formal ContextRepository read path (same object the API consumes). ---
    stored = app.context_repository.get_context(task_id)
    assert stored is not None
    assert stored.task.task_id == task_id
    assert stored.task.status.value == 'completed'
    assert stored.task.target.target_id == verdict['target_id']
    assert [f.vulnerability_id for f in stored.findings] == []
    assert [v.vulnerability_id for v in stored.verifications] == []
    assert all(f.status.value != 'confirmed' for f in stored.findings)

    # --- API read path on the very same task_id. ---
    with TestClient(create_app(services=app, settings=app.settings)) as client:
        task_response = client.get(f'/api/tasks/{task_id}')
        assert task_response.status_code == 200
        api_task = task_response.json()
        # target identity identical on both sides
        assert api_task['task_id'] == task_id
        assert api_task['target']['target_id'] == verdict['target_id']
        assert api_task['target']['path'] == str(source)
        assert api_task['status'] == 'completed'

        report_response = client.get(f'/api/tasks/{task_id}/report')
        assert report_response.status_code == 200
        api_report = report_response.json()
        # report body identical: findings and verification projections match
        assert api_report['content']['summary'] == report['content']['summary']
        assert api_report['content']['findings'] == report['content']['findings']
        assert api_report['content']['verifications'] == report['content']['verifications']
        assert api_report['content']['risk_summary']['counts']['confirmed'] == 0

        # lifecycle never entered dynamic testing without --execute
        events = client.get(f'/api/tasks/{task_id}/events').json()
        status_chain = [e.get('payload', {}).get('status') for e in events]
        assert 'dynamic_testing' not in status_chain
        assert 'failed' not in status_chain

    # conclusion.md exists and stays a pure report projection
    conclusion = (output / 'conclusion.md').read_text(encoding='utf-8')
    assert task_id in conclusion
    assert 'CVE-' not in conclusion
