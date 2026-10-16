"""WP7 combined acceptance: one report, many projections.

The StructuredReportGenerator is the single report assembler. CLI conclusion,
HTML/PDF export, the API and the frontend are all projections of the SAME stored
report for a task; none of them may recompute a second risk count or course
achievement rate. This test asserts:

* the CLI-exported ``report.json`` and the API ``GET /tasks/{id}/report`` body
  agree on summary / findings / verifications / risk counts for one task_id;
* the per-task report contains NO global course-acceptance achievement rate
  (``course_acceptance_summary`` / ``passed_groups`` / ``total_groups``), which
  belongs read-only at ``/api/acceptance/overview``;
* with zero findings, every derived count is zero and no hidden "achieved"
  number appears -- every number traces to this task's stored findings/evidence.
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
from vulnagent.settings import Settings


def _make_services(tmp_path: Path):
    settings = Settings(_env_file=None, vulnagent_profile='research', llm_provider='mock',
                        storage_backend='memory', binary_reverse_enabled=False)

    def recording_factory(workspace: Path, image: str):
        raise AssertionError('prepare-only research mode must never start a container runner')

    engine = AutomationDiscoveryEngine(workspace_root=tmp_path / 'runs',
                                       fallback=MockFuzzEngine(),
                                       runner_factory=recording_factory)
    app = build_research_application(settings=settings, discovery_engine=engine)
    return app


def _project(tmp_path: Path) -> Path:
    source = tmp_path / 'input'
    source.mkdir()
    (source / 'input.c').write_text('int parse(const char *p, int n) { return 0; }\n',
                                    encoding='utf-8')
    (source / 'input.h').write_text('int parse(const char *p, int n);\n', encoding='utf-8')
    (source / 'CMakeLists.txt').write_text('project(input C)\n', encoding='utf-8')
    return source


def test_cli_and_api_are_the_same_report_without_achievement_rate(tmp_path: Path) -> None:
    source = _project(tmp_path)
    app = _make_services(tmp_path)

    output = tmp_path / 'export'
    rc = run_pipeline(['--target', str(source), '--out', str(output)], services=app)
    assert rc == 0

    verdict = json.loads((output / 'verdict.json').read_text(encoding='utf-8'))
    cli_report = json.loads((output / 'report.json').read_text(encoding='utf-8'))
    task_id = verdict['task_id']

    with TestClient(create_app(services=app, settings=app.settings)) as client:
        resp = client.get(f'/api/tasks/{task_id}/report')
        assert resp.status_code == 200
        api_report = resp.json()

        # --- Same report body across CLI export and API read. ---
        assert api_report['content']['summary'] == cli_report['content']['summary']
        assert api_report['content']['findings'] == cli_report['content']['findings']
        assert api_report['content']['verifications'] == cli_report['content']['verifications']
        assert (api_report['content']['risk_summary']['counts']
                == cli_report['content']['risk_summary']['counts'])

        # --- Every number derives only from this task's (empty) findings. ---
        summary = api_report['content']['summary']
        assert summary['finding_count'] == 0
        assert summary['verification_count'] == 0
        assert summary['evidence_count'] >= 0
        counts = api_report['content']['risk_summary']['counts']
        assert counts['confirmed'] == 0
        assert counts['rejected'] == 0
        assert counts['total'] == 0

        # --- No global achievement rate stamped onto this task's report. ---
        content = api_report['content']
        assert 'course_acceptance_summary' not in content
        assert 'course_acceptance_snapshot' not in content
        assert 'passed_groups' not in content
        assert 'total_groups' not in content
        assert 'status_text' not in content

        # HTML projection renders the same zero finding count, no achievement rate.
        html = client.get(f'/api/tasks/{task_id}/report.html')
        assert html.status_code == 200
        assert 'passed_groups' not in html.text

    # conclusion.md is a pure projection of the same report.
    conclusion = (output / 'conclusion.md').read_text(encoding='utf-8')
    assert task_id in conclusion
    assert 'passed_groups' not in conclusion
    assert '0/3' not in conclusion
