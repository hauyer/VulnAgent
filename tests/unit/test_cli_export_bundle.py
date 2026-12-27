from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import vulnagent.automation.cli as cli


def _read_manifest(output_dir: Path) -> dict:
    return json.loads(
        (output_dir / 'export_manifest.json').read_text(encoding='utf-8')
    )


def test_publish_export_bundle_commits_hashed_immutable_generation(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / 'export'
    files = {
        'task.json': '{"task_id":"task-a"}\n',
        'conclusion.md': '# completed\n',
    }

    manifest_path = cli._publish_export_bundle(
        output_dir,
        files,
        kind='research_task',
        identity={'task_id': 'task-a', 'target_id': 'target-a', 'run_id': 'a' * 20},
    )

    assert manifest_path == output_dir / 'export_manifest.json'
    manifest = _read_manifest(output_dir)
    assert manifest['schema'] == 'vulnagent-cli-export/1'
    assert manifest['kind'] == 'research_task'
    assert manifest['identity']['task_id'] == 'task-a'
    assert set(manifest['files']) == set(files)
    for name, content in files.items():
        entry = manifest['files'][name]
        snapshot_path = output_dir / entry['path']
        payload = content.encode('utf-8')
        assert snapshot_path.read_bytes() == payload
        assert entry['sha256'] == hashlib.sha256(payload).hexdigest()
        assert entry['size_bytes'] == len(payload)
        assert (output_dir / name).read_bytes() == payload


def test_failed_new_bundle_keeps_previous_manifest_snapshot_valid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output_dir = tmp_path / 'export'
    old_files = {
        'task.json': '{"task_id":"old"}\n',
        'verdict.json': '{"status":"completed"}\n',
    }
    cli._publish_export_bundle(
        output_dir,
        old_files,
        kind='research_task',
        identity={'task_id': 'old'},
    )
    previous_manifest = _read_manifest(output_dir)
    previous_generation = previous_manifest['generation_id']
    original_write = cli._write_text_atomically

    def fail_before_manifest_commit(path: Path, content: str) -> None:
        if path == output_dir / 'export_manifest.json':
            raise OSError('simulated manifest commit failure')
        original_write(path, content)

    monkeypatch.setattr(cli, '_write_text_atomically', fail_before_manifest_commit)
    with pytest.raises(OSError, match='simulated manifest commit failure'):
        cli._publish_export_bundle(
            output_dir,
            {
                'task.json': '{"task_id":"new"}\n',
                'verdict.json': '{"status":"failed"}\n',
            },
            kind='research_task',
            identity={'task_id': 'new'},
        )

    current_manifest = _read_manifest(output_dir)
    assert current_manifest['generation_id'] == previous_generation
    for name, entry in current_manifest['files'].items():
        path = output_dir / entry['path']
        content = path.read_bytes()
        assert hashlib.sha256(content).hexdigest() == entry['sha256']
        assert content.decode('utf-8') == old_files[name]


def test_export_readback_mismatch_does_not_commit_new_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output_dir = tmp_path / 'export'
    cli._publish_export_bundle(
        output_dir,
        {'task.json': '{"task_id":"old"}\n'},
        kind='research_task',
        identity={'task_id': 'old'},
    )
    previous_generation = _read_manifest(output_dir)['generation_id']
    original_write = cli._write_text_atomically

    def corrupt_compatibility_projection(path: Path, content: str) -> None:
        if path == output_dir / 'task.json' and 'new' in content:
            original_write(path, '{"task_id":"corrupted"}\n')
            return
        original_write(path, content)

    monkeypatch.setattr(cli, '_write_text_atomically', corrupt_compatibility_projection)
    with pytest.raises(OSError, match='read-back integrity check failed'):
        cli._publish_export_bundle(
            output_dir,
            {'task.json': '{"task_id":"new"}\n'},
            kind='research_task',
            identity={'task_id': 'new'},
        )

    manifest = _read_manifest(output_dir)
    assert manifest['generation_id'] == previous_generation
    old_entry = manifest['files']['task.json']
    old_snapshot = output_dir / old_entry['path']
    assert old_snapshot.read_text(encoding='utf-8') == '{"task_id":"old"}\n'


def test_publish_export_bundle_rejects_paths_and_non_json_identity(
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError, match='plain file names'):
        cli._publish_export_bundle(
            tmp_path / 'export', {'../task.json': '{}'},
            kind='research_task', identity={},
        )
    with pytest.raises(ValueError):
        cli._publish_export_bundle(
            tmp_path / 'export', {'task.json': '{}'},
            kind='research_task', identity={'not_finite': float('nan')},
        )


def test_cli_export_context_rejects_cross_task_and_target_records() -> None:
    task_id = 'task-a'
    target_id = 'target-a'
    context = SimpleNamespace(
        task=SimpleNamespace(
            task_id=task_id,
            target=SimpleNamespace(target_id=target_id),
        ),
        messages=[],
        evidence=[],
        verifications=[],
        reports=[],
        findings=[],
    )
    cli._validate_export_context_identity(
        context, expected_task_id=task_id, expected_target_id=target_id,
    )

    context.evidence.append(SimpleNamespace(task_id='foreign-task'))
    with pytest.raises(RuntimeError, match='evidence contains a foreign Task'):
        cli._validate_export_context_identity(
            context, expected_task_id=task_id, expected_target_id=target_id,
        )

    context.evidence.clear()
    context.findings.append(SimpleNamespace(
        task_id=task_id, target_id='foreign-target',
    ))
    with pytest.raises(RuntimeError, match='findings contain a foreign Task/target'):
        cli._validate_export_context_identity(
            context, expected_task_id=task_id, expected_target_id=target_id,
        )
