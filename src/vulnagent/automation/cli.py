"""Compatibility CLI over the same application graph used by the HTTP API.

No second task lifecycle, verifier or report generator lives here. The CLI
creates one formal Task, runs the shared Orchestrator, and exports the records
already persisted in the ContextRepository. Verification outcomes are only
read back from the formal ``VerificationResult`` objects produced by
VerificationAgent -- this module never synthesizes a verification stage status
of its own.

Research mode defaults to target preparation only (admission ingest plus
harness/build materials; no container, no model, no dynamic run). Dynamic
execution requires explicit ``--execute`` together with the local-authorization
metadata and the round budgets, exactly as the API enforces it.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import uuid
from collections.abc import Mapping
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from vulnagent.bootstrap import (
    NATIVE_PROFILE,
    REPOSITORY_ROOT,
    ApplicationServices,
    build_native_application,
    build_research_application,
)
from vulnagent.sandbox.native_toolchain import (
    NativeToolchainUnavailable,
    probe_native_toolchain,
)
from vulnagent.automation.legacy_scan_migration import (
    MigrationResult,
    apply_migration,
    plan_migration,
    rollback_migration,
    verify_migration,
    write_migration_report,
)
from vulnagent.automation.harness_lifecycle import intake_metadata_with_taint_entries
from vulnagent.report.patch_certificates import read_patch_block
from vulnagent.automation.stages.ablation import (
    ABLATABLE_STAGES,
    WIRED_ABLATIONS,
    normalize_ablated_stages,
)
from vulnagent.cases.course_import_adapter import parse_all_materials
from vulnagent.cases.course_import_service import ImportReport
from vulnagent.contracts import (
    ANALYSIS_MODE_COURSE_TASK,
    ANALYSIS_MODE_KEY,
    ANALYSIS_MODE_NATIVE_FUZZ,
    ANALYSIS_MODE_RESEARCH,
    AgentMessageType,
    Target,
    TargetType,
    TaskStatus,
)
from vulnagent.core.orchestrator import TaskLeaseBusyError
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE
from vulnagent.settings import get_settings
from vulnagent.research.input_recipe import (
    parse_binary_length_condition,
    parse_json_capacity_condition,
)
from vulnagent.utils.ids import new_target_id

logger = logging.getLogger(__name__)


def _write_text_atomically(path: Path, content: str) -> None:
    """Replace one CLI artifact only after its complete contents are durable."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f'.{path.name}.{uuid.uuid4().hex}.tmp')
    try:
        with temporary.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            logger.warning('unable to remove temporary CLI artifact %s', temporary)


def _publish_export_bundle(
    output_dir: Path,
    files: dict[str, str],
    *,
    kind: str,
    identity: dict[str, object],
) -> Path:
    """Publish one immutable export generation and commit it with a manifest.

    The familiar files at ``output_dir`` remain as compatibility projections.
    A manifest points to a complete, immutable generation under
    ``export_generations/<id>`` and is atomically replaced only after that
    generation and all compatibility files are written. Readers that need a
    consistent multi-file view should follow the manifest and verify hashes.
    """
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError('export kind must be non-empty')
    if not isinstance(files, dict) or not files:
        raise ValueError('export bundle must contain at least one file')
    if not isinstance(identity, dict):
        raise ValueError('export identity must be an object')

    normalized_files: dict[str, str] = {}
    for name, content in files.items():
        if (
            not isinstance(name, str)
            or not name
            or name in {'.', '..'}
            or Path(name).name != name
            or '/' in name
            or '\\' in name
            or '\x00' in name
        ):
            raise ValueError('export file names must be plain file names')
        if not isinstance(content, str):
            raise ValueError(f'export content for {name!r} must be text')
        normalized_files[name] = content

    # Validate metadata before creating filesystem output. allow_nan=False
    # prevents a manifest that is syntactically JSON but not interoperable.
    json.dumps(identity, ensure_ascii=False, allow_nan=False)
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    generation_root = output_dir / 'export_generations'
    generation_root.mkdir(parents=True, exist_ok=True)
    generation_root = generation_root.resolve()
    if not generation_root.is_relative_to(output_dir):
        raise ValueError('export generation directory escapes output directory')

    generation_id = uuid.uuid4().hex
    staging_dir = generation_root / f'.{generation_id}.tmp'
    generation_dir = generation_root / generation_id
    staging_dir.mkdir(exist_ok=False)
    committed_generation = False
    try:
        file_records: dict[str, dict[str, object]] = {}
        for name, content in sorted(normalized_files.items()):
            content_bytes = content.encode('utf-8')
            _write_text_atomically(staging_dir / name, content)
            file_records[name] = {
                'path': f'export_generations/{generation_id}/{name}',
                'sha256': hashlib.sha256(content_bytes).hexdigest(),
                'size_bytes': len(content_bytes),
            }

        # The directory is only reachable through a committed manifest once
        # it has been completely written. Both paths are on the same volume.
        if os.path.lexists(generation_dir):
            raise FileExistsError(
                f'export generation already exists: {generation_id}'
            )
        os.replace(staging_dir, generation_dir)
        committed_generation = True

        for name, content in sorted(normalized_files.items()):
            _write_text_atomically(output_dir / name, content)

        # Hash the bytes that were actually persisted, rather than trusting
        # only the in-memory serialization that was intended to be written.
        for name, record in file_records.items():
            expected_sha256 = record['sha256']
            expected_size = record['size_bytes']
            for persisted_path in (
                generation_dir / name,
                output_dir / name,
            ):
                payload = persisted_path.read_bytes()
                if (
                    len(payload) != expected_size
                    or hashlib.sha256(payload).hexdigest() != expected_sha256
                ):
                    raise OSError(
                        f'export read-back integrity check failed for {name}'
                    )

        manifest = {
            'schema': 'vulnagent-cli-export/1',
            'generation_id': generation_id,
            'kind': kind,
            'created_at': datetime.now(timezone.utc).isoformat(),
            'identity': identity,
            'files': file_records,
        }
        manifest_text = json.dumps(
            manifest, ensure_ascii=False, indent=2, allow_nan=False,
        ) + '\n'
        manifest_path = output_dir / 'export_manifest.json'
        _write_text_atomically(manifest_path, manifest_text)
        return manifest_path
    except BaseException:
        # This directory is unique to this call and remains inside the
        # validated generation root. Preserve any already-published snapshot;
        # it may be useful for diagnosing a failed final manifest write.
        if staging_dir.exists():
            try:
                shutil.rmtree(staging_dir)
            except OSError:
                logger.warning('unable to remove incomplete export staging %s', staging_dir)
        if committed_generation:
            logger.warning(
                'export generation %s was written but not committed by manifest',
                generation_id,
            )
        raise


_MAX_TARGET_INPUT_CONSTRAINTS_BYTES = 32 * 1024
_MAX_TARGET_INPUT_CONSTRAINTS_ENTRIES = 64
_MAX_LEGAL_SAMPLES_MANIFEST_BYTES = 32 * 1024
_MAX_LEGAL_SAMPLE_COUNT = 16
_MAX_LEGAL_SAMPLE_BYTES = 4 * 1024 * 1024
_MAX_LEGAL_SAMPLE_TOTAL_BYTES = 16 * 1024 * 1024
_MAX_LEGAL_SAMPLE_PATH_CHARS = 512


def _reject_json_constant(value: str) -> None:
    raise ValueError(f'non-standard JSON constant is not allowed: {value}')


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key: {key!r}')
        result[key] = value
    return result


def _validate_input_constraint_key(key: str) -> str:
    if key == 'default':
        return key
    if re.fullmatch(r'cs-[0-9a-f]{12}', key):
        return key
    if not key or len(key) > 512 or '\x00' in key or '\n' in key or '\r' in key:
        raise ValueError('constraint keys must be bounded callsite IDs or file:line locators')

    locator = key.replace('\\', '/')
    file_name, separator, line_text = locator.rpartition(':')
    if (
        not separator
        or not file_name
        or not line_text.isascii()
        or not line_text.isdecimal()
        or int(line_text) < 1
        or locator.startswith('/')
        or re.match(r'^[A-Za-z]:', locator)
        or any(part in {'', '.', '..'} for part in file_name.split('/'))
    ):
        raise ValueError(
            f'constraint key {key!r} must be default, a stable cs- ID, '
            'or a relative file:positive-line locator'
        )
    return f'{file_name}:{int(line_text)}'


def validate_target_input_constraints(value: object) -> dict[str, str]:
    """Validate a recipe mapping before a Task or experiment is registered."""
    if not isinstance(value, Mapping) or not value:
        raise ValueError('target input constraints must be a non-empty JSON object')
    if len(value) > _MAX_TARGET_INPUT_CONSTRAINTS_ENTRIES:
        raise ValueError(
            f'target input constraints exceed {_MAX_TARGET_INPUT_CONSTRAINTS_ENTRIES} entries'
        )

    constraints: dict[str, str] = {}
    for raw_key, recipe in value.items():
        if not isinstance(raw_key, str) or not isinstance(recipe, str):
            raise ValueError('target input constraint keys and recipes must be strings')
        key = _validate_input_constraint_key(raw_key)
        if key in constraints:
            raise ValueError(f'duplicate normalized constraint key: {key!r}')
        if len(recipe) > 512 or not (
            parse_json_capacity_condition(recipe)
            or parse_binary_length_condition(recipe)
        ):
            raise ValueError(
                f'unsupported recipe for {key!r}; expected the explicit JSON-capacity '
                'or binary-length recipe format'
            )
        constraints[key] = recipe
    canonical = json.dumps(
        constraints, sort_keys=True, separators=(',', ':'),
        ensure_ascii=False, allow_nan=False,
    ).encode('utf-8')
    if len(canonical) > _MAX_TARGET_INPUT_CONSTRAINTS_BYTES:
        raise ValueError(
            f'target input constraints exceed {_MAX_TARGET_INPUT_CONSTRAINTS_BYTES} bytes'
        )
    return constraints


def _load_target_input_constraints(path_value: str | Path) -> dict[str, str]:
    """Read a bounded, owner-supplied recipe map and reject ambiguous input."""
    path = Path(path_value)
    try:
        before = path.lstat()
    except OSError as exc:
        raise ValueError(f'cannot read target input constraints: {exc}') from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ValueError('target input constraints must be a regular, non-symlink file')
    if before.st_size > _MAX_TARGET_INPUT_CONSTRAINTS_BYTES:
        raise ValueError(
            f'target input constraints exceed {_MAX_TARGET_INPUT_CONSTRAINTS_BYTES} bytes'
        )
    try:
        with path.open('rb') as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            ):
                raise ValueError('target input constraints changed while opening')
            payload = stream.read(_MAX_TARGET_INPUT_CONSTRAINTS_BYTES + 1)
    except OSError as exc:
        raise ValueError(f'cannot read target input constraints: {exc}') from exc
    if len(payload) > _MAX_TARGET_INPUT_CONSTRAINTS_BYTES:
        raise ValueError(
            f'target input constraints exceed {_MAX_TARGET_INPUT_CONSTRAINTS_BYTES} bytes'
        )
    try:
        decoded = payload.decode('utf-8')
        value = json.loads(
            decoded,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f'invalid target input constraints JSON: {exc}') from exc
    return validate_target_input_constraints(value)


def load_target_input_constraints(path_value: str | Path) -> dict[str, str]:
    """Public adapter used by experiment coordinators to validate a recipe file."""
    return _load_target_input_constraints(path_value)


def _is_reparse_point(file_stat: os.stat_result) -> bool:
    """Return whether a Windows filesystem entry is a reparse point."""
    return bool(getattr(file_stat, 'st_file_attributes', 0) & 0x400)


def _load_bounded_json_file(path: Path, *, limit: int, label: str) -> object:
    """Read one regular, non-link JSON file without following a swap race."""
    try:
        before = path.lstat()
    except OSError as exc:
        raise ValueError(f'cannot read {label}: {exc}') from exc
    if (
        stat.S_ISLNK(before.st_mode)
        or _is_reparse_point(before)
        or not stat.S_ISREG(before.st_mode)
    ):
        raise ValueError(f'{label} must be a regular, non-link file')
    if before.st_size > limit:
        raise ValueError(f'{label} exceeds {limit} bytes')
    try:
        with path.open('rb') as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or _is_reparse_point(opened)
                or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            ):
                raise ValueError(f'{label} changed while opening')
            payload = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
        current = path.lstat()
    except OSError as exc:
        raise ValueError(f'cannot read {label}: {exc}') from exc
    if len(payload) > limit:
        raise ValueError(f'{label} exceeds {limit} bytes')
    identity_before = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
    identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    identity_path = (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns)
    if identity_before != identity_after or identity_after != identity_path:
        raise ValueError(f'{label} changed while reading')
    try:
        return json.loads(
            payload.decode('utf-8'),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f'invalid {label} JSON: {exc}') from exc


def _hash_legal_sample(path: Path, *, max_bytes: int) -> tuple[str, int]:
    """Hash a bounded regular sample while rejecting replacement or mutation."""
    try:
        before = path.lstat()
    except OSError as exc:
        raise ValueError(f'cannot read legal sample {path}: {exc}') from exc
    if (
        stat.S_ISLNK(before.st_mode)
        or _is_reparse_point(before)
        or not stat.S_ISREG(before.st_mode)
    ):
        raise ValueError(f'legal sample must be a regular, non-link file: {path}')
    if before.st_size > max_bytes:
        raise ValueError(f'legal sample exceeds {max_bytes} bytes: {path}')
    digest = hashlib.sha256()
    total = 0
    try:
        with path.open('rb') as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or _is_reparse_point(opened)
                or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            ):
                raise ValueError(f'legal sample changed while opening: {path}')
            while chunk := stream.read(64 * 1024):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f'legal sample exceeds {max_bytes} bytes: {path}')
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        current = path.lstat()
    except OSError as exc:
        raise ValueError(f'cannot hash legal sample {path}: {exc}') from exc
    identity_before = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
    identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    identity_path = (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns)
    if total != before.st_size or identity_before != identity_after or identity_after != identity_path:
        raise ValueError(f'legal sample changed while hashing: {path}')
    return digest.hexdigest(), total


def _validate_legal_sample_oracle(value: object, *, index: int) -> dict[str, object]:
    """Validate one sample's executable oracle using the verification owner."""
    if not isinstance(value, dict) or not value:
        raise ValueError(f'legal sample {index} requires a non-empty oracle object')
    try:
        canonical = json.dumps(
            value, sort_keys=True, separators=(',', ':'),
            ensure_ascii=False, allow_nan=False,
        )
        if len(canonical.encode('utf-8')) > 4096:
            raise ValueError('oracle exceeds 4096 bytes')
        from vulnagent.verification.behavior_oracle import build_oracle

        build_oracle(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'legal sample {index} has an invalid oracle: {exc}') from exc

    kind = str(value.get('oracle_type') or value.get('kind') or '').strip().lower()
    oracle_fields = {
        'exit_code': {'oracle_type', 'kind', 'allowed_codes', 'exit_codes'},
        'target_test_suite': {'oracle_type', 'kind', 'expected_exit_code'},
        'json_output': {'oracle_type', 'kind', 'required_fields', 'expected_values'},
        'output_file': {'oracle_type', 'kind', 'path', 'file', 'must_exist', 'sha256'},
        'protocol_response': {
            'oracle_type', 'kind', 'expected_substring', 'contains', 'stream',
        },
    }
    if set(value) - oracle_fields.get(kind, set()):
        raise ValueError(f'legal sample {index} oracle contains unsupported fields')
    if kind in {'exit_code', 'target_test_suite'}:
        field_name = 'allowed_codes' if kind == 'exit_code' else 'expected_exit_code'
        codes = value.get(field_name, value.get('exit_codes') if kind == 'exit_code' else 0)
        if kind == 'exit_code' and (
            not isinstance(codes, list)
            or not codes
            or len(codes) > 32
            or any(type(code) is not int or not -255 <= code <= 255 for code in codes)
        ):
            raise ValueError(
                f'legal sample {index} exit_code oracle needs 1..32 integer allowed_codes'
            )
        if kind == 'target_test_suite' and (type(codes) is not int or not -255 <= codes <= 255):
            raise ValueError(
                f'legal sample {index} target_test_suite oracle needs an integer expected_exit_code'
            )
    elif kind == 'json_output':
        fields = value.get('required_fields') or []
        expected = value.get('expected_values') or {}
        if (
            not isinstance(fields, list)
            or any(not isinstance(field, str) or not field or len(field) > 128 for field in fields)
            or not isinstance(expected, dict)
            or any(not isinstance(field, str) or not field or len(field) > 128 for field in expected)
            or (not fields and not expected)
        ):
            raise ValueError(f'legal sample {index} json_output oracle has no valid field checks')
    elif kind == 'output_file':
        output_path = value.get('path') or value.get('file')
        if not isinstance(output_path, str) or not output_path or len(output_path) > 512:
            raise ValueError(f'legal sample {index} output_file oracle needs a bounded relative path')
        if not _safe_relative_manifest_path(output_path):
            raise ValueError(f'legal sample {index} output_file oracle path must be relative and traversal-free')
        expected_hash = value.get('sha256')
        if 'must_exist' in value and type(value['must_exist']) is not bool:
            raise ValueError(f'legal sample {index} output_file must_exist must be boolean')
        if expected_hash is not None and (
            not isinstance(expected_hash, str)
            or re.fullmatch(r'[0-9a-fA-F]{64}', expected_hash) is None
        ):
            raise ValueError(f'legal sample {index} output_file oracle sha256 must be 64 hex characters')
        if isinstance(expected_hash, str):
            value = dict(value)
            value['sha256'] = expected_hash.lower()
    elif kind == 'protocol_response':
        response = value.get('expected_substring') or value.get('contains')
        stream = value.get('stream', 'stdout')
        if (
            not isinstance(response, str)
            or not response
            or len(response) > 1024
            or not isinstance(stream, str)
            or stream not in {'stdout', 'stderr'}
        ):
            raise ValueError(f'legal sample {index} protocol_response oracle is invalid')
    return dict(value)


def _safe_relative_manifest_path(value: str) -> bool:
    """Accept only unambiguous slash-separated relative manifest paths."""
    if (
        not value
        or len(value) > _MAX_LEGAL_SAMPLE_PATH_CHARS
        or '\x00' in value
        or '\\' in value
        or ':' in value
        or value.startswith('/')
        or re.match(r'^[A-Za-z]:', value)
    ):
        return False
    parts = value.split('/')
    return all(part not in {'', '.', '..'} for part in parts)


def _load_legal_samples_manifest(path_value: str | Path) -> list[dict[str, object]]:
    """Load a small owner-provided legal regression suite and bind its identity.

    Paths are relative to the manifest, confined to its directory, and may not
    traverse symlinks/reparse points. Each sample has an explicit executable
    oracle and a full SHA-256 recorded before a Task is created.
    """
    manifest_path = Path(path_value)
    value = _load_bounded_json_file(
        manifest_path, limit=_MAX_LEGAL_SAMPLES_MANIFEST_BYTES,
        label='legal samples manifest',
    )
    if not isinstance(value, dict) or set(value) != {'samples'}:
        raise ValueError('legal samples manifest must contain only a "samples" array')
    samples_value = value.get('samples')
    if not isinstance(samples_value, list) or not 1 <= len(samples_value) <= _MAX_LEGAL_SAMPLE_COUNT:
        raise ValueError(f'legal samples manifest needs 1..{_MAX_LEGAL_SAMPLE_COUNT} samples')
    try:
        root = manifest_path.parent.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f'cannot resolve legal samples manifest directory: {exc}') from exc
    total_bytes = 0
    seen: set[str] = set()
    samples: list[dict[str, object]] = []
    for index, item in enumerate(samples_value):
        if not isinstance(item, dict) or set(item) - {
            'path', 'expected_behavior', 'oracle', 'required',
        }:
            raise ValueError(f'legal sample {index} must be an object with supported fields')
        relative = item.get('path')
        if not isinstance(relative, str) or not _safe_relative_manifest_path(relative):
            raise ValueError(f'legal sample {index} path must be a safe relative path')
        sample_path = root.joinpath(*relative.split('/'))
        current = root
        for component in relative.split('/'):
            current = current / component
            try:
                component_stat = current.lstat()
            except OSError as exc:
                raise ValueError(f'legal sample {index} is missing: {relative!r}: {exc}') from exc
            if stat.S_ISLNK(component_stat.st_mode) or _is_reparse_point(component_stat):
                raise ValueError(f'legal sample {index} path crosses a link/reparse point: {relative!r}')
        try:
            resolved = sample_path.resolve(strict=True)
        except OSError as exc:
            raise ValueError(f'legal sample {index} cannot be resolved: {relative!r}: {exc}') from exc
        if not resolved.is_relative_to(root):
            raise ValueError(f'legal sample {index} escapes manifest directory: {relative!r}')
        dedupe_key = os.path.normcase(str(resolved))
        if dedupe_key in seen:
            raise ValueError(f'duplicate legal sample path: {relative!r}')
        seen.add(dedupe_key)
        digest, size = _hash_legal_sample(resolved, max_bytes=_MAX_LEGAL_SAMPLE_BYTES)
        total_bytes += size
        if total_bytes > _MAX_LEGAL_SAMPLE_TOTAL_BYTES:
            raise ValueError(
                f'legal sample suite exceeds {_MAX_LEGAL_SAMPLE_TOTAL_BYTES} total bytes'
            )
        expected = item.get('expected_behavior', 'clean_exit_with_output')
        if not isinstance(expected, str) or not expected.strip() or len(expected) > 256:
            raise ValueError(f'legal sample {index} expected_behavior must be 1..256 characters')
        required = item.get('required', True)
        if type(required) is not bool:
            raise ValueError(f'legal sample {index} required must be boolean')
        oracle = _validate_legal_sample_oracle(item.get('oracle'), index=index)
        samples.append({
            'path': str(resolved),
            'sha256': digest,
            'expected_behavior': expected.strip(),
            'oracle': oracle,
            'required': required,
        })
    return samples


def _validate_export_context_identity(
    context,
    *,
    expected_task_id: str,
    expected_target_id: str,
) -> None:
    """Refuse to export a Context whose records cross Task or target bounds."""
    task = getattr(context, 'task', None)
    if (
        getattr(task, 'task_id', None) != expected_task_id
        or getattr(getattr(task, 'target', None), 'target_id', None)
        != expected_target_id
    ):
        raise RuntimeError('stored Context Task/target identity mismatch; export refused')

    collections = (
        ('messages', 'task_id'),
        ('evidence', 'task_id'),
        ('verifications', 'task_id'),
        ('reports', 'task_id'),
    )
    for collection_name, identity_field in collections:
        values = getattr(context, collection_name, None)
        if not isinstance(values, list):
            raise RuntimeError(
                f'stored Context {collection_name} is invalid; export refused'
            )
        if any(getattr(item, identity_field, None) != expected_task_id for item in values):
            raise RuntimeError(
                f'stored Context {collection_name} contains a foreign Task; export refused'
            )

    findings = getattr(context, 'findings', None)
    if not isinstance(findings, list) or any(
        getattr(item, 'task_id', None) != expected_task_id
        or getattr(item, 'target_id', None) != expected_target_id
        for item in findings
    ):
        raise RuntimeError(
            'stored Context findings contain a foreign Task/target; export refused'
        )


def build_parser() -> argparse.ArgumentParser:
    """Preserve the automation command while selecting the unified service."""
    parser = argparse.ArgumentParser(prog='python -m vulnagent.automation')
    parser.add_argument('--target', default=None)
    parser.add_argument(
        '--course-dataset', choices=('vulngym', 'cybergym', 'exploitgym'),
        default=None,
        help='Run one explicitly authorized local course task through the formal Task graph.',
    )
    parser.add_argument(
        '--course-task-dir', default=None,
        help='Existing local task directory for --course-dataset; no materials are downloaded.',
    )
    parser.add_argument(
        '--course-retest', action='store_true',
        help=(
            'Use the single controlled retest slot for an already consumed '
            'VulnGym identity; it is recorded as a repeat, not a fresh case.'
        ),
    )
    parser.add_argument(
        '--course-retest-code-correction', action='store_true',
        help=(
            'Use the separate one-time code-correction regression slot for an '
            'already consumed VulnGym identity; it remains a repeated sample.'
        ),
    )
    parser.add_argument(
        '--course-retest-provider-telemetry', action='store_true',
        help=(
            'Use the separate one-time Provider-telemetry regression slot for '
            'an already consumed VulnGym identity; it remains a repeated sample.'
        ),
    )
    parser.add_argument(
        '--course-retest-context-manifest', action='store_true',
        help=(
            'Use the one-time context-manifest regression slot for an already '
            'consumed VulnGym identity; it remains a repeated sample.'
        ),
    )
    parser.add_argument(
        '--course-retest-output-budget', action='store_true',
        help=(
            'Use the one-time output-budget regression slot for an already '
            'consumed VulnGym identity; it remains a repeated sample.'
        ),
    )
    parser.add_argument(
        '--target-input-constraints', default=None,
        help='Local JSON recipe map keyed by stable callsite ID, exact file:line, or default.',
    )
    parser.add_argument(
        '--legal-samples', default=None,
        help='Bounded JSON manifest of legal regression inputs and executable oracles.',
    )
    parser.add_argument('--out', default=None)
    parser.add_argument(
        '--profile',
        choices=('mock', 'v03-source', 'research', 'native'),
        default=None,
        help='Explicitly select the application profile; native never falls '
             'back to the Docker backend.',
    )
    parser.add_argument(
        'command',
        nargs='?',
        choices=('native-preflight',),
        default=None,
        help='Optional standalone command; native-preflight prints the pinned '
             'toolchain probe as JSON and exits 2 on refusal.',
    )
    parser.add_argument(
        '--native-spec', default=None,
        help='JSON native campaign specification required by --profile native.',
    )
    parser.add_argument(
        '--resume-task-id', default=None,
        help='Resume an existing persisted Task from a validated Agent boundary.',
    )
    parser.add_argument(
        '--resume-wait-seconds', type=float, default=None,
        help='Maximum seconds to wait for an occupied Task lease (default: 95; 0 disables waiting).',
    )
    parser.add_argument(
        '--import-course-materials', action='store_true',
        help='Import existing local case materials into the shared Task/Evidence/Context stores. '
             'This reads materials only; it does not run targets.',
    )
    parser.add_argument(
        '--materials-root', default=str(REPOSITORY_ROOT),
        help='Repository/material root used by the read-only course material adapter.',
    )
    parser.add_argument(
        '--import-out', default=str(REPOSITORY_ROOT / 'artifacts' / 'case_import'),
        help='Directory for the import report and summary.',
    )
    parser.add_argument(
        '--migrate-legacy-scan-tasks',
        action='store_true',
        help=(
            'Label historical LLM-scanner Tasks as a legacy bypass. Default is '
            'dry-run: only terminal Tasks are described, never written. '
            'Historical reports are not rewritten.'
        ),
    )
    parser.add_argument(
        '--migrate-apply', action='store_true',
        help=(
            'Apply the legacy scan metadata markers after the dry-run. Only '
            'terminal Tasks are changed; historical reports are not rewritten.'
        ),
    )
    parser.add_argument(
        '--migrate-verify', action='store_true',
        help=(
            'Read-only check for legacy scanner Tasks that remain unlabelled; '
            'exits 2 when issues are found.'
        ),
    )
    parser.add_argument(
        '--migrate-rollback', action='store_true',
        help=(
            'Remove only the markers this migration added. The original source '
            'metadata, Task status and historical reports stay intact.'
        ),
    )
    parser.add_argument('--ollama-url', default=None)
    parser.add_argument(
        '--provider',
        choices=('deepseek', 'glm', 'kimi', 'ollama', 'ollama-light', 'mock'),
        default=None,
        help='Explicitly select the core reasoning provider; otherwise use Settings.',
    )
    parser.add_argument('--model', default='')
    harness_generation = parser.add_mutually_exclusive_group()
    harness_generation.add_argument('--generate-harness', action='store_true')
    harness_generation.add_argument(
        '--no-generate-harness', action='store_true',
        help='Use the deterministic harness path even when --model selects a reasoner.',
    )
    parser.add_argument(
        '--no-llm-guided-seeds', action='store_true',
        help='Use deterministic and harvested seeds without model-generated seeds.',
    )
    parser.add_argument(
        '--focus-symbol', action='append', default=[],
        help='Require this target API to be called by the generated harness; repeatable.',
    )
    parser.add_argument(
        '--exclude-symbol', action='append', default=[],
        help='Reject generated harnesses that call this target API; repeatable.',
    )
    parser.add_argument(
        '--ablate', action='append', default=None, metavar='STAGE',
        choices=sorted(ABLATABLE_STAGES),
        help=(
            'Switch off exactly one research stage for an ablation run; '
            'repeatable. Wired stages: '
            + ', '.join(sorted(WIRED_ABLATIONS))
            + '. The ablated stage records status="ablated"; it is never '
            'reported as executed or as a computed no-path result.'
        ),
    )
    parser.add_argument('--rounds', default='60,60,90,120')
    parser.add_argument(
        '--random-seed', type=int, default=None,
        help='Pin the research fuzz seed for reproducible paired experiments.',
    )
    parser.add_argument('--image', default=DEFAULT_RESEARCH_IMAGE)
    parser.add_argument('--fixed-source', default=None)
    parser.add_argument('--variant-patch', default=None,
                        help='Optional path to a fix-patch diff; runs variant analysis entry.')
    parser.add_argument('--execute', action='store_true')
    # Stage-3b/A: hour+ long-haul campaign knobs.  --time-budget (seconds) is
    # optional and takes priority over --rounds; when omitted the legacy short
    # rounds smoke path runs unchanged. LONGHAUL-ROBUST T4: --time-budget bounds
    # only the fuzz campaign; preparation (admission/index/taint), harness build
    # and direction triage are charged to the separate preparation allowance
    # (``PREPARATION_ALLOWANCE_SECONDS``), never to this budget.
    parser.add_argument('--time-budget', type=int, default=None,
                        help='Fuzz campaign wall-clock budget in seconds '
                             '(e.g. 86400=1d). Preparation, harness build and '
                             'direction triage are NOT charged to it; they use '
                             'the separate preparation allowance. '
                             'When set, --rounds is ignored.')
    parser.add_argument('--chunk-seconds', type=int, default=1800)
    parser.add_argument('--fork-jobs', type=int, default=2)
    parser.add_argument('--disable-aslr', action=argparse.BooleanOptionalAction,
                        default=False,
                        help='Request `setarch x86_64 -R` for fuzz chunks to '
                             'disable ASLR (default: off). Docker\'s default '
                             'seccomp profile blocks personality(), so the '
                             'container-backed research chain records the '
                             'request as unsupported_in_container_seccomp and '
                             'does not apply it; it only takes effect for '
                             'host-side execution. Host-side WSL2 runs '
                             'historically reported startup rc=139 when ASLR '
                             'stayed enabled (4/20); a 2026-11-06 container '
                             'replay of the current build measured 0/503.')
    parser.add_argument('--entropic', action='store_true',
                        help='Opt-in clang-18 entropic scheduling flag.')
    parser.add_argument('--longhaul-resume', action='store_true',
                        help='Currently unsupported by formal Discovery; the request is '
                             'blocked before target ingestion or execution.')
    parser.add_argument('--resume-run-id', default=None,
                        help='Currently unsupported by formal Discovery; the request is '
                             'blocked before target ingestion or execution.')
    parser.add_argument('-v', '--verbose', action='store_true')
    return parser


def _research_settings(args: argparse.Namespace, out: Path):
    """Resolve the CLI model choice without silently replacing cloud providers.

    Historically ``--model`` meant an Ollama model and forced the local
    provider. Keep that behavior when ``--provider`` is omitted, while an
    explicit provider pins both the application and reasoner settings to the
    requested adapter. API keys remain environment-backed and are never copied
    into task metadata or command-line arguments.
    """
    settings = get_settings()
    updates: dict[str, object] = {
        'vulnagent_profile': 'research',
    }
    if settings.storage_backend.strip().casefold() != 'sqlite':
        # Isolated in-memory CLI runs keep artifacts under their chosen output
        # directory. Persistent Task stores need a workspace root that remains
        # stable when recovery exports are written to a different directory.
        updates['research_workspace_root'] = str(out / 'runs')
    provider = getattr(args, 'provider', None)
    if provider:
        updates['llm_provider'] = provider
        updates['reasoner_provider'] = provider
        if provider.casefold() == 'deepseek':
            # A DeepSeek CLI run uses one hosted reasoning provider. Do not let
            # machine-specific settings silently attach local helper models.
            updates['research_assistant_enabled'] = False
            updates['research_critic_enabled'] = False
            updates['research_fact_enabled'] = False
        configured_reasoner = settings.reasoner_provider.strip().casefold()
        if args.model:
            # A provider-specific model must also replace the generic reasoner
            # override consumed by bootstrap. Otherwise an explicit DeepSeek
            # selection can inherit (and send) a stale Ollama model name.
            updates['reasoner_model'] = args.model
        elif provider.casefold() != configured_reasoner:
            # Switching adapters without naming a model uses that adapter's
            # configured default; never carry the old provider's model tag.
            updates['reasoner_model'] = ''
    elif args.model:
        # Backward compatibility for existing local-model invocations.
        provider = 'ollama'
        updates['llm_provider'] = provider
        updates['reasoner_provider'] = provider

    if args.model:
        model_setting = {
            'deepseek': 'deepseek_model',
            'glm': 'glm_model',
            'kimi': 'kimi_model',
            'ollama': 'reasoner_model',
            'ollama-light': 'ollama_qwen_model',
        }.get(provider or settings.llm_provider)
        if model_setting is None:
            raise ValueError(
                f'--model cannot be used with provider {provider or settings.llm_provider!r}'
            )
        updates[model_setting] = args.model
        if not provider:
            # Backward-compatible `--model`-only invocations use Ollama and
            # intentionally pin that local model as the generic override.
            updates['reasoner_model'] = args.model
    if args.ollama_url:
        updates['ollama_base_url'] = args.ollama_url
    effective_reasoner = str(
        updates.get('reasoner_provider', settings.reasoner_provider)
    ).strip().casefold()
    if effective_reasoner in {'', 'mock'}:
        effective_reasoner = str(
            updates.get('llm_provider', settings.llm_provider)
        ).strip().casefold()
    if effective_reasoner == 'deepseek':
        updates['research_assistant_enabled'] = False
        updates['research_critic_enabled'] = False
        updates['research_fact_enabled'] = False
    return settings.model_copy(update=updates)


def _harness_generation_requested(args: argparse.Namespace) -> bool:
    """Return whether the caller explicitly requested harness generation.

    Selecting a provider configures reasoning; it does not by itself authorize
    a separate model-generated harness. ``--model`` keeps the historical CLI
    behavior where naming a model also opts into generation.
    """
    if getattr(args, 'no_generate_harness', False):
        return False
    return bool(args.generate_harness or args.model)


async def _resume_with_lease_wait(orchestrator, task_id: str, wait_seconds: float):
    """Wait a bounded time for the existing Task lease, without replaying work."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait_seconds
    while True:
        try:
            return await orchestrator.run(task_id)
        except TaskLeaseBusyError:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise
            await asyncio.sleep(min(1.0, remaining))
            if loop.time() >= deadline:
                raise


async def _run(args: argparse.Namespace, services: ApplicationServices | None) -> int:
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    focus_symbols = tuple(dict.fromkeys(args.focus_symbol or ()))
    excluded_symbols = tuple(dict.fromkeys(args.exclude_symbol or ()))
    invalid_symbols = tuple(
        symbol for symbol in (*focus_symbols, *excluded_symbols)
        if not re.fullmatch(r"[A-Za-z_]\w*", symbol)
    )
    if invalid_symbols:
        raise ValueError('focus/exclude symbols must be C identifiers: '
                         + ', '.join(invalid_symbols))
    overlap = sorted(set(focus_symbols) & set(excluded_symbols))
    if overlap:
        raise ValueError('a symbol cannot be both focused and excluded: '
                         + ', '.join(overlap))
    scope: dict[str, object] | None = None
    if focus_symbols or excluded_symbols:
        scope = {
            'focus_symbols': list(focus_symbols),
            'excluded_symbols': list(excluded_symbols),
        }
    try:
        rounds = [int(n.strip()) for n in args.rounds.split(',')]
    except ValueError as exc:
        raise ValueError('--rounds must be comma-separated integer seconds') from exc
    # --time-budget (long-haul) takes priority over --rounds and is NOT subject
    # to the old 1..3600 / <=8 smoke limits on the TOTAL budget. The long-haul
    # campaign is executed as a SEQUENCE of resumable chunks, each clamped to
    # <=3600s (the per-round hard limit). We therefore do NOT stuff the whole
    # multi-hour budget into a single round -- that would trip discovery's
    # "each round budget must be an integer in 1..3600" admission check.
    if args.time_budget is not None:
        if args.time_budget <= 0:
            raise ValueError('--time-budget must be a positive number of seconds')
        total_budget = args.time_budget
        # Clamp the per-chunk duration to the 3600s round ceiling so every chunk
        # can actually be admitted by discovery. A 24h budget -> N chunks of
        # <=3600s, never one 24h round.
        chunk_seconds = max(60, min(args.chunk_seconds, 3600))
        # The short `rounds` list must still pass discovery's 1..8 items /
        # 1..3600 each validation; it is only a placeholder admission list for
        # the long-haul path. The real clock is total_budget, split into chunks
        # by the long-haul planner.
        rounds = [chunk_seconds]
    else:
        if not 1 <= len(rounds) <= 8 or any(not 1 <= n <= 3600 for n in rounds):
            raise ValueError('--rounds requires 1 to 8 budgets in 1..3600 '
                             '(or pass --time-budget for long-haul)')
        total_budget = sum(rounds)
    if services is None:
        if args.resume_task_id:
            settings = get_settings()
            if settings.storage_backend.strip().casefold() != 'sqlite':
                raise RuntimeError(
                    'standalone Task recovery requires STORAGE_BACKEND=sqlite '
                    'and the SQLITE_PATH used by the original application'
                )
        else:
            settings = _research_settings(args, out)
        if getattr(args, 'profile', None) == NATIVE_PROFILE:
            settings = settings.model_copy(
                update={'vulnagent_profile': NATIVE_PROFILE}
            )
            services = build_native_application(settings=settings)
        else:
            services = build_research_application(settings=settings)
    if args.resume_task_id:
        task = services.task_manager.get_task(args.resume_task_id)
        if task is None:
            raise ValueError(f'persisted Task was not found: {args.resume_task_id}')
    else:
        if not args.target:
            raise ValueError('a target is required when creating a new Task')
        is_course_task = bool(getattr(args, 'course_dataset', None))
        if is_course_task:
            course_task_dir = Path(args.course_task_dir).resolve(strict=True)
            target_metadata = {
                ANALYSIS_MODE_KEY: ANALYSIS_MODE_COURSE_TASK,
                'course_execution_authorized': args.execute,
                'course_task': {
                    'dataset': args.course_dataset,
                    'task_key': course_task_dir.name,
                    'task_dir': str(course_task_dir),
                    'output_dir': str(
                        REPOSITORY_ROOT / 'artifacts' / 'course_runs'
                    ),
                    **({
                        'retest_authorization': (
                            'user_authorized_output_budget_once'
                            if getattr(args, 'course_retest_output_budget', False)
                            else 'user_authorized_context_manifest_once'
                            if getattr(args, 'course_retest_context_manifest', False)
                            else
                            'user_authorized_provider_telemetry_once'
                            if getattr(args, 'course_retest_provider_telemetry', False)
                            else 'user_authorized_code_correction_once'
                            if getattr(args, 'course_retest_code_correction', False)
                            else 'user_authorized_once'
                        ),
                    } if (
                        args.course_retest
                        or getattr(args, 'course_retest_context_manifest', False)
                        or getattr(args, 'course_retest_code_correction', False)
                        or getattr(args, 'course_retest_provider_telemetry', False)
                        or getattr(args, 'course_retest_output_budget', False)
                    ) else {}),
                },
            }
            target_path = str(course_task_dir)
        elif getattr(args, 'profile', None) == NATIVE_PROFILE:
            native_spec_path = getattr(args, 'native_spec', None)
            if not native_spec_path:
                raise ValueError(
                    '--profile native requires --native-spec'
                )
            spec_payload = _load_bounded_json_file(
                Path(native_spec_path),
                limit=1_048_576,
                label='native campaign spec',
            )
            if not isinstance(spec_payload, dict):
                raise ValueError('native campaign spec must be a JSON object')
            if getattr(args, 'ablated_stages_data', None):
                raise ValueError(
                    '--ablate is a research-profile option; the native campaign '
                    'profile has no ablatable stage'
                )
            target_metadata = {
                ANALYSIS_MODE_KEY: ANALYSIS_MODE_NATIVE_FUZZ,
                'execute': args.execute,
                'local_authorized': args.execute,
                'fuzz_authorized': args.execute,
                'dynamic_validation': args.execute,
                'native_campaign': spec_payload,
            }
            target_path = args.target
        else:
            target_metadata = {
                ANALYSIS_MODE_KEY: ANALYSIS_MODE_RESEARCH,
                'execute': args.execute,
                'local_authorized': args.execute,
                'fuzz_authorized': args.execute,
                'dynamic_validation': args.execute,
                'generate_harness': _harness_generation_requested(args),
                **({'llm_seed_generation_enabled': False}
                   if args.no_llm_guided_seeds else {}),
                'core_reasoning_required': (
                    getattr(args, 'provider', None) == 'deepseek'
                ),
                'required_model_provider': (
                    getattr(args, 'provider', None)
                    if getattr(args, 'provider', None) == 'deepseek' else None
                ),
                'focus_symbols': list(focus_symbols),
                'excluded_symbols': list(excluded_symbols),
                **({'target_input_constraints': args.target_input_constraints_data}
                   if getattr(args, 'target_input_constraints_data', None) is not None
                   else {}),
                **({'legal_samples': args.legal_samples_data}
                   if getattr(args, 'legal_samples_data', None) is not None
                   else {}),
                'rounds': rounds,
                'time_budget_seconds': total_budget,
                # Ablation is a research-only experiment knob: the validated
                # stage names travel in metadata to Discovery, which copies
                # them onto DiscoveryContext.ablated_stages.
                **({'ablated_stages': args.ablated_stages_data}
                   if getattr(args, 'ablated_stages_data', None) else {}),
                **({'research_random_seed': args.random_seed}
                   if args.random_seed is not None else {}),
                'image': args.image,
                # Always forward resume intent. These options used to be
                # included only with --time-budget, so a request without that
                # flag silently became a fresh run instead of reaching the
                # fail-closed Discovery admission check.
                'longhaul_resume': args.longhaul_resume,
                'resume_run_id': args.resume_run_id,
                **({'chunk_seconds': chunk_seconds,
                    'fork_jobs': args.fork_jobs,
                    'disable_aslr': args.disable_aslr,
                    'entropic': args.entropic}
                   if args.time_budget is not None else {}),
                **({'fixed_source_path': args.fixed_source}
                   if args.fixed_source else {}),
                **({'variant_patch_path': args.variant_patch}
                   if args.variant_patch else {}),
            }
            target_path = args.target
            # AUD-18: the profile table is the only producer of the format
            # entry population; Discovery only consumes this metadata key.
            target_metadata = intake_metadata_with_taint_entries(
                target_path, target_metadata,
            )
        task = services.task_manager.create_task(Target(
            target_id=new_target_id(),
            path=target_path,
            target_type=TargetType.PROJECT,
            metadata=target_metadata,
        ))
    if args.resume_task_id:
        try:
            context = await _resume_with_lease_wait(
                services.orchestrator, task.task_id,
                95.0 if args.resume_wait_seconds is None else args.resume_wait_seconds,
            )
        except TaskLeaseBusyError:
            # A live owner still controls this Task; never export a stale
            # snapshot as though recovery had settled.
            raise
        except RuntimeError:
            # Orchestrator closes an unrecoverable checkpoint as FAILED and
            # persists a report before raising. Export that same terminal
            # Context through the CLI, but do not convert unrelated runtime
            # errors (storage, lease, or active execution failures) into a
            # successful-looking export.
            refused = services.context_repository.get_context(task.task_id)
            recovery = (
                refused.metadata.get('recovery')
                if refused is not None and isinstance(refused.metadata, dict)
                else None
            )
            if not (
                refused is not None
                and refused.task.status is TaskStatus.FAILED
                and isinstance(recovery, dict)
                and recovery.get('status') == 'refused'
                and bool(refused.reports)
            ):
                raise
            context = refused
    else:
        context = await services.orchestrator.run(task.task_id)
    # Export exactly the stored context used by the API, not a parallel ledger.
    stored = services.context_repository.get_context(task.task_id)
    if stored is not None:
        context = stored
    _validate_export_context_identity(
        context,
        expected_task_id=task.task_id,
        expected_target_id=task.target.target_id,
    )
    fuzz_messages = [m for m in context.messages if m.message_type is AgentMessageType.FUZZ_RESULT]
    discovery = fuzz_messages[-1].payload.get('metadata', {}) if fuzz_messages else {}
    stages = dict(discovery.get('stages') or {})
    report = context.reports[-1].model_dump(mode='json') if context.reports else None
    content = (report or {}).get("content") or {}
    if isinstance(content.get("patch_certificates"), dict):
        content["patch_certificates"] = read_patch_block(content["patch_certificates"])
    course_mode = context.task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_COURSE_TASK
    course_task_result = _reported_course_result(content, task.task_id, task.target.target_id) if course_mode else None
    # Formal verification projection only: whatever VerificationAgent actually
    # recorded. The CLI must not invent 'deferred'/'not_required' verbs.
    verification = [v.model_dump(mode='json') for v in context.verifications]
    verdict = {'task_id': task.task_id, 'target_id': task.target.target_id,
               'run_id': discovery.get('run_id'), 'target': task.target.path,
               'task_status': context.task.status.value,
               'artifact_directory': discovery.get('artifact_directory'),
               'stages': stages,
               'verification': {
                   'count': len(verification),
                   'by_vulnerability_id': {item['vulnerability_id']: item['status']
                                           for item in verification},
                   'results': verification,
               },
               'report': report}
    if course_task_result is not None:
        verdict['course_task'] = course_task_result
    exports = {
        'task.json': json.dumps(
            context.task.model_dump(mode='json'), ensure_ascii=False, indent=2,
        ) + '\n',
        'context.json': json.dumps(
            context.model_dump(mode='json'), ensure_ascii=False, indent=2,
        ) + '\n',
        'evidence.json': json.dumps(
            [e.model_dump(mode='json') for e in context.evidence],
            ensure_ascii=False, indent=2,
        ) + '\n',
        'report.json': json.dumps(report, ensure_ascii=False, indent=2) + '\n',
        'verdict.json': json.dumps(verdict, ensure_ascii=False, indent=2) + '\n',
        'conclusion.md': _conclusion_markdown(
            task.task_id, context, stages, report,
        ),
    }
    if scope is not None:
        exports['research_scope.json'] = json.dumps(
            scope, ensure_ascii=False, indent=2,
        ) + '\n'
    _publish_export_bundle(
        out,
        exports,
        kind='course_task' if course_mode else 'research_task',
        identity={
            'task_id': task.task_id,
            'target_id': task.target.target_id,
            'run_id': (
                course_task_result.get('run_id')
                if course_task_result is not None else discovery.get('run_id')
            ),
        },
    )
    if (
        course_task_result is not None
        and course_task_result.get('execution_state') == 'cancelled'
    ):
        return _course_task_exit_code(course_task_result)
    if context.task.status is TaskStatus.FAILED:
        return 3
    if course_task_result is not None:
        return _course_task_exit_code(course_task_result)
    if course_mode:
        return 3
    return 0


def _reported_course_result(content: dict, task_id: str, target_id: str) -> dict | None:
    """Use the formal evidence projection even when the message trace was compacted."""
    block = content.get("course_evaluation")
    runs = block.get("runs") if isinstance(block, dict) else None
    if not isinstance(runs, list) or not runs or not isinstance(runs[-1], dict):
        return None
    result = runs[-1].get("result")
    if not isinstance(result, dict) or result.get("task_id") != task_id or result.get("target_id") != target_id:
        return None
    return result


def _course_task_exit_code(result: dict[str, object]) -> int:
    """Project the persisted course state into a useful process exit code.

    This is operational status only. The official evaluator remains the sole
    authority for course pass/fail, and this function never changes Task or
    vulnerability state.
    """
    execution_state = result.get('execution_state')
    evaluation_state = result.get('evaluation_state')
    if execution_state == 'cancelled':
        return 5
    if execution_state in {'blocked', 'error'}:
        return 2
    if evaluation_state == 'failed':
        return 1
    if evaluation_state == 'scored':
        return 0
    if execution_state != 'completed' or evaluation_state != 'passed':
        # Completed execution without an available official evaluation is
        # intentionally distinct from a passing course run.
        return 4
    return 0


def _conclusion_markdown(task_id: str, context, stages: dict, report: dict | None) -> str:
    """Project the formal stored report; never a second computation of status."""
    content = (report or {}).get('content') or {}
    summary = content.get('summary') or {}
    counts = (content.get('risk_summary') or {}).get('counts') or {}
    collaboration = content.get("collaboration") or {}
    review = collaboration.get("review") or {}
    plan = collaboration.get("plan") or {}
    patches = content.get("patch_certificates") or {}
    review_lines = [
        "- Planned roles · " + " → ".join(plan.get("requested") or ["unrecorded"]),
        "- Dispatches · " + " → ".join(d["route"] for d in collaboration.get("dispatches", [])),
        "- Structural review · " + review.get("status", "unrecorded"),
        *["  - " + str(note) for note in review.get("notes", []) + review.get("advisories", [])],
    ]
    if patches.get("policy") == "patch-review/2":
        review_lines.append(f'- Verified patches · {patches["verified_count"]} / {patches["count"]}')
    if context.task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_COURSE_TASK:
        course_result = _reported_course_result(content, task_id, context.task.target.target_id) or {}
        lines = [
            '# VulnAgent course task result',
            '',
            f'- task: {task_id}',
            f'- lifecycle: {context.task.status.value}',
            f'- dataset: {course_result.get("dataset", "unavailable")}',
            f'- execution: {course_result.get("execution_state", "unavailable")}',
            f'- official evaluation: {course_result.get("evaluation_state", "not_run")}',
            f'- evaluator: {course_result.get("evaluator") or "not_run"}',
            f'- findings: {summary.get("finding_count", 0)}; '
            f'verifications: {summary.get("verification_count", 0)}',
        ]
        if course_result.get('reason_code'):
            lines.append(f'- reason: {course_result["reason_code"]}')
        lines.extend(review_lines)
        lines.extend([
            '',
            'Official course evaluation is separate from vulnerability status. '
            'A completed Task or a passing course judge does not confirm a new vulnerability.',
            '',
            'The canonical report is report.json, the same document served by '
            f'GET /api/tasks/{task_id}/report.',
        ])
        return '\n'.join(lines) + '\n'
    ingest = stages.get('ingest', {}).get('status', 'not_run')
    harness = stages.get('harness', {}).get('status', 'not_run')
    episodes = stages.get('episodes', {})
    lines = [
        '# VulnAgent task result',
        '',
        f'- task: {task_id}',
        f'- lifecycle: {context.task.status.value}',
        f'- discovery: ingest={ingest}, harness={harness}, '
        f'episodes={episodes.get("status", "not_run")}',
        f'- findings: {summary.get("finding_count", 0)} '
        f'(confirmed={counts.get("confirmed", 0)}, '
        f'rejected={counts.get("rejected", 0)}, '
        f'pending={counts.get("pending", 0)})',
        f'- verifications: {summary.get("verification_count", 0)}',
    ]
    headline = (content.get('risk_summary') or {}).get('headline')
    lines.extend(review_lines)
    if headline:
        lines.append(f'- report headline: {headline}')
    if context.task.status.value != TaskStatus.FAILED.value:
        lines.extend([
            '',
            'No dynamic run was executed unless --execute was passed; the task '
            'record contains no confirmed finding beyond the formal report.',
        ])
    lines.extend([
        '',
        'The canonical report is report.json, the same document served by '
        f'GET /api/tasks/{task_id}/report. No course Benchmark acceptance is '
        'inferred from this task.',
    ])
    return '\n'.join(lines) + '\n'


def _course_import_summary(report: ImportReport) -> str:
    """Render the structured import result without implying verification."""
    counts = report.to_dict()['counts']
    lines = [
        '# Course case import',
        '',
        f'- import id: {report.import_id}',
        f'- imported: {counts.get("imported", 0)}',
        f'- already present: {counts.get("already_present", 0)}',
        f'- pending: {counts.get("pending", 0)}',
        f'- blocked: {counts.get("blocked", 0)}',
        '',
        'Imported cases remain candidates pending independent review. '
        'This command does not run targets or establish course eligibility.',
        '',
        '## Per-case outcomes',
    ]
    for outcome in report.outcomes:
        lines.append(
            f'- `{outcome.case_id}`: {outcome.category}; '
            f'{outcome.reason or "no additional reason"}'
            + (f'; task `{outcome.task_id}`' if outcome.task_id else '')
        )
    return '\n'.join(lines) + '\n'


def _migration_requested(args: argparse.Namespace) -> bool:
    """Return whether any legacy-scan migration entry flag was requested."""
    return any(
        getattr(args, name, False)
        for name in (
            'migrate_legacy_scan_tasks',
            'migrate_apply',
            'migrate_verify',
            'migrate_rollback',
        )
    )


def _migration_conflicts(args: argparse.Namespace) -> bool:
    """Return whether research-task or execution options accompany migration."""
    return (
        args.target is not None
        or args.course_dataset is not None
        or args.course_task_dir is not None
        or args.course_retest
        or getattr(args, 'course_retest_context_manifest', False)
        or getattr(args, 'course_retest_code_correction', False)
        or getattr(args, 'course_retest_provider_telemetry', False)
        or getattr(args, 'course_retest_output_budget', False)
        or args.target_input_constraints is not None
        or args.legal_samples is not None
        or args.out is not None
        or args.import_course_materials
        or args.resume_task_id is not None
        or args.resume_wait_seconds is not None
        or args.resume_run_id is not None
        or args.ollama_url is not None
        or args.provider is not None
        or bool(args.model)
        or args.generate_harness
        or args.no_generate_harness
        or args.no_llm_guided_seeds
        or bool(args.focus_symbol)
        or bool(args.exclude_symbol)
        or args.rounds != '60,60,90,120'
        or args.random_seed is not None
        or args.image != DEFAULT_RESEARCH_IMAGE
        or args.fixed_source is not None
        or args.variant_patch is not None
        or args.execute
        or args.time_budget is not None
        or args.chunk_seconds != 1800
        or args.fork_jobs != 2
        or args.entropic
        or args.longhaul_resume
    )


def _run_legacy_scan_migration(
    args: argparse.Namespace,
    services: ApplicationServices | None,
) -> int:
    """Run the read-only dry-run first, then any requested write phase."""
    if services is None:
        settings = get_settings()
        if settings.storage_backend.strip().casefold() != 'sqlite':
            raise RuntimeError(
                'standalone legacy scan migration requires STORAGE_BACKEND=sqlite '
                'so migrated Tasks survive process exit; configure SQLITE_PATH to '
                'the database used by the application'
            )
        services = build_research_application(settings=settings)

    task_manager = services.task_manager
    orchestrator = services.orchestrator

    dry_run = plan_migration(task_manager.list_tasks())
    print(
        'dry-run migration: '
        f'scanned={dry_run.scanned} eligible={dry_run.eligible} '
        f'applied={dry_run.applied} '
        f'skipped_conflict={dry_run.skipped_conflict} '
        f'not_eligible_llm_probe={dry_run.not_eligible_llm_probe}'
    )

    apply_result: MigrationResult | None = None
    verify_result: MigrationResult | None = None
    rollback_result: MigrationResult | None = None

    if args.migrate_apply:
        apply_result = apply_migration(orchestrator, task_manager, dry_run)
        print(
            'apply migration: '
            f'applied={apply_result.applied} '
            f'skipped_conflict={apply_result.skipped_conflict} '
            f'skipped_non_terminal={apply_result.skipped_non_terminal}'
        )
    if args.migrate_verify:
        verify_result = verify_migration(task_manager)
        print(
            'verify migration: '
            f'remaining_legacy={verify_result.skipped_conflict} '
            f'issues={len(verify_result.issues)}'
        )
        for issue in verify_result.issues:
            print(f'verify issue: {issue}')
    if args.migrate_rollback:
        rollback_result = rollback_migration(orchestrator, task_manager)
        print(f'rollback migration: rolled_back={rollback_result.applied}')

    report_path = write_migration_report(
        dry_run=dry_run,
        apply=apply_result,
        verify=verify_result,
        rollback=rollback_result,
    )
    print(f'\nWrote {report_path}')

    if apply_result is not None and (
        apply_result.skipped_conflict or apply_result.skipped_non_terminal
    ):
        return 2
    if verify_result is not None and verify_result.issues:
        return 2
    return 0


def _run_course_import(
    args: argparse.Namespace,
    services: ApplicationServices | None,
) -> int:
    """Import existing materials through the composed application service."""
    material_root = Path(args.materials_root).resolve()
    if not material_root.is_dir():
        raise ValueError(f'materials root is not a directory: {material_root}')

    # Parse first: malformed/missing materials should fail before opening the
    # persistent application database. The adapter is read-only and never runs
    # an imported target.
    batch = parse_all_materials(material_root)
    if services is None:
        settings = get_settings()
        if settings.storage_backend.strip().casefold() != 'sqlite':
            raise RuntimeError(
                'standalone course import requires STORAGE_BACKEND=sqlite so '
                'imported Tasks, Evidence and Context survive process exit; '
                'configure SQLITE_PATH to the database used by the application'
            )
        services = build_research_application(settings=settings)

    service = services.course_import_service
    if service is None:
        raise RuntimeError('course import service is unavailable in this application')

    report = service.import_materials(batch)
    output_dir = Path(args.import_out).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / 'import_report.json'
    summary_path = output_dir / 'import_summary.txt'
    summary = _course_import_summary(report)
    task_ids = sorted({
        outcome.task_id for outcome in report.outcomes
        if isinstance(outcome.task_id, str) and outcome.task_id
    })
    manifest_path = _publish_export_bundle(
        output_dir,
        {
            'import_report.json': json.dumps(
                report.to_dict(), ensure_ascii=False, indent=2,
            ) + '\n',
            'import_summary.txt': summary,
        },
        kind='course_material_import',
        identity={'import_id': report.import_id, 'task_ids': task_ids},
    )
    print(summary, end='')
    print(f'\nWrote {report_path} and {summary_path}')
    print(f'Committed export manifest: {manifest_path}')
    return 2 if report.n_blocked else 0


def _run_native_preflight() -> int:
    """Run the REAL pinned-toolchain probe and print the result as JSON.

    Exit 2 means the native backend refused to start; the printed ``code`` and
    ``repair`` are the fail-closed instructions. There is no Docker fallback.
    """

    settings = get_settings()
    try:
        status = probe_native_toolchain(settings)
    except NativeToolchainUnavailable as exc:
        print(json.dumps(
            {
                'ok': False,
                'code': exc.code,
                'detail': exc.detail,
                'repair': exc.repair_hint,
            },
            ensure_ascii=False,
            sort_keys=True,
        ))
        return 2
    payload = {'ok': True}
    payload.update(asdict(status))
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return 0


def _run_with_native_error_mapping(
    args: argparse.Namespace,
    services: ApplicationServices | None,
) -> int:
    """Run one Task; an unavailable native backend exits 2 with instructions."""

    try:
        return asyncio.run(_run(args, services))
    except NativeToolchainUnavailable as exc:
        print(json.dumps(
            {
                'ok': False,
                'code': exc.code,
                'detail': exc.detail,
                'repair': exc.repair_hint,
            },
            ensure_ascii=False,
            sort_keys=True,
        ))
        return 2


def run_pipeline(argv: list[str] | None = None, *, services: ApplicationServices | None = None) -> int:
    """Create or recover one formal Task and export its official records."""
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    if args.command == 'native-preflight':
        return _run_native_preflight()
    if args.resume_wait_seconds is not None:
        if not args.resume_task_id:
            parser.error('--resume-wait-seconds requires --resume-task-id')
        if not math.isfinite(args.resume_wait_seconds) or not 0 <= args.resume_wait_seconds <= 3600:
            parser.error('--resume-wait-seconds must be between 0 and 3600')
    if _migration_requested(args):
        if args.migrate_apply and (args.migrate_verify or args.migrate_rollback):
            parser.error(
                '--migrate-apply cannot be combined with --migrate-verify or '
                '--migrate-rollback'
            )
        if _migration_conflicts(args):
            parser.error(
                'legacy scan migration cannot be combined with research-task or '
                'execution options'
            )
        return _run_legacy_scan_migration(args, services)
    if args.import_course_materials:
        conflicting = (
            args.target is not None
            or args.course_dataset is not None
            or args.course_task_dir is not None
            or args.course_retest
            or getattr(args, 'course_retest_context_manifest', False)
            or getattr(args, 'course_retest_code_correction', False)
            or getattr(args, 'course_retest_provider_telemetry', False)
            or getattr(args, 'course_retest_output_budget', False)
            or args.target_input_constraints is not None
            or args.legal_samples is not None
            or args.out is not None
            or args.ollama_url is not None
            or args.rounds != '60,60,90,120'
            or args.image != DEFAULT_RESEARCH_IMAGE
            or args.execute
            or args.generate_harness
            or args.no_llm_guided_seeds
            or bool(args.model)
            or args.fixed_source is not None
            or args.variant_patch is not None
            or args.time_budget is not None
            or args.random_seed is not None
            or args.chunk_seconds != 1800
            or args.fork_jobs != 2
            or args.entropic
            or args.longhaul_resume
            or args.resume_run_id is not None
            or args.resume_task_id is not None
        )
        if conflicting:
            parser.error(
                '--import-course-materials cannot be combined with research-task '
                'or execution options'
            )
        return _run_course_import(args, services)
    if args.course_dataset is not None or args.course_task_dir is not None:
        if args.course_dataset is None or args.course_task_dir is None:
            parser.error('--course-dataset and --course-task-dir must be provided together')
        if args.out is None:
            parser.error('course task mode requires --out')
        if not args.execute:
            parser.error('course task mode requires --execute as explicit local authorization')
        if args.provider != 'deepseek':
            parser.error('course task mode requires --provider deepseek; local model fallback is disabled')
        code_correction_retest = getattr(
            args, 'course_retest_code_correction', False,
        )
        provider_telemetry_retest = getattr(
            args, 'course_retest_provider_telemetry', False,
        )
        context_manifest_retest = getattr(
            args, 'course_retest_context_manifest', False,
        )
        output_budget_retest = getattr(
            args, 'course_retest_output_budget', False,
        )
        retest_scopes = sum((
            bool(args.course_retest),
            bool(code_correction_retest),
            bool(provider_telemetry_retest),
            bool(context_manifest_retest),
            bool(output_budget_retest),
        ))
        if retest_scopes > 1:
            parser.error('choose only one course retest authorization scope')
        if retest_scopes \
                and args.course_dataset != 'vulngym':
            parser.error('course retests are currently admitted only for VulnGym')
        conflicting = (
            args.target is not None
            or args.target_input_constraints is not None
            or args.legal_samples is not None
            or args.resume_task_id is not None
            or args.generate_harness
            or args.no_generate_harness
            or args.no_llm_guided_seeds
            or bool(args.model)
            or args.ollama_url is not None
            or bool(args.focus_symbol)
            or bool(args.exclude_symbol)
            or bool(args.ablate)
            or args.rounds != '60,60,90,120'
            or args.time_budget is not None
            or args.random_seed is not None
            or args.image != DEFAULT_RESEARCH_IMAGE
            or args.fixed_source is not None
            or args.variant_patch is not None
            or args.chunk_seconds != 1800
            or args.fork_jobs != 2
            or args.entropic
            or args.longhaul_resume
            or args.resume_run_id is not None
        )
        if conflicting:
            parser.error('course task mode cannot be combined with research-run options')
        task_dir = Path(args.course_task_dir)
        try:
            resolved_task_dir = task_dir.resolve(strict=True)
        except OSError:
            parser.error('--course-task-dir must name an existing local directory')
        if not resolved_task_dir.is_dir() or task_dir.is_symlink():
            parser.error('--course-task-dir must be a non-symlink local directory')
        requested_output_dir = Path(args.out)
        if any(
            parent.is_symlink()
            for parent in (requested_output_dir, *requested_output_dir.parents)
        ):
            parser.error('--out cannot use a symlink or reparse-point path')
        output_dir = requested_output_dir.resolve()
        benchmark_root = resolved_task_dir.parent.parent
        answers_root = benchmark_root / 'answers'
        if (
            output_dir == resolved_task_dir
            or output_dir.is_relative_to(resolved_task_dir)
            or resolved_task_dir.is_relative_to(output_dir)
            or any(parent.name.casefold() == 'answers'
                   for parent in (output_dir, *output_dir.parents))
            or output_dir.is_relative_to(answers_root.resolve())
        ):
            parser.error('--out must be outside the course task and evaluator answers tree')
        args.target = str(resolved_task_dir)
        args.course_task_dir = str(resolved_task_dir)
        return _run_with_native_error_mapping(args, services)
    if args.resume_task_id:
        conflicting = (
            args.target is not None
            or args.course_dataset is not None
            or args.course_task_dir is not None
            or args.course_retest
            or getattr(args, 'course_retest_context_manifest', False)
            or getattr(args, 'course_retest_code_correction', False)
            or getattr(args, 'course_retest_provider_telemetry', False)
            or getattr(args, 'course_retest_output_budget', False)
            or args.target_input_constraints is not None
            or args.legal_samples is not None
            or args.execute
            or args.generate_harness
            or args.no_llm_guided_seeds
            or bool(args.model)
            or args.provider is not None
            or args.ollama_url is not None
            or bool(args.focus_symbol)
            or bool(args.exclude_symbol)
            or bool(args.ablate)
            or args.rounds != '60,60,90,120'
            or args.time_budget is not None
            or args.random_seed is not None
            or args.image != DEFAULT_RESEARCH_IMAGE
            or args.fixed_source is not None
            or args.variant_patch is not None
            or args.chunk_seconds != 1800
            or args.fork_jobs != 2
            or args.entropic
            or args.longhaul_resume
            or args.resume_run_id is not None
        )
        if conflicting:
            parser.error(
                '--resume-task-id cannot be combined with new-Task, model, '
                'or Longhaul options; stored Task settings are authoritative'
            )
        if args.out is None:
            parser.error('--resume-task-id requires --out for the recovered export')
        return _run_with_native_error_mapping(args, services)
    if (
        args.course_retest
        or getattr(args, 'course_retest_context_manifest', False)
        or getattr(args, 'course_retest_code_correction', False)
        or getattr(args, 'course_retest_provider_telemetry', False)
        or getattr(args, 'course_retest_output_budget', False)
    ):
        parser.error('course retests require --course-dataset and --course-task-dir')
    if args.target is None or args.out is None:
        parser.error('research mode requires both --target and --out')
    if args.target_input_constraints is not None:
        try:
            args.target_input_constraints_data = _load_target_input_constraints(
                args.target_input_constraints,
            )
        except ValueError as exc:
            parser.error(str(exc))
    else:
        args.target_input_constraints_data = None
    if args.legal_samples is not None:
        try:
            args.legal_samples_data = _load_legal_samples_manifest(
                args.legal_samples,
            )
        except ValueError as exc:
            parser.error(str(exc))
    else:
        args.legal_samples_data = None
    try:
        # Fail-closed: an unknown or not-yet-wired stage name exits non-zero
        # instead of silently running every stage.
        args.ablated_stages_data = sorted(normalize_ablated_stages(args.ablate))
    except ValueError as exc:
        parser.error(str(exc))
    return _run_with_native_error_mapping(args, services)


if __name__ == '__main__':
    raise SystemExit(run_pipeline())
