"""AUD-02: only the Orchestrator may own the Task lifecycle write boundary.

The scanner path used to stamp Task status/metadata and persist context
directly.  These AST checks make the convergence explicit: production modules
cannot silently reintroduce a second lifecycle writer or a second context
persistence path.  The allowlists are explicit constants with a reason for
every entry; a missing/stale entry fails the test instead of passing vacuously.
"""

from __future__ import annotations

import ast
from pathlib import Path

SOURCE_ROOT = Path(__file__).parents[2] / "src" / "vulnagent"

# Calls shaped like ``update_task(..., status=...)`` may only live here.
UPDATE_TASK_STATUS_CALL_ALLOWED = {
    "core/orchestrator.py": (
        "sole Task lifecycle owner; delegates the transition to TaskRepository"
    ),
}

# Assignments shaped like ``*.status = TaskStatus.*`` may only live here.
TASK_STATUS_ASSIGN_ALLOWED = {
    "core/orchestrator.py": (
        "sole Task lifecycle owner; only it may stamp a TaskStatus on a Task"
    ),
}

# Documented owners of the Task write port.  ``contracts`` declares the
# protocol, ``task_manager``/``sqlite`` implement the storage call, and
# ``orchestrator`` is the only production caller of a status transition.
TASK_WRITE_PORT_OWNERS = {
    "contracts/task.py": (
        "TaskRepository protocol declares update_task(status=...); declaration only"
    ),
    "core/task_manager.py": (
        "in-memory implementation copies the caller-provided status"
    ),
    "storage/sqlite.py": (
        "SQLite implementation copies the caller-provided status"
    ),
    "core/orchestrator.py": (
        "the only production caller allowed to request a status transition"
    ),
}

SAVE_CONTEXT_CALL_ALLOWED = {
    "core/context_store.py": "context persistence implementation",
    "storage/sqlite.py": "context persistence implementation",
    "core/orchestrator.py": "formal lifecycle owner checkpoints the shared context",
    "cases/course_import_service.py": "course import adapter persists its own context",
}


def _parse(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return ""


def _is_task_status_enum(node: ast.AST | None) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "TaskStatus"
    )


def find_update_task_status_calls(root: Path) -> list[str]:
    """Return files calling ``update_task(..., status=...)``."""

    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = _parse(path)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and _call_name(node) == "update_task"
                and any(keyword.arg == "status" for keyword in node.keywords)
            ):
                violations.append(_relative(path, root))
                break
    return violations


def find_calls(root: Path, name: str) -> list[str]:
    """Return files calling ``name(...)``."""

    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = _parse(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _call_name(node) == name:
                violations.append(_relative(path, root))
                break
    return violations


def find_task_status_assignments(root: Path) -> list[str]:
    """Return files assigning ``*.status = TaskStatus.*``."""

    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = _parse(path)
        flagged = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            else:
                continue
            if not _is_task_status_enum(node.value):
                continue
            if any(
                isinstance(target, ast.Attribute) and target.attr == "status"
                for target in targets
            ):
                flagged = True
                break
        if flagged:
            violations.append(_relative(path, root))
    return violations


def test_update_task_status_calls_are_owned_by_the_orchestrator() -> None:
    violations = find_update_task_status_calls(SOURCE_ROOT)
    # Non-vacuous: the orchestrator really is the production status writer.
    assert "core/orchestrator.py" in violations
    assert set(violations) == set(UPDATE_TASK_STATUS_CALL_ALLOWED)


def test_task_status_assignments_are_owned_by_the_orchestrator() -> None:
    violations = find_task_status_assignments(SOURCE_ROOT)
    assert set(violations).issubset(set(TASK_STATUS_ASSIGN_ALLOWED))


def test_save_context_calls_stay_within_the_allowlist() -> None:
    violations = find_calls(SOURCE_ROOT, "save_context")
    assert "core/orchestrator.py" in violations
    assert set(violations).issubset(set(SAVE_CONTEXT_CALL_ALLOWED))
    assert "testlab/llm_vuln_scanner.py" not in set(violations)


def test_allowlist_entries_exist_and_every_entry_documents_a_reason() -> None:
    manifests = (
        UPDATE_TASK_STATUS_CALL_ALLOWED,
        TASK_STATUS_ASSIGN_ALLOWED,
        TASK_WRITE_PORT_OWNERS,
        SAVE_CONTEXT_CALL_ALLOWED,
    )
    for manifest in manifests:
        for relative, reason in manifest.items():
            assert (SOURCE_ROOT / relative).is_file(), (
                f"stale allowlist entry: {relative} does not exist"
            )
            assert reason.strip(), f"allowlist entry {relative} has no reason"


def test_scanner_module_has_no_task_or_context_write_bypass() -> None:
    scanner = SOURCE_ROOT / "testlab" / "llm_vuln_scanner.py"
    text = scanner.read_text(encoding="utf-8")
    assert "update_task(" not in text
    assert "save_context(" not in text


def test_acceptance_and_poc_services_do_not_call_update_task() -> None:
    for relative in ("acceptance/batches.py", "poc/service.py"):
        path = SOURCE_ROOT / relative
        text = path.read_text(encoding="utf-8")
        assert "update_task(" not in text, f"{relative} reintroduced update_task"


def test_detector_flags_a_synthetic_lifecycle_write(tmp_path: Path) -> None:
    """Prove the detector is not vacuously green."""

    module = tmp_path / "synthetic_writer.py"
    module.write_text(
        "def write(task, task_manager):\n"
        "    task_manager.update_task(task.task_id, status=TaskStatus.FAILED)\n"
        "    task.status = TaskStatus.FAILED\n",
        encoding="utf-8",
    )

    assert find_update_task_status_calls(tmp_path) == ["synthetic_writer.py"]
    assert find_task_status_assignments(tmp_path) == ["synthetic_writer.py"]

    benign = tmp_path / "benign_reader.py"
    benign.write_text(
        "def read(task):\n"
        "    return task.status\n",
        encoding="utf-8",
    )
    assert find_update_task_status_calls(tmp_path) == ["synthetic_writer.py"]
    assert find_task_status_assignments(tmp_path) == ["synthetic_writer.py"]


# ---------------------------------------------------------------------------
# AUD-05: target.metadata is a frozen creation-time input
# ---------------------------------------------------------------------------

#: Production modules that build a ``Target(metadata=...)``.  Every entry is a
#: Task-creation site, i.e. it runs before ``build_checkpoint_identity``; the
#: target metadata is part of the identity and must never be mutated afterwards.
TARGET_METADATA_CONSTRUCTOR_SITES = {
    "api/routes/tasks.py": "API creates the Task target from the admitted payload",
    "automation/cli.py": "CLI creates the Task target from explicit flags",
    "benchmark/agent_run.py": "benchmark entry creates the Task target",
    "cases/course_import_adapter.py": "course import creates the target with an imported marker",
    "testlab/llm_vuln_scanner.py": "scanner creates the Task target from its scan spec",
    "testlab/service.py": "test lab creates the Task target from the lab spec",
}


def _is_target_metadata(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "metadata"
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "target"
    )


def find_target_metadata_writes(root: Path) -> list[str]:
    """Return production files that mutate ``*.target.metadata`` in place."""
    violations: list[str] = []
    mutating_calls = {"update", "setdefault", "pop", "popitem", "clear", "__setitem__"}
    for path in sorted(root.rglob("*.py")):
        tree = _parse(path)
        for node in ast.walk(tree):
            flagged = False
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                flagged = any(
                    (isinstance(target, ast.Subscript) and _is_target_metadata(target.value))
                    or _is_target_metadata(target)
                    for target in targets
                )
            elif isinstance(node, ast.Delete):
                flagged = any(
                    (isinstance(target, ast.Subscript) and _is_target_metadata(target.value))
                    or _is_target_metadata(target)
                    for target in node.targets
                )
            elif isinstance(node, ast.Call):
                flagged = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in mutating_calls
                    and _is_target_metadata(node.func.value)
                )
            if flagged:
                violations.append(_relative(path, root))
                break
    return violations


def test_production_code_never_mutates_target_metadata() -> None:
    violations = find_target_metadata_writes(SOURCE_ROOT)
    # Non-vacuous: reads are common, writes are not.
    assert violations == []


def test_target_metadata_write_detector_is_not_vacuous(tmp_path: Path) -> None:
    module = tmp_path / "synthetic_target_writer.py"
    module.write_text(
        "def write(task):\n"
        "    task.target.metadata['run_id'] = 'late'\n"
        "    task.target.metadata.update({'image': 'x'})\n"
        "    task.target.metadata = {}\n"
        "    del task.target.metadata['seed_dir']\n",
        encoding="utf-8",
    )
    assert find_target_metadata_writes(tmp_path) == ["synthetic_target_writer.py"]


def test_target_metadata_constructor_sites_exist_and_document_reasons() -> None:
    for relative, reason in TARGET_METADATA_CONSTRUCTOR_SITES.items():
        assert (SOURCE_ROOT / relative).is_file(), (
            f"stale constructor entry: {relative} does not exist"
        )
        assert reason.strip(), f"constructor entry {relative} has no reason"
