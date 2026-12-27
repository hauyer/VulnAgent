"""AUD-02 T5: one analysis-mode vocabulary, no bare mode literals left.

The contracts module owns the four analysis-mode strings.  Any module that
still compares ``analysis_mode`` against a bare literal has drifted back to a
second vocabulary, so this file fails when that happens.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from vulnagent.contracts import (
    ANALYSIS_MODE_COURSE_IMPORT,
    ANALYSIS_MODE_COURSE_TASK,
    ANALYSIS_MODE_LLM_VULNERABILITY,
    ANALYSIS_MODE_RESEARCH,
)

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "vulnagent"

MODE_LITERALS = frozenset(
    {
        ANALYSIS_MODE_COURSE_TASK,
        ANALYSIS_MODE_RESEARCH,
        ANALYSIS_MODE_COURSE_IMPORT,
        ANALYSIS_MODE_LLM_VULNERABILITY,
    }
)

# ``automation/discovery.py`` still carries the legacy literal value on purpose
# (spec AUD-02 T5); ``contracts/task.py`` defines the constants and
# ``research/run_identity.py`` only names the parameter.
EXCLUDED_MODULES = frozenset(
    {
        "automation/discovery.py",
        "contracts/task.py",
        "research/run_identity.py",
    }
)


def test_analysis_mode_constants_match_their_strings() -> None:
    assert ANALYSIS_MODE_COURSE_TASK == "course_task"
    assert ANALYSIS_MODE_RESEARCH == "research"
    assert ANALYSIS_MODE_COURSE_IMPORT == "course_import"
    assert ANALYSIS_MODE_LLM_VULNERABILITY == "llm_vulnerability"


def _is_analysis_mode_reference(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and child.value == "analysis_mode":
            return True
        if isinstance(child, ast.Name) and child.id == "ANALYSIS_MODE_KEY":
            return True
        if isinstance(child, ast.Name) and child.id == "analysis_mode":
            return True
    return False


def _bare_mode_comparisons(path: Path) -> list[tuple[int, str]]:
    """Return ``(line, literal)`` for every analysis_mode-vs-literal compare."""

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    violations: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        operands = [node.left, *node.comparators]
        for index, operand in enumerate(operands):
            if not (
                isinstance(operand, ast.Constant)
                and isinstance(operand.value, str)
                and operand.value in MODE_LITERALS
            ):
                continue
            others = [item for position, item in enumerate(operands) if position != index]
            if any(_is_analysis_mode_reference(item) for item in others):
                violations.append((node.lineno, operand.value))
    return violations


def _iter_source_modules():
    for path in SRC_ROOT.rglob("*.py"):
        relative = path.relative_to(SRC_ROOT).as_posix()
        if relative in EXCLUDED_MODULES:
            continue
        yield relative, path


def test_source_has_no_bare_analysis_mode_literals() -> None:
    violations: list[str] = []
    for relative, path in _iter_source_modules():
        for line, literal in _bare_mode_comparisons(path):
            violations.append(f"{relative}:{line}: {literal!r}")
    assert violations == [], (
        "analysis_mode must compare against the contracts constants, not "
        f"bare literals: {violations}"
    )


def test_detector_flags_a_bare_literal(tmp_path) -> None:
    """Self-check: the scanner must fail on a synthetic drift, not always pass."""

    module = tmp_path / "drifted_module.py"
    module.write_text(
        "def check(metadata):\n"
        "    return metadata.get(\"analysis_mode\") == \"research\"\n",
        encoding="utf-8",
    )

    assert _bare_mode_comparisons(module) == [(2, "research")]


@pytest.mark.parametrize(
    "module_name",
    ["automation/discovery.py", "contracts/task.py", "research/run_identity.py"],
)
def test_exclusion_list_points_at_existing_modules(module_name: str) -> None:
    assert (SRC_ROOT / module_name).is_file()
