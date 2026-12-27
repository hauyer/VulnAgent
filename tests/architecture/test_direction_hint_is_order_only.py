"""AUD-17 T5: 语义提示只影响顺序，不影响任何判定。

四条 AST 守卫（豁免表必须为空）：

1. ``direction_hint.py`` / ``focus_plan.py`` 不出现判定词汇；
2. ``direction_hint.py`` 不拥有第二份危险名单，也不 import ``sink_catalog``；
3. 只有白名单文件可以 import ``direction_hint``，判定/编排/展示层零引用；
4. ``focus_plan.py`` 的 ``status/reason/applied/degraded_reason/evidence``
   赋值与 ``FocusPlan(...)`` 关键字值不得引用 ``hint``。
"""

from __future__ import annotations

import ast
from pathlib import Path

from vulnagent.research.sink_catalog import DANGEROUS_SINKS

SOURCE_ROOT = Path(__file__).parents[2] / "src" / "vulnagent"

HINT_MODULE = "fuzz/direction_hint.py"
FOCUS_MODULE = "fuzz/focus_plan.py"

_JUDGMENT_NAMES = {
    "VulnerabilityStatus",
    "VulnerabilityCandidate",
    "CONFIRMED",
    "REJECTED",
    "UNCERTAIN",
    "CANDIDATE",
    "VERIFYING",
    "severity",
    "findings",
    "harness_invalid",
    "input_reach_state",
    "candidates_allowed",
    "verdict",
}

#: 故意为空：没有任何生产路径允许 hint 触碰判定。
_JUDGMENT_EXEMPT: dict[str, str] = {}

_IMPORT_ALLOWLIST = {
    "fuzz/focus_plan.py",
    "fuzz/engines/native_campaign.py",
    "bootstrap.py",
    "automation/discovery.py",
}

_FORBIDDEN_IMPORT_ROOTS = ("verification/", "report/", "agent_runtime/", "agents/")

_JUDGMENT_TARGETS = {"status", "reason", "applied", "degraded_reason", "evidence"}

_REQUIRED_SITES = {HINT_MODULE, FOCUS_MODULE}


def _parse(relative: str) -> ast.Module:
    return ast.parse(
        (SOURCE_ROOT / relative).read_text(encoding="utf-8"), filename=relative)


def _docstring_nodes(tree: ast.AST) -> set[int]:
    nodes: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue
        body = node.body
        if (
            body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            nodes.add(id(body[0].value))
    return nodes


def _references_hint(node: ast.AST) -> bool:
    return any(
        isinstance(child, ast.Name) and child.id in {"hint", "hint_rank"}
        for child in ast.walk(node)
    )


def _module_level_values(tree: ast.Module) -> dict[str, ast.AST]:
    values: dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                values[node.target.id] = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value
    return values


def _string_literals(value: ast.AST) -> set[str]:
    return {
        node.value.casefold()
        for node in ast.walk(value)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def _judgment_hits(tree: ast.Module) -> list[str]:
    docstrings = _docstring_nodes(tree)
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _JUDGMENT_NAMES:
            hits.append(f"{node.lineno}:{node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in _JUDGMENT_NAMES:
            hits.append(f"{node.lineno}:{node.attr}")
        elif (
            isinstance(node, ast.Constant) and isinstance(node.value, str)
            and id(node) not in docstrings and node.value in _JUDGMENT_NAMES
        ):
            hits.append(f"{node.lineno}:{node.value}")
    return sorted(set(hits))


def test_required_guard_sites_exist() -> None:
    for relative in _REQUIRED_SITES:
        assert (SOURCE_ROOT / relative).is_file(), relative


def test_hint_module_has_no_judgment_vocabulary() -> None:
    violations: dict[str, list[str]] = {}
    for relative in sorted(_REQUIRED_SITES):
        hits = _judgment_hits(_parse(relative))
        if hits:
            violations[relative] = hits
    assert violations == {}
    assert _JUDGMENT_EXEMPT == {}


def test_hint_module_owns_no_second_dangerous_list() -> None:
    tree = _parse(HINT_MODULE)
    sink_names = {sink.name.casefold() for sink in DANGEROUS_SINKS}
    second_lists: set[str] = set()
    for name, value in _module_level_values(tree).items():
        overlap = _string_literals(value) & sink_names
        if name not in {"REASONS", "EVIDENCE_REF_PREFIXES"} and len(overlap) >= 3:
            second_lists.add(f"{name}:{sorted(overlap)}")
    assert second_lists == set()

    imported = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert not any("sink_catalog" in module for module in imported)


def test_hint_importers_are_allowlisted() -> None:
    importers: set[str] = set()
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        relative = path.relative_to(SOURCE_ROOT).as_posix()
        tree = _parse(relative)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.module == "vulnagent.fuzz.direction_hint":
                    importers.add(relative)
            elif isinstance(node, ast.Import):
                if any(
                    alias.name == "vulnagent.fuzz.direction_hint"
                    for alias in node.names
                ):
                    importers.add(relative)
    assert importers <= _IMPORT_ALLOWLIST, (
        f"unexpected direction_hint importer(s): {sorted(importers - _IMPORT_ALLOWLIST)}"
    )
    for prefix in _FORBIDDEN_IMPORT_ROOTS:
        assert not {path for path in importers if path.startswith(prefix)}


def test_focus_plan_never_lets_hint_write_status_reason_applied() -> None:
    tree = _parse(FOCUS_MODULE)
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = {
                target.id for target in targets
                if isinstance(target, ast.Name) and target.id in _JUDGMENT_TARGETS
            }
            if names and node.value is not None and _references_hint(node.value):
                violations.append(f"{node.lineno}:{sorted(names)}")
        elif isinstance(node, ast.Call):
            func = node.func
            if (
                isinstance(func, ast.Name) and func.id == "FocusPlan"
                and _references_hint(node)
            ):
                violations.append(f"{node.lineno}:FocusPlan")
        elif isinstance(node, (ast.If, ast.While)) and _references_hint(node.test):
            for stmt in node.body:
                if isinstance(stmt, (ast.Continue, ast.Break)):
                    violations.append(f"{node.lineno}:drop")
                elif isinstance(stmt, ast.Return) and (
                    stmt.value is None
                    or (
                        isinstance(stmt.value, (ast.Tuple, ast.List))
                        and not stmt.value.elts
                    )
                ):
                    violations.append(f"{node.lineno}:empty-return")
    assert violations == []


def test_detector_flags_judgment_write_and_allows_permutation() -> None:
    flagged = ast.parse('plan.severity = "high"\n')
    assert _judgment_hits(flagged) == ["1:severity"]

    allowed = ast.parse(
        "rank = hint_rank.get(function, len(hint_rank))\n"
        "candidates.sort(key=lambda item: (item[0], rank, item[1]))\n"
    )
    assert _judgment_hits(allowed) == []
