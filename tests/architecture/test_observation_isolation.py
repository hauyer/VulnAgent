"""T9: architecture guards for the observation-driven loop.

These tests are AST based (never import the guarded modules' neighbours), so a
violation is reported by file and line instead of being masked by a text grep
or by an accidental runtime import.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from vulnagent.agent_runtime.supervisor import Supervisor

SOURCE_ROOT = Path(__file__).parents[2] / "src" / "vulnagent"
AGENT_RUNTIME = SOURCE_ROOT / "agent_runtime"

#: The two pure planning modules: they may not reach production layers.
OBSERVATION_FILES = (
    AGENT_RUNTIME / "observation.py",
    AGENT_RUNTIME / "observation_loop.py",
)

#: Modules that must never authorise a judgement write.
JUDGEMENT_FILES = (*OBSERVATION_FILES, AGENT_RUNTIME / "runtime.py")

FORBIDDEN_IMPORT_PREFIXES = (
    "vulnagent.report",
    "vulnagent.automation",
    "vulnagent.cases",
    "vulnagent.fuzz",
)

JUDGEMENT_NAMES = {"CONFIRMED", "REJECTED", "confirmed"}
JUDGEMENT_CONSTRUCTORS = {"CaseEntry", "Findings"}
TERMINATION_FIELD = "termination_code"
CONTROL_TRANSFER = (ast.Return, ast.Continue, ast.Break, ast.Raise)

#: Deliberately empty: no file/line may be exempted from the flow-control rule.
_TERMINATION_CONTROL_EXEMPT: dict[str, str] = {}


def _parse(source: str) -> ast.Module:
    return ast.parse(source)


def _parse_file(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _resolve_from_module(node: ast.ImportFrom, package: str) -> str:
    """Resolve ``from .x`` / ``from ..x`` against the file's package."""

    if node.level == 0:
        return node.module or ""
    parts = package.split(".")
    keep = len(parts) - (node.level - 1)
    base = ".".join(parts[:keep]) if keep > 0 else ""
    if not node.module:
        return base
    return f"{base}.{node.module}" if base else node.module


def imported_module_names(tree: ast.Module, package: str) -> list[str]:
    """Fully-qualified names for Import / ImportFrom, including aliases."""

    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _resolve_from_module(node, package)
            modules.append(base)
            modules.extend(
                f"{base}.{alias.name}" if base else alias.name
                for alias in node.names
            )
    return modules


def import_violations(tree: ast.Module, package: str) -> list[str]:
    """Return imported modules that reach a forbidden production layer."""

    violations: list[str] = []
    for module in imported_module_names(tree, package):
        for prefix in FORBIDDEN_IMPORT_PREFIXES:
            if module == prefix or module.startswith(prefix + "."):
                violations.append(module)
                break
    return violations


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def judgement_violations(tree: ast.Module) -> list[str]:
    """Attribute names and call names that authorise a judgement write."""

    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in JUDGEMENT_NAMES:
            violations.append(f"attribute {node.attr}")
        elif isinstance(node, ast.Name) and node.id in JUDGEMENT_NAMES:
            violations.append(f"name {node.id}")
        elif isinstance(node, ast.Call) and _call_name(node) in JUDGEMENT_CONSTRUCTORS:
            violations.append(f"call {_call_name(node)}")
    return violations


def _mentions_termination_field(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id == TERMINATION_FIELD:
            return True
        if isinstance(child, ast.Attribute) and child.attr == TERMINATION_FIELD:
            return True
        if isinstance(child, ast.Constant) and child.value == TERMINATION_FIELD:
            return True
    return False


def termination_flow_violations(tree: ast.Module) -> list[int]:
    """Lines where ``termination_code`` guards a return/continue/break/raise."""

    lines: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.If, ast.While)):
            continue
        if not _mentions_termination_field(node.test):
            continue
        for branch in (*node.body, *node.orelse):
            if any(isinstance(child, CONTROL_TRANSFER) for child in ast.walk(branch)):
                lines.append(node.lineno)
                break
    return sorted(lines)


# --------------------------------------------------------------------------- #
# Guard 1: default zero coupling
# --------------------------------------------------------------------------- #
def test_supervisor_observation_planner_defaults_to_none() -> None:
    parameter = inspect.signature(Supervisor.__init__).parameters["observation_planner"]

    assert parameter.default is None
    supervisor = Supervisor(available_routes={"planner"})
    assert supervisor.observation_planner is None


# --------------------------------------------------------------------------- #
# Guard 2: the planning modules do not import production layers
# --------------------------------------------------------------------------- #
def test_observation_modules_do_not_import_production_layers() -> None:
    violations: list[str] = []
    for path in OBSERVATION_FILES:
        tree = _parse_file(path)
        for module in import_violations(tree, "vulnagent.agent_runtime"):
            violations.append(f"{path.relative_to(SOURCE_ROOT)} -> {module}")

    assert violations == []


# --------------------------------------------------------------------------- #
# Guard 3: the loop never writes a judgement or builds a case entry
# --------------------------------------------------------------------------- #
def test_observation_and_runtime_do_not_write_judgements() -> None:
    violations: list[str] = []
    for path in JUDGEMENT_FILES:
        tree = _parse_file(path)
        for item in judgement_violations(tree):
            violations.append(f"{path.relative_to(SOURCE_ROOT)}: {item}")

    assert violations == []


# --------------------------------------------------------------------------- #
# Guard 4 (user-required): termination_code never drives flow control
# --------------------------------------------------------------------------- #
def test_termination_code_never_drives_flow_control() -> None:
    # The exemption table must stay empty: no file may bypass this rule.
    assert _TERMINATION_CONTROL_EXEMPT == {}

    scanned: list[str] = []
    violations: list[str] = []
    for path in sorted(AGENT_RUNTIME.rglob("*.py")):
        key = path.relative_to(SOURCE_ROOT).as_posix()
        scanned.append(key)
        if key in _TERMINATION_CONTROL_EXEMPT:
            continue
        for line in termination_flow_violations(_parse_file(path)):
            violations.append(f"{key}:{line}")

    # Guard against a vacuous pass: the recursive scan must hit both modules.
    assert "agent_runtime/observation.py" in scanned
    assert "agent_runtime/observation_loop.py" in scanned
    assert violations == []


# --------------------------------------------------------------------------- #
# Detector self-checks
# --------------------------------------------------------------------------- #
def test_import_detector_flags_forbidden_layers_only() -> None:
    package = "vulnagent.agent_runtime"

    assert import_violations(_parse("import vulnagent.report.html"), package)
    assert import_violations(_parse("from ..report import generator"), package)
    assert import_violations(_parse("from vulnagent.cases import CaseEntry"), package)
    assert import_violations(_parse("from vulnagent.fuzz import engines"), package)
    assert import_violations(
        _parse("import json\nfrom vulnagent.contracts import Task\nfrom .state import RuntimeState"),
        package,
    ) == []


def test_judgement_detector_flags_status_writes_and_case_construction() -> None:
    assert judgement_violations(_parse("x = VulnerabilityStatus.CONFIRMED"))
    assert judgement_violations(_parse("y = VulnerabilityStatus.REJECTED"))
    assert judgement_violations(_parse("entry = CaseEntry(case_id='c1')"))
    assert judgement_violations(_parse("result = Findings(items=[])"))

    # A sort key / serialization touches ordinary attributes and is legal.
    assert judgement_violations(_parse("targets.sort(key=lambda t: t.target_id)")) == []
    assert judgement_violations(_parse("payload = {'status': 'candidate'}")) == []


def test_flow_detector_flags_termination_code_guards() -> None:
    assert termination_flow_violations(
        _parse('if payload.get("termination_code"):\n    return 1\n')
    )
    assert termination_flow_violations(
        _parse('while payload["termination_code"]:\n    break\n')
    )
    assert termination_flow_violations(
        _parse('if payload["termination_code"] == "x":\n    raise ValueError()\n')
    )
    assert termination_flow_violations(
        _parse('if "termination_code" in payload:\n    continue\n')
    )


def test_flow_detector_ignores_assignment_projection_and_sort() -> None:
    assert termination_flow_violations(
        _parse('metadata["termination_code"] = termination\n')
    ) == []
    assert termination_flow_violations(
        _parse('json.dumps({"termination_code": termination})\n')
    ) == []
    assert termination_flow_violations(
        _parse("keys = sorted(items, key=lambda item: item.termination_code)\n")
    ) == []
    # Mentioned in a test but with no control transfer: not flow control.
    assert termination_flow_violations(
        _parse('if payload["termination_code"]:\n    pass\n')
    ) == []
