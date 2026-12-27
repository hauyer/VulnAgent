"""Architecture guard for modular decomposition of core analyzer & delivery modules.

Ensures ``business_logic_analyzer.py`` and ``course_delivery.py`` remain thin,
readable facades backed by bounded, acyclic Python modules (never ``.pyfrag``
or ``exec()`` stitching), and that delivery literal checks cover every sibling
module.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RESEARCH_ROOT = REPO_ROOT / "src" / "vulnagent" / "research"
DELIVERY_ROOT = REPO_ROOT / "src" / "vulnagent" / "delivery"


def _line_count(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


def _has_exec_call(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "exec"
        for node in ast.walk(tree)
    )


def test_business_logic_analyzer_is_cleanly_decomposed() -> None:
    facade = RESEARCH_ROOT / "business_logic_analyzer.py"
    pkg_dir = RESEARCH_ROOT / "business_logic"
    assert pkg_dir.is_dir(), "expected modular package src/vulnagent/research/business_logic/"
    assert list(pkg_dir.rglob("*.pyfrag")) == []
    assert _line_count(facade) <= 220

    tree = ast.parse(facade.read_text(encoding="utf-8"), filename=str(facade))
    analyze_lines = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "analyze":
            analyze_lines = (node.end_lineno or 0) - node.lineno + 1
    assert 0 < analyze_lines <= 80, f"BusinessLogicSliceAnalyzer.analyze grew to {analyze_lines} lines"

    submodules = sorted(p for p in pkg_dir.glob("*.py") if p.is_file())
    assert len(submodules) >= 5
    for mod in submodules:
        assert not _has_exec_call(mod), f"forbidden exec() in {mod.name}"
        assert _line_count(mod) <= 650, f"{mod.name} exceeded 650 lines ({_line_count(mod)})"


def test_course_delivery_is_cleanly_decomposed_and_fully_literal_checked(tmp_path: Path) -> None:
    from vulnagent.delivery import course_delivery as cd

    facade = DELIVERY_ROOT / "course_delivery.py"
    assert _line_count(facade) <= 260
    assert list(DELIVERY_ROOT.rglob("*.pyfrag")) == []

    submodules = sorted(p for p in DELIVERY_ROOT.glob("*.py") if p.is_file())
    assert len(submodules) >= 6
    for mod in submodules:
        assert not _has_exec_call(mod), f"forbidden exec() in {mod.name}"
        assert _line_count(mod) <= 850, f"{mod.name} exceeded 850 lines ({_line_count(mod)})"

    # check_source_literals on the facade must also catch forbidden literals in sibling modules.
    assert cd.check_source_literals(facade) == []
    fake_pkg = tmp_path / "delivery"
    fake_pkg.mkdir()
    (fake_pkg / "course_delivery.py").write_text("# clean facade\n", encoding="utf-8")
    (fake_pkg / "helper.py").write_text(
        f'BAD = "{cd.FORBIDDEN_SOURCE_LITERALS[0]}"\n', encoding="utf-8",
    )
    hits = cd.check_source_literals(fake_pkg / "course_delivery.py")
    assert any("helper.py" in hit for hit in hits)
