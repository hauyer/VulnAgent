"""Architecture guard: discovery.py must be genuinely decomposed into real stage modules.

Forbids cosmetic ``.pyfrag``/``exec()`` splitting and dummy reference tuples,
bounds ``AutomationDiscoveryEngine._discover`` AST span to ``<= 800`` lines,
and ensures every extracted stage module imports cleanly without circular
dependencies on ``vulnagent.automation.discovery``.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "vulnagent"
AUTO_ROOT = SRC_ROOT / "automation"
STAGES_ROOT = AUTO_ROOT / "stages"

EXTRACTED_STAGE_MODULES = (
    "runtime_state",
    "preparation",
    "build_and_smoke",
    "campaign_execution",
    "research_turns",
    "crash_handoff",
)


def test_no_pyfrag_or_exec_facade_in_src() -> None:
    assert not (AUTO_ROOT / "_discovery_parts").exists()
    assert list(SRC_ROOT.rglob("*.pyfrag")) == []
    discovery_text = (AUTO_ROOT / "discovery.py").read_text(encoding="utf-8")
    tree = ast.parse(discovery_text, filename="discovery.py")
    exec_calls = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "exec"
    ]
    assert exec_calls == [], f"discovery.py must not use exec(): lines {exec_calls}"
    assert "_SPLIT_DEFAULT_IMAGE_CALL_SITE_REFERENCES" not in discovery_text


def test_discover_method_ast_span_is_bounded() -> None:
    discovery_text = (AUTO_ROOT / "discovery.py").read_text(encoding="utf-8")
    tree = ast.parse(discovery_text, filename="discovery.py")
    engine_cls = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "AutomationDiscoveryEngine"
    )
    discover_fn = next(
        node for node in engine_cls.body
        if isinstance(node, ast.FunctionDef) and node.name == "_discover"
    )
    span = discover_fn.end_lineno - discover_fn.lineno + 1
    assert span <= 800, f"AutomationDiscoveryEngine._discover AST span {span} > 800"


def test_extracted_stage_modules_import_without_discovery_cycle() -> None:
    for mod_name in EXTRACTED_STAGE_MODULES:
        path = STAGES_ROOT / f"{mod_name}.py"
        assert path.is_file(), f"missing stage module: {path}"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module != "vulnagent.automation.discovery", (
                    f"{mod_name}.py must not import vulnagent.automation.discovery"
                )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "vulnagent.automation.discovery", (
                        f"{mod_name}.py must not import vulnagent.automation.discovery"
                    )
        mod = importlib.import_module(f"vulnagent.automation.stages.{mod_name}")
        assert mod is not None
