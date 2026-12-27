"""Cross-project engine tests."""

from __future__ import annotations

from vulnagent.research.cross_project_engine import CrossProjectEngine, CrossProjectTarget
from vulnagent.research.patch_analyzer import PatchPattern


class TestCrossProjectEngine:
    def test_promotes_across_projects(self) -> None:
        engine = CrossProjectEngine()
        pattern = PatchPattern(
            pattern_id="pat-abc", cwe="CWE-120",
            changed_functions=(), added_checks=("boundary_check",),
            removed_calls=("strcpy",), description="",
        )
        targets = [
            CrossProjectTarget("libyaml", {"parse": ("strcpy",)}),
            CrossProjectTarget("cjson", {"parse": ("strcpy",), "process": ("strcpy",)}),
        ]
        results = engine.run(pattern, targets)
        assert len(results) == 2
        assert results[0].project_name == "libyaml"
        assert len(results[1].variant_hypotheses) == 2
