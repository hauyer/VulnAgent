"""Cross-project variant tests."""

from __future__ import annotations

from vulnagent.research.cross_project_variant import CrossProjectTarget, CrossProjectVariant
from vulnagent.research.patch_analyzer import PatchPattern


class TestCrossProjectVariant:
    def test_detect_same_api(self) -> None:
        cp = CrossProjectVariant()
        t = CrossProjectTarget("libyaml", "0.2.5", "/src", uses_same_api=True)
        assert cp.detect_same_api(t, "strcpy") is True

    def test_generate_query(self) -> None:
        cp = CrossProjectVariant()
        p = PatchPattern(
            pattern_id="pat-abc", cwe="CWE-120",
            changed_functions=(), added_checks=(),
            removed_calls=("strcpy",), description="",
        )
        q = cp.generate_query(p)
        assert "ripgrep" in q
        assert "strcpy" in q["ripgrep"]
