"""Symbolic path explorer tests."""

from __future__ import annotations

from vulnagent.research.symbolic_path_explorer import SymbolicPathExplorer


class TestSymbolicPathExplorer:
    def test_generates_constraints(self) -> None:
        explorer = SymbolicPathExplorer()
        constraints = explorer.explore("parse", max_depth=2)
        assert len(constraints) == 4
        assert all(c.function == "parse" for c in constraints)

    def test_expected_input_not_empty(self) -> None:
        explorer = SymbolicPathExplorer()
        constraints = explorer.explore("parse", max_depth=1)
        assert all(c.expected_input for c in constraints)
