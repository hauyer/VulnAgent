"""Taint tracker tests."""

from __future__ import annotations

from vulnagent.analyzers.source.taint_tracker import TaintTracker


class TestTaintTracker:
    def test_finds_direct_taint_flow(self) -> None:
        tt = TaintTracker()
        cg = {"read": ("parse",), "parse": ("strcpy",), "strcpy": ()}
        flows = tt.track(cg)
        assert len(flows) >= 1
        assert any(f.source == "read" and f.sink == "strcpy" for f in flows)

    def test_no_flow_without_source(self) -> None:
        tt = TaintTracker()
        cg = {"parse": ("strcpy",), "strcpy": ()}
        flows = tt.track(cg)
        assert all(f.source != "parse" for f in flows)

    def test_cwe_guess(self) -> None:
        tt = TaintTracker()
        cg = {"read": ("system",), "system": ()}
        flows = tt.track(cg)
        assert flows[0].cwe == "CWE-78"
