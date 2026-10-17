"""RCA agent tests."""

from __future__ import annotations

from vulnagent.verification.rca_agent import RCAAgent


class TestRCAAgent:
    def test_analyze_produces_report(self) -> None:
        a = RCAAgent()
        r = a.analyze(
            crash_stack=["#0 strcpy", "#1 parse"],
            sanitizer_output="WRITE of size 8",
            nearby_source="strcpy(buf, input)",
        )
        assert r.cwe == "CWE-120"
        assert len(r.evidence_chain) >= 2
        assert len(r.alternative_causes) >= 1

    def test_free_detection(self) -> None:
        a = RCAAgent()
        r = a.analyze(crash_stack=["#0 free"])
        assert r.cwe == "CWE-415"

    def test_unknown_api(self) -> None:
        a = RCAAgent()
        r = a.analyze(crash_stack=["#0 unknown_func"])
        assert r.cwe == "CWE-unknown"
