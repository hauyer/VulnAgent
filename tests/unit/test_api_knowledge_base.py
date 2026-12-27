"""API knowledge base tests."""

from __future__ import annotations

from vulnagent.analyzers.source.api_knowledge_base import APIRiskLevel, APIKnowledgeBase


class TestAPIKnowledgeBase:
    def test_get_known_api(self) -> None:
        kb = APIKnowledgeBase()
        info = kb.get("strcpy")
        assert info is not None
        assert info.risk == APIRiskLevel.CRITICAL
        assert info.cwe == "CWE-120"

    def test_is_dangerous(self) -> None:
        kb = APIKnowledgeBase()
        assert kb.is_dangerous("strcpy") is True
        assert kb.is_dangerous("malloc") is False

    def test_by_risk_level(self) -> None:
        kb = APIKnowledgeBase()
        critical = kb.by_risk(APIRiskLevel.CRITICAL)
        assert len(critical) >= 4
        assert all(a.risk == APIRiskLevel.CRITICAL for a in critical)
