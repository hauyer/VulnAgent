"""Semantic feedback tests."""

from __future__ import annotations

from vulnagent.fuzz.semantic_feedback import SemanticFeedback


class TestSemanticFeedback:
    def test_annotate_inserts_line(self) -> None:
        sf = SemanticFeedback()
        out = sf.annotate("int len = 10;", "len", 10)
        assert "__ijon_annotate" in out

    def test_extract_states(self) -> None:
        sf = SemanticFeedback()
        log = 'ANNOT:len=10\nANNOT:mode=2\nother log'
        states = sf.extract_states(log)
        assert len(states) == 2
        assert states[0] == {"variable": "len", "value": 10}

    def test_detect_new_state(self) -> None:
        sf = SemanticFeedback()
        before = [{"variable": "len", "value": 10}]
        after = [{"variable": "len", "value": 20}]
        assert sf.detect_new_state(before, after) is True

    def test_no_new_state(self) -> None:
        sf = SemanticFeedback()
        states = [{"variable": "len", "value": 10}]
        assert sf.detect_new_state(states, states) is False
