"""Differential testing oracle tests."""

from __future__ import annotations

from vulnagent.research.differential import compare_parsers


class TestDifferential:
    def test_disagreement_detected(self) -> None:
        r = compare_parsers(b'{"a":1}', parser_a_exit=1, parser_b_exit=0)
        assert r.disagreement is True

    def test_agreement_not_flagged(self) -> None:
        r = compare_parsers(b'{"a":1}', parser_a_exit=0, parser_b_exit=0)
        assert r.disagreement is False

    def test_input_hashed(self) -> None:
        r = compare_parsers(b"test", parser_a_exit=1, parser_b_exit=0)
        assert len(r.input_hash) == 16
