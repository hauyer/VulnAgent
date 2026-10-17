"""Stage IV-4: negative-experience memory tests."""

from __future__ import annotations

from vulnagent.research.negative_memory import NegativeMemory


class TestNegativeMemory:
    def test_repeated_combo_is_detected(self) -> None:
        mem = NegativeMemory()
        mem.remember("strcpy", "CWE-120", "never covered")
        assert mem.is_repeated("strcpy", "CWE-120") is True

    def test_unknown_combo_not_repeated(self) -> None:
        mem = NegativeMemory()
        mem.remember("strcpy", "CWE-120", "never covered")
        assert mem.is_repeated("memcpy", "CWE-119") is False

    def test_roundtrip_serialization(self, tmp_path) -> None:
        mem = NegativeMemory()
        mem.remember("printf", "CWE-134", "no progress")
        p = tmp_path / "neg.json"
        mem.to_json(p)
        again = NegativeMemory.from_json(p)
        assert again.is_repeated("printf", "CWE-134")
        assert len(again.known_failures()) == 1

    def test_missing_file_returns_empty(self, tmp_path) -> None:
        mem = NegativeMemory.from_json(tmp_path / "nope.json")
        assert mem.known_failures() == []

    def test_different_target_identity_is_not_repeated(self) -> None:
        # P1-4: same sink x cwe on a DIFFERENT target/source is not a repeat.
        mem = NegativeMemory()
        mem.remember("strcpy", "CWE-120", "never covered",
                     target="cjson-1.7.18", source_hash="aaa")
        # Same sink x cwe but a different source_hash -> NOT repeated.
        assert mem.is_repeated("strcpy", "CWE-120",
                               target="cjson-1.7.18", source_hash="bbb") is False

    def test_same_identity_is_repeated(self) -> None:
        mem = NegativeMemory()
        mem.remember("strcpy", "CWE-120", "never covered",
                     target="cjson-1.7.18", source_hash="aaa")
        assert mem.is_repeated("strcpy", "CWE-120",
                               target="cjson-1.7.18", source_hash="aaa") is True
