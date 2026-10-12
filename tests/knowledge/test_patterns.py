"""Pattern-card library: 20 cards load, validate and query (M2 + M3)."""

from __future__ import annotations

import pytest

from vulnagent.knowledge.cwe import is_cwe_id
from vulnagent.knowledge.patterns import PatternCard, PatternCardError, PatternCardLibrary


def _library() -> PatternCardLibrary:
    return PatternCardLibrary()


class TestPatternCardLibrary:
    def test_twenty_cards_loaded(self) -> None:
        assert len(_library()) == 20

    def test_expected_cwes_present(self) -> None:
        cwes = {card.cwe for card in _library().all()}
        assert {
            "CWE-787",
            "CWE-788",
            "CWE-416",
            "CWE-125",
            "CWE-190",
            "CWE-476",
            "CWE-617",
            "CWE-78",
            # M3 additions (plan section 6.5 first-batch list)
            "CWE-415",
            "CWE-191",
            "CWE-121",
            "CWE-122",
            "CWE-124",
            "CWE-20",
            "CWE-369",
            "CWE-193",
            "CWE-195",
            "CWE-89",
            "CWE-22",
            "CWE-502",
        } <= cwes

    def test_get_by_cwe(self) -> None:
        card = _library().get("CWE-787")
        assert card is not None
        assert card.name
        assert "memcpy" in " ".join(card.code_smells) or card.code_smells

    def test_missing_cwe_returns_none(self) -> None:
        assert _library().get("CWE-999999") is None

    def test_cards_are_falsification_aware(self) -> None:
        for card in _library().all():
            assert card.falsification_hints, f"{card.cwe} lacks falsification hints"
            assert card.input_strategy, f"{card.cwe} lacks input strategy"

    def test_for_language(self) -> None:
        cards = _library().for_language("python")
        python_cwes = {card.cwe for card in cards}
        assert {"CWE-78", "CWE-89", "CWE-22", "CWE-502", "CWE-20"} <= python_cwes
        assert "CWE-787" not in python_cwes

    def test_case_refs_never_reference_heldout_answers(self) -> None:
        for card in _library().all():
            for ref in card.case_refs:
                assert "cve" not in ref.casefold() or "禁止引用" in ref

    def test_static_seeds_reference_authorized_tools(self) -> None:
        allowed_prefixes = ("codeql", "grep", "semgrep", "bandit")
        for card in _library().all():
            for seed in card.static_seeds:
                assert seed.split(":")[0].split("/")[0] in allowed_prefixes


class TestCardValidation:
    def test_invalid_cwe_rejected(self, tmp_path) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text(
            "cwe: 787\nname: x\nlanguages: [c]\nsurfaces: []\n"
            "code_smells: []\nstatic_seeds: []\nharness_template_ref: ''\n"
            "input_strategy: ''\nexpected_faults: []\ntriage_checklist: []\n"
            "falsification_hints: []\ncase_refs: []\n",
            encoding="utf-8",
        )
        with pytest.raises(PatternCardError):
            PatternCardLibrary(root=tmp_path)

    def test_missing_field_rejected(self, tmp_path) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text("cwe: CWE-787\nname: x\n", encoding="utf-8")
        with pytest.raises(PatternCardError):
            PatternCardLibrary(root=tmp_path)

    def test_is_cwe_id_helper(self) -> None:
        assert is_cwe_id("CWE-787")
        assert not is_cwe_id("787")
        assert not is_cwe_id("CWE-x")
