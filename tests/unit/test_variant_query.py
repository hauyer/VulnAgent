"""Stage D3: variant-analysis query generator tests."""

from __future__ import annotations

import pytest

from vulnagent.research.variant_query import (
    KNOWN_FAMILIES,
    build_variant_query,
)


class TestBuildVariantQuery:
    def test_strcpy_family_ripgrep_covers_siblings(self) -> None:
        q = build_variant_query("strcpy-family")
        assert "strcpy" in q.ripgrep
        assert "gets" in q.ripgrep

    def test_semgrep_rule_has_required_fields(self) -> None:
        q = build_variant_query("memcpy-family")
        rule = q.semgrep_rule
        assert rule["id"].startswith("vulnagent.variant.")
        assert "c" in rule["languages"]
        assert rule["severity"] in ("WARNING", "ERROR")
        assert "pattern" in rule

    def test_description_present(self) -> None:
        q = build_variant_query("format-string")
        assert q.description

    def test_unknown_family_raises(self) -> None:
        with pytest.raises(KeyError):
            build_variant_query("does-not-exist")

    def test_known_families_nonempty(self) -> None:
        assert "strcpy-family" in KNOWN_FAMILIES
