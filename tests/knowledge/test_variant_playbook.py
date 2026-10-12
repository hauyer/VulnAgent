"""Variant playbook: deterministic suggestions with falsification criteria."""

from __future__ import annotations

from vulnagent.knowledge.patterns import PatternCardLibrary
from vulnagent.knowledge.variant_playbook import VariantPlaybook


def _c617_card() -> object:
    return PatternCardLibrary().get("CWE-617")


class TestVariantPlaybook:
    def test_generates_all_template_kinds(self) -> None:
        card = _c617_card()
        suggestions = VariantPlaybook().generate(
            card=card, source="parse_json", sink="validate_depth",
            surface="json_input", sibling_functions=("parse_array", "parse_string"),
        )
        kinds = {s.kind for s in suggestions}
        assert len(suggestions) == 5
        assert kinds == {
            "同函数族变体", "边界翻转变体", "编码/进制分支变体",
            "长度字段复用变体", "错误路径变体",
        }

    def test_sibling_family_variant_uses_supplied_name(self) -> None:
        card = _c617_card()
        suggestions = VariantPlaybook().generate(
            card=card, source="src", sink="sink", surface="surf",
            sibling_functions=("parse_array",),
        )
        family = next(s for s in suggestions if s.kind == "同函数族变体")
        assert "parse_array" in family.presumed_path[1]

    def test_every_suggestion_is_falsifiable(self) -> None:
        card = _c617_card()
        for s in VariantPlaybook().generate(
            card=card, source="src", sink="sink", surface="surf"
        ):
            assert s.falsification_criteria, f"{s.variant_id} lacks criteria"
            assert s.input_hint
            assert s.pattern_card_refs == ["CWE-617"]
            assert s.variant_id.startswith("var-cwe617-")

    def test_playbook_never_names_target_specifics(self) -> None:
        # Leak-audit contract: no holdout answer tokens may appear.
        import inspect

        src = inspect.getsource(__import__(
            "vulnagent.knowledge.variant_playbook", fromlist=["x"]))
        for banned in ("cJSON", "cjson", "GetCharacterRef", "CVE-", "50614"):
            assert banned not in src
