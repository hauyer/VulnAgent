"""M3 verify_holdout (answer-holder side) + pattern-card count: unit tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments" / "research"))

import verify_holdout as vh  # noqa: E402
from vulnagent.knowledge.patterns import PatternCardLibrary  # noqa: E402


def _sample_manifest() -> dict:
    return {
        "target": "cjson-1.7.18",
        "unique_groups": [
            {
                "stack_hash": "aaa111",
                "class": "assertion",
                "count": 1,
                "files": ["artifacts-crash-x"],
            },
            {
                "stack_hash": "bbb222",
                "class": "asan_overflow",
                "count": 2,
                "files": ["artifacts-crash-y", "artifacts-crash-z"],
            },
        ],
    }


class TestVerifyHoldout:
    def test_gt_missing_raises(self, tmp_path) -> None:
        with pytest.raises(vh.HoldoutGTError):
            vh.load_gt(tmp_path / "nope.yaml")

    def test_empty_gt_is_unknown(self) -> None:
        gt: dict = {}
        assert vh.classify_group(group={}, target_gt=gt.get("x")) == "unknown"

    def test_known_match_on_function(self) -> None:
        gt = {"known_functions": ["XMLUtil::GetCharacterRef"]}
        group = {
            "files": ["artifacts-crash-x"],
            "stack_hash": "h",
            "classes": ["assertion"],
            "stack_head": ["tinyxml2.cpp: XMLUtil::GetCharacterRef: Assertion failed"],
        }
        assert vh.classify_group(group=group, target_gt=gt) == "known"

    def test_novel_when_gt_has_other_functions(self) -> None:
        gt = {"known_functions": ["OtherFunc"]}
        group = {"files": ["artifacts-crash-x"], "stack_hash": "h"}
        assert vh.classify_group(group=group, target_gt=gt) == "novel"

    def test_summarize_keeps_stack_head(self) -> None:
        """Rows must carry the crash frames for precise grading."""
        manifest = {
            "unique_groups": [{
                "stack_hash": "g1", "class": "asan_uaf",
                "files": ["artifacts-crash-x"],
                "stack_head": ["parser.c: parse_free: fault"],
                "origin": "target",
            }]
        }
        rows = vh.summarize(manifest)
        assert rows[0]["stack_head"] == ["parser.c: parse_free: fault"]
        assert rows[0]["origin"] == "target"

    def test_substring_in_frame_not_known(self) -> None:
        """A short symbol must not match as a substring of a longer one."""
        gt = {"known_functions": ["parse"]}
        group = {"files": ["x"], "stack_hash": "h",
                 "stack_head": ["parser.c: yajl_tree_parse: fault"]}
        assert vh.classify_group(group=group, target_gt=gt) == "novel"

    def test_exact_frame_symbol_is_known(self) -> None:
        gt = {"known_functions": ["yajl_tree_parse"]}
        group = {"files": ["x"], "stack_hash": "h",
                 "stack_head": ["parser.c: yajl_tree_parse: fault"]}
        assert vh.classify_group(group=group, target_gt=gt) == "known"

    def test_summarize_from_unique_groups(self) -> None:
        rows = vh.summarize(_sample_manifest())
        assert len(rows) == 2
        assert rows[0]["stack_hash"] == "aaa111"

    def test_full_main_flow_unsealed(self, tmp_path) -> None:
        manifest = tmp_path / "manifest.json"
        manifest.write_text(json.dumps(_sample_manifest()), encoding="utf-8")
        gt = tmp_path / "gt.yaml"
        gt.write_text("{}\n", encoding="utf-8")
        report_json = tmp_path / "report.json"
        # run main via subprocess-free path: read + classify
        m = vh.read_manifest(manifest)
        g = vh.load_gt(gt)
        rows = vh.summarize(m)
        for row in rows:
            row["grade"] = vh.classify_group(group=row, target_gt=g.get("cjson-1.7.18"))
        assert all(r["grade"] == "unknown" for r in rows)

    def test_ledger_append_only(self, tmp_path) -> None:
        ledger = tmp_path / "ledger.md"
        vh.append_ledger(ledger_path=ledger, target="t1", rows=[], gt_state="sealed")
        vh.append_ledger(ledger_path=ledger, target="t2", rows=[], gt_state="sealed")
        text = ledger.read_text(encoding="utf-8")
        assert text.count("target=t1") == 1
        assert text.count("target=t2") == 1


class TestPatternCardCount:
    def test_library_has_20_cards(self) -> None:
        lib = PatternCardLibrary()
        assert len(lib) == 20

    def test_all_cards_parse_and_index_by_cwe(self) -> None:
        lib = PatternCardLibrary()
        for card in lib.all():
            assert lib.get(card.cwe) is card

    def test_required_surfaces_covered(self) -> None:
        lib = PatternCardLibrary()
        cwes = {c.cwe for c in lib.all()}
        for required in ("CWE-121", "CWE-122", "CWE-125", "CWE-190", "CWE-191",
                         "CWE-369", "CWE-415", "CWE-416", "CWE-476", "CWE-617",
                         "CWE-787", "CWE-788"):
            assert required in cwes

    def test_language_coverage(self) -> None:
        lib = PatternCardLibrary()
        assert len(lib.for_language("c")) >= 14
        assert len(lib.for_language("python")) >= 5
