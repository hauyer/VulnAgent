"""Hypothesis-guided seed generation tests (M3 round 8).

Verifies: boundary extraction from falsification text, format-aware
generation for json/zip/xml, and the isolation contract (no function
names, CVE ids, or target internals appear in any generated seed).
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.guided_seeds import (
    extract_boundaries,
    generate_seeds,
    write_seeds,
)

_FALS = [
    "构造输入使块头长度字段等于剩余输入长度加一，若未报告越界读则否定该路径",
    "构造索引字段为 0x7fffffff 的输入，运行 sanitizer 构建",
    "构造索引字段为负值（如 -1）的输入",
]


class TestGuidedSeeds:
    def test_extract_boundaries(self) -> None:
        vals = extract_boundaries(_FALS)
        assert 0x7FFFFFFF in vals
        assert 1 in vals

    def test_extract_boundaries_fallback(self) -> None:
        vals = extract_boundaries(["no numbers at all"])
        assert vals  # non-empty fallback set

    def test_json_seeds_shape(self) -> None:
        seeds = generate_seeds(cwe_id="CWE-122", kind="json",
                               falsification_criteria=_FALS)
        assert seeds
        for name, data in seeds:
            assert data
            assert name.startswith("json_")

    def test_zip_seeds_shape(self) -> None:
        seeds = generate_seeds(cwe_id="CWE-125", kind="zip",
                               falsification_criteria=_FALS)
        assert seeds
        for name, data in seeds:
            assert data
            assert name.startswith(("zip_", "deflate_"))

    def test_xml_seeds_shape(self) -> None:
        seeds = generate_seeds(cwe_id="CWE-190", kind="xml",
                               falsification_criteria=_FALS)
        assert seeds
        for name, data in seeds:
            assert data
            assert name.startswith("xml_")

    def test_isolation_no_answer_tokens(self) -> None:
        forbidden = {"cve-", "0day", "exploit", "cjson_parse", "miniz",
                     "tinfl", "pugixml", "parse_string", "parse_number"}
        for kind in ("json", "zip", "xml"):
            for _name, data in generate_seeds(
                cwe_id="CWE-122", kind=kind, falsification_criteria=_FALS
            ):
                low = data.decode("utf-8", "replace").lower()
                for token in forbidden:
                    assert token not in low, (kind, _name, token)

    def test_write_seeds_dir(self, tmp_path: Path) -> None:
        out = write_seeds(
            work_dir=tmp_path, cwe_id="CWE-125", kind="zip",
            falsification_criteria=_FALS, label="guided_x",
        )
        assert out.is_dir()
        assert list(out.glob("*.seed"))
