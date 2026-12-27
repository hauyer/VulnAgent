"""P1-2: harness entry extraction from real call expressions.

The harness is parsed with the native Tree-sitter parser; only genuine
``call_expression`` nodes count as entries. A name inside a comment or a
string literal must never be treated as a call, and a failed/mismatched parse
is ``unknown`` with the reason preserved — never a text-regex fallback.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.research.entry_map import build_entry_map
from vulnagent.research.harness_entries import extract_harness_entries


HARNESS_WITH_COMMENT_AND_STRING = r"""
#include <stdint.h>
#include <stdlib.h>
#include "cjson.h"

// The parser entry point is cJSON_Parse; do not confuse comments.
const char *note = "cJSON_Parse is mentioned here but NOT called";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    cJSON *root = cJSON_Parse((const char *)data);
    if (root) cJSON_Delete(root);
    return 0;
}
"""

HARNESS_NO_MATCH = r"""
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return 0;
}
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


class TestExtractHarnessEntries:
    def test_comment_and_string_names_are_not_calls(self, tmp_path: Path) -> None:
        harness = _write(tmp_path, "fuzz_cjson.c", HARNESS_WITH_COMMENT_AND_STRING)
        result = extract_harness_entries(
            harness, {"cJSON_Parse", "cJSON_Delete", "LLVMFuzzerTestOneInput"}
        )
        assert result.status == "ok"
        # Real calls only: cJSON_Parse and cJSON_Delete appear as call
        # expressions; the comment/string mentions are excluded.
        assert result.matched == ("cJSON_Delete", "cJSON_Parse")
        # Callsite is locatable with a real line.
        line = result.callsites["cJSON_Parse"][1]
        assert line > 0

    def test_no_matched_calls_is_unknown_with_reason(self, tmp_path: Path) -> None:
        harness = _write(tmp_path, "fuzz_empty.c", HARNESS_NO_MATCH)
        result = extract_harness_entries(
            harness, {"cJSON_Parse", "cJSON_Delete"}
        )
        assert result.status == "unknown"
        assert "no called API matched" in result.reason
        assert result.matched == ()

    def test_missing_harness_is_unknown(self, tmp_path: Path) -> None:
        result = extract_harness_entries(tmp_path / "nope.c", {"x"})
        assert result.status == "unknown"
        assert "missing" in result.reason

    def test_non_parsed_language_is_unknown(self, tmp_path: Path) -> None:
        p = _write(tmp_path, "script.py", "def f():\n    return 1\n")
        result = extract_harness_entries(p, {"f"})
        assert result.status == "unknown"
        assert result.reason  # concrete cause preserved, never silent

    def test_indirect_and_unmatched_calls_are_classified(self, tmp_path: Path) -> None:
        """WP1: a function-pointer call is indirect; a qualified call that is
        not a function symbol is unmatched; a real API is matched."""
        harness = _write(tmp_path, "fuzz_mix.c", r"""
#include <stdint.h>
typedef void (*handler_t)(const uint8_t *, size_t);
struct api { void (*parse)(const char *); };
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    handler_t handler = 0;
    handler(data, size);
    struct api *a = 0;
    a->parse((const char *)data);
    cJSON_Parse((const char *)data);
    return 0;
}
""")
        result = extract_harness_entries(
            harness, {"cJSON_Parse", "LLVMFuzzerTestOneInput"}
        )
        assert result.matched == ("cJSON_Parse",)
        assert "handler" in result.indirect_calls
        assert any("parse" in n for n in result.unmatched)

    def test_ambiguous_name_is_flagged(self, tmp_path: Path) -> None:
        """WP1: a name resolving to more than one symbol is ambiguous, not
        matched."""
        harness = _write(tmp_path, "fuzz.c", HARNESS_WITH_COMMENT_AND_STRING)
        result = extract_harness_entries(
            harness,
            {"cJSON_Parse", "cJSON_Delete", "LLVMFuzzerTestOneInput"},
            symbol_occurrences={"cJSON_Parse": 2, "cJSON_Delete": 1},
        )
        assert "cJSON_Parse" in result.ambiguous
        assert "cJSON_Parse" not in result.matched


class TestEntryMapCallSiteIdentity:
    def test_build_entry_map_keeps_callsite_id_and_line(self, tmp_path: Path) -> None:
        harness = _write(tmp_path, "fuzz.c", HARNESS_WITH_COMMENT_AND_STRING)
        em = build_entry_map(
            harness_file=str(harness),
            harness_hash="h1",
            public_api_names=["cJSON_Parse", "cJSON_Delete"],
            build_config="clang-asan",
            symbol_ids={"cJSON_Parse": "cJSON_Parse", "cJSON_Delete": "cJSON_Delete"},
            callsites={"cJSON_Parse": ("fuzz.c", 9, 12)},
        )
        entry = em.entries[0]
        assert entry.public_api == "cJSON_Parse"
        assert entry.line == 9
        assert entry.callsite_id.startswith("cs-")
        assert entry.symbol_id == "cJSON_Parse"
        # Unknown callsite -> no fabricated id/line.
        second = em.entries[1]
        assert second.callsite_id == ""
        assert second.line == 0

    def test_backward_compatible_without_callsites(self) -> None:
        em = build_entry_map(
            harness_file="fuzz.c", harness_hash="h", public_api_names=["api"],
        )
        assert em.entry_names() == ("api",)
        assert em.entries[0].callsite_id == ""
