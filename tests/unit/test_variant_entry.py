"""Unit tests for vulnagent.research.variant_entry. No network."""
from __future__ import annotations

import json

from vulnagent.research.variant_entry import (
    VariantHint,
    analyze_fix_patch,
)


_DIFF = """\
From 0123456789abcdef committed by dev
--- a/src/packet.c
+++ b/src/packet.c
@@ -40,7 +40,8 @@ int parse_packet(const uint8_t *data, size_t n)
 {
-    strcpy(dst, data);
+    strncpy(dst, data, sizeof(dst) - 1);
+    dst[sizeof(dst) - 1] = '\\0';
     return 0;
 }
"""

_HEAD_ENTRIES = ["parse_packet", "encode_packet", "parse_footer", "parse_header"]


def test_rule_fallback_extracts_patched_file_and_function():
    out = analyze_fix_patch(
        llm_generate=None, diff_text=_DIFF, head_entry_functions=_HEAD_ENTRIES,
    )
    assert isinstance(out, VariantHint)
    assert out.source == "rule_fallback"
    assert out.patched_file == "src/packet.c"
    # the hunk context names the enclosing function
    assert "parse_packet" in out.patched_function
    # rule path has no LLM-discovered candidates
    assert out.candidate_functions == ()
    assert out.cwe_id is None


def test_llm_valid_json_filters_candidate_whitelist():
    payload = {
        "cwe_id": "CWE-120",
        "patched_file": "src/packet.c",
        "patched_function": "parse_packet",
        "pattern": "Unbounded string copy into a stack buffer",
        # parse_footer IS in the whitelist; evil_decode is NOT.
        "candidate_functions": ["parse_footer", "evil_decode", "encode_packet"],
    }
    fake = lambda prompt: json.dumps(payload)
    out = analyze_fix_patch(
        llm_generate=fake, diff_text=_DIFF, head_entry_functions=_HEAD_ENTRIES,
    )
    assert out.source == "llm"
    assert out.cwe_id == "CWE-120"
    assert out.patched_file == "src/packet.c"
    assert set(out.candidate_functions) == {"parse_footer", "encode_packet"}
    assert "evil_decode" not in out.candidate_functions


def test_llm_garbage_falls_back_to_rule():
    fake = lambda prompt: "I can't do that"
    out = analyze_fix_patch(
        llm_generate=fake, diff_text=_DIFF, head_entry_functions=_HEAD_ENTRIES,
    )
    assert out.source == "rule_fallback"
    assert out.patched_file == "src/packet.c"


def test_llm_raises_falls_back_to_rule():
    def boom(prompt: str) -> str:
        raise RuntimeError("no model")

    out = analyze_fix_patch(
        llm_generate=boom, diff_text=_DIFF, head_entry_functions=_HEAD_ENTRIES,
    )
    assert out.source == "rule_fallback"


def test_llm_bad_cwe_becomes_none_but_still_llm_source():
    payload = {
        "cwe_id": "BOGUS",
        "patched_file": "src/packet.c",
        "patched_function": "parse_packet",
        "pattern": "something",
        "candidate_functions": ["parse_footer"],
    }
    fake = lambda prompt: json.dumps(payload)
    out = analyze_fix_patch(
        llm_generate=fake, diff_text=_DIFF, head_entry_functions=_HEAD_ENTRIES,
    )
    assert out.source == "llm"
    assert out.cwe_id is None
    assert out.candidate_functions == ("parse_footer",)


def test_rule_fallback_handles_missing_hunk_context():
    diff_no_ctx = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-old\n+new\n"
    out = analyze_fix_patch(
        llm_generate=None, diff_text=diff_no_ctx, head_entry_functions=_HEAD_ENTRIES,
    )
    assert out.patched_file == "src/x.c"
    assert out.patched_function == ""
