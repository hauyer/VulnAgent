"""Patch analyzer tests."""

from __future__ import annotations

from vulnagent.research.patch_analyzer import PatchAnalyzer

SAMPLE_DIFF = """diff --git a/parse.c b/parse.c
index 123..456 100644
--- a/parse.c
+++ b/parse.c
@@ -10,5 +10,8 @@ void parse(const char *input) {
+    if (input == NULL) return;
+    if (len >= size) return;
     char buf[256];
-    strcpy(buf, input);
+    memcpy(buf, input, len);
"""


class TestPatchAnalyzer:
    def test_parse_diff_counts(self) -> None:
        pa = PatchAnalyzer()
        d = pa.parse_diff(SAMPLE_DIFF, "abc123")
        assert d.added_lines >= 2
        assert d.removed_lines >= 1

    def test_extract_pattern_finds_checks(self) -> None:
        pa = PatchAnalyzer()
        d = pa.parse_diff(SAMPLE_DIFF, "abc123")
        p = pa.extract_pattern(d)
        assert len(p.added_checks) >= 1
        assert p.cwe in ("CWE-476", "CWE-119", "CWE-120")

    def test_extract_pattern_finds_removed_calls(self) -> None:
        pa = PatchAnalyzer()
        d = pa.parse_diff(SAMPLE_DIFF, "abc123")
        p = pa.extract_pattern(d)
        assert "strcpy" in p.removed_calls
