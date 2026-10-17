"""Stage D2: rule-based root-cause attribution tests."""

from __future__ import annotations

from vulnagent.research.root_cause import analyze_root_cause


class TestAnalyzeRootCause:
    def test_strcpy_stack_maps_to_cwe120(self) -> None:
        rc = analyze_root_cause(
            stack=["#0 0x111 in cJSON_strdup at cJSON.c:40",
                   "#1 0x222 in strcpy at string.c:120"],
            nearby_source="char *p = strcpy(dst, src);",
        )
        assert rc.fault_api == "strcpy"
        assert rc.suspected_cwe == "CWE-120"
        assert "strcpy" in rc.description

    def test_memcpy_stack_maps_to_cwe119(self) -> None:
        rc = analyze_root_cause(
            stack=["#0 0x333 in memcpy at mem.c:10"],
            nearby_source="memcpy(out, in, n);",
        )
        assert rc.fault_api == "memcpy"
        assert rc.suspected_cwe == "CWE-119"

    def test_location_points_at_source_line(self) -> None:
        rc = analyze_root_cause(
            stack=["#0 0x444 in memcpy"],
            nearby_source="line_one\nline_two\nmemcpy(out, in, n);",
        )
        # The memcpy call is on the 3rd line of the snippet.
        assert rc.location.endswith(":3")

    def test_no_dangerous_call_is_low_confidence_unknown(self) -> None:
        rc = analyze_root_cause(
            stack=["#0 0x555 in unrelated_func at u.c:1"],
            nearby_source="int x = 1;",
        )
        assert rc.fault_api == "unknown"
        assert rc.confidence == "low"

    def test_patch_hint_present(self) -> None:
        rc = analyze_root_cause(
            stack=["#0 0x666 in strcpy"],
            nearby_source="strcpy(dst, src);",
        )
        assert rc.candidate_patch_hint
