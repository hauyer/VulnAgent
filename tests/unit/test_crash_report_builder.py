"""Stage V-3: crash evidence-pack builder tests."""

from __future__ import annotations

from vulnagent.research.crash_report_builder import (
    CrashInput,
    build_crash_reports,
)


class TestCrashReportBuilder:
    def test_same_root_cause_collapses_into_one_report(self) -> None:
        crashes = [
            CrashInput(
                stack=["#0 0x111 in strcpy at string.c:120", "#1 0x222 in main"],
                fault_class="buffer-overflow",
                reproducible_input='{"a":"x"}',
            ),
            CrashInput(
                stack=["#0 0x333 in strcpy at string.c:121", "#1 0x444 in main"],
                fault_class="buffer-overflow",
                reproducible_input='{"b":"y"}',
            ),
        ]
        reports = build_crash_reports(crashes)
        assert len(reports) == 1
        rep = reports[0]
        assert rep.member_count == 2
        assert rep.fault_api == "strcpy"
        assert rep.suspected_cwe == "CWE-120"
        # Variant sweep is attached.
        assert rep.variant_ripgrep

    def test_different_root_causes_are_separate_reports(self) -> None:
        crashes = [
            CrashInput(
                stack=["#0 0x111 in strcpy at string.c:120", "#1 0x222 in main"],
                fault_class="buffer-overflow",
            ),
            CrashInput(
                stack=["#0 0x555 in memcpy at mem.c:30", "#1 0x666 in main"],
                fault_class="overread",
            ),
        ]
        reports = build_crash_reports(crashes)
        assert len(reports) == 2
        apis = {r.fault_api for r in reports}
        assert apis == {"strcpy", "memcpy"}

    def test_report_carries_patch_hint_and_variant_id(self) -> None:
        crashes = [
            CrashInput(stack=["#0 0x777 in memcpy"], fault_class="overread"),
        ]
        rep = build_crash_reports(crashes)[0]
        assert rep.candidate_patch_hint
        assert rep.variant_semgrep_id.startswith("vulnagent.variant.")
