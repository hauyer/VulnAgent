"""Harness smoke tests."""

from __future__ import annotations

from vulnagent.fuzz.harness_smoke import HarnessSmoke


class TestHarnessSmoke:
    def test_pass(self) -> None:
        s = HarnessSmoke()
        r = s.run_smoke("/bin/h", "cJSON_Parse", coverage_edges=10, target_api_called=True)
        assert r.verdict == "pass"

    def test_crash_rejected(self) -> None:
        s = HarnessSmoke()
        r = s.run_smoke("/bin/h", "cJSON_Parse", harness_crashes=True)
        assert r.verdict == "fail_crash"

    def test_no_coverage_rejected(self) -> None:
        s = HarnessSmoke()
        r = s.run_smoke("/bin/h", "cJSON_Parse", coverage_edges=0)
        assert r.verdict == "fail_no_coverage"

    def test_no_api_rejected(self) -> None:
        s = HarnessSmoke()
        r = s.run_smoke("/bin/h", "cJSON_Parse", coverage_edges=10, target_api_called=False)
        assert r.verdict == "fail_no_api"

    def test_self_crash_detected(self) -> None:
        s = HarnessSmoke()
        # Only harness frames = harness self crash.
        assert s.is_harness_self_crash(["#0 LLVMFuzzerTestOneInput"]) is True
        # Target frames present = target crash (not harness self-crash).
        assert s.is_harness_self_crash(["#0 LLVMFuzzerTestOneInput", "#1 parse"]) is False
        assert s.is_harness_self_crash(["#0 parse", "#1 strcpy"]) is False
