"""Harness repair tests."""

from __future__ import annotations

from vulnagent.fuzz.harness_repair import HarnessRepair


class TestHarnessRepair:
    def test_repair_adds_missing_entry_point(self) -> None:
        r = HarnessRepair(max_attempts=2)
        source = "int main() {}"
        fixed, attempts = r.repair(source, ["missing entry point"])
        assert "LLVMFuzzerTestOneInput" in fixed
        assert len(attempts) >= 1

    def test_already_valid_returns_unchanged(self) -> None:
        r = HarnessRepair()
        source = "int LLVMFuzzerTestOneInput() {}"
        fixed, attempts = r.repair(source, [])
        assert fixed == source
        assert attempts[-1].compile_success is True

    def test_max_attempts_respected(self) -> None:
        r = HarnessRepair(max_attempts=2)
        fixed, attempts = r.repair("bad code", ["error"])
        assert len(attempts) <= 2
