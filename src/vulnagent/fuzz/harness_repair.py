"""Stage 4: Harness automatic repair (reflexion loop).

When a generated harness fails to compile or smoke-test, feed the error back
to the LLM and ask for a fix. Repeat up to max_attempts.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["RepairAttempt", "HarnessRepair"]


@dataclass(frozen=True, slots=True)
class RepairAttempt:
    attempt_id: int
    original_error: str
    fixed_source: str
    compile_success: bool


class HarnessRepair:
    """Iteratively repair a failing harness using LLM feedback."""

    def __init__(self, llm=None, max_attempts: int = 3):
        self.llm = llm
        self.max_attempts = max_attempts

    def repair(
        self, harness_source: str, errors: list[str], compile_check=None
    ) -> tuple[str, list[RepairAttempt]]:
        """Attempt to fix the harness. Returns (final_source, attempts)."""
        attempts: list[RepairAttempt] = []
        current = harness_source
        for i in range(self.max_attempts):
            if compile_check:
                ok = compile_check(current)
            else:
                ok = "LLVMFuzzerTestOneInput" in current
            if ok:
                attempts.append(RepairAttempt(i, "; ".join(errors), current, True))
                return current, attempts
            # LLM repair step (mock: prepend the missing entry point)
            fixed = self._mock_fix(current, errors)
            attempts.append(RepairAttempt(i, "; ".join(errors), fixed, False))
            current = fixed
        return current, attempts

    def _mock_fix(self, source: str, errors: list[str]) -> str:
        """Mock repair: ensure LLVMFuzzerTestOneInput exists."""
        if "LLVMFuzzerTestOneInput" not in source:
            return source + "\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t*d,size_t s){return 0;}"
        return source
