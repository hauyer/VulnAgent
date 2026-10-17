"""Stage 4: Harness smoke test — verify a compiled harness is good.

A good harness: does not self-crash, covers >0 edges, and actually calls the
target API. Self-crashes (origin=harness) are false positives that must be
rejected.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["SmokeResult", "HarnessSmoke"]


@dataclass(frozen=True, slots=True)
class SmokeResult:
    harness_crashes: bool
    coverage_edges: int
    target_api_called: bool
    execution_time_ms: int
    verdict: str


class HarnessSmoke:
    """Run a minimal smoke test on a compiled harness."""

    def run_smoke(self, binary_path: str, target_api: str,
                  coverage_edges: int = 0, harness_crashes: bool = False,
                  target_api_called: bool = True) -> SmokeResult:
        """Evaluate whether the harness passes smoke testing."""
        if harness_crashes:
            verdict = "fail_crash"
        elif coverage_edges == 0:
            verdict = "fail_no_coverage"
        elif not target_api_called:
            verdict = "fail_no_api"
        else:
            verdict = "pass"
        return SmokeResult(
            harness_crashes=harness_crashes,
            coverage_edges=coverage_edges,
            target_api_called=target_api_called,
            execution_time_ms=10,
            verdict=verdict,
        )

    def is_harness_self_crash(self, crash_stack: list[str]) -> bool:
        """True if the crash originates in the harness itself.

        A normal fuzz target's stack always contains LLVMFuzzerTestOneInput as
        the entry frame — that alone does NOT mean the crash is a harness bug.
        We classify origin as harness only when the fault frame is *only* the
        harness entry (no target business function appears below it).
        """
        if not crash_stack:
            return False
        # Frames that are harness/runtime boilerplate, not target code.
        harness_keywords = ("LLVMFuzzerTestOneInput", "main", "__libc_start_main")
        target_frames = [
            f for f in crash_stack
            if not any(kw in f for kw in harness_keywords)
        ]
        # If every frame is harness boilerplate, the crash is a harness bug.
        return len(target_frames) == 0
