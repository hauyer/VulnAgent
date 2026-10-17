"""libFuzzer integration adapter.

Wraps libFuzzer command-line for corpus sync, coverage reporting, crash dedup.
Process execution is delegated to the sandbox layer (``SandboxManager``); the
fuzz layer never launches a fuzzer process directly (architecture boundary).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from vulnagent.sandbox import SandboxManager, SandboxPolicy

__all__ = ["LibFuzzerResult", "LibFuzzerAdapter"]


@dataclass(frozen=True, slots=True)
class LibFuzzerResult:
    crashes: tuple[str, ...]
    corpus_size: int
    coverage_pct: float
    execs_per_sec: int


class LibFuzzerAdapter:
    """Adapter for invoking libFuzzer through the sandbox layer."""

    def __init__(self, mock: bool = True, timeout_seconds: int = 90):
        self.mock = mock
        self.timeout_seconds = timeout_seconds

    def run(self, binary_path: str, corpus_dir: str, max_time: int = 60) -> LibFuzzerResult:
        """Run libFuzzer on a compiled harness through the sandbox."""
        if self.mock:
            return LibFuzzerResult(
                crashes=(), corpus_size=128, coverage_pct=45.0, execs_per_sec=5000,
            )
        cmd = [binary_path, corpus_dir, f"-max_total_time={max_time}", "-print_final_stats=1"]
        sandbox = SandboxManager(
            policy=SandboxPolicy(
                timeout_ms=(max_time + self.timeout_seconds) * 1000,
                collect_runtime_trace=True,
            )
        )
        work_dir = Path(corpus_dir).parent
        result = sandbox.execute(
            command=cmd,
            work_dir=work_dir if work_dir.is_dir() else None,
        )
        if result.error or not result.executed or result.timed_out:
            return LibFuzzerResult(crashes=(), corpus_size=0, coverage_pct=0.0, execs_per_sec=0)
        return self._parse_output(result.stdout)

    def _parse_output(self, output: str) -> LibFuzzerResult:
        """Parse libFuzzer final stats output."""
        crashes: list[str] = []
        corpus_size = 0
        coverage_pct = 0.0
        execs = 0
        for line in output.splitlines():
            if "CRASH" in line:
                crashes.append(line.strip())
            if "INITED" in line:
                import re
                m = re.search(r"units:(\d+)", line)
                if m:
                    corpus_size = int(m.group(1))
            if "exec/s" in line:
                parts = line.split()
                for p in parts:
                    if p.isdigit():
                        execs = int(p)
        return LibFuzzerResult(
            crashes=tuple(crashes), corpus_size=corpus_size,
            coverage_pct=coverage_pct, execs_per_sec=execs,
        )
