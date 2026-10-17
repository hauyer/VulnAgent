"""Stage 4: Harness compiler — compile generated harness sources.

Real compilation is delegated to the compiler sandbox
(``vulnagent.sandbox.compiler.compile_fuzz_target``); the fuzz layer never
launches a compiler process directly (architecture boundary). In tests we use
a mock compiler so the scheduling loop is verifiable without a toolchain.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from vulnagent.sandbox.compiler import compile_fuzz_target

__all__ = ["CompileResult", "HarnessCompiler"]


@dataclass(frozen=True, slots=True)
class CompileResult:
    success: bool
    binary_path: str | None
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    compile_time_ms: int


class HarnessCompiler:
    """Compile a harness source into a fuzzable binary.

    ``compile`` writes the harness source next to the output binary and
    delegates the real build to the sandbox compiler layer. The mock path
    validates wiring only.
    """

    def __init__(self, compiler: str = "clang", mock: bool = True,
                 timeout: int = 120):
        self.compiler = compiler
        self.mock = mock
        self.timeout = timeout
        self.flags = ["-fsanitize=fuzzer,address", "-g", "-O1"]

    def compile(
        self, harness_source: str, output_path: str, target_sources: list[str]
    ) -> CompileResult:
        """Compile harness + target sources into a fuzz binary."""
        if self.mock:
            return self._mock_compile(harness_source, output_path)
        return self._real_compile(harness_source, output_path, target_sources)

    def _real_compile(
        self, harness_source: str, output_path: str, target_sources: list[str]
    ) -> CompileResult:
        """Real build through the compiler sandbox (no direct subprocess)."""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        # The harness source must actually participate in the build; write it
        # beside the output binary (the old code compiled only target_sources).
        harness_file = out.parent / f"{out.stem}_harness.c"
        harness_file.write_text(harness_source, encoding="utf-8")
        sources = [Path(s) for s in target_sources] + [harness_file]
        clang = None if self.compiler == "clang" else Path(self.compiler)

        start = time.monotonic()
        result = compile_fuzz_target(
            sources=sources,
            output_path=out,
            clang=clang,
            flags=tuple(self.flags),
            timeout=self.timeout,
        )
        elapsed = int((time.monotonic() - start) * 1000)
        if result.compiled:
            return CompileResult(True, result.binary_path, (), (), elapsed)
        errors = tuple(filter(None, (result.reason, result.stderr)))
        return CompileResult(False, None, errors, (), elapsed)

    def _mock_compile(self, source: str, output_path: str) -> CompileResult:
        """Mock: if source contains LLVMFuzzerTestOneInput, compile succeeds."""
        if "LLVMFuzzerTestOneInput" in source:
            return CompileResult(True, output_path, (), (), 5)
        return CompileResult(False, None, ("missing LLVMFuzzerTestOneInput",), (), 5)
