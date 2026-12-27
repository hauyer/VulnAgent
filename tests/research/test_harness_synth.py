"""Harness synthesis loop: Reflexion, coverage acceptance, FalseCrash (M2)."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from vulnagent.research.harness_synth import (
    BuildOutcome,
    HarnessSynthesizer,
    SynthResult,
    classify_crash_stack,
    first_error_line,
)


@dataclass
class CompileOutcome:
    status: str  # built | compile_error | crash
    log: str = ""
    crash_stack: str = ""


class _FakeHarness:
    """Injected fakes keep the loop deterministic without a model."""

    def __init__(self) -> None:
        self.generated: list[str] = []
        self.compile_logs: list[CompileOutcome] = []
        self.coverage_values: list[int | None] = []
        self.attempts = 0

    async def generate(self, prompt: str) -> str:
        self.generated.append(prompt)
        self.attempts += 1
        if len(self.compile_logs) <= self.attempts:
            return "int fake_harness(uint8_t* data, size_t size) { return 0; }"
        return f"// attempt {self.attempts}"

    async def compile(self, *, source: str, workspace: str, harness_name: str) -> CompileOutcome:
        idx = self.attempts - 1
        return self.compile_logs[min(idx, len(self.compile_logs) - 1)]

    async def coverage(self, *, workspace: str, harness_name: str) -> int | None:
        idx = self.attempts - 1
        if not self.coverage_values:
            return 10
        return self.coverage_values[min(idx, len(self.coverage_values) - 1)]


def _make(
    compile_logs: list[CompileOutcome],
    coverage_values: list[int | None] | None = None,
    max_rounds: int = 5,
) -> tuple[HarnessSynthesizer, _FakeHarness]:
    fake = _FakeHarness()
    fake.compile_logs = compile_logs
    fake.coverage_values = coverage_values or []
    synth = HarnessSynthesizer(
        generate_fn=fake.generate,
        compile_fn=fake.compile,
        coverage_fn=fake.coverage,
        max_rounds=max_rounds,
    )
    return synth, fake


def _profile() -> dict[str, str]:
    return {"language": "cpp", "api_hint": "parse the input buffer"}


class TestFirstErrorLine:
    def test_extracts_first_error(self) -> None:
        log = "warning: x\nfoo.c:3:5: error: out of bounds\n  memcpy(...)\nbar.c:9: error: other"
        line = first_error_line(log)
        assert "error: out of bounds" in line
        assert "other" not in line

    def test_fallback_on_no_error(self) -> None:
        assert "no compiler error" in first_error_line("compiler output")


class TestCrashClassification:
    def test_harness_markers(self) -> None:
        stack = (
            "#0 0x55f in LLVMFuzzerTestOneInput\n"
            "#1 0x56a in operator new\n"
            "#2 0x571 in std::vector"
        )
        assert classify_crash_stack(stack) == "harness"

    def test_target_symbol_wins(self) -> None:
        stack = "#0 0x55f in xmlParseChunk\n#1 0x56a in LLVMFuzzerTestOneInput"
        assert classify_crash_stack(stack, target_code_hint="xmlParseChunk") == "target"

    def test_unknown_when_empty(self) -> None:
        assert classify_crash_stack("") == "unknown"


class TestSynthesis:
    async def test_first_try_success_counts(self) -> None:
        synth, _ = _make([CompileOutcome("built")], coverage_values=[15])
        result = await synth.synthesize(target_profile=_profile(), workspace="w")
        assert result.accepted
        assert synth.stats.success_rate == 1.0
        assert synth.stats.rounds_used == [1]

    async def test_reflexion_fixes_compile_error(self) -> None:
        synth, fake = _make(
            [
                CompileOutcome("compile_error", log="fuzzer.cc:2:5: error: undeclared"),
                CompileOutcome("built"),
            ],
            coverage_values=[0, 12],
        )
        result = await synth.synthesize(target_profile=_profile(), workspace="w")
        assert result.accepted
        assert result.round == 2
        # Second-round prompt must carry the first error verbatim (Reflexion).
        assert "undeclared" in fake.generated[1]

    async def test_never_exceeds_max_rounds(self) -> None:
        synth, fake = _make(
            [CompileOutcome("compile_error", log="error: fix me")] * 10,
            max_rounds=5,
        )
        result = await synth.synthesize(target_profile=_profile(), workspace="w")
        assert result.round == 5
        assert synth.stats.attempts == 5
        assert not result.accepted

    async def test_built_without_coverage_not_accepted(self) -> None:
        synth, _ = _make([CompileOutcome("built")], coverage_values=[0])
        result = await synth.synthesize(target_profile=_profile(), workspace="w")
        assert not result.accepted
        assert result.coverage_delta == 0

    async def test_harness_self_crash_never_counts_as_candidate(self) -> None:
        synth, _ = _make(
            [
                CompileOutcome(
                    "crash",
                    crash_stack=(
                        "#0 0x55f in LLVMFuzzerTestOneInput\n"
                        "#1 0x56a in operator new"
                    ),
                ),
                CompileOutcome("built"),
            ],
            coverage_values=[0, 30],
        )
        result = await synth.synthesize(target_profile=_profile(), workspace="w")
        assert result.outcome == BuildOutcome.BUILT
        assert synth.stats.harness_bugs == 1
        assert result.accepted  # the retry after harness bug is accepted

    async def test_target_crash_short_circuits(self) -> None:
        synth, _ = _make(
            [
                CompileOutcome(
                    "crash",
                    crash_stack="#0 0x55f in xmlParseChunk\n#1 0x56a in LLVMFuzzerTestOneInput",
                ),
            ]
        )
        result = await synth.synthesize(
            target_profile={"language": "cpp", "api_hint": "xml", "library_symbols": "xmlParseChunk"},
            workspace="w",
        )
        assert result.outcome == BuildOutcome.TARGET_CRASH
        assert synth.stats.attempts == 1

    async def test_success_rate_metric(self) -> None:
        synth, _ = _make([CompileOutcome("built")], coverage_values=[5])
        await synth.synthesize(target_profile=_profile(), workspace="w")
        assert synth.stats.success_rate == 1.0

    def test_missing_injections_raise(self) -> None:
        synth = HarnessSynthesizer(generate_fn=None)
        with pytest.raises(RuntimeError):
            # async function must be awaited; call through anyio-like runner
            import asyncio

            asyncio.run(synth.synthesize(target_profile=_profile(), workspace="w"))
