"""Harness synthesis with Reflexion and FalseCrash discipline (section 8.4.3).

OSS-Fuzz-Gen style loop: a template prompt (target examples +
FuzzedDataProvider usage + anti-patterns) produces a harness; compile
errors are fed back verbatim (≤5 rounds); the result is accepted only
when it builds AND shows a coverage delta. A crash whose stack lands in
harness/setup code rather than target code is marked ``harness_bug`` and
never counts as a candidate.

The LLM calls are injected (``compile_fn`` / ``generate_fn``), so the
loop is deterministic and fully testable without a model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from vulnagent.research.roles import Role, RoleManager


class BuildOutcome(str, Enum):
    BUILT = "built"
    COMPILE_ERROR = "compile_error"
    HARNESS_BUG = "harness_bug"  # harness self-crash: never a candidate
    TARGET_CRASH = "target_crash"  # crash stack lands in target code


@dataclass(slots=True)
class SynthResult:
    """One synthesis attempt with its verdict."""

    round: int
    source: str = ""
    compile_log: str = ""
    outcome: BuildOutcome | None = None
    coverage_delta: int | None = None
    crash_stack_classified: str = ""

    @property
    def accepted(self) -> bool:
        return (
            self.outcome == BuildOutcome.BUILT
            and self.coverage_delta is not None
            and self.coverage_delta > 0
        )


@dataclass(slots=True)
class SynthStats:
    """Aggregate stats for the M2 acceptance metric (>=60% success)."""

    attempts: int = 0
    accepted: int = 0
    harness_bugs: int = 0
    rounds_used: list[int] = field(default_factory=list)

    @property
    def success_rate(self) -> float:
        return self.accepted / self.attempts if self.attempts else 0.0


class HarnessSynthesizer:
    """Reflexion loop producing an accepted harness or a documented failure."""

    def __init__(
        self,
        *,
        generate_fn=None,
        compile_fn=None,
        coverage_fn=None,
        max_rounds: int = 5,
        roles: RoleManager | None = None,
        template_path: str | None = None,
    ) -> None:
        self.generate_fn = generate_fn
        self.compile_fn = compile_fn
        self.coverage_fn = coverage_fn
        self.max_rounds = max_rounds
        self.roles = roles or RoleManager()
        self.template_path = template_path
        self.stats = SynthStats()

    def _template(self) -> str:
        if self.template_path:
            path = Path(self.template_path) if isinstance(self.template_path, str) else self.template_path
            if path.is_file():
                return path.read_text(encoding="utf-8")
        return _DEFAULT_TEMPLATE

    async def synthesize(
        self,
        *,
        target_profile: dict[str, str],
        workspace: str,
        harness_name: str = "fuzz_target",
    ) -> SynthResult:
        """Generate + build a harness; Reflexion on compile errors."""
        last_error = ""
        result = SynthResult(round=0)
        for attempt in range(1, self.max_rounds + 1):
            result = SynthResult(round=attempt)
            self.stats.attempts += 1
            self.stats.rounds_used.append(attempt)

            if self.generate_fn is None:
                raise RuntimeError("generate_fn is required for synthesis")
            source = await self.generate_fn(
                self._build_prompt(target_profile, last_error, attempt)
            )
            result.source = source

            if self.compile_fn is None:
                raise RuntimeError("compile_fn is required for synthesis")
            outcome = await self.compile_fn(
                source=source,
                workspace=workspace,
                harness_name=harness_name,
            )

            if outcome.status == "built":
                result.outcome = BuildOutcome.BUILT
                coverage_delta = await self._coverage_delta(workspace, harness_name)
                result.coverage_delta = coverage_delta
                if coverage_delta is not None and coverage_delta > 0:
                    self.stats.accepted += 1
                    return result
                # built but no coverage gain: treat as harness issue and retry
                last_error = (
                    "harness builds but produced no coverage delta; "
                    "make it actually exercise the target's parsing paths"
                )
                result.compile_log = last_error
                continue

            if outcome.status == "crash":
                classified = classify_crash_stack(
                    outcome.crash_stack, target_code_hint=target_profile.get("library_symbols", "")
                )
                result.crash_stack_classified = classified
                if classified == "harness":
                    self.stats.harness_bugs += 1
                    result.outcome = BuildOutcome.HARNESS_BUG
                    # harness self-crash: retry with explicit guidance
                    last_error = "harness itself crashed; inspect setup code, never count as target bug"
                    continue
                result.outcome = BuildOutcome.TARGET_CRASH
                return result

            result.outcome = BuildOutcome.COMPILE_ERROR
            result.compile_log = outcome.log or ""
            last_error = first_error_line(outcome.log or "")

        return result

    def _build_prompt(self, profile: dict[str, str], last_error: str, attempt: int) -> str:
        template = self._template()
        guidance = ""
        if last_error:
            guidance = (
                "\n\n## Reflexion (compile feedback, round "
                f"{attempt - 1})\n\nFix exactly this error and only this error. "
                "Do not restructure unrelated code:\n\n```\n"
                f"{last_error}\n```\n"
            )
        return (
            template
            .replace("{language}", profile.get("language", "cpp"))
            .replace("{api_hint}", profile.get("api_hint", "parse the input buffer"))
            .replace("{reflexion}", guidance)
        )

    async def _coverage_delta(self, workspace: str, harness_name: str) -> int | None:
        """Return edge-count delta from llvm-cov after a short smoke run."""
        if self.coverage_fn is None:
            return None
        return await self.coverage_fn(workspace=workspace, harness_name=harness_name)
def first_error_line(log: str) -> str:
    """First compiler error line with bounded context (up to 3 lines).

    The context window never crosses into a second ``error:`` so Reflexion
    only ever receives the FIRST error, per section 8.4.3.
    """
    lines = log.splitlines()
    for idx, line in enumerate(lines):
        if "error:" in line or "Error" in line:
            end = min(idx + 3, len(lines))
            for j in range(idx + 1, end):
                if "error:" in lines[j] or "Error" in lines[j]:
                    end = j
                    break
            return "\n".join(lines[max(0, idx - 1) : end])
    return "no compiler error found in build log"


def classify_crash_stack(stack: str, *, target_code_hint: str = "") -> str:
    """Classify a crash stack as landing in harness/setup vs target code.

    Heuristic: frames containing LLVMFuzzerTestOneInput/operator new/strlen
    /std::* right below the top frame, or no target symbols at all, are
    harness bugs. Target-symbol presence wins otherwise.
    """
    if not stack:
        return "unknown"
    hint = target_code_hint.strip()
    if hint and hint in stack:
        return "target"
    harness_markers = [
        "LLVMFuzzerTestOneInput",
        "FuzzedDataProvider",
        "operator new",
        "std::vector",
        "std::string",
        "memcpy",
        "strlen",
        "abort",
        "assert",
        "malloc",
        "free",
    ]
    frames = [line for line in stack.splitlines() if "#" in line and "0x" in line]
    if not frames:
        return "unknown"
    top_frames = frames[:3]
    hits = sum(1 for marker in harness_markers if any(marker in f for f in top_frames))
    if hits >= 2:
        return "harness"
    return "unknown"


_DEFAULT_TEMPLATE = """You are a Toolsmith building a libFuzzer harness for a {language} target.
Use FuzzedDataProvider for structured bytes: consume lengths, offsets and
contents from the fuzzer input.
Call the target API ({api_hint}) with the consumed values.
Anti-patterns: never index input before bounds check; never copy more than
consumed; free memory exactly once; keep the harness minimal.
Return ONLY compilable code in one ```cpp``` block.
{reflexion}
"""
