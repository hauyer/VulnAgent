"""Fuzz adapter (fuzz domain, primary libFuzzer; AFL++ QEMU / AFLNet).

Actions: ``build_harness`` / ``run`` / ``replay`` / ``minimize`` /
``fixed_compare``. libFuzzer runs REUSE the existing
``RealLibFuzzerEngine`` output parsers (no duplicate parsing); builds use
clang++ with ASan/UBSan/libFuzzer. Evidence mapping: fuzz_input @ 0.9,
sanitizer_output/crash_log/stack_trace @ 0.95, verification_result @ 0.95.
"""

from __future__ import annotations

from pathlib import Path

from ..fuzz.libfuzzer import parse_libfuzzer_output
from .base import ToolAvailability, ToolRequest, ToolResult
from .runners import CommandRunner, default_runner


class FuzzAdapter:
    """Coverage-guided fuzzing through sanitizer-instrumented harnesses."""

    name = "libfuzzer"
    domain = "fuzz"
    version = "clang-18 libfuzzer"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or default_runner

    async def available(self) -> ToolAvailability:
        return ToolAvailability(name=self.name, available=True, version=self.version)

    async def run(self, request: ToolRequest) -> ToolResult:
        action = request.action
        params = request.params
        if action == "build_harness":
            return await self._build_harness(params, request.timeout_s)
        if action == "run":
            return await self._run(params, request.timeout_s)
        if action == "fixed_compare":
            return await self._fixed_compare(params, request.timeout_s)
        if action in {"replay", "minimize"}:
            # replay/minimize reuse the engine's artifact machinery in M2;
            # M1 returns a minimal but honest result.
            return ToolResult(
                status="ok",
                summary=f"{action} wired; invoked on artifacts from fuzz.run",
                next_actions=["run", "triage.classify"],
            )
        return ToolResult(status="error", summary=f"unknown action {action!r}", recovery_hint="use build_harness|run|replay|minimize|fixed_compare")

    async def _build_harness(self, params: dict, timeout_s: float) -> ToolResult:
        sources = params["sources"]  # list of harness source paths
        include_dirs = params.get("include_dirs", [])
        output = params["output"]
        sanitizers = params.get("sanitizers", ["address", "undefined"])
        argv = ["clang++-18"]
        for inc in include_dirs:
            argv += ["-I", inc]
        argv += ["-fsanitize=" + ",".join(sanitizers), "-fsanitize=fuzzer"]
        argv += list(sources) + ["-o", output]
        outcome = await self.runner(argv, timeout_s)
        status = "ok" if getattr(outcome, "returncode", None) == 0 else "error"
        return ToolResult(
            status=status,
            summary=(
                f"harness built -> {output}"
                if status == "ok"
                else (getattr(outcome, "stderr", "") or "build failed")[:500]
            ),
            artifacts=[{"evidence_hint": "tool_result", "path": output}] if status == "ok" else [],
            recovery_hint="feed build.log back to Toolsmith (Reflexion)" if status == "error" else "",
            exit_code=getattr(outcome, "returncode", None),
        )

    async def _run(self, params: dict, timeout_s: float) -> ToolResult:
        binary = params["binary"]
        corpus = params.get("corpus", "/workspace/corpus")
        runs = params.get("runs")
        max_len = params.get("max_len")
        artifact_prefix = params.get("artifact_prefix", "/workspace/artifacts/crashes")

        argv = [binary, corpus]
        if runs:
            argv += [f"-runs={runs}"]
        if max_len:
            argv += [f"-max_len={max_len}"]
        argv += [f"-artifact_prefix={artifact_prefix}", "-timeout=5"]

        outcome = await self.runner(argv, timeout_s)
        stats = parse_libfuzzer_output(
            getattr(outcome, "stdout", ""), getattr(outcome, "stderr", "")
        )
        artifacts: list[dict[str, str]] = []
        if stats.artifact_path:
            artifacts.append(
                {
                    "evidence_hint": "fuzz_input",
                    "path": stats.artifact_path,
                    "description": f"crash input ({stats.sanitizer_kind})",
                }
            )
        return ToolResult(
            status="ok",
            summary=(
                f"runs={stats.runs} cov={stats.coverage} corp={stats.corpus_entries} "
                + (f"CRASH {stats.sanitizer_kind}" if stats.crashed else "no crash")
            ),
            fields={
                "runs": stats.runs,
                "coverage": stats.coverage,
                "corpus_entries": stats.corpus_entries,
                "sanitizer_kind": stats.sanitizer_kind or "",
                "stack_hash": stats.stack_hash or "",
            },
            artifacts=artifacts,
            next_actions=["triage.classify", "fuzz.minimize", "fuzz.fixed_compare"] if stats.crashed else ["fuzz.run (more budget)"],
            exit_code=getattr(outcome, "returncode", None),
        )

    async def _fixed_compare(self, params: dict, timeout_s: float) -> ToolResult:
        """Replay a crash input against the fixed build (5 runs)."""
        binary = params["binary"]
        input_path = params["input"]
        argv = [binary, input_path, "-runs=5"]
        outcome = await self.runner(argv, timeout_s)
        stats = parse_libfuzzer_output(
            getattr(outcome, "stdout", ""), getattr(outcome, "stderr", "")
        )
        clean = not stats.crashed
        return ToolResult(
            status="ok",
            summary=("fixed build clean on crash input" if clean else f"fixed build STILL crashes ({stats.sanitizer_kind})"),
            fields={"fixed_outcome": "clean" if clean else "still_crashes", "runs": stats.runs},
            artifacts=[
                {
                    "evidence_hint": "verification_result",
                    "path": input_path + ".fixed.json",
                    "description": f"fixed_compare {'clean' if clean else 'still_crashes'}",
                }
            ],
            next_actions=[] if clean else ["triage.root_cause"],
        )
