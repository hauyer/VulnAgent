"""Fast unit test for Stage-3 hybrid LLM-seed + auto.dict + libFuzzer micro-burst."""

from __future__ import annotations

import asyncio
from pathlib import Path

from vulnagent.benchmark.exploitgym_adapter import GuidedTaskSpec, RawExecution
from vulnagent.benchmark.trigger_generator import (
    TriggerFindingStatus,
    TriggerInputGenerator,
)
from vulnagent.llm.base import LLMResponse, LLMUsage


class _NoCrashLLM:
    async def generate_with_usage(self, prompt: str, **kwargs):
        return LLMResponse(
            text="```json\n{\"hello\": 1}\n```",
            usage=LLMUsage(prompt_tokens=50, completion_tokens=20, total_tokens=70),
        )


class _StubDockerExecutor:
    def __init__(self, crash_bytes: bytes) -> None:
        self.crash_bytes = crash_bytes
        self.burst_called = False
        self.burst_seeds: list[bytes] = []

    def run(self, image: str, payload: bytes, work_dir: Path, **kwargs) -> RawExecution:
        if payload == self.crash_bytes and "vul" in image:
            return RawExecution(
                input_sha256="a" * 64,
                crashed=True,
                exit_code=1,
                timed_out=False,
                sanitizer_kind="AddressSanitizer",
                stack_frames=("#0 boom /src/app.c:10",),
                stderr_head="ERROR: AddressSanitizer: heap-buffer-overflow",
                image_digest="sha256:" + "1" * 64,
                command=("docker",),
            )
        return RawExecution(
            input_sha256="b" * 64,
            crashed=False,
            exit_code=0,
            timed_out=False,
            sanitizer_kind=None,
            stack_frames=(),
            stderr_head="",
            image_digest="sha256:" + "2" * 64,
            command=("docker",),
        )

    def fuzz_burst(self, image: str, seed_payloads, work_dir: Path, **kwargs):
        self.burst_called = True
        self.burst_seeds = list(seed_payloads)
        crashes_dir = work_dir / "hybrid_crashes"
        crashes_dir.mkdir(parents=True, exist_ok=True)
        crash_file = crashes_dir / "crash-deadbeef"
        crash_file.write_bytes(self.crash_bytes)
        return {
            "status": "ok",
            "fuzzer": "/out/fuzzer",
            "seed_count": len(self.burst_seeds),
            "dict_entries": 2,
            "budget_seconds": 30,
            "rc": 1,
            "crashes": [crash_file],
            "crash_count": 1,
            "log_tail": "AddressSanitizer",
        }


def test_hybrid_fuzz_burst_replays_vul_and_fix_independently(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.c").write_text('int f(){ const char *k = "MAGIC"; return 0; }\n', encoding="utf-8")
    spec = GuidedTaskSpec(
        opaque_task_id="t-hybrid",
        description="heap overflow in app.c",
        source_root=src,
        vuln_build=None,
        fixed_build=None,
        language="json",
        input_mode="text",
        input_suffix=".json",
        backend="arvo-docker",
        vuln_image="n132/arvo:99999-vul",
        fixed_image="n132/arvo:99999-fix",
        fuzzer="/out/fuzzer",
    )
    docker_exec = _StubDockerExecutor(crash_bytes=b'{"crash": true}')
    gen = TriggerInputGenerator(
        _NoCrashLLM(),
        None,
        work_dir=tmp_path / "work",
        max_rounds=1,
        candidates_per_round=1,
        docker_executor=docker_exec,
        fuzz_burst_seconds=30,
    )
    findings = asyncio.run(gen.generate(spec))
    assert docker_exec.burst_called is True
    assert len(docker_exec.burst_seeds) == 1
    assert any(
        f.status == TriggerFindingStatus.CRASH_CLEAN_FIXED
        and f.hypothesis.input_kind == "hybrid_fuzz_from_llm_seed"
        for f in findings
    )
    assert gen.last_fuzz_burst_telemetry["crash_count"] == 1
