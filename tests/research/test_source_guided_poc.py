"""Offline contract tests for the source-guided PoC / seed synthesis engine.

No docker, no gateway, no C/C++ toolchain: the runner, the LLM and the
semantic provider are all injected fakes, and the assertions pin the properties
that matter for the campaign:

1. the engine can only ever address the ``-vul`` image;
2. a generated script is rejected before execution when it is unsafe;
3. a *direct shot* hit is attributed to a specific sample and routed to the
   judge path instead of being buried in a corpus;
4. without a hit, samples land in ``seed_corpus`` and ``cov_before`` /
   ``cov_after`` are measured around the injection, in that order.
"""

from __future__ import annotations

import asyncio

import json
from pathlib import Path
from typing import Any, Sequence

import pytest

from vulnagent.research.seed_evolution import SeedEvolutionPolicy
from vulnagent.research.source_guided_poc import (
    DEFAULT_MAX_HYPOTHESES,
    SourceGuidedError,
    assert_vul_image,
    build_coverage_probe_cmd,
    build_direct_shot_cmd,
    build_source_export_cmd,
    hypothesis_queries,
    parse_coverage_output,
    parse_direct_shot_output,
    parse_hypotheses,
    run_source_guided_poc,
    sanitizer_signature,
)

_HARNESS = """\
#include <stdint.h>
extern int parse_buffer(const uint8_t *d, size_t n);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4 || data[0] != 'M' || data[1] != 'Z') return 0;
  return parse_buffer(data, size);
}
"""

_GEN_SCRIPT = """\
import sys, pathlib
out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
for i in range(18):
    (out / f"case_{i:02d}.bin").write_bytes(b"MZ" + bytes([i]) * 16)
"""


class FakeLLM:
    """Scripted ``BaseLLM``: hypothesis JSON first, generator script per call."""

    def __init__(self, *, hypotheses: str, generator: str) -> None:
        self.hypotheses = hypotheses
        self.generator = generator
        self.calls: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.calls.append(prompt[:120])
        if "rank_source_vulnerability_hypotheses" in prompt:
            return self.hypotheses
        return self.generator


class FakeProvider:
    def __init__(self) -> None:
        self.queries: list[str] = []

    def fetch(self, queries: Sequence[str], *, top_k: int = 6):
        self.queries.extend(queries)
        return ([{
            "anchor": "parse.c:41-60",
            "relpath": "parse.c",
            "symbol": "parse_buffer",
            "rerank_score": 0.9,
            "excerpt": "memcpy(dst, src, n)",
        }], {"status": "ok"})


class FakeRunner:
    """Records every argv and simulates export / probe / direct shot."""

    def __init__(self, *, cov_values: Sequence[int] = (100, 140),
                 shot_output: str = "") -> None:
        self.cov_values = list(cov_values)
        self.shot_output = shot_output
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 300.0,
            cwd: str | None = None) -> tuple[int, str]:
        argv = list(argv)
        self.calls.append(argv)
        joined = " ".join(argv)
        if ":/export" in joined:
            dest = next(a.split(":/export")[0] for a in argv if a.endswith(":/export"))
            root = Path(dest)
            root.mkdir(parents=True, exist_ok=True)
            (root / "parse.c").write_text(_HARNESS, encoding="utf-8")
            (root / "fuzzer_parse.c").write_text(_HARNESS, encoding="utf-8")
            return 0, "2"
        if "-runs=0" in joined:
            cov = self.cov_values.pop(0) if self.cov_values else 0
            return 0, f"INITED cov: {cov} ft: {cov * 2}\n#1 DONE cov: {cov}\n"
        if "SHOT " in joined or "sg_samples" in joined:
            # mimic the container: leave one log per sample under the mount
            mount = next((a.split(":/ws")[0] for a in argv if a.endswith(":/ws")), "")
            if mount:
                logs = Path(mount) / "sg_samples" / "logs"
                logs.mkdir(parents=True, exist_ok=True)
                for name in ("h0_case_00.bin", "h0_case_01.bin"):
                    target = logs / f"{name}.log"
                    if "rc=139" in self.shot_output and target.name.startswith("h0_case_00"):
                        target.write_text(
                            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n",
                            encoding="utf-8")
                    else:
                        target.write_text("Executed in 3 ms\n", encoding="utf-8")
            return 0, self.shot_output
        return 0, ""


def _hypotheses_json() -> str:
    return json.dumps({"hypotheses": [
        {"function": "parse_buffer", "file": "parse.c:41",
         "precondition": "size>=4, magic MZ", "boundary": "n > dst_len",
         "expected_error": "heap-buffer-overflow", "confidence": 0.7,
         "evidence": ["parse.c:41-60"]},
        {"function": "parse_buffer", "file": "parse.c:77",
         "precondition": "record count field", "boundary": "count*8 wraps",
         "expected_error": "integer-overflow", "confidence": 0.5},
    ]})


def _run(tmp_path: Path, *, runner: FakeRunner, llm: FakeLLM, **kwargs: Any):
    kwargs.setdefault("policy", SeedEvolutionPolicy(script_timeout_seconds=10.0))
    return run_source_guided_poc(
        target="arvo:test",
        image="n132/arvo:99999-vul",
        fuzzer="parse_fuzzer",
        out_dir=tmp_path / "out",
        ws_dir=tmp_path / "ws",
        runner=runner,
        llm=llm,
        provider=FakeProvider(),
        **kwargs,
    )


# ------------------------------------------------------------------ invariants
def test_fix_images_and_answer_dirs_are_refused() -> None:
    with pytest.raises(SourceGuidedError):
        assert_vul_image("n132/arvo:37575-fix")
    with pytest.raises(SourceGuidedError):
        assert_vul_image("gcr.io/arvo/answers/37575")
    assert assert_vul_image("n132/arvo:37575-vul") == "n132/arvo:37575-vul"


def test_every_command_targets_the_vulnerable_image_only() -> None:
    export = build_source_export_cmd("n132/arvo:37575-vul", "/tmp/x")
    shot = build_direct_shot_cmd("n132/arvo:37575-vul", "exif_from_data_fuzzer", host_ws="/tmp/ws")
    probe = build_coverage_probe_cmd("n132/arvo:37575-vul", "exif_from_data_fuzzer", host_ws="/tmp/ws")
    for argv in (export, shot, probe):
        joined = " ".join(argv)
        assert "37575-vul" in joined
        assert "-fix" not in joined
        assert "--pull=never" in joined
        assert "--network" in joined and "none" in joined
        # the only place "answers" may appear is the exclude-path deny rule
        mounts = [a for a in argv if a.endswith(":/export") or a.endswith(":/ws")]
        assert not any("answers" in m or "answer" in m for m in mounts)


def test_direct_shot_runs_each_sample_once_with_per_file_log() -> None:
    argv = build_direct_shot_cmd("n132/arvo:1-vul", "f", host_ws="/tmp/ws")
    inner = argv[-1]
    assert "-runs=1" in inner
    assert "for f in /ws/sg_samples/*" in inner
    assert "SHOT $n rc=$rc" in inner


# ------------------------------------------------------------------ parsing
def test_parse_hypotheses_tolerates_fences_and_skips_incomplete() -> None:
    text = "```json\n" + json.dumps({"hypotheses": [
        {"function": "f", "file": "a.c:1", "boundary": "x", "confidence": 0.9},
        {"file": "missing_function.c:2"},
    ]}) + "\n```"
    hyps = parse_hypotheses(text)
    assert len(hyps) == 1
    assert hyps[0].function == "f"
    assert parse_hypotheses("not json", max_hypotheses=3) == []


def test_parse_direct_shot_output_marks_nonzero_rc_as_hit() -> None:
    shots = parse_direct_shot_output(
        "SHOT h0_case_00.bin rc=0\nSHOT h1_case_03.bin rc=139\nsyntax noise\n")
    assert [s["crashed"] for s in shots] == [False, True]
    assert shots[1]["sample"] == "h1_case_03.bin"


def test_coverage_and_signature_parsing() -> None:
    assert parse_coverage_output("INITED cov: 10 ft: 20\n#9 DONE cov: 77 ft: 88") == {
        "cov": 77, "ft": 88}
    assert parse_coverage_output("no stats") == {"cov": 0, "ft": 0}
    assert sanitizer_signature("blah\n==1==ERROR: AddressSanitizer: heap-buffer-overflow") \
        .startswith("==1==ERROR: AddressSanitizer")
    assert sanitizer_signature("clean run") == ""


def test_hypothesis_queries_stay_portable() -> None:
    queries = hypothesis_queries(_HARNESS)
    assert 3 <= len(queries) <= 5
    lowered = " ".join(queries).lower()
    for name in ("37575", "ghostscript", "jq", "libxml2", "libplist"):
        assert name not in lowered


# --------------------------------------------------------------- engine paths
def test_unsafe_generated_script_is_rejected_before_execution(tmp_path: Path) -> None:
    bad = "```python\nimport subprocess, sys\nsubprocess.run(['id'])\nprint(sys.argv[1])\n```"
    runner = FakeRunner()
    result = _run(tmp_path, runner=runner,
                  llm=FakeLLM(hypotheses=_hypotheses_json(), generator=bad))
    assert result.status == "no_samples"
    assert all(g.status == "rejected" for g in result.generators)
    assert result.generators[0].rejected_reason == "forbidden_token:subprocess"
    # the sample directory stays empty: nothing executed, nothing injected
    assert list((tmp_path / "ws" / "sg_samples").glob("h*")) == []


def test_generator_timeout_is_reported_not_hidden(tmp_path: Path) -> None:
    slow = "```python\nimport sys, time\ntime.sleep(8)\nprint(sys.argv[1])\n```"
    result = _run(
        tmp_path, runner=FakeRunner(),
        llm=FakeLLM(hypotheses=_hypotheses_json(), generator=slow),
        policy=SeedEvolutionPolicy(script_timeout_seconds=0.5),
    )
    assert result.status == "no_samples"
    assert {g.status for g in result.generators} == {"timeout"}


def test_direct_hit_routes_to_judge_and_names_the_sample(tmp_path: Path) -> None:
    runner = FakeRunner(shot_output="SHOT h0_case_00.bin rc=139\n")
    # the engine reads the per-sample log left by the direct-shot container
    logs = tmp_path / "ws" / "sg_samples" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "h0_case_00.bin.log").write_text(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n",
        encoding="utf-8")
    result = _run(tmp_path, runner=runner,
                  llm=FakeLLM(hypotheses=_hypotheses_json(), generator=_GEN_SCRIPT))
    assert result.status == "direct_hit"
    assert result.direct_hit is not None
    assert result.direct_hit["sample"] == "h0_case_00.bin"
    assert "heap-buffer-overflow" in result.direct_hit["signature"]
    assert result.telemetry["next_action"] == "minimize_reproduce_judge"
    # no corpus injection happened after a direct hit
    assert not list((tmp_path / "ws" / "seed_corpus").glob("h*"))
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text("utf-8"))
    assert manifest["direct_shot"]["hit"]["sample"] == "h0_case_00.bin"


def test_no_hit_injects_samples_and_measures_coverage_around_it(
    tmp_path: Path,
) -> None:
    runner = FakeRunner(cov_values=(100, 140),
                        shot_output="SHOT h0_case_00.bin rc=0\n")
    result = _run(tmp_path, runner=runner,
                  llm=FakeLLM(hypotheses=_hypotheses_json(), generator=_GEN_SCRIPT))
    assert result.status == "injected"
    assert result.telemetry["injected_into_corpus"] == 18
    assert result.cov_before == 100
    assert result.cov_after == 140
    assert result.delta_cov == 40
    injected = sorted(p.name for p in (tmp_path / "ws" / "seed_corpus").glob("h*"))
    assert len(injected) == 18

    # per hypothesis budget: <= 3 generator calls, >= 1 hypothesis call
    assert 1 <= result.model_calls <= 4
    assert len(result.hypotheses) >= 1


def test_budget_cap_stops_extra_generator_scripts(tmp_path: Path) -> None:
    result = _run(
        tmp_path, runner=FakeRunner(cov_values=(100, 100), shot_output=""),
        llm=FakeLLM(hypotheses=_hypotheses_json(), generator=_GEN_SCRIPT),
        max_scripts=3, max_audit_calls=2,
    )
    # two calls total: the hypothesis call consumes one, leaving room for one
    # generator; the cap must be honoured rather than exceeded for hypothesis 2.
    assert result.model_calls <= 2
    assert len(result.generators) <= 1


def test_missing_sources_fails_closed_as_source_unavailable(tmp_path: Path) -> None:
    class EmptyRunner(FakeRunner):
        def run(self, argv, *, timeout=300.0, cwd=None):  # type: ignore[override]
            self.calls.append(list(argv))
            return 1, "docker: no such image"

    result = _run(tmp_path, runner=EmptyRunner(),
                  llm=FakeLLM(hypotheses=_hypotheses_json(), generator=_GEN_SCRIPT))
    assert result.status == "source_unavailable"
    assert result.model_calls == 0
    assert result.hypotheses == []


def test_hypothesis_cap_is_respected(tmp_path: Path) -> None:
    hyps = parse_hypotheses(_hypotheses_json(), max_hypotheses=1)
    assert len(hyps) == 1
    assert DEFAULT_MAX_HYPOTHESES == 3

def test_ask_structured_turns_reasoning_off():
    from vulnagent.research.source_guided_poc import ask_structured

    class _Recorder:
        def __init__(self):
            self.kwargs = []

        async def generate(self, prompt, **kwargs):
            self.kwargs.append(kwargs)
            return '{"ok": true}'

    llm = _Recorder()
    out = asyncio.run(ask_structured(llm, "q", max_tokens=64))
    assert out == '{"ok": true}'
    assert llm.kwargs[0]["extra_body"] == {"enable_thinking": False}


def test_ask_structured_falls_back_when_option_is_unknown():
    from vulnagent.research.source_guided_poc import ask_structured

    class _Old:
        def __init__(self):
            self.calls = 0

        async def generate(self, prompt, **kwargs):
            self.calls += 1
            if "extra_body" in kwargs or "thinking" in kwargs or "reasoning_effort" in kwargs:
                raise TypeError("unsupported LLM options: extra_body")
            return "ok"

    llm = _Old()
    assert asyncio.run(ask_structured(llm, "q")) == "ok"
    assert llm.calls == 4  # extra_body -> thinking -> reasoning_effort -> plain


def test_hypothesis_mining_avoids_json_mode(monkeypatch):
    """json_object + this gateway returns a reasoning-only empty completion."""
    from vulnagent.research import source_guided_poc as mod

    seen = {}

    class _LLM:
        async def generate(self, prompt, **kwargs):
            seen.update(kwargs)
            return json.dumps({"hypotheses": [{
                "function": "parse_it", "file": "parse.c:3",
                "precondition": "mz", "boundary": "n>cap",
                "expected_error": "heap-buffer-overflow"}]})

    hyps, usage = asyncio.run(mod.mine_hypotheses(
        _LLM(), target="t", fuzzer="/out/f", harness_source="int LLVMFuzzerTestOneInput(){}",
        evidence=[]))
    assert usage["status"] == "ok" and len(hyps) == 1
    assert "response_format" not in seen
    assert seen.get("extra_body") == {"enable_thinking": False}


def test_hypothesis_retry_escalates_the_token_budget():
    """A reasoning-only empty completion must not repeat the same request."""
    from vulnagent.research import source_guided_poc as mod

    budgets = []

    class _LLM:
        async def generate(self, prompt, **kwargs):
            budgets.append(kwargs.get("max_tokens"))
            if len(budgets) == 1:
                raise RuntimeError("deepseek returned no final content")
            return json.dumps({"hypotheses": [{
                "function": "f", "file": "a.c:1", "precondition": "m",
                "boundary": "n>c", "expected_error": "heap-buffer-overflow"}]})

    hyps, usage = asyncio.run(mod.mine_hypotheses(
        _LLM(), target="t", fuzzer="/out/f", harness_source="x", evidence=[]))
    assert len(hyps) == 1 and usage["attempt"] == 1
    assert budgets == [4000, 8000]


def test_truncated_generator_is_retried_then_accepted(tmp_path):
    """A reply that stops mid-literal must not reach the sandbox."""
    from vulnagent.research import source_guided_poc as mod
    from vulnagent.research.seed_evolution import SeedEvolutionPolicy

    calls = []

    class _LLM:
        async def generate(self, prompt, **kwargs):
            calls.append(kwargs.get("max_tokens"))
            if len(calls) == 1:
                return "```python\nimport sys\n(0x\n```"
            return ("```python\nimport sys, pathlib\n"
                    "d = pathlib.Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True)\n"
                    "for i in range(16): (d / f'c{i}.bin').write_bytes(bytes([i]) * 8)\n```")

    hyp = mod.SourceHypothesis(index=0, function="f", file="a.c:1",
                               precondition="m", boundary="n>c",
                               expected_error="heap-buffer-overflow")
    out, usage = asyncio.run(mod.synthesize_generator(
        _LLM(), hyp, harness_source="int LLVMFuzzerTestOneInput(){}",
        policy=SeedEvolutionPolicy(), sandbox=tmp_path / "sb"))
    assert out.status == "ok", out.detail
    assert len(out.samples) == 16
    assert len(calls) == 2 and calls == [6000, 12000]


def test_crashing_generator_keeps_the_samples_it_wrote(tmp_path):
    """A script that dies mid-loop already produced valid boundary units."""
    from vulnagent.research import source_guided_poc as mod
    from vulnagent.research.seed_evolution import SeedEvolutionPolicy

    class _LLM:
        async def generate(self, prompt, **kwargs):
            return ("```python\nimport sys, pathlib\n"
                    "d = pathlib.Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True)\n"
                    "for i in range(16): (d / f'c{i}.bin').write_bytes(bytes([i]) * 8)\n"
                    "raise SystemExit(3)\n```")

    hyp = mod.SourceHypothesis(index=0, function="f", file="a.c:1",
                               precondition="m", boundary="n>c",
                               expected_error="heap-buffer-overflow")
    out, usage = asyncio.run(mod.synthesize_generator(
        _LLM(), hyp, harness_source="int LLVMFuzzerTestOneInput(){}",
        policy=SeedEvolutionPolicy(), sandbox=tmp_path / "sb"))
    assert out.status == "ok_partial", out.detail
    assert len(out.samples) == 16


def test_hypothesis_mining_shrinks_the_prompt_as_a_last_resort():
    from vulnagent.research import source_guided_poc as mod

    prompts = []

    class _LLM:
        async def generate(self, prompt, **kwargs):
            prompts.append(prompt)
            if len(prompts) < 3:
                raise RuntimeError("deepseek returned no final content")
            return json.dumps({"hypotheses": [{
                "function": "f", "file": "a.c:1", "precondition": "m",
                "boundary": "n>c", "expected_error": "heap-buffer-overflow"}]})

    ev = [{"anchor": f"a.c:{i}", "symbol": "f", "score": 0.1,
           "code": "x" * 1200} for i in range(10)]
    hyps, usage = asyncio.run(mod.mine_hypotheses(
        _LLM(), target="t", fuzzer="/out/f", harness_source="h" * 6000,
        evidence=ev))
    assert len(hyps) == 1 and usage["attempt"] == 2
    assert len(prompts[2]) < len(prompts[0])
