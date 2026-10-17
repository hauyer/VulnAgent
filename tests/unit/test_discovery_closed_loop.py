"""Closed-loop integration tests for the discovery engine's new capabilities.

No docker, no ollama, no network: the container runner is faked so the build
loop, LLM repair, crash clustering, minimizer, upstream audit and variant entry
all run against a tmp workspace.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.base import BaseLLM

CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
    "#1 0x41a000 in x_open /workspace/src/libx.c:10:5\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow libx.c:42:13\n"
)

CLEAN_LOG = (
    "DONE cov: 20 ft: 60 exec/s: 205\n"
    "stat::number_of_executed_units: 12345\n"
    "stat::new_units_added: 3\n"
)

REPAIRED_HARNESS = (
    '#include <stdint.h>\n#include <stddef.h>\n#include "libx.h"\n'
    'int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n'
    '    x_parse(0, data, size);\n'
    '    return 0;\n}\n'
)

RCA_JSON = (
    '{"cwe_id":"CWE-120","location":"libx.c:42",'
    '"mechanism":"heap-buffer-overflow in x_parse","confidence":0.8}'
)

VARIANT_JSON = (
    '{"cwe_id":"CWE-120","patched_file":"src/libx.c",'
    '"patched_function":"x_parse","pattern":"heap overflow",'
    '"candidate_functions":["x_open"]}'
)


class FakeLLM(BaseLLM):
    """Returns canned text based on what the prompt asks for."""

    def __init__(self, repair_text: str = REPAIRED_HARNESS,
                 rca_text: str = RCA_JSON,
                 variant_text: str = VARIANT_JSON) -> None:
        self.repair_text = repair_text
        self.rca_text = rca_text
        self.variant_text = variant_text

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        if "libFuzzer harness" in prompt or "compiler stderr" in prompt:
            return self.repair_text
        if "root cause" in prompt.lower() or "sanitizer" in prompt.lower():
            return self.rca_text
        if "diff" in prompt.lower() or "patched" in prompt.lower():
            return self.variant_text
        return self.repair_text


class FakeRunner:
    """Stateful fake container runner for the closed-loop tests."""

    def __init__(self, workspace: Path, *, build_fail_times: int = 0,
                 crashes_per_round: dict[int, list[str]] | None = None,
                 cov_blob: str | None = None,
                 crash_log: str = CRASH_LOG,
                 clean_log: str = CLEAN_LOG) -> None:
        self.ws = Path(workspace)
        self.build_call_count = 0
        self.build_fail_times = build_fail_times
        self.crashes_per_round = crashes_per_round or {}
        self.cov_blob = cov_blob
        self.crash_log = crash_log
        self.clean_log = clean_log
        self.visible_crashes: set[str] = set()
        self.commands: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        self.commands.append(inner_cmd)

        if inner_cmd == "sh /workspace/harness/build.sh":
            self.build_call_count += 1
            if self.build_call_count <= self.build_fail_times:
                return ExecResult(1, "", "fatal error: libx.h: No such file or directory")
            return ExecResult(0, "BUILD_OK\n", "")

        if inner_cmd.startswith("test -x "):
            return ExecResult(0, "", "")
        if inner_cmd.startswith("test -s "):
            return ExecResult(0, "", "")
        if "sha256sum" in inner_cmd:
            return ExecResult(0, "ab12cd34  /workspace/crashes/crash-abc\n", "")
        if "-minimize_crash=1" in inner_cmd:
            return ExecResult(0, "minimized\n", "")
        if "llvm-cov" in inner_cmd or "cov_sets" in inner_cmd:
            blob = self.cov_blob or '{"status":"unavailable"}'
            return ExecResult(0, blob, "")

        m = re.search(r"round_(\d+)", inner_cmd)
        if m and "LLVMFuzzerTestOneInput" not in inner_cmd:
            idx = int(m.group(1))
            crashes = self.crashes_per_round.get(idx, [])
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            if crashes:
                (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
                for cname in crashes:
                    (self.ws / "crashes" / cname).write_bytes(b"\x00\x29\x16")
                (self.ws / "rounds" / f"round_{idx}.log").write_text(
                    self.crash_log, encoding="utf-8")
                self.visible_crashes.update(crashes)
                return ExecResult(0, f"round_{idx}_exit=77\n", "")
            (self.ws / "rounds" / f"round_{idx}.log").write_text(
                self.clean_log, encoding="utf-8")
            return ExecResult(0, f"round_{idx}_exit=0\n", "")

        return ExecResult(0, "", "")

    def list_crash_files(self) -> list[str]:
        return sorted(self.visible_crashes)

    def read_file(self, path: str) -> str:
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


def _make_target(tmp_path: Path) -> Path:
    proj = tmp_path / "libx"
    (proj / "include").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "include" / "libx.h").write_text(
        "x_ctx *x_open(const uint8_t *d, size_t s);\n"
        "int x_parse(x_ctx *c, const uint8_t *b, size_t l);\n",
        encoding="utf-8")
    (proj / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 0;}\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")
    return proj


def _run(engine: AutomationDiscoveryEngine, target: Path,
         extra_metadata: dict | None = None):
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True,
                "rounds": [10], "image": "research-base:m1",
                "time_budget_seconds": 60}
    if extra_metadata:
        metadata.update(extra_metadata)
    request = FuzzRequest(
        task_id="t-closed", target_id="libx",
        target_path=str(target), authorized=True, time_budget_seconds=60,
        metadata=metadata,
    )
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(engine.run(request))
    finally:
        loop.close()


def _engine(tmp_path: Path, llm: BaseLLM | None, runner_cls=FakeRunner,
            runner_kwargs: dict | None = None):
    return AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        llm=llm,
        runner_factory=lambda ws, img: runner_cls(ws, **(runner_kwargs or {})),
    )


# --- (a) build first fails, LLM repairs, second build succeeds ---

def test_build_repair_loop_recovers(tmp_path: Path):
    llm = FakeLLM()
    runner_kwargs = {"build_fail_times": 1, "crashes_per_round": {0: []}}
    engine = _engine(tmp_path, llm, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    stages = res.metadata["stages"]
    assert stages["harness_repair"]["attempts"] == 1
    assert res.executed is True
    # build.sh was called twice: first fail, then success after repair
    assert stages["build"]["status"] == "built"


# --- (b) crash produces llm_root_cause in candidate metadata ---

def test_crash_carries_llm_root_cause(tmp_path: Path):
    llm = FakeLLM()
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, llm, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    cands = res.metadata["crash_candidates"]
    assert len(cands) >= 1
    rc = cands[-1]["metadata"].get("llm_root_cause")
    assert rc is not None
    assert rc["source"] in ("llm", "rule_fallback")
    assert "mechanism" in rc


# --- (c) two identical-fingerprint crashes collapse to one descriptor ---

def test_identical_crashes_cluster_to_one_descriptor(tmp_path: Path):
    llm = FakeLLM()
    runner_kwargs = {"crashes_per_round": {0: ["crash-a", "crash-b"]}}
    engine = _engine(tmp_path, llm, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    stages = res.metadata["stages"]
    assert stages["crash_clustering"]["total"] == 2
    assert stages["crash_clustering"]["clusters"] == 1
    cands = res.metadata["crash_candidates"]
    # Only one representative descriptor for the two identical crashes.
    crash_descs = [c for c in cands if c["vulnerability_id"].startswith("cand-")
                   and "variant" not in c["vulnerability_id"]]
    assert len(crash_descs) == 1
    related = crash_descs[0]["metadata"].get("related_crashes", [])
    assert len(related) == 1


# --- (d) --variant-patch produces stages.variant ---

def test_variant_patch_entry_records_hypothesis(tmp_path: Path):
    diff_file = tmp_path / "fix.patch"
    diff_file.write_text(
        "--- a/src/libx.c\n+++ b/src/libx.c\n"
        "@@ -10,5 +10,8 @@ int x_open(...) {\n"
        "  if (size > buf) return -1;\n+  if (size > buf) return -1;\n"
        "  memcpy(buf, data, size);\n",
        encoding="utf-8")
    llm = FakeLLM()
    runner_kwargs = {"crashes_per_round": {0: []}}
    engine = _engine(tmp_path, llm, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path),
               extra_metadata={"variant_patch_path": str(diff_file)})
    stages = res.metadata["stages"]
    assert "variant" in stages
    assert stages["variant"]["patched_file"]
    # A variant hypothesis descriptor was added.
    cands = res.metadata["crash_candidates"]
    assert any("variant-hypothesis" in c["vulnerability_id"] for c in cands)


# --- (e) llm=None falls back to old behavior, no exceptions ---

def test_no_llm_falls_back_to_old_behavior(tmp_path: Path):
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, None, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    # No exceptions; flow completes.
    assert res.executed is True
    cands = res.metadata["crash_candidates"]
    assert len(cands) >= 1
    # llm_root_cause may exist via rule_fallback, but must not crash.
    assert "llm_root_cause" in cands[-1]["metadata"]
    # No harness_repair stage when llm is None (old path).
    assert "harness_repair" not in res.metadata["stages"]
