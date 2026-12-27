"""Closed-loop integration tests for the discovery engine's new capabilities.

No docker, no ollama, no network: the container runner is faked so the build
loop, LLM repair, crash clustering, minimizer, upstream audit and variant entry
all run against a tmp workspace.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from vulnagent.automation.discovery import (
    AutomationDiscoveryEngine,
    _extract_stack_frames,
    _workspace_host_path,
)
from vulnagent.automation.episode_runner import (
    EpisodeExecutionError, ExecResult, RunVerdict,
)
from vulnagent.contracts import EvidenceType, FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.llm.base import BaseLLM, LLMCapabilities, LLMResponse
from vulnagent.research.llm_rca import build_root_cause_prompt_with_context


def test_workspace_host_path_maps_only_existing_workspace_children(tmp_path):
    workspace = tmp_path / "task-workspace"
    (workspace / "seed_corpus" / "by_format" / "rar5").mkdir(parents=True)

    mapped = _workspace_host_path(
        workspace, "/workspace/seed_corpus/by_format/rar5",
    )
    assert mapped == workspace / "seed_corpus" / "by_format" / "rar5"

    with pytest.raises(ValueError, match="inside /workspace"):
        _workspace_host_path(workspace, "/tmp/external-seeds")
    with pytest.raises(ValueError, match="child of /workspace"):
        _workspace_host_path(workspace, "/workspace/../external-seeds")
    with pytest.raises(FileNotFoundError):
        _workspace_host_path(workspace, "/workspace/missing-seeds")


def test_libfuzzer_focus_rejection_is_narrowly_classified() -> None:
    from vulnagent.automation.discovery import _is_libfuzzer_focus_function_rejection

    assert _is_libfuzzer_focus_function_rejection(
        "ERROR: Failed to set focus function. Make sure the function name is valid "
        "(test_help) and symbolization is enabled."
    )
    assert not _is_libfuzzer_focus_function_rejection(
        "ERROR: AddressSanitizer: heap-buffer-overflow"
    )

def _assert_reachability_evidence(result: Any) -> None:
    """Existence + hash check for the AUD-12 reachability stage evidence."""
    stage = result.metadata["stages"]["reachability"]
    assert set(stage) == {
        "status", "reachable_count", "unknown_count", "truncated",
        "unattributed_callsites", "index_digest",
    }
    items = [
        item for item in result.evidence
        if item.data.get("stage") == "reachability"
    ]
    assert len(items) == 1
    evidence = items[0]
    assert evidence.evidence_type is EvidenceType.TOOL_RESULT
    assert evidence.source == "research.discovery"
    assert evidence.data["index_digest"] == stage["index_digest"]
    artifact = Path(evidence.artifact_path)
    recomputed = hashlib.sha256(artifact.read_bytes()).hexdigest()
    assert evidence.data["artifact_sha256"] == recomputed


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
                 variant_text: str = VARIANT_JSON,
                 provider_fingerprint: str | None = None) -> None:
        self.repair_text = repair_text
        self.rca_text = rca_text
        self.variant_text = variant_text
        self.provider_fingerprint = provider_fingerprint

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off", "low", "medium", "high"}),
            local_only=False,
        )

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        if "libFuzzer harness" in prompt or "compiler stderr" in prompt:
            return self.repair_text
        if "root cause" in prompt.lower() or "sanitizer" in prompt.lower():
            return self.rca_text
        if "diff" in prompt.lower() or "patched" in prompt.lower():
            return self.variant_text
        return self.repair_text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        return LLMResponse(
            text=await self.generate(prompt, **kwargs),
            provider_fingerprint=self.provider_fingerprint,
        )


class FakeRunner:
    """Stateful fake container runner for the closed-loop tests."""

    def __init__(self, workspace: Path, *, build_fail_times: int = 0,
                 crashes_per_round: dict[int, list[str]] | None = None,
                 cov_blob: str | None = None,
                 crash_log: str = CRASH_LOG,
                 clean_log: str = CLEAN_LOG,
                 feature_counts_by_corpus: dict[str, int] | None = None) -> None:
        self.ws = Path(workspace)
        self.build_call_count = 0
        self.build_fail_times = build_fail_times
        self.crashes_per_round = crashes_per_round or {}
        self.cov_blob = cov_blob
        self.crash_log = crash_log
        self.clean_log = clean_log
        self.feature_counts_by_corpus = feature_counts_by_corpus or {}
        self.visible_crashes: set[str] = set()
        self.commands: list[str] = []
        self.corpus_snapshots: list[tuple[str, ...]] = []
        self.fuzz_corpus_paths: list[str] = []
        self.fuzz_timeouts: list[int | None] = []

    def checkpoint_identity(self) -> dict[str, object]:
        return {
            "adapter": "closed-loop-fake-runner/1",
            "workspace": str(self.ws.resolve()),
            "image": "synthetic-test-image",
        }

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
        if "-runs=1" in inner_cmd and "/workspace/build/" in inner_cmd:
            return ExecResult(0, CLEAN_LOG, "")
        # F2: coverage command is now a single compound line containing both
        # llvm-cov/cov_sets and sha256sum. Dispatch it BEFORE the bare crash
        # sha256sum branch so it returns the cov blob, not a crash hash line.
        if "llvm-cov" in inner_cmd or "cov_sets" in inner_cmd:
            blob = self.cov_blob or '{"status":"unavailable"}'
            return ExecResult(0, blob, "")
        if "sha256sum" in inner_cmd:
            if "/workspace/build/" in inner_cmd:
                return ExecResult(0, f"{'a' * 64}  /workspace/build/libx_fuzzer\n", "")
            match = re.search(r"sha256sum\s+([A-Za-z0-9_.-]+)", inner_cmd)
            if match:
                crash_input = self.ws / "crashes" / match.group(1)
                if crash_input.is_file():
                    digest = hashlib.sha256(crash_input.read_bytes()).hexdigest()
                    return ExecResult(0, f"{digest}  {match.group(1)}\n", "")
            return ExecResult(0, "", "")
        if "-minimize_crash=1" in inner_cmd:
            return ExecResult(0, "minimized\n", "")

        m = re.search(r"round_(\d+)", inner_cmd)
        if m and "LLVMFuzzerTestOneInput" not in inner_cmd:
            idx = int(m.group(1))
            corpus_candidates = re.findall(r"/workspace/[A-Za-z0-9_./-]+", inner_cmd)
            corpus_path = next((
                value.rstrip("/") for value in corpus_candidates
                if value.startswith(("/workspace/corpus", "/workspace/seed_probes/",
                                    "/workspace/targeted_probes/"))
            ), "/workspace/corpus")
            corpus_dir = self.ws.joinpath(*Path(corpus_path).parts[2:])
            self.fuzz_corpus_paths.append(corpus_path)
            timeout_match = re.search(r"-max_total_time=(\d+)", inner_cmd)
            self.fuzz_timeouts.append(
                int(timeout_match.group(1)) if timeout_match else None
            )
            self.corpus_snapshots.append(tuple(sorted(
                hashlib.sha256(path.read_bytes()).hexdigest()
                for path in corpus_dir.glob("targeted-*.json")
                if path.is_file()
            )))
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
            clean_log = self.clean_log
            for suffix, ft in self.feature_counts_by_corpus.items():
                if corpus_path.endswith(suffix):
                    clean_log = re.sub(r"\bft:\s*\d+", f"ft: {ft}", clean_log)
                    break
            (self.ws / "rounds" / f"round_{idx}.log").write_text(
                clean_log, encoding="utf-8")
            return ExecResult(0, f"round_{idx}_exit=0\n", "")

        # Longhaul chunk wrapper: write a real chunk log AND echo the wrapper's
        # exit marker, exactly like a real fuzz container.  Without both, the
        # honest stage-B classification marks the chunk no_log/terminal instead
        # of clean.
        m = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
        if m:
            idx = int(m.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds" / f"chunk_{idx}.log").write_text(
                self.clean_log, encoding="utf-8")
            return ExecResult(0, f"chunk_{idx}_exit=0\n", "")

        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return sorted(self.visible_crashes)

    def read_file(self, path: str, timeout_s: float = 60) -> str:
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


def test_formal_discovery_consumes_callsite_constraints_into_episode_corpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.coverage_layers import CoverageLayers
    from vulnagent.research.decision_trace import DecisionTrace
    from vulnagent.research.turn_loop import TurnLoopResult

    project = tmp_path / "json-parser"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "void x_parse_a(const uint8_t *data, size_t size);\n"
        "void x_parse_b(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (project / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "void x_parse_a(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n"
        "    memcpy(dst, data, size);\n"
        "}\n"
        "void x_parse_b(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n"
        "    memcpy(dst, data, size);\n"
        "}\n",
        encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text("project(json_parser C)\n", encoding="utf-8")

    # Keep this test on the production Discovery closure and EpisodeRunner,
    # while replacing only environment-dependent coverage/container ports.
    monkeypatch.setattr(
        discovery_module, "recompute_round_layers",
        lambda *args, **kwargs: CoverageLayers(
            status="ok", instrumented_universe=frozenset({"x_parse_a", "x_parse_b"}),
            static_reachable=frozenset({"x_parse_a", "x_parse_b"}),
            dynamic_observed=frozenset({"x_parse_a", "x_parse_b"}),
            target_observed=frozenset({"x_parse_a", "x_parse_b"}),
        ),
    )
    probe_outcomes = []

    def force_one_production_probe(obs, **kwargs):
        # Exercise the same lead-switch boundary for B: the first isolated run
        # targets A; the second starts with B as the ledger's open lead.
        if probe_outcomes:
            kwargs["ledger"]._order.reverse()
        lead_id = kwargs["ledger"].lead()
        hypothesis = next(
            item for item in kwargs["hypotheses"]
            if item.hypothesis_id == lead_id
        )
        reached, precision, callsite_id = kwargs[
            "callsite_reached_provider"](hypothesis.hypothesis_id)
        assert reached is True
        outcome = kwargs["targeted_probe"](replace(
            obs, callsite_reached=True, callsite_precision=precision,
            callsite_id=callsite_id,
        ))
        probe_outcomes.append(outcome)
        return TurnLoopResult(
            steps=(), final_observation=outcome.observation,
            stopped_reason="max_turns",
        )

    monkeypatch.setattr(discovery_module, "run_research_turns", force_one_production_probe)

    runners: list[FakeRunner] = []

    def runner_factory(workspace: Path, image: str) -> FakeRunner:
        runner = FakeRunner(
            workspace,
            feature_counts_by_corpus={"/candidate": 80} if not runners else {},
        )
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "formal-discovery-ws",
        fallback=MockFuzzEngine(), runner_factory=runner_factory,
    )

    results = []
    constraints = {
        "src/libx.c:6": "json_field=data; capacity=8; length_unit=utf8_bytes",
        "src/libx.c:10": "json_field=payload; capacity=16; length_unit=utf8_bytes",
    }
    results.append(_run(engine, project, {"target_input_constraints": constraints}))
    results.append(_run(engine, project, {"target_input_constraints": constraints}))

    assert len(probe_outcomes) == 2, [
        {"failed": item.metadata.get("failed"), "reason": item.metadata.get("reason"),
         "stages": item.metadata.get("stages")}
        for item in results
    ]
    targeted_stages = [result.metadata["stages"]["targeted_probe"] for result in results]
    assert [stage["input_recipe"]["capacity"] for stage in targeted_stages] == [8, 16]
    assert targeted_stages[0]["callsite_id"] != targeted_stages[1]["callsite_id"]
    for outcome, stage in zip(probe_outcomes, targeted_stages):
        experiment = stage["experiment_observation"]
        assert experiment["executed"] is True
        assert experiment["run_class"] == "hypothesis_test"
        # This fake returns unavailable coverage. A positive parsed-layer test
        # fixture cannot override the provider's unavailable status.
        assert experiment["callsite_reached"] is None
        assert experiment["condition_met"] is None
        assert experiment["mechanism_matched"] is None
        assert experiment["hypothesis_tested"] is False
        assert outcome.facts["experiment_observation"] == experiment
    assert [stage["accepted"] for stage in targeted_stages] == [True, False]
    hashes = [[item["sha256"] for item in stage["inputs"]] for stage in targeted_stages]
    assert hashes[0] != hashes[1]
    assert [item["logical_length"] for item in targeted_stages[0]["inputs"]] == [7, 8, 9]
    assert [item["logical_length"] for item in targeted_stages[1]["inputs"]] == [15, 16, 17]
    # Each target uses a private baseline/candidate corpus pair. Inputs appear
    # only in the candidate side during measurement; equal ft does not promote
    # them into the active campaign corpus.
    for runner, stage_hashes in zip(runners, hashes):
        assert len(runner.corpus_snapshots) >= 2
        assert runner.corpus_snapshots[-2] == ()
        assert set(stage_hashes).issubset(set(runner.corpus_snapshots[-1]))
        assert runner.fuzz_corpus_paths[-2].endswith("/baseline")
        assert runner.fuzz_corpus_paths[-1].endswith("/candidate")
        assert runner.fuzz_timeouts[-2] == runner.fuzz_timeouts[-1]
        assert runner.fuzz_timeouts[-2] <= 30
        assert stage_hashes
    assert set(hashes[0]).issubset({
        hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (runners[0].ws / "corpus").glob("targeted-*.json")
    })
    assert not list((runners[1].ws / "corpus").glob("targeted-*.json"))
    pair_manifest = json.loads(Path(targeted_stages[0]["pair_manifest"]).read_text(
        encoding="utf-8"))
    assert pair_manifest["target_callsite_id"] == targeted_stages[0]["callsite_id"]
    assert pair_manifest["baseline_corpus_sha256"] != pair_manifest["candidate_corpus_sha256"]
    assert pair_manifest["trials"]["baseline"]["initial_working_corpus_sha256"] == pair_manifest[
        "baseline_corpus_sha256"
    ]
    assert pair_manifest["trials"]["candidate"]["initial_working_corpus_sha256"] == pair_manifest[
        "candidate_corpus_sha256"
    ]
    assert pair_manifest["coverage_readback"]["provider_status"] == "unavailable"
    assert pair_manifest["coverage_readback"]["callsite_reached"] is None
    assert pair_manifest["random_seed"] == 1
    assert pair_manifest["approved_seconds_per_trial"] <= 30
    assert pair_manifest["approved_total_seconds"] <= 60
    assert targeted_stages[0]["pair_evidence_id"]
    assert targeted_stages[0]["pair_evidence_id"] in {
        item.evidence_id for item in results[0].evidence
    }


def test_rejected_focus_function_falls_back_to_same_build_general_fuzz(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.turn_loop import TurnLoopResult

    project = tmp_path / "libx"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "void x_parse(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (project / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "void x_parse(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n    memcpy(dst, data, size);\n}\n",
        encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    class FocusRejectRunner(FakeRunner):
        rejected = False

        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            if "-help=1" in inner_cmd:
                self.commands.append(inner_cmd)
                return ExecResult(0, "-focus_function=\n", "")
            if "-focus_function=" in inner_cmd and not self.rejected:
                self.commands.append(inner_cmd)
                self.rejected = True
                (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
                (self.ws / "rounds" / "round_0.log").write_text(
                    "ERROR: Failed to set focus function. Make sure the function "
                    "name is valid (x_parse) and symbolization is enabled.\n",
                    encoding="utf-8",
                )
                return ExecResult(0, "round_0_exit=1\n", "")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    def fuzz_once(obs, **kwargs):
        hypothesis = kwargs["hypotheses"][0]
        outcome = kwargs["fuzz_for_hypothesis"](obs, hypothesis.hypothesis_id)
        return TurnLoopResult(
            steps=(), final_observation=outcome.observation,
            stopped_reason="max_turns",
        )

    monkeypatch.setattr(discovery_module, "run_research_turns", fuzz_once)
    runners: list[FocusRejectRunner] = []

    def runner_factory(workspace: Path, image: str) -> FocusRejectRunner:
        runner = FocusRejectRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "focus-fallback-ws",
        fallback=MockFuzzEngine(), runner_factory=runner_factory,
    )
    result = _run(engine, project, time_budget_seconds=600)

    records = result.metadata["stages"]["hypothesis_fuzz"]
    assert len(records) == 1
    assert records[0]["focus_status"] == "runtime_rejected_general_fallback"
    assert records[0]["requested_focus_function"] == "x_parse"
    assert records[0]["focus_function"] == ""
    assert records[0]["execution_mode"] == "general_corpus_fuzz"
    assert Path(records[0]["focus_rejection_log_path"]).is_file()
    assert any("-focus_function=x_parse" in command for command in runners[0].commands)
    assert any("-max_total_time=" in command and "-focus_function=" not in command
               for command in runners[0].commands)
    assert any(item.data.get("stage") == "focus_function_rejected" for item in result.evidence)
    focus_result = next(
        item for item in result.evidence
        if item.data.get("stage") == "focus_function_probe_result"
    )
    assert focus_result.data["schema"] == "focus-function-probe/1"
    assert focus_result.data["focus_function_supported"] is True
    focus_events = [
        item for item in result.evidence
        if item.data.get("operation_id") == focus_result.data["operation_id"]
    ]
    focus_stages = {item.data["stage"]: item for item in focus_events}
    assert focus_stages["research_turn_action_started"].data["adapter_action"] == (
        "Discovery.probe_focus_function_support"
    )
    assert focus_stages["research_turn_observation"].data["result_evidence_id"] == (
        focus_result.evidence_id
    )


@pytest.mark.parametrize(
    ("failed_stage", "failure_kind"),
    [
        (
            "focus_function_probe_result",
            "focus_function_probe_result_persistence_failed",
        ),
        (
            "research_turn_observation",
            "research_turn_observation_persistence_failed",
        ),
    ],
)
def test_focus_probe_evidence_persistence_failure_stops_followup_fuzz(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    failed_stage: str, failure_kind: str,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.turn_loop import TurnLoopResult
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    project = tmp_path / "libx-focus-evidence-failure"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "void x_parse(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (project / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "void x_parse(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n    memcpy(dst, data, size);\n}\n",
        encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    class FocusProbeRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            if "-help=1" in inner_cmd:
                self.commands.append(inner_cmd)
                return ExecResult(0, "-focus_function=\n", "")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    def fuzz_once(obs, **kwargs):
        hypothesis = kwargs["hypotheses"][0]
        outcome = kwargs["fuzz_for_hypothesis"](obs, hypothesis.hypothesis_id)
        return TurnLoopResult(
            steps=(), final_observation=outcome.observation,
            stopped_reason="max_turns",
        )

    monkeypatch.setattr(discovery_module, "run_research_turns", fuzz_once)
    runners: list[FocusProbeRunner] = []

    def runner_factory(workspace: Path, image: str) -> FocusProbeRunner:
        runner = FocusProbeRunner(workspace)
        runners.append(runner)
        return runner

    def persist(evidence) -> None:
        if (
            evidence.data.get("stage") == failed_stage
            and evidence.data.get("requested_action")
            == "focus_function_capability_probe"
        ):
            raise OSError(f"synthetic {failed_stage} write failure")

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "focus-evidence-failure-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=runner_factory,
    )
    with bind_task_progress_recorder(persist):
        result = _run(engine, project, time_budget_seconds=600)

    assert runners
    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == (
        f"required Task Evidence write failed for {failed_stage}"
    )
    assert any("-help=1" in command for command in runners[0].commands)
    assert not any("-focus_function=x_parse" in command for command in runners[0].commands)
    failed = next(
        item for item in result.evidence
        if item.data.get("stage") == "research_turn_action_failed"
        and item.data.get("requested_action") == "focus_function_capability_probe"
    )
    assert failed.data["failure_kind"] == failure_kind
    assert failed.data["observed_exit_code"] == 0
    results = [
        item for item in result.evidence
        if item.data.get("stage") == "focus_function_probe_result"
        and item.data.get("operation_id") == failed.data["operation_id"]
    ]
    assert len(results) == (0 if failed_stage == "focus_function_probe_result" else 1)
    if results:
        assert failed.data["result_evidence_id"] == results[0].evidence_id


def test_formal_discovery_scopes_execution_leads_to_measured_fuzzer_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.coverage_layers import CoverageLayers
    from vulnagent.research.decision_trace import DecisionTrace
    from vulnagent.research.turn_loop import TurnLoopResult

    project = tmp_path / "scoped-libx"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "void x_parse_a(const uint8_t *data, size_t size);\n"
        "void x_parse_b(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (project / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "void x_parse_a(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n    memcpy(dst, data, size);\n}\n"
        "void x_parse_b(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n    memcpy(dst, data, size);\n}\n",
        encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    identity = {
        "build_hash": "build-id", "source_hash": "source-id",
        "binary_hash": "binary-id", "harness_hash": "harness-id",
        "profile_hash": "profile-id", "corpus_id": "corpus-id",
        "corpus_hash": "corpus-hash",
    }
    monkeypatch.setattr(
        discovery_module, "recompute_round_layers",
        lambda *args, **kwargs: CoverageLayers(
            status="ok", instrumented_universe=frozenset({"x_parse_a"}),
            static_reachable=frozenset({"x_parse_a", "x_parse_b"}),
            dynamic_observed=frozenset({"x_parse_a"}),
            target_observed=frozenset({"x_parse_a"}), identity=identity,
        ),
    )
    observed: dict = {}

    def capture_execution_scope(obs, **kwargs):
        observed["hypotheses"] = tuple(kwargs["hypotheses"])
        observed["ledger"] = kwargs["ledger"]
        return TurnLoopResult(steps=(), final_observation=obs, stopped_reason="max_turns")

    monkeypatch.setattr(discovery_module, "run_research_turns", capture_execution_scope)
    result = _run(
        _engine(tmp_path, None), project,
        extra_metadata={"rounds": [10]}, time_budget_seconds=600,
    )

    stages = result.metadata["stages"]
    scope = stages["execution_hypothesis_scope"]
    assert scope["status"] == "measured"
    assert len(observed["hypotheses"]) == 1
    assert observed["hypotheses"][0].hypothesis_id == scope["selected_hypothesis_ids"][0]
    assert len(scope["excluded"]) == 1
    excluded_id = scope["excluded"][0]["hypothesis_id"]
    deferred = observed["ledger"].state(excluded_id)
    assert deferred.status == "deferred"
    assert deferred.oppose == ()
    assert deferred.unknowns
    assert scope["coverage_identity"] == identity


def test_seed_gate_uses_isolated_matched_corpora_and_does_not_pollute_active_corpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.turn_loop import TurnLoopResult

    def seed_pool(*, fmt, n, seed=None):
        if seed is None:
            return [b'{"bootstrap":1}', b'{"bootstrap":2}'][:n]
        return [b'{"candidate":1}', b'{"candidate":2}'][:n]

    monkeypatch.setattr(discovery_module, "synthesize_grammar_seeds", seed_pool)

    def force_seed_probe(obs, **kwargs):
        outcome = kwargs["probe_seed"](obs)
        return TurnLoopResult(
            steps=(), final_observation=outcome.observation,
            stopped_reason="max_turns",
        )

    monkeypatch.setattr(discovery_module, "run_research_turns", force_seed_probe)
    runners: list[FakeRunner] = []

    def factory(workspace: Path, image: str) -> FakeRunner:
        result = FakeRunner(workspace)
        runners.append(result)
        return result

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "paired-seed-ws",
        fallback=MockFuzzEngine(), runner_factory=factory,
    )
    result = _run(
        engine, _make_target(tmp_path),
        {"rounds": [10]}, time_budget_seconds=2400,
    )

    seed_stage = result.metadata["stages"]["seed_probe"]
    assert seed_stage["comparison"] == "isolated_paired_fuzz_same_build_seed_and_budget", seed_stage
    assert seed_stage["baseline_ft"] == seed_stage["candidate_ft"]
    assert seed_stage["accepted"] is False
    assert seed_stage["pair_context"]["random_seed"] == 1

    runner = runners[0]
    trial_commands = [
        command for command in runner.commands
        if "seed_probes/" in command and "-max_total_time=30" in command
    ]
    assert len(trial_commands) == 2
    assert "-seed=1" in trial_commands[0] and "-seed=1" in trial_commands[1]
    assert "/baseline/" in trial_commands[0]
    assert "/candidate/" in trial_commands[1]

    active_corpus = runner.ws / "corpus"
    assert not list(active_corpus.glob("seed-*.bin"))
    manifest_path = Path(seed_stage["pair_manifest"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["trials"]["baseline"]["working_corpus_hash"] != manifest["trials"]["candidate"]["working_corpus_hash"]


@pytest.mark.parametrize(
    "failure_mode", [
        "none", "source_changed", "primary_failed", "helper_failed",
        "critic_enabled", "large_context", "empty_fact_selection",
        "mixed_helper_roles",
    ],
)
def test_formal_discovery_model_uses_verified_lead_source_and_selects_seed_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    failure_mode: str,
) -> None:
    """The configured model sees verified lead code and selects a wired action."""
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.coverage_layers import CoverageLayers

    persisted_call_starts: list[Any] = []
    persist_task_progress = discovery_module.persist_task_progress

    def capture_call_start(item: Any) -> None:
        persist_task_progress(item)
        if item.data.get("stage") == "model_call_started":
            persisted_call_starts.append(item)

    monkeypatch.setattr(
        discovery_module, "persist_task_progress", capture_call_start,
    )

    def assert_call_start_precedes_provider(prompt: str, purpose: str) -> None:
        prompt_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        assert any(
            item.data.get("purpose") == purpose
            and item.data.get("input_sha256") == prompt_hash
            for item in persisted_call_starts
        ), f"durable call-start Evidence missing before {purpose} Provider I/O"

    project = tmp_path / "model-guided-libx"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "void x_parse(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    source = (
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "void x_parse(const uint8_t *data, size_t size) {\n"
        "    if (size == 0) return;\n"
        "    if (size > 4096) return;\n"
        "    size_t remaining = size;\n"
        "    uint8_t flags = 0;\n"
        "    if (flags != 0) return;\n"
        "    remaining += flags;\n"
        "    if (remaining > 4096) return;\n"
        "    uint8_t tag = data[0];\n"
        "    if (tag == 0xff) return;\n"
        "    size_t offset = 0;\n"
        "    if (offset > remaining) return;\n"
        "    char dst[8];\n"
        "    memcpy(dst, data, size);\n"
        "    (void)dst;\n"
        "}\n"
    )
    if failure_mode in {"large_context", "mixed_helper_roles"}:
        source = source.replace(
            "    (void)dst;\n",
            "".join(
                f"    memcpy(dst, data, size); /* additional lead {index} */\n"
                for index in range(12)
            ) + "    (void)dst;\n",
        )
    (project / "src" / "libx.c").write_text(source, encoding="utf-8")
    (project / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    # The target's source coverage is intentionally unavailable. The action
    # selector must retain that unknown state while still using inline Fuzzer
    # observations to choose one already-wired, bounded experiment.
    monkeypatch.setattr(
        discovery_module, "recompute_round_layers",
        lambda *args, **kwargs: CoverageLayers(
            status="unavailable", instrumented_universe=frozenset(),
            static_reachable=frozenset(), dynamic_observed=frozenset(),
        ),
    )

    def seed_pool(*, fmt, n, seed=None):
        return [b'{"bootstrap":1}'] if seed is None else [b'{"model_probe":1}']

    monkeypatch.setattr(discovery_module, "synthesize_grammar_seeds", seed_pool)

    class FocusDecisionLLM(FakeLLM):
        def __init__(self) -> None:
            super().__init__()
            self.focus_prompts: list[str] = []

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            if "Choose the next bounded research action" in prompt:
                assert_call_start_precedes_provider(prompt, "action_select")
                self.focus_prompts.append(prompt)
                if failure_mode == "primary_failed":
                    raise RuntimeError("sensitive primary provider response")
                if len(self.focus_prompts) == 1:
                    if failure_mode == "source_changed":
                        source_candidates = list(
                            research_workspace_root.rglob("src/libx.c")
                        )
                        assert len(source_candidates) == 1
                        source_candidates[0].write_bytes(
                            source_candidates[0].read_bytes()
                            + b"\n// changed while model request was in flight\n"
                        )
                    return "not valid JSON"
                response = {
                    "choice": "probe_seeds",
                    "rationale": "The bounded paired seed probe can test the open lead.",
                    "helper_disposition": "used",
                    "helper_disposition_reason": "The selected paths match measured coverage facts.",
                }
                if failure_mode == "mixed_helper_roles":
                    response.pop("helper_disposition")
                    response.pop("helper_disposition_reason")
                    response["helper_dispositions"] = {
                        "fact_extraction": {
                            "disposition": "used",
                            "reason": "The compacted facts narrowed the source lead.",
                        },
                        "critic_review": {
                            "disposition": "rejected",
                            "reason": "The advisory did not add supported evidence.",
                        },
                    }
                return json.dumps(response)
            return await super().generate(prompt, **kwargs)

    class FailingSummaryLLM(FakeLLM):
        provider = "ollama"
        model = "local-3b-test"

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=False,
                reasoning_efforts=frozenset({"off"}),
                local_only=True,
            )

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            assert_call_start_precedes_provider(prompt, "fact_extract")
            raise RuntimeError("sensitive local provider response")

    llm = FocusDecisionLLM()
    fact_llm = (
        None if failure_mode == "primary_failed" else FailingSummaryLLM()
    )
    if fact_llm is not None and failure_mode != "helper_failed":
        async def valid_fact_selection(prompt: str, **kwargs: Any) -> str:
            assert_call_start_precedes_provider(prompt, "fact_extract")
            try:
                payload = json.loads(prompt.splitlines()[-1])
                selected_id = payload["candidate_facts"][0]["id"]
            except (KeyError, IndexError, json.JSONDecodeError):
                return "invalid helper payload"
            return json.dumps({
                "selected_ids": (
                    [] if failure_mode == "empty_fact_selection" else [selected_id]
                ),
            })
        fact_llm.generate = valid_fact_selection  # type: ignore[method-assign]

    class FixedCriticLLM(FakeLLM):
        provider = "ollama"
        model = "local-7b-test"

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=False,
                reasoning_efforts=frozenset({"off"}),
                local_only=True,
            )

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            assert_call_start_precedes_provider(prompt, "critic")
            payload = json.loads(prompt.splitlines()[-1])
            evidence_ref = payload["evidence_reference_aliases"][0]["id"]
            action = payload["allowed_actions"][0]
            return json.dumps({
                "missing_evidence_refs": [evidence_ref],
                "counterexample_refs": [],
                "alternative_refs": [],
                "discriminating_experiment": {
                    "action": action,
                    "objective": "resolve_unknown_coverage",
                    "evidence_refs": [evidence_ref],
                },
            })

    critic_llm = (
        FixedCriticLLM()
        if failure_mode in {"critic_enabled", "mixed_helper_roles"}
        else None
    )
    runner = FakeRunner
    research_workspace_root = tmp_path / "verified-source-action-ws"
    engine = AutomationDiscoveryEngine(
        workspace_root=research_workspace_root,
        fallback=MockFuzzEngine(), llm=llm, fact_extractor_llm=fact_llm,
        critic_llm=critic_llm,
        critic_enabled=failure_mode in {"critic_enabled", "mixed_helper_roles"},
        runner_factory=lambda workspace, image: runner(workspace),
    )
    caplog.set_level("INFO", logger="vulnagent.automation.discovery")
    result = _run(
        engine, project,
        {"research_turns": 1},
        time_budget_seconds=3600,
    )

    assert not result.metadata.get("failed"), result.metadata.get("reason")
    run_identity_path = (
        Path(result.metadata["artifact_directory"]) / "run_identity.json"
    )
    run_identity = json.loads(run_identity_path.read_text(encoding="utf-8"))
    assert "reasoned_focus_action/1" in run_identity["model_template"]
    assert "pre_execution_direction_triage/1" not in run_identity["model_template"]
    assert run_identity["model_digest"] == (
        "unavailable:provider_does_not_expose_local_digest"
    ), caplog.text
    assert len(llm.focus_prompts) == 2
    prompt = llm.focus_prompts[0]
    assert '"status": "verified"' in prompt
    assert '"file": "src/libx.c"' in prompt
    assert "memcpy(dst, data, size)" in prompt
    assert '"function_context"' in prompt
    assert "if (size == 0) return;" in prompt
    assert '"probe_seed"' in prompt or '"probe_seeds"' in prompt
    assert '"coverage_state": "unavailable"' in prompt
    structured_facts = json.loads(
        prompt.split("Structured evidence:\n", 1)[1]
        .split("\nLocal helper results", 1)[0]
    )
    semantic_context = structured_facts["current_lead"]["program_semantics"]
    assert semantic_context["schema"] == "callsite-semantic-context/1"
    assert semantic_context["status"] == "available"
    assert isinstance(semantic_context["source_snapshot_id"], str)
    assert semantic_context["source_snapshot_id"]
    assert semantic_context["callsite"]["file"] == "src/libx.c"
    assert semantic_context["callsite"]["file_hash"]
    assert semantic_context["sink_arguments"][0]["identifiers"] == ["dst"]
    assert any(
        item["name"] == "size" and item["external_control"] == "unknown"
        for item in semantic_context["input_parameter_candidates"]
    )
    assert any(
        item["kind"] == "condition" and "size > 4096" in item["text"]
        for item in semantic_context["facts"]
    )
    size_guard = next(
        item for item in semantic_context["facts"]
        if item["kind"] == "condition" and "size > 4096" in item["text"]
    )
    assert size_guard["comparisons"] == [{
        "operator": ">",
        "left": "size",
        "right": "4096",
        "left_identifiers": ["size"],
        "right_identifiers": [],
        "size_argument_identifier_overlap": ["size"],
        "sink_destination_identifier_overlap": [],
        "basis": "native_ast_syntax_only",
    }]
    assert size_guard["comparisons_truncated"] is False
    assert size_guard["comparisons"][0][
        "sink_destination_identifier_overlap"
    ] == []
    assert semantic_context["length_semantics"][
        "destination_declarations"
    ][0]["declared_capacity_literal"] == 8
    cfg_projection = semantic_context["control_flow_projection"]
    assert cfg_projection["schema"] == "callsite-control-flow/1"
    assert cfg_projection["status"] == "available"
    size_guard = next(
        item for item in cfg_projection["candidates"]
        if "size > 4096" in item["condition"]
    )
    assert size_guard["true_branch_reaches_sink"] is False
    assert size_guard["false_branch_reaches_sink"] is True
    assert "guard dominance" in " ".join(semantic_context["limitations"])

    stages = result.metadata["stages"]
    successful_action = failure_mode in {
        "none", "helper_failed", "critic_enabled", "large_context",
        "empty_fact_selection", "mixed_helper_roles",
    }
    if not successful_action:
        assert "seed_probe" not in stages
    else:
        assert stages["seed_probe"]["comparison"] == (
            "isolated_paired_fuzz_same_build_seed_and_budget"
        )
    trace_path = (
        Path(result.metadata["artifact_directory"])
        / "workspace" / "decision_trace.json"
    )
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    if not successful_action:
        assert not any(step.get("action") == "probe_seed" for step in trace["steps"])
    else:
        selected = next(
            step for step in trace["steps"]
            if step.get("candidate_id") and step.get("action") == "probe_seed"
        )
        assert "configured model selected a same-build seed probe" in selected["rationale"]
    turn_step = next(step for step in stages["turn_decision"]["steps"]
                     if "focus_action_reasoning" in step["facts"])
    if not successful_action:
        assert turn_step["action"] != "probe_seed"
    else:
        assert turn_step["action"] == "probe_seed"
    assert turn_step["facts"]["focus_action_reasoning"]["choice"] == (
        "keep_policy_action" if not successful_action else "probe_seed"
    )
    reasoning = turn_step["facts"]["focus_action_reasoning"]
    expected_purposes = (
        {"action_select"} if failure_mode == "primary_failed"
        else {"fact_extract", "action_select"}
    )
    if failure_mode in {"critic_enabled", "mixed_helper_roles"}:
        expected_purposes.add("critic")
    assert {route["purpose"] for route in reasoning["route_details"]} == (
        expected_purposes
    )
    action_routes = [
        route for route in reasoning["route_details"]
        if route["purpose"] == "action_select"
    ]
    assert all(route["route_role"] == "primary" for route in action_routes)
    assert all(route["reasoning_effort"] == "high" for route in action_routes)
    if failure_mode != "primary_failed":
        helper_route = next(
            route for route in reasoning["route_details"]
            if route["purpose"] == "fact_extract"
        )
        assert helper_route["route_role"] == "fact_extractor"
        assert helper_route["route_data_policy"] == "local_only"
    if failure_mode in {"critic_enabled", "mixed_helper_roles"}:
        critic_route = next(
            route for route in reasoning["route_details"]
            if route["purpose"] == "critic"
        )
        assert critic_route["route_role"] == "assistant"
        assert critic_route["route_data_policy"] == "local_only"
    assert reasoning["validation_status"] == (
        "context_identity_mismatch" if failure_mode == "source_changed" else
        "provider_RuntimeError" if failure_mode == "primary_failed" else "valid"
    )
    if failure_mode == "mixed_helper_roles":
        assert reasoning["helper_disposition"] == "mixed"
        assert {
            item["role"]: item["disposition"]
            for item in reasoning["helper_dispositions"]
        } == {"fact_extraction": "used", "critic_review": "rejected"}
    assert reasoning["context_manifest_ref"]["context_manifest_id"]
    expected_call_count = (
        2 if failure_mode == "primary_failed" else
        4 if failure_mode in {"critic_enabled", "mixed_helper_roles"} else 3
    )
    assert len(reasoning["model_call_refs"]) == expected_call_count
    run_dir = Path(result.metadata["artifact_directory"])
    context_manifest = json.loads(
        (run_dir / reasoning["context_manifest_ref"]["path"])
        .read_text(encoding="utf-8")
    )
    assert context_manifest["source_excerpt_text_persisted"] is False
    assert context_manifest["sources"][0]["sha256"]
    assert context_manifest["primary_facts_sha256"]
    assert context_manifest["fact_compaction"]["input_characters"] > 0
    assert context_manifest["fact_compaction"]["status"] in {
        "applied", "no_material_reduction", "projection_rejected",
        "validated_but_not_applied", "provider_error", "unavailable",
        "invalid_helper_output", "empty_selection",
    }
    if context_manifest["fact_compaction"]["status"] == "applied":
        assert context_manifest["fact_compaction"]["saved_characters"] > 0
        assert context_manifest["primary_facts_sha256"] != context_manifest[
            "input_facts_sha256"
        ]
    if failure_mode == "empty_fact_selection":
        assert context_manifest["fact_compaction"]["status"] == "empty_selection"
        assert context_manifest["primary_facts_sha256"] == context_manifest[
            "input_facts_sha256"
        ]
    if failure_mode in {"large_context", "mixed_helper_roles"}:
        assert context_manifest["fact_compaction"]["status"] == "applied"
        primary_structured_evidence = json.loads(
            llm.focus_prompts[0].split("Structured evidence:\n", 1)[1]
            .split("\nLocal helper results", 1)[0]
        )
        assert primary_structured_evidence["coverage_state"] == "unavailable"
        assert primary_structured_evidence["allowed_choices"]
        assert primary_structured_evidence["current_lead"]["source_context"][
            "status"
        ] == "verified"
        compacted_semantics = primary_structured_evidence["current_lead"][
            "program_semantics"
        ]
        assert compacted_semantics["status"] == "available"
        assert any(
            item["kind"] == "condition" and "size > 4096" in item["text"]
            for item in compacted_semantics["facts"]
        )
        assert primary_structured_evidence["helper_selected_facts"]
        assert len(primary_structured_evidence["other_open_leads"]) > 0
    model_calls = [json.loads(line) for line in
                   (run_dir / reasoning["model_call_refs"][0]["path"])
                   .read_text(encoding="utf-8").splitlines()]
    # Discovery now records every legacy text consumer in the same append-only
    # call ledger. Scope this assertion to the action decision's own route;
    # later evidence checks cover Harness and seed-generation calls.
    model_calls = [
        item for item in model_calls
        if item["purpose"] in {"fact_extract", "critic", "action_select"}
    ]
    if failure_mode == "primary_failed":
        assert [item["purpose"] for item in model_calls] == [
            "action_select", "action_select",
        ]
        primary_calls = model_calls
    else:
        assert [item["purpose"] for item in model_calls] == ([
            "fact_extract", "action_select", "action_select",
        ] if failure_mode not in {"critic_enabled", "mixed_helper_roles"} else [
            "fact_extract", "critic", "action_select", "action_select",
        ])
        assert model_calls[0]["status"] == (
            "provider_error" if failure_mode == "helper_failed"
            else "validated_success"
        )
        assert model_calls[0]["route_role"] == "fact_extractor"
        if failure_mode == "helper_failed":
            assert model_calls[0]["error_category"] == "provider_RuntimeError"
        primary_calls = [
            item for item in model_calls if item["purpose"] == "action_select"
        ]
    if failure_mode == "primary_failed":
        assert primary_calls[0]["status"] == "provider_error"
        assert primary_calls[0]["error_category"] == "provider_RuntimeError"
    else:
        assert primary_calls[0]["status"] == "invalid_structured_output"
    assert primary_calls[0]["attempt"] == 1
    assert primary_calls[0]["fallback_action"] == "retry_once"
    assert primary_calls[1]["status"] == (
        "context_identity_mismatch" if failure_mode == "source_changed" else
        "provider_error" if failure_mode == "primary_failed" else
        "validated_success"
    )
    assert primary_calls[1]["attempt"] == 2
    assert primary_calls[1]["usage_status"] == "unknown"
    assert primary_calls[1]["temperature"] == 0.0
    assert primary_calls[1]["response_format"] == "json_object"
    context_manifest_evidence = [
        item for item in result.evidence
        if item.data.get("stage") == "model_context_manifest"
    ]
    context_manifests = {
        manifest["context_manifest_id"]: manifest
        for item in context_manifest_evidence
        for manifest in [json.loads(Path(item.artifact_path).read_text(
            encoding="utf-8",
        ))]
    }
    assert context_manifest["context_manifest_id"] in context_manifests
    for call in model_calls:
        call_manifest_id = call["context_manifest_id"]
        assert call_manifest_id in context_manifests
        if call["purpose"] == "action_select":
            assert call_manifest_id == context_manifest["context_manifest_id"]
        else:
            assert context_manifests[call_manifest_id]["purpose"] == call[
                "purpose"
            ]
            assert context_manifests[call_manifest_id]["schema"] == (
                "research_action_helper_context/1"
            )
    model_call_evidence_by_id = {
        item.data["call_id"]: item for item in result.evidence
        if item.data.get("stage") == "model_call"
    }
    for call in model_calls:
        assert model_call_evidence_by_id[call["call_id"]].data[
            "context_manifest_id"
        ] == call["context_manifest_id"]
    call_started_by_id = {
        item.data["call_id"]: item for item in result.evidence
        if item.data.get("stage") == "model_call_started"
        and item.data.get("purpose") in {
            "fact_extract", "critic", "action_select",
        }
    }
    assert set(call_started_by_id) == {item["call_id"] for item in model_calls}
    for call in model_calls:
        started_evidence = call_started_by_id[call["call_id"]]
        assert started_evidence.data["input_sha256"] == call["input_sha256"]
        assert started_evidence.data["context_manifest_id"] == call[
            "context_manifest_id"
        ]
        assert isinstance(call["provider_response_received"], bool)
    assert all(item["route_role"] in {"fact_extractor", "assistant", "primary"}
               for item in model_calls)
    assert all("route_degradation" in item for item in model_calls)
    route_evidence = [
        item for item in result.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("route_role") is not None
        and item.data.get("purpose") in {
            "fact_extract", "critic", "action_select",
        }
    ]
    assert route_evidence
    assert {
        item.evidence_id for item in route_evidence
    }.issubset(set(reasoning["evidence_refs"]))
    assert all("sensitive local provider response" not in json.dumps(item)
               for item in model_calls)
    assert all("sensitive primary provider response" not in json.dumps(item)
               for item in model_calls)
    assert all("prompt" not in item and "response" not in item
               for item in model_calls)
    assert context_manifest["local_fact_extract"]["status"] == (
        "unavailable" if failure_mode == "primary_failed" else
        "provider_error" if failure_mode == "helper_failed" else
        "validated_success"
    )
    assert context_manifest["local_critic"]["status"] == (
        "validated_success"
        if failure_mode in {"critic_enabled", "mixed_helper_roles"}
        else "disabled"
    )
    evidence_by_id = {item.evidence_id: item for item in result.evidence}
    helper_inputs = [
        item for item in result.evidence
        if item.data.get("stage") == "model_helper_input"
    ]
    if failure_mode == "primary_failed":
        assert helper_inputs == []
    else:
        assert len(helper_inputs) == 1
        helper_input = json.loads(
            Path(helper_inputs[0].artifact_path).read_text(encoding="utf-8")
        )
        assert helper_input["schema_version"] == 2
        assert helper_input["authoritative"] is False
        assert "facts" not in helper_input
        assert helper_input["facts_sha256"]
        assert len(helper_inputs[0].artifact_path) > 0
        assert len(json.dumps(helper_input, ensure_ascii=False)) < 12_000
    helper_manifest_count = (
        0 if failure_mode == "primary_failed" else
        2 if failure_mode in {"critic_enabled", "mixed_helper_roles"} else 1
    )
    assert len(reasoning["evidence_refs"]) == (
        2 * len(model_calls) + helper_manifest_count + (
            2 if failure_mode == "primary_failed" else
            4 if failure_mode not in {"critic_enabled", "mixed_helper_roles"} else 5
        )
    )
    for evidence_id in reasoning["evidence_refs"]:
        evidence = evidence_by_id[evidence_id]
        if evidence.data["stage"] not in {
            "model_context_sources", "model_call_started",
        }:
            assert evidence.artifact_path
            assert Path(evidence.artifact_path).is_file()
        elif evidence.data["stage"] == "model_context_sources":
            assert evidence.data["sources"][0]["sha256"]
        assert evidence.data["stage"] in {
            "model_context_sources", "model_context_manifest", "model_call",
            "model_call_started", "model_helper_input", "model_helper_output",
        }
    assert context_manifest["evidence_refs"][0] in reasoning["evidence_refs"]

    legacy_generation_calls = [
        item for item in result.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") in {
            "harness_generation", "seed_generation",
        }
    ]
    assert {item.data["purpose"] for item in legacy_generation_calls} == {
        "harness_generation", "seed_generation",
    }
    for call_evidence in legacy_generation_calls:
        call_record = json.loads(
            Path(call_evidence.artifact_path).read_text(encoding="utf-8")
        )
        context_evidence = next(
            item for item in result.evidence
            if item.data.get("stage") == "model_context_manifest"
            and item.data.get("context_manifest_id")
            == call_record["context_manifest_id"]
        )
        started_evidence = next(
            item for item in result.evidence
            if item.data.get("stage") == "model_call_started"
            and item.data.get("call_id") == call_record["call_id"]
        )
        assert context_evidence.data["stage_sequence"] < (
            started_evidence.data["stage_sequence"]
        ) < call_evidence.data["stage_sequence"]
        assert started_evidence.data["input_sha256"] == call_record[
            "input_sha256"
        ]
        assert context_evidence.data["purpose"] == call_record["purpose"]
        assert call_record["status"] == "response_returned"
        assert "prompt" not in call_record and "response" not in call_record
        assert any(
            item.data.get("stage") == "model_call_consumed"
            and call_record["call_id"] in item.data.get("call_ids", [])
            for item in result.evidence
        )


@pytest.mark.parametrize(
    "failure_point",
    ["context_manifest_write", "context_manifest_evidence", "call_start_evidence"],
)
def test_action_select_blocks_provider_when_observability_is_not_durable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_point: str,
) -> None:
    """A missing action context/call-start record prevents Provider I/O."""
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.coverage_layers import CoverageLayers

    project = tmp_path / "action-observability-gate"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "void x_parse(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (project / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "void x_parse(const uint8_t *data, size_t size) {\n"
        "    char dst[8];\n    memcpy(dst, data, size);\n    (void)dst;\n}\n",
        encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text(
        "project(libx C)\n", encoding="utf-8",
    )
    monkeypatch.setattr(
        discovery_module,
        "recompute_round_layers",
        lambda *args, **kwargs: CoverageLayers(
            status="unavailable", instrumented_universe=frozenset(),
            static_reachable=frozenset(), dynamic_observed=frozenset(),
        ),
    )
    monkeypatch.setattr(
        discovery_module,
        "synthesize_grammar_seeds",
        lambda *, fmt, n, seed=None: [b'{"seed":1}'],
    )

    class CountingActionLLM(FakeLLM):
        def __init__(self) -> None:
            super().__init__()
            self.action_prompts: list[str] = []

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            if "Choose the next bounded research action" in prompt:
                self.action_prompts.append(prompt)
                return json.dumps({
                    "choice": "probe_seeds",
                    "rationale": "The paired seed probe has measurable value.",
                })
            return await super().generate(prompt, **kwargs)

    if failure_point == "context_manifest_write":
        original_write = discovery_module.ModelCallRecorder.write_context_manifest

        def fail_action_manifest(
            recorder: Any, workspace: Path, manifest: dict[str, Any],
        ) -> dict[str, str]:
            if manifest.get("purpose") == "action_select":
                raise OSError("synthetic action context write failure")
            return original_write(recorder, workspace, manifest)

        monkeypatch.setattr(
            discovery_module.ModelCallRecorder,
            "write_context_manifest",
            fail_action_manifest,
        )
    else:
        persist_task_progress = discovery_module.persist_task_progress

        def fail_action_evidence(item: Any) -> None:
            stage = item.data.get("stage")
            purpose = item.data.get("purpose")
            should_fail = (
                failure_point == "context_manifest_evidence"
                and stage == "model_context_manifest"
                and purpose == "action_select"
            ) or (
                failure_point == "call_start_evidence"
                and stage == "model_call_started"
                and purpose == "action_select"
            )
            if should_fail:
                raise OSError("synthetic action observability failure")
            persist_task_progress(item)

        monkeypatch.setattr(
            discovery_module, "persist_task_progress", fail_action_evidence,
        )

    llm = CountingActionLLM()
    result = _run(
        AutomationDiscoveryEngine(
            workspace_root=tmp_path / "action-observability-ws",
            fallback=MockFuzzEngine(),
            llm=llm,
            runner_factory=lambda workspace, _image: FakeRunner(workspace),
        ),
        project,
        {"research_turns": 1},
        time_budget_seconds=3600,
    )

    assert not result.metadata.get("failed"), result.metadata.get("reason")
    assert llm.action_prompts == []
    turn_step = next(
        step
        for step in result.metadata["stages"]["turn_decision"]["steps"]
        if "focus_action_reasoning" in step["facts"]
    )
    reasoning = turn_step["facts"]["focus_action_reasoning"]
    assert reasoning["choice"] == "keep_policy_action"
    assert reasoning["fallback_action"] == "keep_policy_action"
    assert not any(
        item.data.get("stage") == "model_call_started"
        and item.data.get("purpose") == "action_select"
        for item in result.evidence
    )

    action_calls = [
        json.loads(Path(item.artifact_path).read_text(encoding="utf-8"))
        for item in result.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") == "action_select"
    ]
    if failure_point == "call_start_evidence":
        assert len(action_calls) == 1
        assert action_calls[0]["status"] == "observability_unavailable"
        assert action_calls[0]["error_category"] == (
            "model_call_start_evidence_unavailable"
        )
        assert action_calls[0]["provider_response_received"] is False
    else:
        assert action_calls == []
    assert reasoning["validation_status"] == {
        "context_manifest_write": "context_manifest_unavailable",
        "context_manifest_evidence": "context_manifest_unavailable",
        "call_start_evidence": "model_call_start_evidence_unavailable",
    }[failure_point]


def test_formal_discovery_report_coverage_uses_latest_corpus_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A post-action coverage readback replaces the report-facing snapshot."""
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.coverage_layers import CoverageLayers
    from vulnagent.research.decision_trace import DecisionTrace
    from vulnagent.research.turn_loop import TurnLoopResult
    from vulnagent.report.generator import _build_coverage_block

    measured_identities: list[str] = []

    def layers_for_snapshot(_cov_blob, **kwargs):
        identity = kwargs["expected_identity"].to_dict()
        measured_identities.append(identity["corpus_id"])
        return CoverageLayers(
            status="unavailable", instrumented_universe=frozenset(),
            static_reachable=frozenset(), dynamic_observed=frozenset(),
            identity=identity,
        )

    monkeypatch.setattr(
        discovery_module, "recompute_round_layers", layers_for_snapshot,
    )

    runners: list[FakeRunner] = []

    def factory(workspace: Path, image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    def collect_new_snapshot(obs, **kwargs):
        runner = runners[0]
        (runner.ws / "corpus" / "post-action.bin").write_bytes(b"new corpus identity")
        outcome = kwargs["collect_coverage"](obs)
        return TurnLoopResult(
            steps=(), final_observation=outcome.observation,
            stopped_reason="max_turns",
            trace=DecisionTrace(task_id=kwargs["task_id"], run_id=kwargs["run_id"]),
        )

    monkeypatch.setattr(discovery_module, "run_research_turns", collect_new_snapshot)
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "latest-coverage-ws",
        fallback=MockFuzzEngine(), runner_factory=factory,
    )
    result = _run(engine, _make_target(tmp_path), time_budget_seconds=3600)

    stages = result.metadata["stages"]
    initial_id = stages["coverage_layers_initial"]["identity"]["corpus_id"]
    final_id = stages["coverage_layers"]["identity"]["corpus_id"]
    assert initial_id != final_id, measured_identities
    assert stages["coverage_layers"]["status"] == "unavailable"

    initial_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "coverage_layers_initial"
    )
    final_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "coverage_layers"
    )
    assert initial_evidence.data["identity"]["corpus_id"] == initial_id
    assert final_evidence.data["identity"]["corpus_id"] == final_id
    assert _build_coverage_block(result.evidence)["identity"]["corpus_id"] == final_id


@pytest.mark.parametrize("smoke_exit_code", [0, 1])
def test_formal_libarchive_discovery_probes_and_consumes_autonomous_direction(
    tmp_path: Path, smoke_exit_code: int, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.memo_cache import ResearchMemoCache
    from vulnagent.utils.research_operation import record_runner_invocation
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    monkeypatch.setattr(
        discovery_module, "collect_image_digest",
        lambda _image: "sha256:" + "a" * 64,
    )
    project = tmp_path / "libarchive"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "testdata").mkdir()
    (project / "include" / "archive.h").write_text(
        "#include <stddef.h>\n"
        "struct archive; struct archive_entry;\n"
        "struct archive *archive_read_new(void);\n"
        "int archive_read_free(struct archive *);\n"
        "int archive_read_support_filter_none(struct archive *);\n"
        "int archive_read_support_filter_xz(struct archive *);\n"
        "int archive_read_support_format_rar5(struct archive *);\n"
        "int archive_read_support_format_7zip(struct archive *);\n"
        "int archive_read_support_format_raw(struct archive *);\n"
        "int archive_read_open_memory(struct archive *, const void *, size_t);\n"
        "int archive_read_next_header(struct archive *, struct archive_entry **);\n"
        "long archive_read_data(struct archive *, void *, size_t);\n",
        encoding="utf-8",
    )
    (project / "include" / "archive_entry.h").write_text(
        "struct archive_entry;\n", encoding="utf-8")
    (project / "src" / "archive.c").write_text(
        "int archive_fixture(void) { return 0; }\n", encoding="utf-8")
    (project / "CMakeLists.txt").write_text(
        "project(libarchive C)\n", encoding="utf-8")
    (project / "testdata" / "rar5.rar").write_bytes(b"Rar!\x1a\x07\x01\x00sample")
    (project / "testdata" / "seven.7z").write_bytes(b"7z\xbc\xaf\x27\x1csample")
    (project / "testdata" / "filter.xz").write_bytes(b"\xfd7zXZ\x00sample")
    (project / "testdata" / "ignored.zip").write_bytes(b"PK\x03\x04sample")

    class DirectionLLM(FakeLLM):
        def __init__(self) -> None:
            super().__init__()
            self.prompts: list[str] = []

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            self.prompts.append(prompt)
            if "Select the next defensive archive-parser fuzzing direction" in prompt:
                return '{"selected_format":"xz","rationale":"xz produced the strongest measured coverage signal."}'
            if "请基于给出的源码索引事实" in prompt:
                return "RAR5、7z、xz 均有格式种子；静态索引未提供各格式的危险调用点，先按既定顺序进行有界试探。"
            if '"ranked_directions"' in prompt:
                assert any(
                    item.data.get("stage") == "model_call_started"
                    and item.data.get("purpose") == "hypothesis_rank"
                    for item in persisted_first
                ), "call-start Evidence must be durable before structured Provider I/O"
                return json.dumps({
                    "ranked_directions": [
                        {"direction": "rar5", "rationale": "有格式种子；危险调用点未知。",
                         "evidence_callsite_ids": []},
                        {"direction": "7z", "rationale": "有格式种子；危险调用点未知。",
                         "evidence_callsite_ids": []},
                        {"direction": "xz", "rationale": "有格式种子；危险调用点未知。",
                         "evidence_callsite_ids": []},
                    ],
                })
            return await super().generate(prompt, **kwargs)

    class DirectionRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            self.commands.append(inner_cmd)
            if "/workspace/smoke_corpus -runs=1" in inner_cmd:
                assert any(
                    item.data.get("stage") == "research_turn_action_started"
                    and item.data.get("requested_action") == "harness_smoke"
                    for item in persisted_first
                ), "smoke action-start Evidence must precede Runner I/O"
                record_runner_invocation(
                    runner="harness-smoke-test-runner",
                    image="synthetic-test-image",
                    container_name="harness-smoke-test",
                    timeout_seconds=float(timeout_s),
                    inner_command_sha256=hashlib.sha256(
                        inner_cmd.encode()
                    ).hexdigest(),
                    runner_argv_sha256=hashlib.sha256(
                        b"synthetic harness smoke runner argv"
                    ).hexdigest(),
                )
            if inner_cmd.startswith("cat /workspace/build/custom_mutator.status"):
                return ExecResult(
                    0,
                    "unavailable:none\n---\n---\n"
                    + "b" * 64 + "  /workspace/build/vulnagent-libarchive_fuzzer\n",
                    "",
                )
            if "direction_probe_exit" in inner_cmd:
                match = re.search(r"direction_probe/(rar5|7z|xz)", inner_cmd)
                assert match
                direction = match.group(1)
                assert any(
                    item.data.get("stage") == "research_turn_action_started"
                    and item.data.get("requested_action") == "direction_pilot"
                    and item.data.get("direction") == direction
                    for item in persisted_first
                ), "pilot action-start Evidence must precede Runner I/O"
                record_runner_invocation(
                    runner="direction-pilot-test-runner",
                    image="synthetic-test-image",
                    container_name=f"direction-pilot-{direction}",
                    timeout_seconds=float(timeout_s),
                    inner_command_sha256=hashlib.sha256(
                        inner_cmd.encode()
                    ).hexdigest(),
                    runner_argv_sha256=hashlib.sha256(
                        f"synthetic runner argv {direction}".encode()
                    ).hexdigest(),
                )
                signal = {"rar5": (21, 31), "7z": (36, 58), "xz": (47, 82)}[direction]
                probe_dir = self.ws / "direction_probe" / direction
                probe_dir.mkdir(parents=True, exist_ok=True)
                log = (
                    "#0 INITED cov: 1 ft: 2 time: 0s\n"
                    f"#32 DONE cov: {signal[0]} ft: {signal[1]} exec/s: 12 time: 1s\n"
                    "stat::number_of_executed_units: 32\n"
                )
                if direction in {"rar5", "xz"}:
                    crash_dir = probe_dir / "crashes"
                    crash_dir.mkdir(parents=True, exist_ok=True)
                    (crash_dir / "crash-pilot").write_bytes(f"crash-{direction}".encode())
                    log += "ERROR: AddressSanitizer: heap-buffer-overflow\n"
                (probe_dir / "probe.log").write_text(
                    log,
                    encoding="utf-8",
                )
                return ExecResult(0, "direction_probe_exit=0\n", "")
            if "/workspace/smoke_corpus -runs=1" in inner_cmd:
                if smoke_exit_code:
                    return ExecResult(smoke_exit_code, "", "smoke execution failed")
                return ExecResult(0, CLEAN_LOG, "")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    runners: list[DirectionRunner] = []

    def factory(workspace: Path, image: str) -> DirectionRunner:
        runner = DirectionRunner(workspace)
        runners.append(runner)
        return runner

    primary_llm = DirectionLLM()
    persisted_first: list = []
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "autonomous-direction-ws",
        fallback=MockFuzzEngine(), llm=primary_llm,
        runner_factory=factory,
        memo_cache=ResearchMemoCache(tmp_path / "research-memo.sqlite3"),
    )
    with bind_task_progress_recorder(persisted_first.append):
        result = _run(engine, project, {
            "time_budget_seconds": 600,
            # In the failing-smoke case, prove the gate also blocks an otherwise
            # eligible Longhaul plan, not only the autonomous pilot stage.
            "longhaul_threshold": 1 if smoke_exit_code else 10_000,
            "direction_probe_seconds": 1,
            "direction_probe_runs": 32,
            "research_turns": 1,
        }, time_budget_seconds=600)

    if smoke_exit_code:
        assert result.executed is False
        gate = result.metadata["stages"]["execution_gate"]
        assert gate["status"] == "blocked"
        assert gate["smoke"] != "smoke_ok"
        assert not any("direction_probe_exit" in command for command in runners[0].commands)
        assert not any("-max_total_time=" in command for command in runners[0].commands)
        assert not any("round_0" in command for command in runners[0].commands)
    else:
        assert "autonomous_direction" in result.metadata["stages"], (
            result.metadata["stages"].get("harness_validity"),
            sorted(result.metadata["stages"]),
        )
        assert result.metadata["stages"]["core_reasoning"]["status"] == "completed"
        selection = result.metadata["stages"]["autonomous_direction"]
        assert selection["selected_format"] == "xz"
        assert selection["selection_source"] == "configured_model"
        direction_call = next(
            item for item in result.evidence
            if item.data.get("stage") == "model_call"
            and item.data.get("purpose") == "direction_selection"
        )
        direction_call_record = json.loads(
            Path(direction_call.artifact_path).read_text(encoding="utf-8")
        )
        direction_context = next(
            item for item in result.evidence
            if item.data.get("stage") == "model_context_manifest"
            and item.data.get("context_manifest_id")
            == direction_call_record["context_manifest_id"]
        )
        direction_start = next(
            item for item in result.evidence
            if item.data.get("stage") == "model_call_started"
            and item.data.get("call_id") == direction_call_record["call_id"]
        )
        assert direction_context.data["stage_sequence"] < (
            direction_start.data["stage_sequence"]
        ) < direction_call.data["stage_sequence"]
        assert direction_start.data["input_sha256"] == direction_call_record[
            "input_sha256"
        ]
        assert direction_call_record["purpose"] == "direction_selection"
        assert direction_call_record["downstream_consumer"] == "select_direction"
        assert "prompt" not in direction_call_record
        assert "response" not in direction_call_record
        direction_consumed = next(
            item for item in result.evidence
            if item.data.get("stage") == "model_call_consumed"
            and direction_call_record["call_id"] in item.data.get("call_ids", [])
        )
        assert direction_consumed.data["consumer_status"] == "accepted"
        assert direction_consumed.evidence_id == (
            selection["model_call_consumption_evidence_id"]
        )
        assert selection["model_call_refs"][0]["call_id"] == (
            direction_call_record["call_id"]
        )
        assert selection["scope"] == ["rar5", "7z", "xz"]
        assert [row["format"] for row in selection["observations"]] == ["rar5", "7z", "xz"]
        assert [row["status"] for row in selection["observations"]] == [
            "crash_signal", "completed", "crash_signal",
        ]
        assert "ignored.zip" not in str(selection)
        assert selection["selected_seed_mount"]["container_path"].endswith("/xz/")
        staged_pilot_crashes = selection["pilot_crash_inputs_staged_for_replay"]
        assert {row["origin_format"] for row in staged_pilot_crashes} == {"rar5", "xz"}
        assert len(staged_pilot_crashes) == 2
        for row in staged_pilot_crashes:
            assert Path(row["seed_path"]).is_file()
        trace_path = Path(result.metadata["artifact_directory"]) / "workspace" / "decision_trace.json"
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        model_triage_step = next(
            step for step in trace["steps"]
            if step["action"] == "pre_execution_direction_triage"
        )
        assert model_triage_step["budget_snapshot"]["before"] > model_triage_step["budget_snapshot"]["after"]
        assert any(step["action"] == "select_research_direction" for step in trace["steps"])
        commands = runners[0].commands
        assert sum("direction_probe_exit" in command for command in commands) == 3
        pilot_results = [
            item for item in result.evidence
            if item.data.get("stage") == "direction_pilot_result"
        ]
        assert len(pilot_results) == 3
        assert {item.data["direction"] for item in pilot_results} == {
            "rar5", "7z", "xz",
        }
        from vulnagent.report.generator import _build_research_activity

        activity = _build_research_activity(
            result.evidence, report_task_id="t-closed",
        )
        pilot_operations = [
            item for item in activity["operations"]
            if item["requested_action"] == "direction_pilot"
        ]
        assert len(pilot_operations) == 3
        assert {item["state"] for item in pilot_operations} == {"observed"}
        assert {item["result_evidence_status"] for item in pilot_operations} == {
            "verified",
        }
        smoke_results = [
            item for item in result.evidence
            if item.data.get("stage") == "harness_smoke_result"
        ]
        assert len(smoke_results) == 1
        smoke_operation = next(
            item for item in activity["operations"]
            if item["requested_action"] == "harness_smoke"
        )
        assert smoke_operation["state"] == "observed"
        assert smoke_operation["result_evidence_status"] == "verified"
        assert any(
            "cp /workspace/corpus/bootstrap /workspace/smoke_corpus/bootstrap" in command
            and "/workspace/smoke_corpus -runs=1" in command
            for command in commands
        )
        assert any("/workspace/seed_corpus/by_format/xz/" in command for command in commands)

        # The next identical Task reuses the previously measured triage and
        # direction pilots. It still builds and fuzzes the current run, but it
        # does not invoke the same pilot commands or pay for another ranking.
        previous_primary_calls = len(primary_llm.prompts)
        second = _run(engine, project, {
            "time_budget_seconds": 600,
            "longhaul_threshold": 10_000,
            "direction_probe_seconds": 1,
            "direction_probe_runs": 32,
            "research_turns": 1,
        }, time_budget_seconds=600)
        assert second.metadata["stages"]["pre_execution_direction_triage"]["source"] == "validated_model_cache"
        assert len(primary_llm.prompts) == previous_primary_calls
        second_selection = second.metadata["stages"]["autonomous_direction"]
        assert all(
            second_selection["probe_memo"][direction]["status"] == "hit"
            for direction in ("rar5", "7z", "xz")
        )
        assert not any("direction_probe_exit" in command for command in runners[1].commands)

    assert result.metadata["stages"]["pre_execution_direction_triage"]["source"] == "configured_model"
    triage_roles = result.metadata["stages"]["pre_execution_direction_triage"]["model_roles"]
    assert triage_roles["routes"]["reasoning_summary"] == "deterministic_fact_projection"
    assert triage_roles["routes"]["structured_decision"] == "primary"
    assert triage_roles["local_fact_extractor"]["calls"] == 0
    observability = result.metadata["stages"]["pre_execution_direction_triage"][
        "model_observability"
    ]
    assert observability["status"] == "complete"
    assert len(observability["model_calls"]) == 1
    assert len(observability["context_manifests"]) == 1
    model_call_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") == "hypothesis_rank"
    )
    call_record = json.loads(
        Path(model_call_evidence.artifact_path).read_text(encoding="utf-8")
    )
    assert call_record["validation_status"] == "accepted"
    call_started_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "model_call_started"
        and item.data.get("purpose") == "hypothesis_rank"
    )
    assert call_started_evidence.data["call_id"] == call_record["call_id"]
    assert call_started_evidence.data["input_sha256"] == call_record[
        "input_sha256"
    ]
    assert call_started_evidence.data["context_manifest_id"] == call_record[
        "context_manifest_id"
    ]
    assert call_record["provider_response_received"] is True
    assert call_record["content_is_final"] is True
    # The fake provider intentionally exposes no token-usage telemetry. Preserve
    # that as unknown instead of fabricating a zero/available usage record.
    assert call_record["usage_status"] == "unknown"
    assert call_record["usage"]["prompt_tokens"] is None
    assert call_record["usage"]["total_tokens"] is None
    assert call_record["context_manifest_id"] == observability[
        "context_manifests"
    ][0]["context_manifest_id"]
    context_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "model_context_manifest"
        and item.data.get("purpose") == "hypothesis_rank"
    )
    context_manifest = json.loads(
        Path(context_evidence.artifact_path).read_text(encoding="utf-8")
    )
    assert context_manifest["schema"] == "pre_execution_direction_triage_context/1"
    assert context_manifest["source_snapshot_id"]
    assert context_manifest["prompt_sha256"] == call_record["input_sha256"]
    assert context_manifest["source_excerpt_text_persisted"] is False
    assert "source_excerpt" not in context_manifest
    source_context_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "model_context_sources"
        and item.data.get("purpose") == "hypothesis_rank"
    )
    source_context = source_context_evidence.data
    assert source_context["source_snapshot_id"] == context_manifest[
        "source_snapshot_id"
    ]
    assert source_context_evidence.evidence_id in context_manifest[
        "source_context_evidence_refs"
    ]
    assert "source_excerpt" not in source_context
    assert "prompt" not in source_context
    assert sum('"ranked_directions"' in prompt for prompt in primary_llm.prompts) == 1
    assert not any("请基于给出的源码索引事实" in prompt for prompt in primary_llm.prompts)


@pytest.mark.parametrize(
    "failure_point", ["context_manifest", "call_start_evidence"],
)
def test_direction_triage_context_persistence_failure_blocks_provider_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_point: str,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    project = tmp_path / "libarchive"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "testdata").mkdir()
    (project / "include" / "archive.h").write_text(
        "#include <stddef.h>\n"
        "struct archive; struct archive_entry;\n"
        "struct archive *archive_read_new(void);\n"
        "int archive_read_free(struct archive *);\n"
        "int archive_read_support_filter_none(struct archive *);\n"
        "int archive_read_support_filter_xz(struct archive *);\n"
        "int archive_read_support_format_rar5(struct archive *);\n"
        "int archive_read_support_format_7zip(struct archive *);\n"
        "int archive_read_support_format_raw(struct archive *);\n"
        "int archive_read_open_memory(struct archive *, const void *, size_t);\n"
        "long archive_read_data(struct archive *, void *, size_t);\n"
        "int archive_read_next_header(struct archive *, struct archive_entry **);\n",
        encoding="utf-8",
    )
    (project / "include" / "archive_entry.h").write_text(
        "struct archive_entry;\n", encoding="utf-8",
    )
    for filename, body in (
        ("archive_read_support_format_rar5.c", "rar5_entry"),
        ("archive_read_support_format_7zip.c", "sevenzip_entry"),
        ("archive_read_support_filter_xz.c", "xz_entry"),
    ):
        (project / "src" / filename).write_text(
            f"int {body}(void) {{ return 0; }}\n", encoding="utf-8",
        )
    (project / "src" / "archive.c").write_text(
        "int archive_fixture(void) { return 0; }\n", encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text(
        "project(libarchive C)\n", encoding="utf-8",
    )
    (project / "testdata" / "rar5.rar").write_bytes(b"Rar!\x1a\x07\x01\x00")
    (project / "testdata" / "seven.7z").write_bytes(b"7z\xbc\xaf\x27\x1c")
    (project / "testdata" / "filter.xz").write_bytes(b"\xfd7zXZ\x00")

    class CountingLLM(FakeLLM):
        def __init__(self) -> None:
            super().__init__()
            self.prompts: list[str] = []

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            self.prompts.append(prompt)
            return await super().generate(prompt, **kwargs)

    def fail_context_write(*_args: Any, **_kwargs: Any) -> dict[str, str]:
        raise OSError("synthetic context persistence failure")

    if failure_point == "context_manifest":
        monkeypatch.setattr(
            discovery_module.ModelCallRecorder, "write_context_manifest",
            fail_context_write,
        )
    else:
        persist_task_progress = discovery_module.persist_task_progress

        def fail_call_start_evidence(item: Any) -> None:
            if item.data.get("stage") == "model_call_started":
                raise OSError("synthetic call-start Evidence failure")
            persist_task_progress(item)

        monkeypatch.setattr(
            discovery_module, "persist_task_progress", fail_call_start_evidence,
        )
    primary_llm = CountingLLM()
    runners: list[FakeRunner] = []

    def factory(workspace: Path, _image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    result = _run(
        AutomationDiscoveryEngine(
            workspace_root=tmp_path / "context-write-failure-ws",
            fallback=MockFuzzEngine(), llm=primary_llm, runner_factory=factory,
        ),
        project,
        {
            "core_reasoning_required": True,
            "required_model_provider": "deepseek",
            "generate_harness": False,
        },
    )

    triage = result.metadata["stages"]["pre_execution_direction_triage"]
    assert triage["source"] == "deterministic_fallback"
    assert triage["model_observability"]["status"] == "incomplete"
    assert primary_llm.prompts == []
    assert runners == []
    call_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") == "hypothesis_rank"
    )
    call_record = json.loads(
        Path(call_evidence.artifact_path).read_text(encoding="utf-8")
    )
    assert call_record["status"] == "not_requested"
    assert call_record["error_category"] == (
        "context_manifest_unavailable"
        if failure_point == "context_manifest"
        else "call_start_evidence_unavailable"
    )
    assert call_record["provider_response_received"] is False
    assert triage["model_observability"]["persistence_errors"]
    assert not any(
        item.data.get("stage") == "model_call_started"
        for item in result.evidence
    )


def test_required_core_reasoning_blocks_dynamic_work_when_model_output_is_invalid(
    tmp_path: Path,
) -> None:
    project = tmp_path / "libarchive"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "testdata").mkdir()
    (project / "include" / "archive.h").write_text(
        "#include <stddef.h>\n"
        "struct archive; struct archive_entry;\n"
        "struct archive *archive_read_new(void);\n"
        "int archive_read_free(struct archive *);\n"
        "int archive_read_support_filter_none(struct archive *);\n"
        "int archive_read_support_format_raw(struct archive *);\n"
        "int archive_read_support_format_rar5(struct archive *);\n"
        "int archive_read_support_format_7zip(struct archive *);\n"
        "int archive_read_support_filter_xz(struct archive *);\n"
        "int archive_read_open_memory(struct archive *, const void *, size_t);\n"
        "int archive_read_next_header(struct archive *, struct archive_entry **);\n"
        "long archive_read_data(struct archive *, void *, size_t);\n",
        encoding="utf-8",
    )
    (project / "src" / "archive_read_support_format_rar5.c").write_text(
        "int rar5_module(void) { return 0; }\n", encoding="utf-8",
    )
    (project / "src" / "archive_read_support_format_7zip.c").write_text(
        "int sevenzip_module(void) { return 0; }\n", encoding="utf-8",
    )
    (project / "src" / "archive_read_support_filter_xz.c").write_text(
        "int xz_module(void) { return 0; }\n", encoding="utf-8",
    )
    (project / "include" / "archive_entry.h").write_text(
        "struct archive_entry;\n", encoding="utf-8",
    )
    (project / "src" / "archive.c").write_text(
        "int archive_fixture(void) { return 0; }\n", encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text("project(libarchive C)\n", encoding="utf-8")
    (project / "testdata" / "rar5.rar").write_bytes(b"Rar!\x1a\x07\x01\x00sample")
    (project / "testdata" / "seven.7z").write_bytes(b"7z\xbc\xaf\x27\x1csample")
    (project / "testdata" / "filter.xz").write_bytes(b"\xfd7zXZ\x00sample")
    (project / "testdata" / "ignored.zip").write_bytes(b"PK\x03\x04sample")

    runners: list[FakeRunner] = []

    def factory(workspace: Path, image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    result = _run(
        AutomationDiscoveryEngine(
            workspace_root=tmp_path / "required-core-ws",
            fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=factory,
        ),
        project,
        {"core_reasoning_required": True, "required_model_provider": "deepseek"},
    )

    assert result.metadata["failed"] is True
    assert result.metadata["stages"]["core_reasoning_gate"]["status"] == "blocked"
    assert result.metadata["stages"]["core_reasoning"]["status"] == "degraded"
    assert runners == []


def test_prepare_only_identity_records_triage_but_not_deterministic_harness_as_model(
    tmp_path: Path,
) -> None:
    project = tmp_path / "libarchive"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "testdata").mkdir()
    (project / "include" / "archive.h").write_text(
        "#include <stddef.h>\n"
        "struct archive; struct archive_entry;\n"
        "struct archive *archive_read_new(void);\n"
        "int archive_read_free(struct archive *);\n"
        "int archive_read_support_filter_none(struct archive *);\n"
        "int archive_read_support_filter_xz(struct archive *);\n"
        "int archive_read_support_format_rar5(struct archive *);\n"
        "int archive_read_support_format_7zip(struct archive *);\n"
        "int archive_read_support_format_raw(struct archive *);\n"
        "int archive_read_open_memory(struct archive *, const void *, size_t);\n"
        "int archive_read_next_header(struct archive *, struct archive_entry **);\n"
        "long archive_read_data(struct archive *, void *, size_t);\n",
        encoding="utf-8",
    )
    (project / "include" / "archive_entry.h").write_text(
        "struct archive_entry;\n", encoding="utf-8")
    (project / "src" / "archive.c").write_text(
        "int archive_fixture(void) { return 0; }\n", encoding="utf-8")
    (project / "CMakeLists.txt").write_text(
        "project(libarchive C)\n", encoding="utf-8")
    (project / "testdata" / "rar5.rar").write_bytes(b"Rar!\x1a\x07\x01\x00sample")
    (project / "testdata" / "seven.7z").write_bytes(b"7z\xbc\xaf\x27\x1csample")
    (project / "testdata" / "filter.xz").write_bytes(b"\xfd7zXZ\x00sample")

    class DirectionLLM(FakeLLM):
        async def generate(self, prompt: str, **kwargs: Any) -> str:
            if "请基于给出的源码索引事实" in prompt:
                return "根据入口与样本事实，对 RAR5、7z、xz 做有界排序。"
            if '"ranked_directions"' in prompt:
                return json.dumps({
                    "ranked_directions": [
                        {"direction": direction, "rationale": "索引事实支持该方向。",
                         "evidence_callsite_ids": []}
                        for direction in ("7z", "rar5", "xz")
                    ],
                })
            return await super().generate(prompt, **kwargs)

    def unexpected_runner(*_args, **_kwargs):
        pytest.fail("prepare-only discovery must not create a runner")

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "prepare-only-ws",
        fallback=MockFuzzEngine(), llm=DirectionLLM(),
        runner_factory=unexpected_runner,
    )
    result = _run(engine, project, {"execute": False, "core_reasoning_required": True})

    assert result.executed is False
    assert result.metadata["stages"]["pre_execution_direction_triage"]["source"] == "configured_model"
    assert result.metadata["stages"]["harness"]["generator"] == "lifecycle:libarchive-focused"
    assert result.metadata["stages"]["harness"]["model_call_count"] == 0
    identity_path = Path(result.metadata["artifact_directory"]) / "run_identity.json"
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    assert identity["model_generation_enabled"] is True
    assert identity["model_template"] == "pre_execution_direction_triage/1"
    assert "harness_generation" not in identity["model_params"]


def _run(engine: AutomationDiscoveryEngine, target: Path,
         extra_metadata: dict | None = None, *, time_budget_seconds: int = 600):
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True,
                "rounds": [10], "image": "research-base:m1",
                "time_budget_seconds": time_budget_seconds}
    if extra_metadata:
        metadata.update(extra_metadata)
    request = FuzzRequest(
        task_id="t-closed", target_id="libx",
        target_path=str(target), authorized=True, time_budget_seconds=time_budget_seconds,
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


def test_formal_discovery_applies_and_records_explicit_research_seed(
    tmp_path: Path,
) -> None:
    runners: list[FakeRunner] = []

    def runner_factory(workspace: Path, _image: str) -> FakeRunner:
        runner = FakeRunner(workspace, crashes_per_round={0: []})
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "seeded-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=runner_factory,
    )
    result = _run(
        engine,
        _make_target(tmp_path),
        {"research_random_seed": 12345, "longhaul_threshold": 10_000},
        time_budget_seconds=600,
    )

    assert not result.metadata.get("failed"), result.metadata.get("reason")
    assert runners
    fuzz_commands = [
        command for command in runners[0].commands
        if "-max_total_time=" in command
    ]
    assert fuzz_commands
    assert all("-seed=12345" in command for command in fuzz_commands)
    identity = json.loads(
        (Path(result.metadata["artifact_directory"]) / "run_identity.json")
        .read_text(encoding="utf-8")
    )
    assert identity["research_random_seed"] == 12345


@pytest.mark.parametrize("seed", [-1, 0x80000000, True, "12345"])
def test_formal_discovery_rejects_invalid_research_seed_before_runner_io(
    tmp_path: Path, seed: object,
) -> None:
    runners: list[FakeRunner] = []

    def runner_factory(workspace: Path, _image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "invalid-seed-ws",
        fallback=MockFuzzEngine(), runner_factory=runner_factory,
    )
    result = _run(
        engine, _make_target(tmp_path), {"research_random_seed": seed},
    )

    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == "research_random_seed_invalid"
    assert runners == []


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
    repair_call = next(
        item for item in res.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") == "harness_repair"
    )
    repair_record = json.loads(
        Path(repair_call.artifact_path).read_text(encoding="utf-8")
    )
    assert repair_record["status"] == "response_returned"
    assert repair_record["downstream_consumer"] == "repair_harness_once"
    assert any(
        item.data.get("stage") == "model_call_consumed"
        and repair_record["call_id"] in item.data.get("call_ids", [])
        and item.data["consumer_status"] == "accepted"
        for item in res.evidence
    )


def test_longhaul_failure_fallback_emits_distinct_stage_evidence_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    def fail_longhaul(self, **kwargs):
        raise RuntimeError("synthetic chunk failure")

    monkeypatch.setattr(
        discovery_module.LonghaulCampaign, "run_campaign", fail_longhaul)
    engine = _engine(tmp_path, FakeLLM(), runner_kwargs={"crashes_per_round": {0: []}})
    result = _run(
        engine, _make_target(tmp_path),
        {"longhaul_threshold": 1, "chunk_seconds": 10},
        time_budget_seconds=3600,
    )

    longhaul_events = [
        item for item in result.evidence
        if item.data.get("stage") == "longhaul"
    ]
    assert [item.data["status"] for item in longhaul_events] == ["planned", "failed"]
    assert len({item.evidence_id for item in longhaul_events}) == 2
    assert [item.data["stage_event_index"] for item in longhaul_events] == [1, 2]


def test_longhaul_unknown_chunk_outcome_does_not_start_fallback_episode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    calls: list[str] = []

    def fail_after_start(self, chunk, **kwargs):
        self.runner.run_shell("synthetic-chunk-side-effect", timeout_s=1)
        calls.append("runner-called")
        raise RuntimeError("synthetic uncertain chunk outcome")

    monkeypatch.setattr(
        discovery_module.LonghaulCampaign, "execute_chunk", fail_after_start,
    )
    persisted: list = []
    engine = _engine(tmp_path, FakeLLM())
    with bind_task_progress_recorder(persisted.append):
        result = _run(
            engine, _make_target(tmp_path),
            {"longhaul_threshold": 1, "chunk_seconds": 120},
            time_budget_seconds=600,
        )

    assert result.metadata["failed"] is True
    assert calls == ["runner-called"]
    assert any(
        event.data.get("stage") == "research_turn_action_failed"
        and event.data.get("requested_action") == "longhaul_chunk"
        for event in persisted
    )
    assert any(
        event.data.get("stage") == "longhaul"
        and event.data.get("execution_outcome") == "unknown_or_partial"
        for event in persisted
    )
    assert not any(
        event.data.get("requested_action") == "initial_episode"
        for event in persisted
    )


def test_longhaul_keeps_completed_crash_candidate_when_later_chunk_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    class FirstChunkCrashes(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
            if match and int(match.group(1)) == 0:
                (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
                (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
                (self.ws / "rounds" / "chunk_0.log").write_text(
                    CRASH_LOG, encoding="utf-8",
                )
                (self.ws / "crashes" / "crash-0").write_bytes(b"\x00\x29\x16")
                self.visible_crashes.add("crash-0")
                self.commands.append(inner_cmd)
                return ExecResult(0, "chunk_0_exit=0\n", "")
            return super().run_shell(inner_cmd, timeout_s)

    original_execute = discovery_module.LonghaulCampaign.execute_chunk
    second_chunk_calls: list[int] = []

    def fail_second_chunk(self, chunk, **kwargs):
        if chunk.index == 1:
            self.runner.run_shell("synthetic-second-chunk-side-effect", timeout_s=1)
            second_chunk_calls.append(chunk.index)
            raise RuntimeError("second chunk outcome unknown")
        return original_execute(self, chunk, **kwargs)

    monkeypatch.setattr(
        discovery_module.LonghaulCampaign, "execute_chunk", fail_second_chunk,
    )
    persisted: list = []
    runners: list[FirstChunkCrashes] = []

    def runner_factory(workspace: Path, _image: str) -> FirstChunkCrashes:
        runner = FirstChunkCrashes(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        llm=FakeLLM(), runner_factory=runner_factory,
    )
    with bind_task_progress_recorder(persisted.append):
        result = _run(
            engine, _make_target(tmp_path),
            {"longhaul_threshold": 1, "chunk_seconds": 120},
            time_budget_seconds=600,
        )

    assert second_chunk_calls == [1]
    assert result.metadata["failed"] is True
    assert result.crashes >= 1
    assert any(
        item.data.get("stage") == "longhaul_chunk"
        and item.data.get("chunk_index") == 0
        for item in result.evidence
    )
    assert any(
        item.data.get("stage") == "input-0"
        for item in result.evidence
    )
    assert result.metadata["stages"]["longhaul"]["execution_outcome"] == "unknown_or_partial"
    assert not any(
        "-minimize_crash=1" in command
        for runner in runners for command in runner.commands
    )
    with pytest.raises(ValueError, match="completed boundary|unknown_action"):
        engine.restore_completed_longhaul_partial_result(
            task_id="t-closed",
            target_id="libx",
            run_id=result.metadata["run_id"],
            discovery_evidence=[
                item for item in result.evidence
                if item.source == "research.discovery"
                and item.data.get("run_id") == result.metadata["run_id"]
            ],
        )


def test_completed_longhaul_boundary_restores_sealed_partial_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    class FirstChunkCrashes(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
            if match and int(match.group(1)) == 0:
                (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
                (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
                (self.ws / "rounds" / "chunk_0.log").write_text(
                    CRASH_LOG, encoding="utf-8",
                )
                (self.ws / "crashes" / "crash-0").write_bytes(b"\x00\x29\x16")
                self.visible_crashes.add("crash-0")
                self.commands.append(inner_cmd)
                return ExecResult(0, "chunk_0_exit=77\n", "")
            return super().run_shell(inner_cmd, timeout_s)

    original_run_campaign = discovery_module.LonghaulCampaign.run_campaign

    def run_one_completed_chunk(self, **kwargs):
        kwargs["chunks"] = kwargs["chunks"][:1]
        return original_run_campaign(self, **kwargs)

    monkeypatch.setattr(
        discovery_module.LonghaulCampaign, "run_campaign", run_one_completed_chunk,
    )
    runners: list[FirstChunkCrashes] = []

    def runner_factory(workspace: Path, _image: str) -> FirstChunkCrashes:
        runner = FirstChunkCrashes(workspace)
        runners.append(runner)
        return runner

    workspace_root = tmp_path / "partial-recovery-ws"
    engine = AutomationDiscoveryEngine(
        workspace_root=workspace_root,
        fallback=MockFuzzEngine(),
        llm=FakeLLM(),
        runner_factory=runner_factory,
    )
    result = _run(
        engine,
        _make_target(tmp_path),
        {"longhaul_threshold": 1, "chunk_seconds": 120},
        time_budget_seconds=600,
    )
    run_id = result.metadata["run_id"]
    discovery_evidence = [
        item for item in result.evidence
        if item.source == "research.discovery"
        and item.data.get("run_id") == run_id
    ]
    source_identity = next(
        item for item in discovery_evidence
        if item.data.get("stage") == "source_tree_identity"
    )
    assert source_identity.data["status"] == "available"
    assert re.fullmatch(
        r"[0-9a-f]{64}", source_identity.data["source_tree_sha256"],
    )
    runner_commands_before_restore = list(runners[0].commands)
    chunk_item = next(
        item for item in discovery_evidence
        if item.data.get("stage") == "longhaul_chunk"
        and item.data.get("episode_id")
    )
    episode_manifest = Path(
        chunk_item.data["artifact_file_refs"][0]["path"]
    )
    episode_dir = episode_manifest.parent
    sibling_identity = next(episode_dir.glob(".identity-*"))
    # Older runs wrote this auxiliary CrashIdentity under the crash-input tree
    # after the complete EpisodeRecord inventory had been sealed. Restoration
    # accepts only this typed, input-hash-bound legacy layout.
    legacy_identity = episode_dir / "crashes" / sibling_identity.name
    shutil.copytree(sibling_identity, legacy_identity)

    restored = engine.restore_completed_longhaul_partial_result(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        discovery_evidence=discovery_evidence,
    )

    # Durable repository reads may return Evidence in a different row order.
    # Recovery must use the shared stage_sequence before validating checkpoint
    # receipts and selecting the budget snapshot for independent Verification.
    restored_reordered = engine.restore_completed_longhaul_partial_result(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        discovery_evidence=list(reversed(discovery_evidence)),
    )
    latest_snapshot_item = max(
        (
            item for item in discovery_evidence
            if isinstance(item.data.get("task_budget_snapshot"), dict)
        ),
        key=lambda item: item.data["stage_sequence"],
    )
    latest_snapshot = latest_snapshot_item.data["task_budget_snapshot"]
    assert restored_reordered.metadata["verification_budget_recovery"][
        "available_at_snapshot_ms"
    ] == int(float(latest_snapshot["available"]) * 1000)
    assert restored_reordered.metadata["verification_reserve_ms"] > 0
    assert restored_reordered.crashes == restored.crashes
    assert restored_reordered.metadata["crash_candidates"] == (
        restored.metadata["crash_candidates"]
    )

    malformed_sequence = [
        item.model_copy(deep=True) for item in discovery_evidence
    ]
    malformed_sequence[-1].data["stage_sequence"] = (
        malformed_sequence[0].data["stage_sequence"]
    )
    with pytest.raises(ValueError, match="Discovery sequence is invalid: duplicate"):
        engine.restore_completed_longhaul_partial_result(
            task_id="t-closed",
            target_id="libx",
            run_id=run_id,
            discovery_evidence=malformed_sequence,
        )

    assert restored.metadata["failed"] is True
    assert restored.metadata["reason"] == (
        "process_interrupted_after_completed_longhaul_chunk"
    )
    assert restored.metadata["partial_recovery"]["runner_reexecuted"] is False
    assert restored.metadata["partial_recovery"]["target_reexecuted"] is False
    assert restored.crashes == 1
    assert len(restored.metadata["crash_candidates"]) == 1
    candidate = restored.metadata["crash_candidates"][0]
    evidence_by_id = {item.evidence_id: item for item in restored.evidence}
    assert all(evidence_id in evidence_by_id for evidence_id in candidate["evidence_ids"])
    assert {
        evidence_by_id[evidence_id].evidence_type
        for evidence_id in candidate["evidence_ids"]
    } == {EvidenceType.FUZZ_INPUT, EvidenceType.CRASH_LOG}
    assert runners[0].commands == runner_commands_before_restore

    # Source identity is anchored in Task Evidence and rechecked against the
    # ingested tree. Editing the copied source after interruption must not
    # authorize even read-only crash-candidate reconstruction.
    src_root = workspace_root / run_id / "workspace" / "src"
    source_file = next(path for path in sorted(src_root.rglob("*")) if path.is_file())
    original_source = source_file.read_bytes()
    source_file.write_bytes(original_source + b"\nresume identity tamper\n")
    with pytest.raises(ValueError, match="source tree changed"):
        engine.restore_completed_longhaul_partial_result(
            task_id="t-closed",
            target_id="libx",
            run_id=run_id,
            discovery_evidence=discovery_evidence,
        )
    source_file.write_bytes(original_source)
    engine.restore_completed_longhaul_partial_result(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        discovery_evidence=discovery_evidence,
    )

    identity_manifest_path = legacy_identity / "crash_manifest.json"
    original_identity_manifest = identity_manifest_path.read_bytes()
    manifest_payload = json.loads(original_identity_manifest)
    manifest_payload["input"]["sha256"] = "0" * 64
    identity_manifest_path.write_text(json.dumps(manifest_payload), encoding="utf-8")
    with pytest.raises(ValueError, match="inventory_invalid"):
        engine.restore_completed_longhaul_partial_result(
            task_id="t-closed",
            target_id="libx",
            run_id=run_id,
            discovery_evidence=discovery_evidence,
        )
    identity_manifest_path.write_bytes(original_identity_manifest)

    log_evidence = evidence_by_id[candidate["evidence_ids"][1]]
    Path(log_evidence.artifact_path).write_text("tampered\n", encoding="utf-8")
    with pytest.raises(ValueError, match="log_artifact_mismatch|crash log digest mismatch"):
        engine.restore_completed_longhaul_partial_result(
            task_id="t-closed",
            target_id="libx",
            run_id=run_id,
            discovery_evidence=discovery_evidence,
        )


def test_formal_discovery_resumes_only_uncompleted_longhaul_chunks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import datetime, timedelta, timezone

    from vulnagent.automation import discovery as discovery_module
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    monkeypatch.setattr(
        discovery_module,
        "collect_image_digest",
        lambda _image: "sha256:" + "a" * 64,
    )
    original_run_campaign = discovery_module.LonghaulCampaign.run_campaign

    class SimulatedProcessExit(BaseException):
        pass

    def exit_after_one_completed_chunk(self, **kwargs):
        assert kwargs.get("resume") is False
        kwargs["chunks"] = kwargs["chunks"][:1]
        original_run_campaign(self, **kwargs)
        raise SimulatedProcessExit()

    monkeypatch.setattr(
        discovery_module.LonghaulCampaign,
        "run_campaign",
        exit_after_one_completed_chunk,
    )
    run_id = "c" * 20
    started = datetime.now(timezone.utc).replace(microsecond=0)
    task_execution = {
        "schema": "task-execution/2",
        "task_id": "t-closed",
        "run_id": run_id,
        "budget_source": "test_fixture",
        "requested_budget_seconds": 600,
        "started_at": started.isoformat(),
        "deadline_at": (started + timedelta(seconds=600)).isoformat(),
    }
    persisted: list = []
    class ResumeRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            result = super().run_shell(inner_cmd, timeout_s)
            if inner_cmd.startswith("find /workspace/corpus -type f -print0"):
                return ExecResult(0, "b" * 64 + "\n", "")
            if inner_cmd == "sh /workspace/harness/build.sh" and result.returncode == 0:
                binary = self.ws / "build" / "libx_fuzzer"
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_bytes(b"synthetic resumable fuzz binary\n")
            return result

    runners: list[ResumeRunner] = []

    def runner_factory(workspace: Path, _image: str) -> ResumeRunner:
        runner = ResumeRunner(workspace, crashes_per_round={0: []})
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws",
        fallback=MockFuzzEngine(),
        llm=FakeLLM(),
        runner_factory=runner_factory,
    )
    target = _make_target(tmp_path)
    try:
        with bind_task_progress_recorder(persisted.append):
            _run(
                engine,
                target,
                {
                    "task_run_id": run_id,
                    "task_execution": task_execution,
                    "fuzz_authorized": True,
                    "longhaul_threshold": 1,
                    "chunk_seconds": 120,
                },
                time_budget_seconds=600,
            )
    except SimulatedProcessExit:
        pass
    else:
        pytest.fail("the synthetic process interruption did not occur")

    prior = [
        item for item in persisted
        if item.source == "research.discovery"
        and item.data.get("run_id") == run_id
    ]
    assert [
        item.data["chunk_index"] for item in prior
        if item.data.get("stage") == "longhaul_chunk"
    ] == [0]
    assert prior
    assert engine.can_safely_resume_completed_longhaul_campaign(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        image="research-base:m1",
        task_execution=task_execution,
        discovery_evidence=prior,
    )
    source_file = next(
        path for path in sorted(
            (engine.workspace_root / run_id / "workspace" / "src").rglob("*"),
        ) if path.is_file()
    )
    original_source = source_file.read_bytes()
    source_file.write_bytes(original_source + b"\nsource identity drift\n")
    assert not engine.can_safely_resume_completed_longhaul_campaign(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        image="research-base:m1",
        task_execution=task_execution,
        discovery_evidence=prior,
    )
    source_file.write_bytes(original_source)
    tampered_budget = [item.model_copy(deep=True) for item in prior]
    budget_item = next(
        item for item in reversed(tampered_budget)
        if isinstance(item.data.get("task_budget_snapshot"), dict)
    )
    budget_item.data["task_budget_snapshot"]["available"] += 1.0
    assert not engine.can_safely_resume_completed_longhaul_campaign(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        image="research-base:m1",
        task_execution=task_execution,
        discovery_evidence=tampered_budget,
    )

    original_factory = engine.runner_factory

    class DriftedRunner(ResumeRunner):
        def checkpoint_identity(self) -> dict[str, object]:
            return {
                "adapter": "closed-loop-fake-runner/1",
                "workspace": str(self.ws.resolve()),
                "image": "changed-synthetic-test-image",
            }

    engine.runner_factory = lambda workspace, _image: DriftedRunner(workspace)
    assert not engine.can_safely_resume_completed_longhaul_campaign(
        task_id="t-closed",
        target_id="libx",
        run_id=run_id,
        image="research-base:m1",
        task_execution=task_execution,
        discovery_evidence=prior,
    )
    engine.runner_factory = original_factory

    monkeypatch.setattr(
        discovery_module.LonghaulCampaign,
        "run_campaign",
        original_run_campaign,
    )
    resumed_progress: list = []
    with bind_task_progress_recorder(resumed_progress.append):
        resumed = _run(
            engine,
            target,
            {
                "task_run_id": run_id,
                "task_execution": task_execution,
                "fuzz_authorized": True,
                "longhaul_threshold": 1,
                "chunk_seconds": 120,
                "_resume_longhaul_campaign": True,
                "_longhaul_resume_evidence": prior,
            },
            time_budget_seconds=600,
        )

    assert resumed.metadata["campaign_resume"]["status"] == "completed", (
        resumed.metadata.get("reason"),
        resumed.metadata.get("campaign_resume", {}).get("failure_detail"),
        resumed.metadata.get("stages"),
    )
    assert resumed.metadata["campaign_resume"]["prior_completed_chunk_count"] == 1
    assert resumed.metadata["campaign_resume"]["prior_chunks_reexecuted"] is False
    resumed_chunks = [
        item.data["chunk_index"] for item in resumed_progress
        if item.data.get("stage") == "longhaul_chunk"
    ]
    assert resumed_chunks
    assert 0 not in resumed_chunks
    assert resumed_chunks == list(range(1, max(resumed_chunks) + 1))
    resumed_commands = runners[-1].commands
    assert any("chunk_1.log" in command for command in resumed_commands)
    assert not any("chunk_0.log" in command for command in resumed_commands)


def test_discovery_persists_deferred_longhaul_chunk_without_running_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    # Force the formal campaign through its budget-deferred branch after
    # preparation, without invoking the Longhaul chunk Runner.
    monkeypatch.setattr(
        discovery_module.LonghaulCampaign,
        "_runner_available_seconds",
        lambda self: 0.0,
    )
    persisted: list = []
    runners: list[FakeRunner] = []

    def runner_factory(workspace: Path, _image: str) -> FakeRunner:
        runner = FakeRunner(workspace, crashes_per_round={0: []})
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws",
        fallback=MockFuzzEngine(),
        llm=FakeLLM(),
        runner_factory=runner_factory,
    )
    with bind_task_progress_recorder(persisted.append):
        result = _run(
            engine,
            _make_target(tmp_path),
            {"longhaul_threshold": 1, "chunk_seconds": 120},
            time_budget_seconds=600,
        )

    deferred = [
        evidence for evidence in persisted
        if evidence.data.get("stage") == "longhaul_chunk_deferred"
    ]
    assert len(deferred) == 1
    assert deferred[0].task_id == "t-closed"
    assert deferred[0].data["execution_state"] == "deferred_before_action"
    assert deferred[0].data["status"] == "deferred_by_budget"
    assert deferred[0].data["episode_id"]
    assert not any(
        evidence.data.get("stage") == "longhaul_chunk"
        for evidence in persisted
    )
    assert not any(
        "> /workspace/rounds/chunk_" in command
        for runner in runners
        for command in runner.commands
    )
    assert any(
        evidence.data.get("stage") == "longhaul_chunk_deferred"
        for evidence in result.evidence
    )
    assert result.metadata["stages"]["turn_decision"]["stopped_reason"] == "budget_exhausted"
    assert not any(
        item.data.get("stage") == "research_turn_action_started"
        and item.data.get("requested_action") in {
            "fuzz", "probe_seed", "targeted_probe", "collect_coverage",
            "improve_harness",
        }
        for item in persisted
    )


def test_longhaul_chunk_observation_is_persisted_before_next_chunk(
    tmp_path: Path,
) -> None:
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    persisted: list = []
    commands_seen: list[str] = []

    class ProgressCheckingRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            commands_seen.append(inner_cmd)
            match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
            if match:
                chunk_index = int(match.group(1))
                assert any(
                    evidence.data.get("stage") == "research_turn_action_started"
                    and evidence.data.get("round_no") == chunk_index
                    for evidence in persisted
                ), "action-start Evidence must be durable before the Runner call"
                assert any(
                    evidence.data.get("stage") == "longhaul_checkpoint"
                    and evidence.data.get("state") == "action_in_progress"
                    and evidence.data.get("in_progress_chunk_index") == chunk_index
                    for evidence in persisted
                ), "the in-progress checkpoint receipt must precede Runner I/O"
                from vulnagent.utils.research_operation import record_runner_invocation

                command_sha256 = hashlib.sha256(inner_cmd.encode()).hexdigest()
                record_runner_invocation(
                    runner="closed-loop-test-runner",
                    image="synthetic-test-image",
                    container_name=f"test-chunk-{chunk_index}",
                    timeout_seconds=float(timeout_s),
                    inner_command_sha256=command_sha256,
                    runner_argv_sha256=hashlib.sha256(b"synthetic runner argv").hexdigest(),
                )
                if chunk_index > 0:
                    assert any(
                        evidence.data.get("stage") == "longhaul_chunk"
                        and evidence.data.get("chunk_index") == chunk_index - 1
                        for evidence in persisted
                    ), "the previous chunk must be durably reported before this one starts"
            return super().run_shell(inner_cmd, timeout_s)

    engine = _engine(tmp_path, FakeLLM(), runner_cls=ProgressCheckingRunner)
    with bind_task_progress_recorder(persisted.append):
        result = _run(
            engine,
            _make_target(tmp_path),
            {
                "longhaul_threshold": 1,
                "chunk_seconds": 120,
                "research_random_seed": 1234,
            },
            time_budget_seconds=600,
        )

    chunk_evidence = [
        evidence for evidence in result.evidence
        if evidence.data.get("stage") == "longhaul_chunk"
    ]
    checkpoint_evidence = [
        evidence for evidence in result.evidence
        if evidence.data.get("stage") == "longhaul_checkpoint"
    ]
    campaign_seed = result.metadata["stages"]["longhaul"]["random_seed"]
    assert campaign_seed == 1234
    assert chunk_evidence
    assert checkpoint_evidence
    assert all(item.data["schema"] == "longhaul-checkpoint-receipt/1"
               for item in checkpoint_evidence)
    assert all(item.data["checkpoint_sha256"]
               for item in checkpoint_evidence)
    assert [e.data["chunk_index"] for e in chunk_evidence] == sorted(
        e.data["chunk_index"] for e in chunk_evidence
    )
    assert {e.evidence_id for e in chunk_evidence} == {
        e.evidence_id for e in persisted
        if e.data.get("stage") == "longhaul_chunk"
    }
    for evidence in chunk_evidence:
        assert evidence.task_id == "t-closed"
        assert evidence.data["run_id"] == evidence.data["provenance"]["run_id"]
        assert evidence.data["status"] in {
            "clean", "target_crash", "timeout", "signal_exit", "no_log", "failed",
        }
        assert evidence.data["random_seed"] == (
            (campaign_seed + evidence.data["chunk_index"]) & 0x7FFFFFFF
        )
        if evidence.artifact_path:
            artifact = Path(evidence.artifact_path)
            assert artifact.is_file()
            assert evidence.data["artifact_sha256"] == hashlib.sha256(
                artifact.read_bytes()
            ).hexdigest()
        assert evidence.data["operation_id"]
        assert evidence.data["decision_evidence_id"]
        related = evidence.data["artifact_file_refs"]
        assert len(related) == 1
        assert related[0]["role"] == "episode_record"
        manifest_path = Path(related[0]["path"])
        manifest_bytes = manifest_path.read_bytes()
        assert hashlib.sha256(manifest_bytes).hexdigest() == related[0]["sha256"]
        manifest = json.loads(manifest_bytes)
        assert manifest["schema"] == "discovery-episode-record/1"
        assert manifest["task_id"] == "t-closed"
        assert manifest["run_id"] == evidence.data["run_id"]
        assert manifest["target_id"] == evidence.data["target_id"]
        assert manifest["episode_record"]["episode_id"] == evidence.data["episode_id"]
        assert not Path(manifest["episode_record"]["rounds_dir"]).is_absolute()
        for file_ref in manifest["files"]:
            sealed_file = manifest_path.parent / file_ref["path"]
            assert hashlib.sha256(sealed_file.read_bytes()).hexdigest() == file_ref["sha256"]

        from vulnagent.core.checkpoint import validate_evidence_artifact_identities

        assert validate_evidence_artifact_identities([evidence]) == []
        manifest_path.write_bytes(manifest_bytes + b"tamper")
        try:
            assert validate_evidence_artifact_identities([evidence]) == [
                f"evidence_artifact:{evidence.evidence_id}:episode_record:content_mismatch",
            ]
        finally:
            manifest_path.write_bytes(manifest_bytes)
        if manifest["files"]:
            sealed_file = manifest_path.parent / manifest["files"][0]["path"]
            original = sealed_file.read_bytes()
            sealed_file.write_bytes(original + b"tamper")
            try:
                problems = validate_evidence_artifact_identities([evidence])
                assert f"evidence_artifact:{evidence.evidence_id}:episode_record:inventory_invalid" in problems
            finally:
                sealed_file.write_bytes(original)

    lifecycle = [
        evidence for evidence in persisted
        if str(evidence.data.get("stage", "")).startswith("research_turn_")
        and evidence.data.get("operation_id") in {
            item.data["operation_id"] for item in chunk_evidence
        }
    ]
    by_operation: dict[str, dict[str, object]] = {}
    for event in lifecycle:
        by_operation.setdefault(event.data["operation_id"], {})[
            event.data["stage"]
        ] = event
    assert set(by_operation) == {item.data["operation_id"] for item in chunk_evidence}
    for item in chunk_evidence:
        events = by_operation[item.data["operation_id"]]
        decision = events["research_turn_decision"]
        started = events["research_turn_action_started"]
        observation = events["research_turn_observation"]
        assert decision.evidence_id == item.data["decision_evidence_id"]
        assert started.data["decision_evidence_id"] == decision.evidence_id
        assert observation.data["decision_evidence_id"] == decision.evidence_id
        assert observation.data["actual_action"]["call_count"] > 0
        assert observation.data["actual_action_status"] == "runner_invocations_recorded"

    from vulnagent.report.generator import _build_research_activity

    activity = _build_research_activity(
        [*chunk_evidence, *lifecycle], report_task_id="t-closed",
    )
    assert activity["operation_count"] == len(chunk_evidence)
    assert activity["unresolved_operation_count"] == 0
    assert {item["state"] for item in activity["operations"]} == {"observed"}
    report_by_operation = {
        item["operation_id"]: item for item in activity["operations"]
    }
    for evidence in chunk_evidence:
        operation = report_by_operation[evidence.data["operation_id"]]
        assert operation["result_evidence_id"] == evidence.evidence_id
        assert operation["result_evidence_status"] == "verified"
    fuzz_commands = [
        command for command in commands_seen
        if re.search(r"> /workspace/rounds/chunk_\d+\.log", command)
    ]
    assert fuzz_commands
    for command in fuzz_commands:
        index = int(re.search(r"chunk_(\d+)\.log", command).group(1))
        assert f"-seed={(campaign_seed + index) & 0x7FFFFFFF}" in command


def test_initial_episode_runner_emits_task_operation_and_result_evidence(
    tmp_path: Path,
) -> None:
    from vulnagent.report.generator import _build_research_activity
    from vulnagent.utils.research_operation import record_runner_invocation
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    persisted: list = []
    runners: list[FakeRunner] = []

    class OperationCheckingRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            if "-max_total_time=" in inner_cmd and "> /workspace/rounds/round_0.log" in inner_cmd:
                assert any(
                    item.data.get("stage") == "research_turn_action_started"
                    and item.data.get("requested_action") == "initial_episode"
                    for item in persisted
                ), "initial EpisodeRunner action must be durable before Runner I/O"
                record_runner_invocation(
                    runner="initial-episode-test-runner",
                    image="synthetic-test-image",
                    container_name="test-initial-episode",
                    timeout_seconds=float(timeout_s),
                    inner_command_sha256=hashlib.sha256(inner_cmd.encode()).hexdigest(),
                    runner_argv_sha256=hashlib.sha256(
                        b"synthetic initial episode runner argv"
                    ).hexdigest(),
                )
            return super().run_shell(inner_cmd, timeout_s)

    def runner_factory(workspace: Path, _image: str) -> FakeRunner:
        runner = OperationCheckingRunner(workspace, crashes_per_round={0: []})
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "initial-episode-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=runner_factory,
    )
    with bind_task_progress_recorder(persisted.append):
        result = _run(
            engine, _make_target(tmp_path),
            {"longhaul_threshold": 10_000}, time_budget_seconds=600,
        )

    assert runners
    assert not result.metadata.get("failed"), result.metadata.get("reason")
    lifecycle = [
        item for item in result.evidence
        if item.data.get("operation_id")
        and item.data.get("requested_action") == "initial_episode"
    ]
    by_stage = {item.data["stage"]: item for item in lifecycle}
    decision = by_stage["research_turn_decision"]
    started = by_stage["research_turn_action_started"]
    observation = by_stage["research_turn_observation"]
    result_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "episode_execution_result"
        and item.data.get("operation_id") == decision.data["operation_id"]
    )
    assert started.data["decision_evidence_id"] == decision.evidence_id
    assert observation.data["decision_evidence_id"] == decision.evidence_id
    assert observation.data["result_evidence_id"] == result_evidence.evidence_id
    assert observation.data["actual_action"]["call_count"] > 0
    assert result_evidence.data["completed_round_count"] >= 1
    activity = _build_research_activity(result.evidence, report_task_id="t-closed")
    operation = next(
        item for item in activity["operations"]
        if item["requested_action"] == "initial_episode"
    )
    assert operation["state"] == "observed"
    assert operation["result_evidence_status"] == "verified"


@pytest.mark.parametrize(
    ("failed_stage", "expected_fuzz_calls"),
    [
        ("research_turn_decision", 0),
        ("research_turn_action_started", 0),
        ("episode_execution_result", 1),
        ("research_turn_observation", 1),
    ],
)
def test_initial_episode_required_evidence_failure_stops_later_runner_io(
    tmp_path: Path, failed_stage: str, expected_fuzz_calls: int,
) -> None:
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    runners: list[FakeRunner] = []

    def runner_factory(workspace: Path, _image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    persisted: list = []

    def persist(evidence) -> None:
        if (
            evidence.data.get("stage") == failed_stage
            and (
                evidence.data.get("requested_action") == "initial_episode"
                or failed_stage == "episode_execution_result"
            )
        ):
            raise OSError(f"synthetic {failed_stage} write failure")
        persisted.append(evidence)

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "initial-episode-evidence-failure-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=runner_factory,
    )
    with bind_task_progress_recorder(persist):
        result = _run(
            engine, _make_target(tmp_path),
            {"longhaul_threshold": 10_000}, time_budget_seconds=600,
        )

    assert runners
    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == (
        f"required Task Evidence write failed for {failed_stage}"
    )
    assert sum(
        "-max_total_time=" in command for command in runners[0].commands
    ) == expected_fuzz_calls


@pytest.mark.parametrize(
    ("failed_stage", "expected_chunk_runs", "runner_fault"),
    [
        ("longhaul_checkpoint", 0, False),
        ("research_turn_action_started", 0, False),
        ("research_turn_observation", 1, False),
        ("research_turn_action_failed", 1, True),
    ],
)
def test_longhaul_evidence_write_failure_stops_all_later_runner_actions(
    tmp_path: Path, failed_stage: str, expected_chunk_runs: int,
    runner_fault: bool,
) -> None:
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    runners: list[FakeRunner] = []

    def runner_factory(workspace: Path, image: str) -> FakeRunner:
        if runner_fault:
            class InterruptedLogRunner(FakeRunner):
                def read_file(self, path: str, timeout_s: float = 60) -> str:
                    raise KeyboardInterrupt

            runner = InterruptedLogRunner(workspace)
        else:
            runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "evidence-write-failure-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=runner_factory,
    )
    persisted: list = []

    def persist(evidence) -> None:
        if (
            evidence.data.get("stage") == failed_stage
            and (
                evidence.data.get("requested_action") == "longhaul_chunk"
                or (
                    failed_stage == "longhaul_checkpoint"
                    and evidence.data.get("state") == "action_in_progress"
                )
            )
        ):
            raise OSError("synthetic Task Evidence write failure")
        persisted.append(evidence)

    with bind_task_progress_recorder(persist):
        result = _run(
            engine, _make_target(tmp_path),
            {"longhaul_threshold": 1, "chunk_seconds": 120},
            time_budget_seconds=600,
        )

    assert runners
    chunk_commands = [
        command for command in runners[0].commands
        if re.search(r"> /workspace/rounds/chunk_\d+\.log", command)
    ]
    short_commands = [
        command for command in runners[0].commands
        if re.search(r"> /workspace/round_\d+\.log", command)
    ]
    assert len(chunk_commands) == expected_chunk_runs
    assert short_commands == []
    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == (
        f"required Task Evidence write failed for {failed_stage}"
    )
    if failed_stage == "research_turn_action_started":
        assert any(
            item.data.get("stage") == "research_turn_decision"
            and item.data.get("requested_action") == "longhaul_chunk"
            for item in persisted
        )
def test_longhaul_resume_is_rejected_before_runner_or_target_execution(
    tmp_path: Path,
) -> None:
    runners: list[FakeRunner] = []

    def factory(workspace: Path, image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        runner_factory=factory,
    )
    result = _run(engine, _make_target(tmp_path), {"longhaul_resume": True})

    assert result.executed is False
    assert result.metadata["failed"] is True
    assert result.metadata["stages"]["longhaul_resume"]["status"] == "blocked"
    assert "before target ingestion, build, or execution" in result.metadata["reason"]
    assert runners == []
    assert not (engine.workspace_root / result.metadata["run_id"]).exists()


def test_existing_run_workspace_is_preserved_and_not_reingested(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    run_id = "a" * 20
    workspace_root = tmp_path / "ws"
    run_dir = workspace_root.resolve() / run_id
    run_dir.mkdir(parents=True)
    sentinel = run_dir / "prior-checkpoint.json"
    original = b'{"owner":"prior-run","state":"keep"}\n'
    sentinel.write_bytes(original)

    ingestion_calls: list[str] = []
    monkeypatch.setattr(
        discovery_module.TargetIngestor,
        "ingest",
        lambda self, source: ingestion_calls.append(source),
    )
    runners: list[FakeRunner] = []

    def factory(workspace: Path, image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=workspace_root,
        fallback=MockFuzzEngine(),
        runner_factory=factory,
    )
    result = _run(
        engine,
        _make_target(tmp_path),
        {"task_run_id": run_id},
    )

    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == (
        "research_run_workspace_identity_collision"
    )
    assert result.metadata["stages"]["workspace_admission"]["status"] == "blocked"
    assert ingestion_calls == []
    assert runners == []
    assert sentinel.read_bytes() == original


def test_coverage_decision_evidence_failure_prevents_runner_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    runner = FakeRunner(tmp_path / "coverage-workspace")
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "coverage-ws", fallback=MockFuzzEngine(),
        runner_factory=lambda workspace, _image: runner,
    )
    original_persist = discovery_module.persist_task_progress
    failed_before_run: list[str] = []

    def persist_with_coverage_gate(evidence) -> None:
        if (
            evidence.data.get("stage") == "research_turn_decision"
            and evidence.data.get("requested_action") == "coverage_build"
        ):
            failed_before_run.append(evidence.evidence_id)
            raise OSError("synthetic Task Evidence store failure")
        original_persist(evidence)

    monkeypatch.setattr(
        discovery_module, "persist_task_progress", persist_with_coverage_gate,
    )
    result = _run(
        engine, _make_target(tmp_path), {"longhaul_threshold": 10_000},
        time_budget_seconds=3600,
    )

    assert failed_before_run
    assert result.metadata["failed"] is True
    assert "Task Evidence write failed for research_turn_decision" in result.metadata["reason"]
    assert "sh /workspace/harness/build_cov.sh" not in runner.commands


def test_episode_owned_harness_build_is_task_evidence_gated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    runner = FakeRunner(tmp_path / "build-workspace")
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "build-ws", fallback=MockFuzzEngine(),
        runner_factory=lambda workspace, _image: runner,
    )
    original_persist = discovery_module.persist_task_progress
    failed_before_run: list[str] = []

    def persist_with_build_gate(evidence) -> None:
        if (
            evidence.data.get("stage") == "research_turn_decision"
            and evidence.data.get("requested_action") == "harness_build"
        ):
            failed_before_run.append(evidence.evidence_id)
            raise OSError("synthetic Task Evidence store failure")
        original_persist(evidence)

    monkeypatch.setattr(
        discovery_module, "persist_task_progress", persist_with_build_gate,
    )
    result = _run(
        engine, _make_target(tmp_path), {"longhaul_threshold": 10_000},
    )

    assert failed_before_run
    assert result.metadata["failed"] is True
    assert "Task Evidence write failed for research_turn_decision" in result.metadata["reason"]
    assert "sh /workspace/harness/build.sh" not in runner.commands


def test_discovery_rejects_inconsistent_task_budget_before_target_ingestion(
    tmp_path: Path,
) -> None:
    runners: list[FakeRunner] = []

    def factory(workspace: Path, _image: str) -> FakeRunner:
        runner = FakeRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        runner_factory=factory,
    )
    result = _run(
        engine, _make_target(tmp_path),
        {
            "task_run_id": "a" * 20,
            "task_execution": {
                "schema": "task-execution/2",
                "task_id": "t-closed",
                "run_id": "a" * 20,
                "budget_source": "time_budget_seconds",
                "requested_budget_seconds": 60,
                "started_at": "2030-01-01T00:00:00+00:00",
                "deadline_at": "2030-01-01T00:01:01+00:00",
            },
        },
        time_budget_seconds=60,
    )

    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == "task_execution_identity_budget_mismatch"
    assert runners == []
    assert not (tmp_path / "ws" / ("a" * 20)).exists()


@pytest.mark.asyncio
async def test_cancel_task_stops_active_research_runner_and_records_terminal_reason(
    tmp_path: Path,
) -> None:
    class BlockingRunner(FakeRunner):
        def __init__(self, workspace: Path) -> None:
            super().__init__(workspace)
            self.started = threading.Event()
            self.stopped = threading.Event()

        def cancel(self) -> None:
            self.stopped.set()

        def run_shell(self, inner_cmd: str, timeout_s: float = 3600) -> ExecResult:
            if inner_cmd == "sh /workspace/harness/build.sh":
                self.started.set()
                if not self.stopped.wait(timeout=5):
                    raise AssertionError("test cancellation did not reach runner")
                raise EpisodeExecutionError(RunVerdict.CANCELLED, "cancelled by test")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    runners: list[BlockingRunner] = []

    def factory(workspace: Path, image: str) -> BlockingRunner:
        runner = BlockingRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "cancel-ws", fallback=MockFuzzEngine(),
        runner_factory=factory,
    )
    target = _make_target(tmp_path)
    request = FuzzRequest(
        task_id="t-cancel", target_id="libx", target_path=str(target),
        authorized=True, time_budget_seconds=60,
        metadata={
            "analysis_mode": "research", "execute": True,
            "local_authorized": True, "dynamic_validation": True,
            "generate_harness": True, "rounds": [10],
        },
    )
    task = asyncio.create_task(engine.run(request))
    deadline = asyncio.get_running_loop().time() + 8
    while not runners and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    assert runners
    assert await asyncio.to_thread(runners[0].started.wait, 8)

    assert engine.cancel_task("t-cancel") is True
    result = await asyncio.wait_for(task, timeout=8)

    assert runners[0].stopped.is_set()
    assert result.metadata["failed"] is True
    assert result.metadata["stages"]["cancellation"]["status"] == "cancelled"
    assert result.metadata["reason"].startswith("cancelled:")


@pytest.mark.asyncio
async def test_cancel_task_during_initial_episode_records_partial_result_and_stops(
    tmp_path: Path,
) -> None:
    class BlockingEpisodeRunner(FakeRunner):
        def __init__(self, workspace: Path) -> None:
            super().__init__(workspace)
            self.started = threading.Event()
            self.stopped = threading.Event()

        def cancel(self) -> None:
            self.stopped.set()

        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            if "-max_total_time=" in inner_cmd and "round_0.log" in inner_cmd:
                self.commands.append(inner_cmd)
                self.started.set()
                if not self.stopped.wait(timeout=5):
                    raise AssertionError("test cancellation did not reach EpisodeRunner")
                raise EpisodeExecutionError(RunVerdict.CANCELLED, "cancelled by test")
            return super().run_shell(inner_cmd, timeout_s)

    runners: list[BlockingEpisodeRunner] = []

    def factory(workspace: Path, _image: str) -> BlockingEpisodeRunner:
        runner = BlockingEpisodeRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "cancel-initial-episode-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=factory,
    )
    request = FuzzRequest(
        task_id="t-cancel-initial-episode", target_id="libx",
        target_path=str(_make_target(tmp_path)), authorized=True,
        time_budget_seconds=600,
        metadata={
            "analysis_mode": "research", "execute": True,
            "local_authorized": True, "dynamic_validation": True,
            "generate_harness": True, "rounds": [10],
            "longhaul_threshold": 10_000,
        },
    )
    task = asyncio.create_task(engine.run(request))
    deadline = asyncio.get_running_loop().time() + 8
    while not runners and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    assert runners
    assert await asyncio.to_thread(runners[0].started.wait, 8)

    assert engine.cancel_task(request.task_id) is True
    result = await asyncio.wait_for(task, timeout=8)

    fuzz_commands = [
        command for command in runners[0].commands
        if "-max_total_time=" in command
    ]
    assert len(fuzz_commands) == 1
    assert result.metadata["failed"] is True
    assert result.metadata["stages"]["cancellation"]["status"] == "cancelled"
    activity = [
        item for item in result.evidence
        if item.data.get("stage") == "research_turn_observation"
        and item.data.get("requested_action") == "initial_episode"
    ]
    assert len(activity) == 1
    assert activity[0].data["result_status"] == "partial"
    assert activity[0].data["result_evidence_id"]


@pytest.mark.asyncio
async def test_cancel_task_during_longhaul_does_not_fall_back_to_short_runner(
    tmp_path: Path,
) -> None:
    class BlockingChunkRunner(FakeRunner):
        def __init__(self, workspace: Path) -> None:
            super().__init__(workspace)
            self.started = threading.Event()
            self.stopped = threading.Event()

        def cancel(self) -> None:
            self.stopped.set()

        def run_shell(self, inner_cmd: str, timeout_s: float = 3600) -> ExecResult:
            if "> /workspace/rounds/chunk_0.log" in inner_cmd:
                self.commands.append(inner_cmd)
                self.started.set()
                if not self.stopped.wait(timeout=5):
                    raise AssertionError("test cancellation did not reach Longhaul")
                raise EpisodeExecutionError(RunVerdict.CANCELLED, "cancelled by test")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    runners: list[BlockingChunkRunner] = []

    def factory(workspace: Path, image: str) -> BlockingChunkRunner:
        runner = BlockingChunkRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "cancel-longhaul-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(), runner_factory=factory,
    )
    target = _make_target(tmp_path)
    request = FuzzRequest(
        task_id="t-cancel-longhaul", target_id="libx",
        target_path=str(target), authorized=True, time_budget_seconds=600,
        metadata={
            "analysis_mode": "research", "execute": True,
            "local_authorized": True, "dynamic_validation": True,
            "generate_harness": True, "rounds": [10],
            "image": "research-base:m1", "time_budget_seconds": 600,
            "longhaul_threshold": 1, "chunk_seconds": 10,
        },
    )
    task = asyncio.create_task(engine.run(request))
    deadline = asyncio.get_running_loop().time() + 20
    while not runners and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    assert runners
    started = await asyncio.to_thread(runners[0].started.wait, 20)
    if not started:
        outcome = task.result() if task.done() and not task.cancelled() else None
        if outcome is None:
            engine.cancel_task(request.task_id)
            outcome = await asyncio.wait_for(task, timeout=8)
        pytest.fail(
            f"Longhaul chunk did not start; commands={runners[0].commands!r}; "
            f"stages={outcome.metadata.get('stages')!r}"
        )

    assert engine.cancel_task(request.task_id) is True
    result = await asyncio.wait_for(task, timeout=12)

    chunk_commands = [
        command for command in runners[0].commands
        if "> /workspace/rounds/chunk_" in command
    ]
    short_commands = [
        command for command in runners[0].commands
        if re.search(r"> /workspace/round_\d+\.log", command)
    ]
    assert len(chunk_commands) == 1
    assert short_commands == []
    assert result.metadata["failed"] is True
    assert result.metadata["stages"]["longhaul"]["status"] == "cancelled"
    assert result.metadata["stages"]["cancellation"]["status"] == "cancelled"
    lifecycle = [
        item for item in result.evidence
        if item.data.get("stage") in {
            "research_turn_decision", "research_turn_action_started",
            "research_turn_action_failed", "research_turn_observation",
        }
    ]
    smoke_lifecycle = [
        item for item in lifecycle
        if item.data.get("requested_action") == "harness_smoke"
    ]
    chunk_lifecycle = [
        item for item in lifecycle
        if item.data.get("requested_action") == "longhaul_chunk"
    ]
    assert [item.data["stage"] for item in smoke_lifecycle] == [
        "research_turn_decision", "research_turn_action_started",
        "research_turn_observation",
    ]
    assert [item.data["stage"] for item in chunk_lifecycle] == [
        "research_turn_decision", "research_turn_action_started",
        "research_turn_action_failed",
    ]
    assert len({item.data["operation_id"] for item in smoke_lifecycle}) == 1
    assert len({item.data["operation_id"] for item in chunk_lifecycle}) == 1
    smoke_result = next(
        item for item in result.evidence
        if item.data.get("stage") == "harness_smoke_result"
        and item.data.get("operation_id") == smoke_lifecycle[-1].data["operation_id"]
    )
    assert smoke_lifecycle[-1].data["result_status"] == smoke_result.data["status"]
    assert chunk_lifecycle[-1].data["failure_kind"] == "longhaul_cancelled"


# --- (b) crash produces llm_root_cause in candidate metadata ---

def test_crash_carries_llm_root_cause(tmp_path: Path):
    llm = FakeLLM(provider_fingerprint="test-backend-a1b2")
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, llm, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    _assert_reachability_evidence(res)
    cands = res.metadata["crash_candidates"]
    assert len(cands) >= 1
    rc = cands[-1]["metadata"].get("llm_root_cause")
    assert rc is not None
    assert rc["source"] in ("llm", "rule_fallback")
    assert "mechanism" in rc
    run_dir = Path(res.metadata["artifact_directory"])
    call = cands[-1]["metadata"].get("llm_root_cause_call")
    assert call is not None
    assert call["status"] == "validated_success"
    call_evidence = next(
        item for item in res.evidence
        if item.evidence_id == call["evidence_id"]
    )
    assert call_evidence.data["stage"] == "model_call"
    assert call_evidence.data["purpose"] == "root_cause"
    call_record = json.loads(Path(call_evidence.artifact_path).read_text())
    assert call_record["context_manifest_id"] == call["context_manifest_id"]
    assert call_record["provider_response_received"] is True
    assert "input_sha256" in call_record and "output_sha256" in call_record
    assert "prompt" not in call_record and "response" not in call_record
    assert "chain_of_thought" not in call_record
    assert call_record["provider_fingerprint"] == "test-backend-a1b2"
    call_started_evidence = next(
        item for item in res.evidence
        if item.data.get("stage") == "model_call_started"
        and item.data.get("call_id") == call_record["call_id"]
    )
    assert call_started_evidence.data["input_sha256"] == call_record[
        "input_sha256"
    ]
    assert call_started_evidence.data["context_manifest_id"] == call_record[
        "context_manifest_id"
    ]
    context_evidence = next(
        item for item in res.evidence
        if item.data.get("stage") == "model_context_manifest"
        and item.data.get("context_manifest_id") == call["context_manifest_id"]
    )
    context_manifest = json.loads(Path(context_evidence.artifact_path).read_text())
    assert context_manifest["source_evidence_refs"]
    assert context_manifest["raw_prompt_persisted"] is False
    serialized_context = json.dumps(context_manifest)
    assert "AddressSanitizer" not in serialized_context
    assert "x_parse" not in serialized_context
    assert "You are analyzing a sanitizer crash" not in serialized_context
    assert context_manifest["source_snapshot_id"]
    assert context_manifest["prompt_evidence_refs"] == context_manifest[
        "model_input_context"
    ]["prompt_evidence_refs"]
    assert context_manifest["model_input_context"][
        "context_match_status"
    ] == "verified"
    assert context_manifest["model_input_context"]["context_match_issues"] == []
    crash_log_evidence = next(
        item for item in res.evidence
        if item.evidence_id == context_manifest["prompt_evidence_refs"][0]
    )
    crash_log = Path(crash_log_evidence.artifact_path).read_text(
        encoding="utf-8", errors="replace",
    )
    expected_prompt, expected_context = build_root_cause_prompt_with_context(
        crash_log, _extract_stack_frames(crash_log),
    )
    stored_context = dict(context_manifest["model_input_context"])
    stored_context.pop("context_match_status")
    stored_context.pop("context_match_issues")
    stored_context.pop("prompt_evidence_refs")
    frame_extraction = stored_context.pop("stack_frame_extraction")
    source_artifact_sha256 = stored_context["inputs"][
        "sanitizer_log_tail"
    ].pop("source_artifact_sha256")
    assert stored_context == expected_context
    assert source_artifact_sha256 == crash_log_evidence.data["artifact_sha256"]
    assert frame_extraction == {
        "source": "sanitizer_log",
        "selection": "first_matching_frames",
        "match_rule": "trimmed_line_starts_with_hash_and_contains_0x",
        "max_frames": 12,
        "selected_count": 2,
        "truncation_status": "all_matching_frames_included",
        "additional_matching_count": 0,
    }
    assert call_record["input_sha256"] == expected_context["prompt_sha256"]
    assert call_record["input_chars"] == len(expected_prompt)
    final_summary_evidence = next(
        item for item in res.evidence
        if item.data.get("stage") == "campaign_final"
    )
    final_summary = json.loads(Path(final_summary_evidence.artifact_path).read_text())
    assert final_summary["schema"] == "research-campaign-summary-final/1"
    assert final_summary["task_id"] == res.task_id
    assert final_summary["cost_ledger"]["stage_calls"]["model"] >= 1
    assert final_summary["campaign_snapshot_sha256"] == hashlib.sha256(
        (run_dir / "workspace" / "campaign_summary.json").read_bytes()
    ).hexdigest()


def test_root_cause_prompt_context_mismatch_blocks_provider_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    from vulnagent.automation import discovery as discovery_module

    original_builder = discovery_module.build_root_cause_prompt_with_context

    def mismatched_context(crash_log: str, top_frames: list[str]):
        prompt, context = original_builder(crash_log, top_frames)
        return prompt, {**context, "prompt_sha256": "0" * 64}

    monkeypatch.setattr(
        discovery_module, "build_root_cause_prompt_with_context",
        mismatched_context,
    )

    class RootCauseCountingLLM(FakeLLM):
        def __init__(self) -> None:
            super().__init__()
            self.root_cause_calls = 0

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            if prompt.startswith(
                "You are analyzing a sanitizer crash from a libFuzzer run."
            ):
                self.root_cause_calls += 1
            return await super().generate(prompt, **kwargs)

    llm = RootCauseCountingLLM()
    engine = _engine(
        tmp_path, llm, runner_kwargs={"crashes_per_round": {0: ["crash-abc"]}},
    )
    result = _run(engine, _make_target(tmp_path))

    candidate = result.metadata["crash_candidates"][-1]
    assert candidate["metadata"]["llm_root_cause"]["source"] == "rule_fallback"
    call_info = candidate["metadata"]["llm_root_cause_call"]
    assert call_info["status"] == "context_rejected"
    call_evidence = next(
        item for item in result.evidence
        if item.evidence_id == call_info["evidence_id"]
    )
    call_record = json.loads(Path(call_evidence.artifact_path).read_text())
    assert call_record["status"] == "context_rejected"
    assert call_record["error_category"] == "prompt_context_mismatch"
    assert call_record["provider_response_received"] is False
    assert call_record["provider_attempts"] == []
    assert call_record["request_id"] is None
    assert llm.root_cause_calls == 0
    assert not any(
        item.data.get("stage") == "model_call_started"
        and item.data.get("purpose") == "root_cause"
        for item in result.evidence
    )
    manifest_evidence = next(
        item for item in result.evidence
        if item.data.get("stage") == "model_context_manifest"
        and item.data.get("context_manifest_id")
        == call_info["context_manifest_id"]
    )
    manifest = json.loads(Path(manifest_evidence.artifact_path).read_text())
    assert manifest["model_input_context"]["context_match_status"] == "mismatch"
    assert manifest["model_input_context"]["context_match_issues"] == [
        "prompt_hash_mismatch",
    ]


def test_root_cause_call_start_evidence_failure_blocks_provider_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnagent.automation import discovery as discovery_module

    persist_task_progress = discovery_module.persist_task_progress

    def fail_root_cause_call_start(item: Any) -> None:
        if (item.data.get("stage") == "model_call_started"
                and item.data.get("purpose") == "root_cause"):
            raise OSError("synthetic root-cause call-start persistence failure")
        persist_task_progress(item)

    monkeypatch.setattr(
        discovery_module, "persist_task_progress", fail_root_cause_call_start,
    )

    class RootCauseCountingLLM(FakeLLM):
        def __init__(self) -> None:
            super().__init__()
            self.root_cause_calls = 0

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            if prompt.startswith(
                "You are analyzing a sanitizer crash from a libFuzzer run."
            ):
                self.root_cause_calls += 1
            return await super().generate(prompt, **kwargs)

    llm = RootCauseCountingLLM()
    result = _run(
        _engine(
            tmp_path, llm,
            runner_kwargs={"crashes_per_round": {0: ["crash-abc"]}},
        ),
        _make_target(tmp_path),
    )

    candidate = result.metadata["crash_candidates"][-1]
    assert candidate["metadata"]["llm_root_cause"]["source"] == "rule_fallback"
    call_info = candidate["metadata"]["llm_root_cause_call"]
    assert call_info["status"] == "observability_unavailable"
    call_evidence = next(
        item for item in result.evidence
        if item.evidence_id == call_info["evidence_id"]
    )
    call_record = json.loads(Path(call_evidence.artifact_path).read_text())
    assert call_record["status"] == "observability_unavailable"
    assert call_record["error_category"] == (
        "model_call_start_evidence_unavailable"
    )
    assert call_record["provider_response_received"] is False
    assert call_record["provider_attempts"] == []
    assert llm.root_cause_calls == 0
    assert not any(
        item.data.get("stage") == "model_call_started"
        and item.data.get("purpose") == "root_cause"
        for item in result.evidence
    )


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
    assert crash_descs[0]["metadata"]["fingerprint_kind"] == "crash_event"
    assert crash_descs[0]["metadata"]["root_cause_key"] == "unattributed"
    assert related[0]["crash_fingerprint"] == crash_descs[0]["metadata"]["crash_fingerprint"]
    lifecycle = crash_descs[0]["metadata"]["crash_lifecycle"]
    assert lifecycle["schema"] == "crash-lifecycle/1"
    assert lifecycle["stages"]["raw_sample"]["status"] == "sealed"
    assert lifecycle["stages"]["raw_sample"]["input_evidence_id"] in crash_descs[0]["evidence_ids"]
    assert lifecycle["stages"]["raw_sample"]["crash_log_evidence_id"] in crash_descs[0]["evidence_ids"]
    assert lifecycle["stages"]["dedup"]["status"] == "cluster_representative"
    assert lifecycle["stages"]["dedup"]["related_crash_count"] == 1
    assert lifecycle["stages"]["minimization"]["status"] != "pending"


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
    variant_call = next(
        item for item in res.evidence
        if item.data.get("stage") == "model_call"
        and item.data.get("purpose") == "variant_analysis"
    )
    variant_record = json.loads(
        Path(variant_call.artifact_path).read_text(encoding="utf-8")
    )
    assert variant_record["downstream_consumer"] == "analyze_fix_patch"
    assert any(
        item.data.get("stage") == "model_call_consumed"
        and variant_record["call_id"] in item.data.get("call_ids", [])
        for item in res.evidence
    )
    # A variant hypothesis descriptor was added.
    cands = res.metadata["crash_candidates"]
    assert any("variant-hypothesis" in c["vulnerability_id"] for c in cands)


    # --- (e) llm=None still gets preflight before dynamic execution ---

def test_no_llm_falls_back_to_old_behavior(tmp_path: Path):
    from vulnagent.report.generator import _build_research_activity
    from vulnagent.utils.task_progress import bind_task_progress_recorder

    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, None, runner_kwargs=runner_kwargs)
    persisted: list = []
    with bind_task_progress_recorder(persisted.append):
        res = _run(engine, _make_target(tmp_path))
    # No exceptions; flow completes.
    assert res.executed is True
    cands = res.metadata["crash_candidates"]
    assert len(cands) >= 1
    # llm_root_cause may exist via rule_fallback, but must not crash.
    assert "llm_root_cause" in cands[-1]["metadata"]
    # The template path is prebuilt and smoke-tested before the EpisodeRunner.
    assert res.metadata["stages"]["harness_repair"]["attempts"] == 0
    smoke_results = [
        item for item in res.evidence
        if item.data.get("stage") == "harness_smoke_result"
        and item.data.get("gate_path") == "pre_episode"
    ]
    assert len(smoke_results) == 1
    activity = _build_research_activity(res.evidence, report_task_id="t-closed")
    smoke_operation = next(
        item for item in activity["operations"]
        if item["requested_action"] == "harness_smoke"
        and item["result_evidence_id"] == smoke_results[0].evidence_id
    )
    assert smoke_operation["state"] == "observed"
    assert smoke_operation["result_evidence_status"] == "verified"


def test_no_llm_harness_diagnostics_block_fuzz_before_episode_io(tmp_path: Path):
    class PointerMismatchRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            if inner_cmd == "sh /workspace/harness/build.sh":
                self.commands.append(inner_cmd)
                return ExecResult(
                    0,
                    "BUILD_OK\n/workspace/harness/libx_fuzzer.c:27:23: "
                    "warning: incompatible-pointer-types passing 'const uint8_t *' "
                    "to parameter of type 'RouteTable *' [-Wincompatible-pointer-types]\n",
                    "",
                )
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    runners: list[PointerMismatchRunner] = []

    def factory(workspace: Path, _image: str) -> PointerMismatchRunner:
        runner = PointerMismatchRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "no-llm-preflight-ws",
        fallback=MockFuzzEngine(), runner_factory=factory,
    )
    result = _run(engine, _make_target(tmp_path))

    # The isolated smoke is target execution; the dynamic EpisodeRunner is blocked.
    assert result.executed is True
    gate = result.metadata["stages"]["execution_gate"]
    assert gate["status"] == "blocked"
    assert any("incompatible-pointer-types" in item for item in gate["blocking_harness_diagnostics"])
    assert result.metadata["stages"]["harness_validity"]["gate_path"] == "pre_episode"
    assert runners
    assert any("-runs=1" in command for command in runners[0].commands)
    assert not any("round_0" in command or "-max_total_time=" in command for command in runners[0].commands)


def test_formal_discovery_reuses_exact_cmake_probes_across_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The formal Discovery path stages a prior exact-identity probe memo."""
    from vulnagent.automation import discovery as discovery_module
    from vulnagent.research.memo_cache import ResearchMemoCache

    monkeypatch.setattr(
        discovery_module, "collect_image_digest",
        lambda _image: "sha256:" + "a" * 64,
    )
    target = _make_target(tmp_path)
    runners: list[FakeRunner] = []

    class ProbeMemoRunner(FakeRunner):
        def __init__(self, workspace: Path) -> None:
            super().__init__(workspace)
            self.cache_init_seen = False

        def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
            if inner_cmd == "sh /workspace/harness/build.sh":
                self.cache_init_seen = (
                    self.ws / "cmake_probe_init_build.cmake"
                ).is_file()
                build_dir = self.ws / "build" / "cmbuild"
                (build_dir / "CMakeFiles").mkdir(parents=True, exist_ok=True)
                (build_dir / "CMakeFiles" / "cmake.check_cache").write_text(
                    "", encoding="utf-8",
                )
                (build_dir / "CMakeFiles" / "Makefile.cmake").write_text(
                    "", encoding="utf-8",
                )
                (build_dir / "Makefile").write_text("", encoding="utf-8")
                (build_dir / "CMakeCache.txt").write_text(
                    "HAVE_LIBACL:INTERNAL=1\n"
                    "HAVE_BCRYPT_H:INTERNAL=\n"
                    "ACL_LIBRARY:FILEPATH=/not-reusable/path\n",
                    encoding="utf-8",
                )
            return super().run_shell(inner_cmd, timeout_s)

    def runner_factory(workspace: Path, _image: str) -> ProbeMemoRunner:
        runner = ProbeMemoRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "memo-discovery-ws",
        fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=runner_factory,
        memo_cache=ResearchMemoCache(tmp_path / "memo.sqlite3"),
    )
    first = _run(engine, target)
    second = _run(engine, target)

    assert first.metadata["stages"]["cmake_probe_cache"]["build"]["status"] == "miss"
    assert first.metadata["stages"]["cmake_probe_cache"]["build"]["store_status"] == "stored"
    assert second.metadata["stages"]["cmake_probe_cache"]["build"]["status"] == "hit"
    assert runners[0].cache_init_seen is False
    assert runners[1].cache_init_seen is True
    assert "HAVE_LIBACL" in (
        runners[1].ws / "cmake_probe_init_build.cmake"
    ).read_text(encoding="utf-8")
    assert "ACL_LIBRARY" not in (
        runners[1].ws / "cmake_probe_init_build.cmake"
    ).read_text(encoding="utf-8")
