"""AUD-16: one bounded extra FUZZ round inside a formal research Task.

The single-round wiring stays in ``test_harness_pair_formal_task.py``. This
file opts the observation planner in explicitly, so the second FUZZ route is
real: it must keep Evidence IDs apart across rounds, stay clear of the
Orchestrator conflict guard, and finish the Task at ``observation_no_progress``.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from vulnagent.agent_runtime.observation_loop import ObservationLoopPlanner
from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import Target, TargetType, TaskStatus
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.settings import Settings

from test_harness_pair_formal_task import HarnessPairLLM, PairedCoverageRunner


async def _run_two_round_task(tmp_path: Path):
    source = tmp_path / "authorized-parser"
    (source / "include").mkdir(parents=True)
    (source / "src").mkdir()
    (source / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, int size);\n",
        encoding="utf-8",
    )
    (source / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "typedef struct x_ctx x_ctx;\nstruct x_ctx { int unused; };\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, int size) {\n"
        "  uint8_t dst[8]; if (size > 0) memcpy(dst, data, (size_t)size);\n"
        "  return 0;\n}\n"
        "x_ctx *x_open(const uint8_t *data, size_t size) {\n"
        "  x_parse(NULL, data, (int)size); return NULL;\n}\n",
        encoding="utf-8",
    )
    (source / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    runners: list[PairedCoverageRunner] = []

    def runner_factory(workspace: Path, image: str) -> PairedCoverageRunner:
        runner = PairedCoverageRunner(workspace)
        runners.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "research-runs",
        fallback=MockFuzzEngine(),
        runner_factory=runner_factory,
        llm=HarnessPairLLM(),
    )
    settings = Settings(
        _env_file=None,
        vulnagent_profile="research",
        llm_provider="mock",
        storage_backend="memory",
        binary_reverse_enabled=False,
    )
    app = build_research_application(
        settings=settings,
        discovery_engine=engine,
        observation_planner=ObservationLoopPlanner(),
    )
    task = app.task_manager.create_task(Target(
        target_id="target-harness-pair",
        path=str(source),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "research",
            "execute": True,
            "local_authorized": True,
            "fuzz_authorized": True,
            "dynamic_validation": True,
            "generate_harness": True,
            "rounds": [10],
            "time_budget_seconds": 5000,
            "longhaul_threshold": 10000,
        },
    ))

    context = await app.orchestrator.run(task.task_id)
    return app, task, context, runners


@pytest.mark.asyncio
async def test_two_rounds_keep_evidence_ids_apart_and_complete(tmp_path):
    app, task, context, runners = await _run_two_round_task(tmp_path)

    assert context.task.status is TaskStatus.COMPLETED
    termination = context.metadata["termination"]
    assert termination["termination_reason"] == "observation_no_progress"
    assert termination["execution_failed"] is False

    model_policy_evidence = [
        item for item in context.evidence
        if item.data.get("stage") == "model_policy"
    ]
    assert len({item.data["run_id"] for item in model_policy_evidence}) == 1
    run_id = model_policy_evidence[0].data["run_id"]

    # The extra bounded round really executed: a second build/pair and a
    # second FUZZ result, not a replayed first round.
    assert len(runners) == 2
    pair_paths = list((tmp_path / "research-runs").rglob("pair_manifest.json"))
    assert len(pair_paths) == 2
    for path in pair_paths:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        assert manifest["task_id"] == task.task_id
        assert manifest["run_id"] == run_id
    fuzz_messages = [
        message for message in context.messages
        if message.message_type == "fuzz_result"
    ]
    assert len(fuzz_messages) == 2

    # Same run, two rounds: the first-round ID keeps its historical form and
    # the extra round appends the round tag. Equal IDs would have tripped the
    # Orchestrator conflict guard instead of reaching COMPLETED.
    evidence_ids = [item.evidence_id for item in context.evidence]
    assert len(evidence_ids) == len(set(evidence_ids))
    model_policy_ids = sorted(
        item.evidence_id for item in context.evidence
        if item.data.get("stage") == "model_policy"
    )
    assert len(model_policy_ids) == 2
    first_round, extra_round = model_policy_ids
    assert re.fullmatch(r"ev-[0-9a-f]+-model_policy", first_round)
    assert re.fullmatch(r"ev-[0-9a-f]+-model_policy-r1", extra_round)
    assert extra_round == f"{first_round}-r1"
