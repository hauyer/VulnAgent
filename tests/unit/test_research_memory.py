from __future__ import annotations

import hashlib
from pathlib import Path

from vulnagent.contracts import Target, TargetType
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.evidence.store import InMemoryEvidenceStore
from vulnagent.research.research_memory import ResearchMemoryRepository


def _identity() -> dict:
    return {
        "target_name": "parser",
        "source_tree_sha256": "01" * 32,
        "image_digest": "sha256:" + "02" * 32,
        "build_script_sha256": "03" * 32,
        "coverage_build_script_sha256": "04" * 32,
        "parent_harness_sha256": "05" * 32,
        "candidate_harness_sha256": "06" * 32,
        "corpus_sha256": "07" * 32,
        "readonly_seed_corpus_sha256": "08" * 32,
        "target_callsite_ids": ["cs-1"],
        "runner_identity": {
            "adapter": "task-budgeted-container/1",
            "runner": {"adapter": "docker/1", "cpus": 2.0},
        },
        "round_seconds": 30,
        "random_seed": 123,
    }


def _task(tasks: InMemoryTaskManager, task_id: str):
    return tasks.create_task(Target(
        target_id=task_id,
        path="/synthetic/parser",
        target_type=TargetType.PROJECT,
    ))


def test_exact_negative_memory_reuses_artifact_but_rejects_identity_drift(tmp_path: Path):
    tasks = InMemoryTaskManager()
    evidence = InMemoryEvidenceStore()
    memory = ResearchMemoryRepository(tasks, evidence, artifact_roots=(tmp_path,))
    first_task = _task(tasks, "task-first")
    second_task = _task(tasks, "task-second")
    assert first_task.task_id != second_task.task_id
    identity = _identity()
    candidate_source = "int LLVMFuzzerTestOneInput(void) { return 0; }\n"
    identity["candidate_harness_sha256"] = hashlib.sha256(
        candidate_source.encode("utf-8")
    ).hexdigest()
    candidate_path = tmp_path / "run-first" / "harness-v1" / "parser_fuzzer.c"
    candidate_path.parent.mkdir(parents=True)
    with candidate_path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(candidate_source)
    preconditions = {
        key: value for key, value in identity.items()
        if key != "candidate_harness_sha256"
    }
    outside_path = tmp_path.parent / f"{tmp_path.name}-outside.c"
    with outside_path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(candidate_source)
    assert memory.remember_no_gain(
        task_id=first_task.task_id,
        run_id="run-outside",
        target_id=first_task.target.target_id,
        identity=identity,
        measurement={"gained_functions": [], "lost_functions": []},
        preconditions=preconditions,
        candidate_harness_path=outside_path,
    ) is None
    outside_path.unlink()

    stored = memory.remember_no_gain(
        task_id=first_task.task_id,
        run_id="run-first",
        target_id=first_task.target.target_id,
        identity=identity,
        measurement={
            "gained_functions": [], "lost_functions": [],
            "baseline_seconds": 30, "candidate_seconds": 30,
            "common_static_reachable_count": 1,
            "baseline_crashes": 0, "candidate_crashes": 0,
        },
        preconditions=preconditions,
        candidate_harness_path=candidate_path,
    )

    assert stored is not None
    assert stored.artifact_path == str(candidate_path.resolve())
    assert "candidate_harness_source" not in stored.data["research_memory"]
    hit = memory.find_no_gain(identity)
    assert hit is not None
    assert hit.evidence_id == stored.evidence_id
    assert hit.task_id == first_task.task_id
    assert hit.measurement["baseline_seconds"] == 30
    cached = memory.find_cached_candidate(preconditions)
    assert cached is not None
    assert cached.candidate_harness_source == candidate_source

    with candidate_path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(candidate_source + "// drift\n")
    assert memory.find_cached_candidate(preconditions) is None
    with candidate_path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(candidate_source)
    candidate_path.unlink()
    assert memory.find_cached_candidate(preconditions) is None

    for changed in (
        {**identity, "candidate_harness_sha256": "09" * 32},
        {**identity, "source_tree_sha256": "0a" * 32},
        {**identity, "image_digest": "sha256:" + "0b" * 32},
        {**identity, "runner_identity": {"adapter": "different"}},
    ):
        assert memory.find_no_gain(changed) is None
    for changed_preconditions in (
        {**preconditions, "source_tree_sha256": "0a" * 32},
        {**preconditions, "runner_identity": {"adapter": "different"}},
    ):
        assert memory.find_cached_candidate(changed_preconditions) is None


def test_incomplete_or_non_immutable_identity_cannot_be_cached():
    tasks = InMemoryTaskManager()
    evidence = InMemoryEvidenceStore()
    memory = ResearchMemoryRepository(tasks, evidence)
    task = _task(tasks, "task-memory")

    assert ResearchMemoryRepository.identity_sha256({}) is None
    incomplete = {**_identity(), "image_digest": "unavailable:no-docker"}
    assert memory.remember_no_gain(
        task_id=task.task_id,
        run_id="run-memory",
        target_id=task.target.target_id,
        identity=incomplete,
        measurement={"gained_functions": []},
        preconditions={
            key: value for key, value in incomplete.items()
            if key != "candidate_harness_sha256"
        },
        candidate_harness_path="/missing/candidate.c",
    ) is None
    assert evidence.list_by_task(task.task_id) == []
